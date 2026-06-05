#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/storage.sh"
. "$SCRIPT_DIR/crypto.sh"
. "$SCRIPT_DIR/auth.sh"
. "$SCRIPT_DIR/lease.sh"
. "$SCRIPT_DIR/dynamic.sh"
. "$SCRIPT_DIR/consensus.sh"
. "$SCRIPT_DIR/audit.sh"

: "${STRONGBOX_THRESHOLD:=2}"
: "${STRONGBOX_SHARES:=3}"

json_field() {
  local json="$1" key="$2"
  printf '%s' "$json" | sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"
}

json_data_object() {
  printf '%s' "$1" | sed -n 's/.*"data"[[:space:]]*:[[:space:]]*//p' | sed 's/}}$/}/'
}

sealed_file()      { printf '%s/seal/sealed'           "$STRONGBOX_DATA_DIR"; }
initialized_file() { printf '%s/seal/initialized'      "$STRONGBOX_DATA_DIR"; }
kek_file()         { printf '%s/seal/kek'              "$STRONGBOX_DATA_DIR"; }
shares_file()      { printf '%s/seal/submitted_shares' "$STRONGBOX_DATA_DIR"; }
root_token_file()  { printf '%s/seal/root_token'       "$STRONGBOX_DATA_DIR"; }

seal_bootstrap() {
  storage_init
  if [[ -f "$(initialized_file)" ]]; then
    # Already initialized — sealed state is determined by KEK presence only
    if [[ -f "$(kek_file)" ]]; then
      rm -f "$(sealed_file)"   # KEK in memory = unsealed
    else
      touch "$(sealed_file)"   # No KEK = sealed
    fi
  else
    # Never initialized — must be sealed
    touch "$(sealed_file)"
  fi
}

is_sealed() {
  seal_bootstrap
  [[ -f "$(sealed_file)" ]]
}

require_unsealed() {
  if is_sealed; then
    printf '{"error":"sealed"}'
    return 1
  fi
}

current_kek() { cat "$(kek_file)"; }

sys_init() {
  seal_bootstrap
  if [[ -f "$(initialized_file)" ]]; then
    printf '{"error":"already initialized"}'
    return 1
  fi
  local master_hex kek root_token shares_json
  master_hex="$(openssl rand -hex 32)"
  kek="$(openssl rand -base64 32 | tr -d '\n')"
  "$SCRIPT_DIR/shamir.py" split "$master_hex" "$STRONGBOX_THRESHOLD" "$STRONGBOX_SHARES" \
    >"$STRONGBOX_DATA_DIR/seal/shares.tmp"
  printf '%s' "$kek" >"$(kek_file)"
  : >"$(shares_file)"
  touch "$(sealed_file)"
  touch "$(initialized_file)"
  policy_put root '*|read,write,delete'
  root_token="$(token_create root 86400)"
  printf '%s' "$root_token" >"$(root_token_file)"
  if [[ -n "${STRONGBOX_PERSIST_DIR:-}" ]]; then
    mkdir -p "$STRONGBOX_PERSIST_DIR/seal"
    cp "$(kek_file)"         "$STRONGBOX_PERSIST_DIR/seal/kek"
    cp "$(initialized_file)" "$STRONGBOX_PERSIST_DIR/seal/initialized"
    cp "$(root_token_file)"  "$STRONGBOX_PERSIST_DIR/seal/root_token"
  fi
  shares_json="$(awk 'BEGIN{printf "["} {if(NR>1)printf ","; printf "\"%s\"", $0} END{printf "]"}' \
    "$STRONGBOX_DATA_DIR/seal/shares.tmp")"
  rm -f "$STRONGBOX_DATA_DIR/seal/shares.tmp"
  master_hex="$(printf '%064d' 0)"
  audit_append root init /v1/sys/init 201

  for peer in ${STRONGBOX_PEERS//,/ }; do
    local attempt=0
    while (( attempt < 10 )); do
      if curl -sf --max-time 3 -X POST "$peer/v1/sys/init-internal" \
        -d "{\"kek\":\"$kek\",\"root_token\":\"$root_token\",\"shares\":$shares_json}" \
        >/dev/null 2>&1; then
        echo "Peer $peer initialized" >&2
        break
      fi
      attempt=$((attempt + 1))
      echo "Peer $peer not ready ($attempt/10)..." >&2
      sleep 2
    done
  done

  printf '{"shares":%s,"root_token":"%s"}' "$shares_json" "$root_token"
}

sys_init_internal() {
  local body="$1" kek root_token shares_json
  kek="$(json_field "$body" kek)"
  root_token="$(json_field "$body" root_token)"
  shares_json="$(printf '%s' "$body" | sed -n 's/.*"shares":\([^\}]*\).*/\1/p')"
  printf '%s' "$kek" >"$(kek_file)"
  : >"$(shares_file)"
  printf '%s' "$shares_json" | tr -d '[]"' | tr ',' '\n' >"$(shares_file)"
  touch "$(sealed_file)"
  touch "$(initialized_file)"
  policy_put root '*|read,write,delete'
  printf '%s' "$root_token" >"$(root_token_file)"
  if [[ -n "${STRONGBOX_PERSIST_DIR:-}" ]]; then
    mkdir -p "$STRONGBOX_PERSIST_DIR/seal"
    cp "$(kek_file)"         "$STRONGBOX_PERSIST_DIR/seal/kek"
    cp "$(initialized_file)" "$STRONGBOX_PERSIST_DIR/seal/initialized"
    cp "$(root_token_file)"  "$STRONGBOX_PERSIST_DIR/seal/root_token"
  fi
  printf '{"initialized":true}'
}

sys_unseal() {
  local body="$1" share progress recovered
  seal_bootstrap
  [[ -f "$(initialized_file)" ]] || { printf '{"error":"not initialized"}'; return 1; }
  share="$(json_field "$body" share)"
  [[ -n "$share" ]] || { printf '{"error":"missing share"}'; return 1; }
  grep -qxF "$share" "$(shares_file)" 2>/dev/null || printf '%s\n' "$share" >>"$(shares_file)"
  progress="$(wc -l <"$(shares_file)" | tr -d ' ')"
  if (( progress >= STRONGBOX_THRESHOLD )); then
    recovered="$("$SCRIPT_DIR/shamir.py" recover $(head -n "$STRONGBOX_THRESHOLD" "$(shares_file)"))"
    : >"$(shares_file)"
    rm -f "$(sealed_file)"
    recovered="$(printf '%064d' 0)"
    audit_append anonymous unseal /v1/sys/unseal 200
    for peer in ${STRONGBOX_PEERS//,/ }; do
      local attempt=0
      while (( attempt < 5 )); do
        curl -sf --max-time 2 -X POST "$peer/v1/sys/unseal-internal" \
          >/dev/null 2>&1 && break
        attempt=$((attempt + 1)); sleep 1
      done
    done
    printf '{"sealed":false,"progress":"%s/%s"}' "$STRONGBOX_THRESHOLD" "$STRONGBOX_THRESHOLD"
  else
    audit_append anonymous unseal /v1/sys/unseal 202
    printf '{"sealed":true,"progress":"%s/%s"}' "$progress" "$STRONGBOX_THRESHOLD"
  fi
}

sys_unseal_internal() {
  rm -f "$(sealed_file)"
  printf '{"unsealed":true}'
}

sys_seal() {
  local token="$1"
  auth_check "$token" /v1/sys/seal write || { printf '{"error":"forbidden"}'; return 1; }
  touch "$(sealed_file)"
  rm -f "$(kek_file)"
  audit_append "$(token_hash "$token")" seal /v1/sys/seal 204
}

secret_latest_version() {
  local p
  p="$(storage_path secrets "$1")"
  [[ -f "$p" ]] || { echo 0; return; }
  awk -F'|' 'END{print $1}' "$p"
}

secret_write() {
  local token="$1" path="$2" body="$3" data version blob leader_check
  require_unsealed || return 1
  leader_check="$(cluster_require_leader)"
  if [[ $? -ne 0 ]]; then printf '%s' "$leader_check"; return 1; fi
  auth_check "$token" "secret/${path}" write || { printf '{"error":"forbidden"}'; return 1; }
  data="$(json_data_object "$body")"
  [[ -n "$data" ]] || data="$body"
  version="$(($(secret_latest_version "$path") + 1))"
  blob="$(encrypt_value "$data" "$(current_kek)")"
  printf '%s|%s\n' "$version" "$blob" >>"$(storage_path secrets "$path")"
  audit_append "$(token_hash "$token")" write "secret/${path}" 201
  # Replicate secret file to all peers
  local secret_content
  secret_content="$(cat "$(storage_path secrets "$path")")"
  local enc_path
  enc_path="$(printf '%s' "$path" | sed 's|/|__|g')"
  for peer in ${STRONGBOX_PEERS//,/ }; do
    printf '%s' "$secret_content" | curl -s --max-time 2 \
      -X POST "$peer/v1/sys/replicate-secret/$enc_path" \
      --data-binary @- >/dev/null 2>&1 || true
  done
  printf '{"version":%s}' "$version"
}

secret_read() {
  local token="$1" path="$2" version="${3:-}" rec blob lease_id
  require_unsealed || return 1
  auth_check "$token" "secret/${path}" read || { printf '{"error":"forbidden"}'; return 1; }
  if [[ -n "$version" ]]; then
    rec="$(awk -F'|' -v v="$version" '$1==v {print; exit}' "$(storage_path secrets "$path")")"
  else
    rec="$(tail -n 1 "$(storage_path secrets "$path")")"
  fi
  [[ -n "$rec" ]] || { printf '{"error":"not found"}'; return 1; }
  version="${rec%%|*}"; blob="${rec#*|}"
  lease_id="$(lease_create "secret/${path}")"
  audit_append "$(token_hash "$token")" read "secret/${path}" 200
  printf '{"data":%s,"version":%s,"lease":%s}' \
    "$(decrypt_value "$blob" "$(current_kek)")" "$version" "$(lease_json "$lease_id")"
}

route_request() {
  local method="$1" raw_path="$2" body="${3:-}" auth="${4:-}" \
        token path query version name lease_id
  seal_bootstrap
  cluster_bootstrap
  token="${auth#Bearer }"
  path="${raw_path%%\?*}"
  query=""; [[ "$raw_path" == *\?* ]] && query="${raw_path#*\?}"

  # ── Routes available while sealed (no auth needed) ─────────────────────────
  case "${method} ${path}" in
    "GET /v1/sys/health")
      printf '{"sealed":%s,"leader":"%s","term":%s,"node_id":"%s"}' \
        "$(is_sealed && echo true || echo false)" \
        "$(cluster_leader)" "$(cluster_term)" "$STRONGBOX_NODE_ID"
      return ;;
    "POST /v1/sys/init")            sys_init;                    return ;;
    "POST /v1/sys/init-internal")   sys_init_internal "$body";   return ;;
    "POST /v1/sys/unseal")          sys_unseal "$body";          return ;;
    "POST /v1/sys/unseal-internal") sys_unseal_internal;         return ;;
    "POST /v1/sys/consensus/request-vote")
      consensus_handle_request_vote "$body"; return ;;
    "POST /v1/sys/consensus/heartbeat")
      consensus_handle_heartbeat "$body"; return ;;
    # ── Replication endpoints (peer-to-peer, no auth, raw body) ──────────────
    POST\ /v1/sys/replicate-policy/*)
      name="${path#/v1/sys/replicate-policy/}"
      printf '%s\n' "$body" | storage_put policies "$name"
      printf '{"ok":true}'; return ;;
    POST\ /v1/sys/replicate-user/*)
      name="${path#/v1/sys/replicate-user/}"
      printf '%s\n' "$body" | storage_put users "$name"
      printf '{"ok":true}'; return ;;
    POST\ /v1/sys/replicate-token/*)
      name="${path#/v1/sys/replicate-token/}"
      printf '%s\n' "$body" | storage_put tokens "$name"
      printf '{"ok":true}'; return ;;
    POST\ /v1/sys/replicate-secret/*)
      name="${path#/v1/sys/replicate-secret/}"
      printf '%s\n' "$body" | storage_put secrets "$name"
      printf '{"ok":true}'; return ;;
    POST\ /v1/sys/replicate-secret-del/*)
      name="${path#/v1/sys/replicate-secret-del/}"
      storage_delete secrets "$name"
      printf '{"ok":true}'; return ;;
    POST\ /v1/sys/replicate-revoke/*)
      name="${path#/v1/sys/replicate-revoke/}"
      if storage_exists tokens "$name"; then
        awk -F'|' 'BEGIN{OFS="|"} {$1="revoked"; print}' \
          "$(storage_path tokens "$name")" | storage_put tokens "$name"
      fi
      printf '{"ok":true}'; return ;;
  esac

  # ── All other routes require unsealed ──────────────────────────────────────
  if is_sealed; then
    printf '{"error":"sealed"}'; return 1
  fi

  case "${method} ${path}" in
    "POST /v1/sys/seal")
      sys_seal "$token" ;;
    PUT\ /v1/secrets/*)
      secret_write "$token" "${path#/v1/secrets/}" "$body" ;;
    GET\ /v1/secrets/*)
      version="$(printf '%s' "$query" | sed -n 's/^version=\([0-9][0-9]*\)$/\1/p')"
      secret_read "$token" "${path#/v1/secrets/}" "$version" ;;
    DELETE\ /v1/secrets/*)
      auth_check "$token" "secret/${path#/v1/secrets/}" delete \
        || { printf '{"error":"forbidden"}'; return 1; }
      local del_path="${path#/v1/secrets/}"
      local del_enc
      del_enc="$(printf '%s' "$del_path" | sed 's|/|__|g')"
      storage_delete secrets "$del_path"
      for peer in ${STRONGBOX_PEERS//,/ }; do
        curl -s --max-time 2 -X POST "$peer/v1/sys/replicate-secret-del/$del_enc" \
          >/dev/null 2>&1 || true
      done
      audit_append "$(token_hash "$token")" delete "secret/${del_path}" 204
      printf '{"deleted":true}' ;;
    GET\ /v1/dynamic-postgres/*)
      auth_check "$token" "dynamic-postgres/${path#/v1/dynamic-postgres/}" read \
        || { printf '{"error":"forbidden"}'; return 1; }
      dynamic_pg_read "${path#/v1/dynamic-postgres/}" ;;
    "POST /v1/auth/login")
      local login_token
      login_token="$(user_login \
        "$(json_field "$body" username)" \
        "$(json_field "$body" password)" 2>/dev/null)" \
        || { printf '{"error":"invalid credentials"}'; return 1; }
      printf '{"token":"%s","policies":"%s"}' \
        "$login_token" "$(token_policies "$login_token")" ;;
    "POST /v1/auth/revoke")
      auth_check "$token" /v1/auth/revoke write \
        || { printf '{"error":"forbidden"}'; return 1; }
      token_revoke "$(json_field "$body" token)"
      audit_append "$(token_hash "$token")" revoke /v1/auth/revoke 204
      printf '{"revoked":true}' ;;
    "GET /v1/auth/self")
      auth_check "$token" /v1/auth/self read \
        || { printf '{"error":"unauthorized"}'; return 1; }
      printf '{"token_id":"%s","policies":"%s","ttl":3600}' \
        "$(token_hash "$token")" "$(token_policies "$token")" ;;
    PUT\ /v1/auth/users/*)
      auth_check "$token" /v1/auth/users write \
        || { printf '{"error":"forbidden"}'; return 1; }
      local uname upass upols
      uname="${path#/v1/auth/users/}"
      upass="$(json_field "$body" password)"
      upols="$(json_field "$body" policies)"
      user_put "$uname" "$upass" "$upols"
      printf '{"created":true}' ;;
    PUT\ /v1/policies/*)
      name="${path#/v1/policies/}"
      auth_check "$token" "policy/${name}" write \
        || { printf '{"error":"forbidden"}'; return 1; }
      policy_put "$name" "$(json_field "$body" rules)"
      printf '{"created":true}' ;;
    GET\ /v1/policies/*)
      name="${path#/v1/policies/}"
      auth_check "$token" "policy/${name}" read \
        || { printf '{"error":"forbidden"}'; return 1; }
      printf '{"rules":"%s"}' "$(policy_get "$name")" ;;
    POST\ /v1/leases/*/renew)
      lease_id="${path#/v1/leases/}"; lease_id="${lease_id%/renew}"
      auth_check "$token" "lease/${lease_id}" write \
        || { printf '{"error":"forbidden"}'; return 1; }
      lease_renew "$lease_id" ;;
    POST\ /v1/leases/*/revoke)
      lease_id="${path#/v1/leases/}"; lease_id="${lease_id%/revoke}"
      auth_check "$token" "lease/${lease_id}" write \
        || { printf '{"error":"forbidden"}'; return 1; }
      lease_revoke "$lease_id"
      printf '{"revoked":true}' ;;
    "GET /v1/audit")
      auth_check "$token" /v1/audit read \
        || { printf '{"error":"forbidden"}'; return 1; }
      audit_query_json \
        "$(printf '%s' "$query" | sed -n 's/^token=\(.*\)$/\1/p')" ;;
    *)
      printf '{"error":"not found","path":"%s"}' "$raw_path"; return 1 ;;
  esac
}
