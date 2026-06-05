#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/storage.sh"
. "$SCRIPT_DIR/crypto.sh"
. "$SCRIPT_DIR/lease.sh"

dynamic_pg_read() {
  local role="$1" username password lease_id
  username="sb_${role}_$(date +%s)_$RANDOM"
  password="$(random_b64 24)"
  if command -v psql >/dev/null 2>&1 && [[ -n "${POSTGRES_DSN:-}" ]]; then
    PGPASSWORD="${POSTGRES_ADMIN_PASSWORD:-}" psql "$POSTGRES_DSN" \
      -v ON_ERROR_STOP=1 \
      -c "CREATE ROLE ${username} LOGIN PASSWORD '${password}'" \
      -c "GRANT CONNECT ON DATABASE ${POSTGRES_DB:-postgres} TO ${username}" >/dev/null 2>&1
  fi
  printf '%s|%s|active\n' "$username" "$password" | storage_put dynamic "$username"
  lease_id="$(lease_create "dynamic-postgres/${role}" \
    "$STRONGBOX_DEFAULT_TTL" "dynamic-postgres" "$username")"
  printf '{"username":"%s","password":"%s","lease":%s}' \
    "$username" "$password" "$(lease_json "$lease_id")"
}

dynamic_pg_revoke_username() {
  local username="$1"
  # Returns 0 on success, 1 if PG unreachable
  if command -v psql >/dev/null 2>&1 && [[ -n "${POSTGRES_DSN:-}" ]]; then
    PGPASSWORD="${POSTGRES_ADMIN_PASSWORD:-}" psql "$POSTGRES_DSN" \
      -v ON_ERROR_STOP=1 \
      -c "REVOKE ALL PRIVILEGES ON DATABASE ${POSTGRES_DB:-postgres} FROM ${username}" \
      -c "DROP ROLE IF EXISTS ${username}" || return 1
  fi
  storage_delete dynamic "$username" 2>/dev/null || true
  return 0
}

dynamic_reap() {
  local id rec state path kind created expires meta tries last_attempt now
  now="$(date +%s)"
  for id in $(storage_list leases 2>/dev/null); do
    rec="$(storage_get leases "$id" 2>/dev/null || true)"
    [[ -n "$rec" ]] || continue
    IFS='|' read -r state path kind created expires meta tries last_attempt <<< "$rec"
    [[ "$kind" == "dynamic-postgres" ]] || continue
    # Process active leases past expiry OR stuck revocation_pending
    if [[ "$state" == "active" && "$expires" -le "$now" ]] || \
       [[ "$state" == "revocation_pending" ]]; then
      # Exponential backoff: skip if retried too recently
      # tries=0 → immediate first attempt (last_attempt=0 means never tried)
      if [[ "$last_attempt" != "0" ]]; then
        local backoff=$(( tries == 0 ? 0 : (2 ** (tries - 1)) * 20 ))
        (( now - last_attempt < backoff )) && continue
      fi
      echo "Reaper: attempting revocation of $meta (tries=$tries)" >&2
      if dynamic_pg_revoke_username "$meta"; then
        echo "Reaper: successfully revoked $meta" >&2
        printf 'revoked|%s|%s|%s|%s|%s|%s|%s\n' \
          "$path" "$kind" "$created" "$expires" "$meta" "$tries" "$now" \
          | storage_put leases "$id"
      else
        tries=$((tries + 1))
        echo "Reaper: PG unreachable, marking revocation_pending (tries=$tries)" >&2
        printf 'revocation_pending|%s|%s|%s|%s|%s|%s|%s\n' \
          "$path" "$kind" "$created" "$expires" "$meta" "$tries" "$now" \
          | storage_put leases "$id"
      fi
    fi
  done
}
