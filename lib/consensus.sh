#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/storage.sh"

: "${STRONGBOX_CLUSTER_NODES:=node1,node2,node3}"
: "${STRONGBOX_NODE_ID:=node1}"
: "${STRONGBOX_PEERS:=}"

cluster_majority() {
  local count
  IFS=',' read -ra nodes <<< "$STRONGBOX_CLUSTER_NODES"
  count="${#nodes[@]}"
  echo "$((count / 2 + 1))"
}

cluster_bootstrap() {
  storage_init
  [[ -f "$STRONGBOX_DATA_DIR/cluster/term"      ]] || echo 0          > "$STRONGBOX_DATA_DIR/cluster/term"
  [[ -f "$STRONGBOX_DATA_DIR/cluster/voted_for" ]] || echo "none"     > "$STRONGBOX_DATA_DIR/cluster/voted_for"
  [[ -f "$STRONGBOX_DATA_DIR/cluster/role"      ]] || echo "follower" > "$STRONGBOX_DATA_DIR/cluster/role"
  [[ -f "$STRONGBOX_DATA_DIR/cluster/leader"    ]] || echo "none"     > "$STRONGBOX_DATA_DIR/cluster/leader"
}

cluster_term()          { cluster_bootstrap; cat "$STRONGBOX_DATA_DIR/cluster/term"; }
cluster_set_term()      { echo "$1" > "$STRONGBOX_DATA_DIR/cluster/term"; }
cluster_role()          { cluster_bootstrap; cat "$STRONGBOX_DATA_DIR/cluster/role"; }
cluster_set_role()      { echo "$1" > "$STRONGBOX_DATA_DIR/cluster/role"; }
cluster_voted_for()     { cluster_bootstrap; cat "$STRONGBOX_DATA_DIR/cluster/voted_for"; }
cluster_set_voted_for() { echo "$1" > "$STRONGBOX_DATA_DIR/cluster/voted_for"; }
cluster_leader()        { cluster_bootstrap; cat "$STRONGBOX_DATA_DIR/cluster/leader" 2>/dev/null || echo "none"; }
cluster_set_leader()    { echo "$1" > "$STRONGBOX_DATA_DIR/cluster/leader"; }
cluster_is_leader()     { [[ "$(cluster_role)" == "leader" ]]; }

cluster_require_leader() {
  if cluster_is_leader; then
    return 0
  fi
  printf '{"error":"not leader","leader":"%s"}' "$(cluster_leader)"
  return 1
}

cluster_elect() {
  local target_leader="$1"
  if [[ "$STRONGBOX_NODE_ID" == "$target_leader" ]]; then
    cluster_set_role "leader"
    cluster_set_leader "$STRONGBOX_NODE_ID"
  else
    cluster_set_role "follower"
    cluster_set_leader "$target_leader"
  fi
}

consensus_handle_request_vote() {
  local body="$1"
  local term candidate_id current_term voted_for
  term="$(printf '%s' "$body"         | sed -n 's/.*"term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p')"
  candidate_id="$(printf '%s' "$body" | sed -n 's/.*"candidate_id":"\([^"]*\)".*/\1/p')"
  current_term="$(cluster_term)"

  if (( term > current_term )); then
    cluster_set_term "$term"
    cluster_set_role "follower"
    cluster_set_voted_for "none"
    current_term="$term"
  fi

  voted_for="$(cluster_voted_for)"
  if (( term == current_term )) && \
     { [[ "$voted_for" == "none" ]] || [[ "$voted_for" == "$candidate_id" ]]; }; then
    cluster_set_voted_for "$candidate_id"
    echo "$(date +%s)" > "$STRONGBOX_DATA_DIR/cluster/last_heartbeat"
    printf '{"term":%s,"vote_granted":true}' "$current_term"
  else
    printf '{"term":%s,"vote_granted":false}' "$current_term"
  fi
}

consensus_handle_heartbeat() {
  local body="$1"
  local term leader_id current_term
  term="$(printf '%s' "$body"      | sed -n 's/.*"term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p')"
  leader_id="$(printf '%s' "$body" | sed -n 's/.*"leader_id":"\([^"]*\)".*/\1/p')"
  current_term="$(cluster_term)"

  if (( term > current_term )); then
    cluster_set_term "$term"
    cluster_set_role "follower"
    cluster_set_voted_for "none"
    current_term="$term"
  fi

  if (( term >= current_term )); then
    cluster_set_role "follower"
    cluster_set_leader "$leader_id"
    echo "$(date +%s)" > "$STRONGBOX_DATA_DIR/cluster/last_heartbeat"
    printf '{"term":%s,"success":true}' "$current_term"
  else
    # Stale leader — reply with our higher term so it steps down
    printf '{"term":%s,"success":false}' "$current_term"
  fi
}

consensus_run() {
  local port="${1:-8080}"
  local election_timeout=$(( (RANDOM % 6) + 10 ))
  local heartbeat_interval=3

  cluster_bootstrap
  cluster_set_role "follower"
  echo "$(date +%s)" > "$STRONGBOX_DATA_DIR/cluster/last_heartbeat"

  while true; do
    local role
    role="$(cluster_role)"

    if [[ "$role" == "follower" ]]; then
      local now last_hb
      now="$(date +%s)"
      last_hb="$(cat "$STRONGBOX_DATA_DIR/cluster/last_heartbeat" 2>/dev/null || echo 0)"
      if (( now - last_hb > election_timeout )); then
        echo "[$STRONGBOX_NODE_ID] Election timeout! Starting election..." >&2
        cluster_set_role "candidate"
        election_timeout=$(( (RANDOM % 6) + 10 ))
      fi

    elif [[ "$role" == "candidate" ]]; then
      local term votes
      term=$(( $(cluster_term) + 1 ))
      cluster_set_term "$term"
      cluster_set_voted_for "$STRONGBOX_NODE_ID"
      votes=1

      for peer in ${STRONGBOX_PEERS//,/ }; do
        local resp granted peer_term
        resp="$(curl -s --max-time 2 -X POST "$peer/v1/sys/consensus/request-vote" \
          -d "{\"term\":$term,\"candidate_id\":\"$STRONGBOX_NODE_ID\"}" 2>/dev/null || true)"
        granted="$(printf '%s' "$resp"   | sed -n 's/.*"vote_granted":\(true\).*/\1/p')"
        peer_term="$(printf '%s' "$resp" | sed -n 's/.*"term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p')"
        [[ "$granted" == "true" ]] && votes=$(( votes + 1 ))
        if [[ -n "$peer_term" ]] && (( peer_term > term )); then
          cluster_set_term "$peer_term"
          cluster_set_role "follower"
          cluster_set_voted_for "none"
          echo "$(date +%s)" > "$STRONGBOX_DATA_DIR/cluster/last_heartbeat"
          echo "[$STRONGBOX_NODE_ID] Stepping down — peer has higher term $peer_term" >&2
          break
        fi
      done

      local role_now
      role_now="$(cluster_role)"
      if [[ "$role_now" == "candidate" ]]; then
        if (( votes >= $(cluster_majority) )); then
          echo "[$STRONGBOX_NODE_ID] Became leader for term $term (votes: $votes)" >&2
          cluster_set_role "leader"
          cluster_set_leader "$STRONGBOX_NODE_ID"
        else
          echo "[$STRONGBOX_NODE_ID] Election failed (votes: $votes), returning to follower" >&2
          cluster_set_role "follower"
          echo "$(date +%s)" > "$STRONGBOX_DATA_DIR/cluster/last_heartbeat"
        fi
      fi

    elif [[ "$role" == "leader" ]]; then
      local term
      term="$(cluster_term)"
      for peer in ${STRONGBOX_PEERS//,/ }; do
        local hb_resp hb_term
        hb_resp="$(curl -s --max-time 2 -X POST "$peer/v1/sys/consensus/heartbeat" \
          -d "{\"term\":$term,\"leader_id\":\"$STRONGBOX_NODE_ID\"}" 2>/dev/null || true)"
        hb_term="$(printf '%s' "$hb_resp" | sed -n 's/.*"term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p')"
        if [[ -n "$hb_term" ]] && (( hb_term > term )); then
          echo "[$STRONGBOX_NODE_ID] Stepping down as leader — follower has higher term $hb_term" >&2
          cluster_set_term "$hb_term"
          cluster_set_role "follower"
          cluster_set_voted_for "none"
          echo "$(date +%s)" > "$STRONGBOX_DATA_DIR/cluster/last_heartbeat"
          break
        fi
      done
    fi

    sleep "$heartbeat_interval"
  done
}
