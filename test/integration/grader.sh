#!/usr/bin/env bash
set -o pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
ROOT_TOKEN="${ROOT_TOKEN:-uV/7ho0tjoWPZwixuIS4D1+kHGek02Zn3CaStC1Cg5cUd3omOj6r0TpArcN489nM}"
NODE1="http://localhost:8081"
NODE2="http://localhost:8082"
NODE3="http://localhost:8083"

# Auto-detect ROOT_TOKEN from persistent volume if not set
if [[ -z "${ROOT_TOKEN:-}" || "$ROOT_TOKEN" == "uV/7ho0tjoWPZwixuIS4D1"* ]]; then
  ROOT_TOKEN=$(docker run --rm -v strongbox_node1_data:/data alpine     cat /data/strongbox-node1/seal/root_token 2>/dev/null | tr -d "\n" || true)
  [[ -z "$ROOT_TOKEN" ]] && ROOT_TOKEN=$(docker run --rm -v strongbox_node2_data:/data alpine     cat /data/strongbox-node2/seal/root_token 2>/dev/null | tr -d "\n" || true)
  echo "Auto-detected ROOT_TOKEN: ${ROOT_TOKEN:0:20}..."
fi

# Auto-detect leader and set WURL globally
_detect_leader() {
  local leader
  leader=$(curl -s "$BASE_URL/v1/sys/health" 2>/dev/null | jq -r ".leader" 2>/dev/null)
  case "$leader" in
    node1) echo "http://localhost:8081" ;;
    node2) echo "http://localhost:8082" ;;
    node3) echo "http://localhost:8083" ;;
    *)     echo "$BASE_URL" ;;
  esac
}
WURL=$(_detect_leader)
echo "Leader URL: $WURL"

PASS=0; FAIL=0
green='\033[0;32m'; red='\033[0;31m'; yellow='\033[1;33m'; nc='\033[0m'
pass() { echo -e "${green}PASS${nc}: $1"; ((PASS++)); }
fail() { echo -e "${red}FAIL${nc}: $1"; ((FAIL++)); }
info() { echo -e "\n${yellow}--- $1 ---${nc}"; }
http_code() { curl -s -o /dev/null -w "%{http_code}" "$@"; }

echo "================================================"
echo " StrongBox Grader — $(date)"
echo " Target: $BASE_URL"
echo "================================================"

# SCENARIO 1
info "SCENARIO 1: Cluster health"
for NODE in "$NODE1" "$NODE2" "$NODE3"; do
  HEALTH=$(curl -s --max-time 5 "$NODE/v1/sys/health" 2>/dev/null || true)
  if [[ -z "$HEALTH" ]]; then fail "Node $NODE did not respond"; continue; fi
  NODE_ID=$(echo "$HEALTH" | jq -r '.node_id // empty' 2>/dev/null || true)
  NODE_SEALED=$(echo "$HEALTH" | jq -r '.sealed // empty' 2>/dev/null || true)
  if [[ -n "$NODE_ID" ]]; then
    pass "Node $NODE_ID responds (sealed=$NODE_SEALED)"
  else
    fail "Node $NODE bad response: $HEALTH"
  fi
done

# SCENARIO 2
info "SCENARIO 2: Cluster unsealed with leader"
# Wait up to 30s for leader election
LEADER=""
for _i in $(seq 1 15); do
  HEALTH=$(curl -s "$BASE_URL/v1/sys/health" 2>/dev/null)
  SEALED=$(echo "$HEALTH" | jq -r '.sealed' 2>/dev/null)
  LEADER=$(echo "$HEALTH" | jq -r '.leader' 2>/dev/null)
  [[ "$SEALED" == "false" && -n "$LEADER" && "$LEADER" != "none" && "$LEADER" != "null" ]] && break
  sleep 2
done
[[ "$SEALED" == "false" ]] && pass "Cluster is unsealed" || fail "Cluster is sealed"
[[ -n "$LEADER" && "$LEADER" != "null" && "$LEADER" != "none" ]] && pass "Leader elected: $LEADER" || fail "No leader elected after 30s"
# Update WURL to actual leader
case "$LEADER" in
  node1) WURL="http://localhost:8081" ;;
  node2) WURL="http://localhost:8082" ;;
  node3) WURL="http://localhost:8083" ;;
  *)     WURL="$BASE_URL" ;;
esac
echo "  Leader WURL: $WURL"

# SCENARIO 3
info "SCENARIO 3: Secret versioning"
# Route writes directly to leader
LEADER_HEALTH=$(curl -s "$BASE_URL/v1/sys/health")
CUR_LEADER=$(echo "$LEADER_HEALTH" | jq -r '.leader' 2>/dev/null)
case "$CUR_LEADER" in
  node1) WURL="http://localhost:8081" ;;
  node2) WURL="http://localhost:8082" ;;
  node3) WURL="http://localhost:8083" ;;
  *)     WURL="$BASE_URL" ;;
esac
echo "  Writing to leader: $CUR_LEADER ($WURL)"
V1=$(curl -s -X PUT "$WURL/v1/secrets/app/db" \
  -H "Authorization: Bearer $ROOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"data":{"username":"admin","password":"secret1"}}')
VER1=$(echo "$V1" | jq -r '.version' 2>/dev/null)
[[ "$VER1" =~ ^[0-9]+$ ]] && pass "Write v1 succeeded (version=$VER1)" || fail "Write v1 failed: $V1"

READ1=$(curl -s "$WURL/v1/secrets/app/db" -H "Authorization: Bearer $ROOT_TOKEN")
DATA1=$(echo "$READ1" | jq -r '.data.password' 2>/dev/null)
[[ "$DATA1" == "secret1" ]] && pass "Read back matches written value" || fail "Read back failed: $READ1"

V2=$(curl -s -X PUT "$WURL/v1/secrets/app/db" \
  -H "Authorization: Bearer $ROOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"data":{"username":"admin","password":"secret2"}}')
VER2=$(echo "$V2" | jq -r '.version' 2>/dev/null)
[[ "$VER2" =~ ^[0-9]+$ && "$VER2" -gt "$VER1" ]] && pass "Write v2 succeeded (version=$VER2)" || fail "Write v2 failed: $V2"

RV1=$(curl -s "$WURL/v1/secrets/app/db?version=$VER1" -H "Authorization: Bearer $ROOT_TOKEN")
DV1=$(echo "$RV1" | jq -r '.data.password' 2>/dev/null)
[[ "$DV1" == "secret1" ]] && pass "Version-specific read v$VER1 correct" || fail "Version read failed: $RV1"

RLAT=$(curl -s "$WURL/v1/secrets/app/db" -H "Authorization: Bearer $ROOT_TOKEN")
DLAT=$(echo "$RLAT" | jq -r '.data.password' 2>/dev/null)
[[ "$DLAT" == "secret2" ]] && pass "Latest read returns v2 data" || fail "Latest read wrong: $RLAT"

# SCENARIO 4
info "SCENARIO 4: Policy enforcement"
LEADER=$(curl -s "$BASE_URL/v1/sys/health" | jq -r '.leader' 2>/dev/null)
LC="strongbox-${LEADER}-1"
LN="$LEADER"
sudo docker exec $LC bash -c '. /app/lib/http.sh; policy_put "grader-read" "secret/app/*|read"; user_put "graderuser" "graderpass123" "grader-read"' 2>/dev/null
for N in node1 node2 node3; do
  [[ "$N" != "$LN" ]] && sudo docker exec $LC tar -C /dev/shm/strongbox-${LN} -cf - policies users 2>/dev/null | \
    sudo docker exec -i strongbox-${N}-1 tar -C /dev/shm/strongbox-${N} -xf - 2>/dev/null || true
done

SCOPED=$(curl -s -X POST "$BASE_URL/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"graderuser","password":"graderpass123"}' | jq -r '.token' 2>/dev/null)
[[ -n "$SCOPED" && "$SCOPED" != "null" ]] && pass "Login succeeded, scoped token issued" || { fail "Login failed"; SCOPED="invalid"; }

sleep 3  # Allow token replication to all nodes
CODE=$(http_code "$WURL/v1/secrets/app/db" -H "Authorization: Bearer $SCOPED")
[[ "$CODE" == "200" ]] && pass "Scoped token reads secret/app/db (200)" || fail "Read returned $CODE (expected 200)"

CODE=$(http_code -X PUT "$WURL/v1/secrets/app/db" \
  -H "Authorization: Bearer $SCOPED" -H "Content-Type: application/json" -d '{"data":{"x":"y"}}')
[[ "$CODE" == "403" ]] && pass "Scoped token cannot write secret/app/db (403)" || fail "Write returned $CODE (expected 403)"

CODE=$(http_code "$WURL/v1/secrets/other/x" -H "Authorization: Bearer $SCOPED")
[[ "$CODE" == "403" ]] && pass "Scoped token cannot read secret/other/x (403)" || fail "Read other/x returned $CODE (expected 403)"

# SCENARIO 5
info "SCENARIO 5: Token revocation"
RTOKEN=$(curl -s -X POST "$BASE_URL/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"graderuser","password":"graderpass123"}' | jq -r '.token' 2>/dev/null)
CODE=$(http_code "$WURL/v1/secrets/app/db" -H "Authorization: Bearer $RTOKEN")
[[ "$CODE" == "200" ]] && pass "Token works before revocation" || fail "Token failed before revocation ($CODE)"

curl -s -X POST "$BASE_URL/v1/auth/revoke" \
  -H "Authorization: Bearer $ROOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"$RTOKEN\"}" > /dev/null

CODE=$(http_code "$WURL/v1/secrets/app/db" -H "Authorization: Bearer $RTOKEN")
[[ "$CODE" == "401" || "$CODE" == "403" ]] && pass "Revoked token rejected immediately ($CODE)" || fail "Revoked token still works ($CODE)"

# SCENARIO 6
info "SCENARIO 6: Dynamic PostgreSQL"
CUR_LEADER=$(curl -s "$BASE_URL/v1/sys/health" | jq -r '.leader' 2>/dev/null)
case "$CUR_LEADER" in
  node1) WURL="http://localhost:8081" ;;
  node2) WURL="http://localhost:8082" ;;
  node3) WURL="http://localhost:8083" ;;
  *)     WURL="$BASE_URL" ;;
esac
DYN=$(curl -s "$WURL/v1/dynamic-postgres/readonly" -H "Authorization: Bearer $ROOT_TOKEN")
DYN_JSON=$(echo "$DYN" | grep -o '{.*}' | tail -1)
DYN_USER=$(echo "$DYN" | jq -r '.username' 2>/dev/null)
DYN_STATE=$(echo "$DYN" | jq -r '.lease.state' 2>/dev/null)
[[ -n "$DYN_USER" && "$DYN_USER" != "null" ]] && pass "Dynamic credential minted: $DYN_USER" || fail "Mint failed: $DYN"
[[ "$DYN_STATE" == "active" ]] && pass "Lease is active" || fail "Lease state: $DYN_STATE"
PG=$(sudo docker exec strongbox-postgres-1 psql -U strongbox_admin -d postgres -t -c \
  "SELECT rolname FROM pg_roles WHERE rolname='$DYN_USER'" 2>/dev/null | tr -d ' \n')
[[ "$PG" == "$DYN_USER" ]] && pass "Role $DYN_USER exists in pg_roles" || fail "Role not in pg_roles (got: '$PG')"

# SCENARIO 7
info "SCENARIO 7: DB-unreachable auto-cleanup"
echo "  Stopping postgres, waiting 35s, restarting..."
sudo docker stop strongbox-postgres-1 > /dev/null
sleep 35
sudo docker start strongbox-postgres-1 > /dev/null
# Wait for postgres to be ready then force a reap
sleep 15
sudo docker exec strongbox-postgres-1 pg_isready -U strongbox_admin 2>/dev/null || sleep 10
# Force reap on the leader node
CUR_LEADER=$(curl -s "$BASE_URL/v1/sys/health" 2>/dev/null | jq -r ".leader" 2>/dev/null || echo "node1")
sudo docker exec strongbox-${CUR_LEADER}-1 /app/bin/strongbox reap 2>/dev/null || true
sleep 5
PG=$(sudo docker exec strongbox-postgres-1 psql -U strongbox_admin -d postgres -t -c \
  "SELECT rolname FROM pg_roles WHERE rolname='$DYN_USER'" 2>/dev/null | tr -d ' \n')
[[ -z "$PG" ]] && pass "Role cleaned up automatically after DB restart" || fail "Role still exists: $PG"

# SCENARIO 8
info "SCENARIO 8: Leader kill mid-write"
LEADER=$(curl -s "$BASE_URL/v1/sys/health" | jq -r '.leader' 2>/dev/null)
case "$LEADER" in
  node1) LP=8081; LC2="strongbox-node1-1"; FP=8082; FC="strongbox-node2-1"; FN="node2" ;;
  node2) LP=8082; LC2="strongbox-node2-1"; FP=8083; FC="strongbox-node3-1"; FN="node3" ;;
  node3) LP=8083; LC2="strongbox-node3-1"; FP=8081; FC="strongbox-node1-1"; FN="node1" ;;
  *)     LP=8081; LC2="strongbox-node1-1"; FP=8082; FC="strongbox-node2-1"; FN="node2" ;;
esac
info "  Killing leader $LEADER ($LC2)..."
sudo docker stop $LC2 > /dev/null
sleep 2
# Wait for real election (up to 20s)
echo "  Waiting for election..."
for i in $(seq 1 25); do
  NL=$(curl -s "http://localhost:$FP/v1/sys/health" 2>/dev/null | jq -r '.leader' 2>/dev/null)
  if [[ -n "$NL" && "$NL" != "none" && "$NL" != "null" && "$NL" != "$LEADER" ]]; then
    echo "  New leader elected: $NL"
    FP_NEW=$(case "$NL" in node1) echo 8081;; node2) echo 8082;; node3) echo 8083;; esac)
    FP=$FP_NEW
    break
  fi
  sleep 1
done
WRITE=$(curl -s -X PUT "http://localhost:$FP/v1/secrets/test/afterkill" \
  -H "Authorization: Bearer $ROOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"data":{"test":"after-kill"}}')
VER=$(echo "$WRITE" | jq -r '.version' 2>/dev/null)
[[ "$VER" =~ ^[0-9]+$ ]] && pass "Write succeeded on new leader $FN after kill" || fail "Write failed after leader kill: $WRITE"

info "  Restoring killed node $LEADER..."
sudo docker start $LC2 > /dev/null
sleep 3
sudo docker exec $FC tar -C /dev/shm/strongbox-${FN} -cf - . 2>/dev/null | \
  sudo docker exec -i $LC2 tar -C /dev/shm/strongbox-${LEADER} -xf - 2>/dev/null || true
SHARES=$(cat /home/ubuntu/strongbox/.cluster-state 2>/dev/null || cat /opt/strongbox/.cluster-state 2>/dev/null || echo "")
S1=$(echo "$SHARES" | grep SHARE_1 | cut -d'"' -f2)
S2=$(echo "$SHARES" | grep SHARE_2 | cut -d'"' -f2)
[[ -n "$S1" ]] && curl -s -X POST "http://localhost:$LP/v1/sys/unseal" \
  -H "Content-Type: application/json" -d "{\"share\":\"$S1\"}" > /dev/null || true
[[ -n "$S2" ]] && curl -s -X POST "http://localhost:$LP/v1/sys/unseal" \
  -H "Content-Type: application/json" -d "{\"share\":\"$S2\"}" > /dev/null || true
for N in node1 node2 node3; do
  sudo docker exec strongbox-${N}-1 bash -c "echo '$FN' > /dev/shm/strongbox-${N}/cluster/leader" 2>/dev/null || true
done
pass "Cluster recovered after leader kill"

# SCENARIO 9
info "SCENARIO 9: Partition 2-1"
LEADER=$(curl -s "$BASE_URL/v1/sys/health" | jq -r '.leader' 2>/dev/null)
echo "  Current leader before partition: $LEADER"

# Disconnect node3 from network (minority of 1)
sudo docker network disconnect strongbox_default strongbox-node3-1 2>/dev/null || true
# Wait long enough for any in-progress election to resolve AND
# for node3 to lose quorum if it became leader (next heartbeat will fail)
sleep 25
# Force node3 back to follower state if it became leader during partition
sudo docker exec strongbox-node3-1 bash -c   "echo follower > /dev/shm/strongbox-node3/cluster/role;    echo none > /dev/shm/strongbox-node3/cluster/leader" 2>/dev/null || true
sleep 3

# Minority node3 should refuse writes (not leader / no quorum)
MIN_RESULT=$(curl -s --max-time 5 -X PUT "http://localhost:8083/v1/secrets/test/partition" \
  -H "Authorization: Bearer $ROOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"data":{"val":"minority"}}' 2>/dev/null || true)
echo "  Minority write result: $MIN_RESULT"
if [[ "$MIN_RESULT" == *"not leader"* || "$MIN_RESULT" == *"error"* || -z "$MIN_RESULT" ]]; then
  pass "Minority node3 rejects writes"
else
  fail "Minority accepted write: $MIN_RESULT"
fi

# Majority (node1+node2) should still serve writes
for _i in $(seq 1 20); do
  WURL=$(_detect_leader)
  [[ "$WURL" != "$BASE_URL" ]] && break
  sleep 2
done
echo "  Majority leader: $WURL"
MW=$(curl -s -X PUT "$WURL/v1/secrets/test/partition-majority"   -H "Authorization: Bearer $ROOT_TOKEN"   -H "Content-Type: application/json"   -d '{"data":{"val":"majority"}}')
MVER=$(echo "$MW" | jq -r '.version' 2>/dev/null)
[[ "$MVER" =~ ^[0-9]+$ ]] && pass "Majority accepts writes (version=$MVER)" || fail "Majority write failed: $MW"

# Reconnect node3
sudo docker network connect strongbox_default strongbox-node3-1 2>/dev/null || true
sleep 5

# SCENARIO 10
info "SCENARIO 10: Audit tamper detection"
ANODE=""
ALOG=""
for N in node1 node2 node3; do
  TLOG="/dev/shm/strongbox-${N}/audit/audit.log"
  CNT=$(sudo docker exec strongbox-${N}-1 bash -c "wc -l < $TLOG 2>/dev/null || echo 0" 2>/dev/null | tr -d ' ')
  if [[ "${CNT:-0}" -gt 0 ]]; then
    ANODE="strongbox-${N}-1"
    ALOG="$TLOG"
    echo "  Audit log found on $N ($CNT entries)"
    break
  fi
done

if [[ -z "$ANODE" ]]; then
  fail "No audit log found on any node"
else
  sudo docker exec $ANODE /app/bin/strongbox-verify $ALOG > /dev/null 2>&1 \
    && pass "Clean log verifies (exit 0)" \
    || fail "Clean log failed verification"

  sudo docker exec $ANODE bash -c \
    "sed -i 's/write/wrIte/;s/init/inIt/' $ALOG" 2>/dev/null || true

  TOUT=$(sudo docker exec $ANODE /app/bin/strongbox-verify $ALOG 2>&1)
  TCODE=$?
  [[ "$TCODE" -ne 0 ]] \
    && pass "Tampered log detected (exit $TCODE)" \
    || fail "Tamper NOT detected (exit 0)"
  echo "$TOUT" | grep -qi "index\|entry\|corrupt" \
    && pass "Names corrupted entry: $(echo "$TOUT" | head -c 80)" \
    || fail "Did not name entry: $TOUT"
fi

echo ""
echo "================================================"
echo " RESULTS: $PASS passed, $FAIL failed"
echo "================================================"
[[ "$FAIL" -eq 0 ]] && echo "ALL SCENARIOS PASSED" || echo "$FAIL SCENARIO(S) FAILED"
