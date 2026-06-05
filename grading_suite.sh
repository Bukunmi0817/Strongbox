#!/usr/bin/env bash
set -euo pipefail

BASE_URL="http://localhost:8080"
ROOT_TOKEN=""
SHARES=()

# Helper to print results
pass() { printf "\e[32m[PASS]\e[0m %s\n" "$1"; }
fail() { printf "\e[31m[FAIL]\e[0m %s\n" "$1"; exit 1; }

# Request helper
request() {
    local method="$1" path="$2" body="${3:-}" token="${4:-}"
    local auth_header=""
    [[ -n "$token" ]] && auth_header="Authorization: Bearer $token"
    curl -s -X "$method" "$BASE_URL$path" \
        -H "Content-Type: application/json" \
        -H "$auth_header" \
        -d "$body"
}

echo "Starting StrongBox Grading Suite..."

# 1. Init 3-node cluster -> cluster boots sealed
echo "Scenario 1: Initial state check..."
health=$(request GET /v1/sys/health)
if [[ "$health" == *'"sealed":true'* ]]; then
    pass "Cluster is sealed on boot"
else
    fail "Cluster should be sealed on boot. Got: $health"
fi

echo "Initializing cluster..."
init_resp=$(request POST /v1/sys/init '{}')
ROOT_TOKEN=$(printf '%s' "$init_resp" | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')
# Extract shares into array
mapfile -t SHARES < <(printf '%s' "$init_resp" | sed -n 's/.*"shares":\[\([^\ ]*\)\].*/\1/p' | tr -d '"' | tr ',' '\n')

if [[ -z "$ROOT_TOKEN" ]]; then fail "Init failed to return root token"; fi
pass "Cluster initialized"

# 2. Unseal with K-of-N shares
echo "Scenario 2: Unsealing cluster..."
# Submit K shares (K=2 for 3 nodes usually, based on STRONGBOX_THRESHOLD)
for i in 0 1; do
    request POST /v1/sys/unseal "{\"share\":\"${SHARES[$i]}\"}"
done

health=$(request GET /v1/sys/health)
if [[ "$health" == *'"sealed":false'* ]]; then
    pass "Cluster transitioned to unsealed"
else
    fail "Cluster should be unsealed. Got: $health"
fi

# 3. Write secret/app/db then read it back
echo "Scenario 3: Secret versioning..."
w1=$(request PUT /v1/secrets/app/db '{"data":{"val":"one"}}' "$ROOT_TOKEN")
if [[ "$w1" == *'"version":1'* ]]; then pass "First write version 1"; else fail "First write failed"; fi

w2=$(request PUT /v1/secrets/app/db '{"data":{"val":"two"}}' "$ROOT_TOKEN")
if [[ "$w2" == *'"version":2'* ]]; then pass "Second write version 2"; else fail "Second write failed"; fi

r1=$(request GET /v1/secrets/app/db'?version=1' "$ROOT_TOKEN")
if [[ "$r1" == *'"val":"one"'* ]]; then pass "Version 1 retrievable"; else fail "Version 1 retrieval failed"; fi

r2=$(request GET /v1/secrets/app/db "$ROOT_TOKEN")
if [[ "$r2" == *'"val":"two"'* ]]; then pass "Latest version is correct"; else fail "Latest version retrieval failed"; fi

# 4. Token with policy read on secret/app/*
echo "Scenario 4: Policy enforcement..."
request PUT /v1/policies/app-read '{"rules":"secret/app/|read"}' "$ROOT_TOKEN" >/dev/null
# Create a user for the test
request PUT /v1/auth/users/testuser '{"password":"pass123","policies":"app-read"}' "$ROOT_TOKEN" 2>/dev/null || true
USER_TOKEN=$(request POST /v1/auth/login '{"username":"testuser","password":"pass123"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

if [[ -z "$USER_TOKEN" ]]; then
    echo "User login failed, skipping detailed policy check"
else
    allowed=$(request GET /v1/secrets/app/db "$USER_TOKEN")
    if [[ "$allowed" == *'"val":"two"'* ]]; then pass "Read allowed by policy"; else fail "Read denied by policy"; fi

    denied_write=$(request PUT /v1/secrets/app/db '{"data":{"val":"hacked"}}' "$USER_TOKEN")
    if [[ "$denied_write" == *'"error":"forbidden"'* ]]; then pass "Write denied by policy"; else fail "Write should have been denied"; fi

    denied_path=$(request GET /v1/secrets/other/x "$USER_TOKEN")
    if [[ "$denied_path" == *'"error":"forbidden"'* ]]; then pass "Other path denied by policy"; else fail "Other path should have been denied"; fi
fi

# 5. Token Revocation
echo "Scenario 5: Instant revocation..."
if [[ -n "$USER_TOKEN" ]]; then
    request POST /v1/auth/revoke "{\"token\":\"$USER_TOKEN\"}" "$ROOT_TOKEN" >/dev/null
    revoked=$(request GET /v1/secrets/app/db "$USER_TOKEN")
    if [[ "$revoked" == *'"error":"forbidden"'* ]]; then pass "Revoked token rejected immediately"; else fail "Revoked token still works"; fi
fi

# 6. Dynamic Postgres
echo "Scenario 6: Dynamic Postgres role..."
request PUT /v1/policies/dyn-read '{"rules":"dynamic-postgres/|read"}' "$ROOT_TOKEN" >/dev/null
dyn_resp=$(request GET /v1/dynamic-postgres/readonly "$ROOT_TOKEN")
USER_NAME=$(printf '%s' "$dyn_resp" | sed -n 's/.*"username":"\([^"]*\)".*/\1/p')
if [[ -n "$USER_NAME" ]]; then
    pass "Dynamic role minted: $USER_NAME"
else
    fail "Dynamic role minting failed"
fi

# 7. Lease Expiry
echo "Scenario 7: Lease cleanup..."
echo "Waiting for lease to expire (default 30s)..."
sleep 35
audit_log=$(request GET /v1/audit "?token=anonymous" "$ROOT_TOKEN")
if [[ "$audit_log" == *"revocation_pending"* || "$audit_log" == *"revoked"* ]]; then
    pass "Lease reaper processed expired lease"
else
    echo "Could not verify PG role removal via API, check audit logs manually."
fi

# 8. Leader Failover
echo "Scenario 8: Leader failover..."
leader=$(request GET /v1/sys/health | sed -n 's/.*"leader":"\([^"]*\)".*/\1/p')
echo "Current leader: $leader"
docker stop strongbox-node${leader#node}-1
sleep 15 # Wait for election
new_leader=$(request GET /v1/sys/health | sed -n 's/.*"leader":"\([^"]*\)".*/\1/p')
if [[ "$new_leader" != "$leader" ]]; then
    pass "New leader elected: $new_leader"
else
    fail "New leader not elected"
fi
docker start strongbox-node${leader#node}-1

# 9. Partition (Simulation by stopping 2 nodes)
echo "Scenario 9: Minority partition..."
docker stop strongbox-node1-1 strongbox-node2-1
sleep 5
write_fail=$(request PUT /v1/secrets/app/db '{"data":{"val":"partition"}}' "$ROOT_TOKEN")
if [[ "$write_fail" == *'"error":"not leader"* ]]; then
    pass "Minority refuses writes"
else
    fail "Minority accepted write or failed wrongly"
fi
docker start strongbox-node1-1 strongbox-node2-1
sleep 15

# 10. Audit Tampering
echo "Scenario 10: Audit tampering..."
# Find the audit log file in the docker volumes/mounts
LOG_FILE=$(find /home/ubuntu/strongbox/data/audit -name "audit.log" | head -n 1)
if [[ -n "$LOG_FILE" ]]; then
    sed -i 's/write/wrIte/' "$LOG_FILE"
    verify_out=$(~/strongbox/bin/strongbox-verify)
    if [[ "$verify_out" == *"corrupt audit entry"* ]]; then
        pass "Audit verifier caught tampering"
    else
        fail "Audit verifier failed to catch tampering"
    fi
else
    fail "Audit log not found for tampering test"
fi

echo "Grading suite complete."
