#!/usr/bin/env bash
# Local end-to-end smoke test (route B, pure-contract ML-DSA-65):
#   anvil -> Deploy.s.sol -> sign permit with the PUBLIC test seed for the
#   actual deployed address/chain -> consumePermit -> replay must revert.
# No real network, no real key, no money. Run from repo root:
#   bash tools/anvil_smoke.sh
set -euo pipefail
export PATH="$HOME/.foundry/bin:$PATH"
PORT="${PORT:-18545}"
RPC="http://127.0.0.1:$PORT"
SENDER=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil account 0 (public)

anvil --port "$PORT" --silent > /tmp/anvil-pqbsc.log 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 20); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.5; done

# Authority pk hash of the public test key (test/fixtures/e2e_permit.json).
PK_HASH=$(python3 -c "import json;print(json.load(open('test/fixtures/e2e_permit.json'))['authorityPkHash'])")
AUTHORITY_PK_HASH="$PK_HASH" forge script script/Deploy.s.sol \
  --rpc-url "$RPC" --broadcast --unlocked --sender "$SENDER" > /tmp/deploy-pqbsc.log 2>&1
grep -A4 "Deployed contracts" /tmp/deploy-pqbsc.log || true

PERMIT=$(python3 - <<'PY'
import json
d = json.load(open('broadcast/Deploy.s.sol/31337/run-latest.json'))
for t in d['transactions']:
    print(t['contractName'] or 'F1600Helper', t['contractAddress'])
PY
)
echo "$PERMIT"
PERMIT_ADDR=$(echo "$PERMIT" | awk '$1=="LaunchPermit"{print $2}')
python3 - <<'PY'
import json
d = json.load(open('broadcast/Deploy.s.sol/31337/run-latest.json'))
total = 0
for t, r in zip(d['transactions'], d['receipts']):
    g = int(r['gasUsed'], 16); total += g
    print(f"deploy gas {t['contractName'] or 'F1600Helper'}: {g:,}")
print(f"deploy gas total: {total:,}")
PY

# Sign a permit bound to this deployment (launcher = anvil account 0).
CHAIN_ID=31337 PERMIT_ADDRESS="$PERMIT_ADDR" LAUNCHER="$SENDER" NONCE=1 \
  node tools/gen_permit_sig.mjs > /tmp/permit-pqbsc.json
read -r BLOB SIG PARAMS_HASH < <(python3 -c "
import json; d=json.load(open('/tmp/permit-pqbsc.json'))
print(d['blob'], d['signature'], d['launchParamsHash'])")

echo "consumePermit (real ML-DSA-65 signature, 38KB expanded pk in calldata)..."
cast send "$PERMIT_ADDR" \
  "consumePermit(bytes,(address,bytes32,uint256,uint256),bytes)" \
  "$BLOB" "($SENDER,$PARAMS_HASH,1,1900000000)" "$SIG" \
  --rpc-url "$RPC" --unlocked --from "$SENDER" --json > /tmp/consume-pqbsc.json
python3 -c "
import json; r=json.load(open('/tmp/consume-pqbsc.json'))
print('consume status', r['status'], 'gasUsed', f\"{int(r['gasUsed'],16):,}\")"
USED=$(cast call "$PERMIT_ADDR" "nonceUsed(address,uint256)(bool)" "$SENDER" 1 --rpc-url "$RPC")
echo "nonceUsed(launcher,1) = $USED"
[ "$USED" = "true" ]

echo "replay must revert..."
if cast send "$PERMIT_ADDR" \
  "consumePermit(bytes,(address,bytes32,uint256,uint256),bytes)" \
  "$BLOB" "($SENDER,$PARAMS_HASH,1,1900000000)" "$SIG" \
  --rpc-url "$RPC" --unlocked --from "$SENDER" > /tmp/replay-pqbsc.log 2>&1; then
  echo "FAIL: replay succeeded"; exit 1
fi
grep -o "NonceAlreadyUsed[^)]*)" /tmp/replay-pqbsc.log | head -1 || tail -2 /tmp/replay-pqbsc.log
echo "SMOKE OK"
