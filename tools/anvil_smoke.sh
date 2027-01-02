#!/usr/bin/env bash
# Local end-to-end smoke test (route B, pure-contract ML-DSA-65):
#   anvil -> Deploy.s.sol -> sign permit with the PUBLIC test seed for the
#   actual deployed address/chain -> consumePermit -> replay must revert.
# No real network, no real key, no money. Run from repo root:
#   bash tools/anvil_smoke.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[ -n "${HOME:-}" ] || { echo "HOME is not set; cannot locate ~/.foundry/bin" >&2; exit 1; }
export PATH="$HOME/.foundry/bin:$PATH"
PORT="${PORT:-18545}"
# Pass 37: PORT must be a plain port number, temp files live in a
# private mktemp dir (fixed /tmp names follow pre-planted symlinks),
# and we must prove the node answering on $PORT is the anvil we just
# started (chain 31337, pid alive) before broadcasting anything — a
# pre-existing local node on the port used to receive the deploy.
# Pass 46: cap length first — an over-long digit string made the
# [ -lt ] test error out and the if swallowed it, bypassing the range
# check entirely.
case "$PORT" in (*[!0-9]*|''|??????*) echo "PORT must be numeric (max 5 digits)" >&2; exit 1;; esac
if [ "$PORT" -lt 1024 ] || [ "$PORT" -gt 65535 ]; then
  echo "PORT must be 1024-65535" >&2; exit 1
fi
RPC="http://127.0.0.1:$PORT"
# Pass 47: refuse a pre-listening port outright. A foreign anvil on
# chain 31337 could answer cast chain-id in the window before our
# own anvil noticed the bind failure and died, and the pid-alive
# checks only narrowed that race.
if python3 -c "
import socket, sys
s = socket.socket()
s.settimeout(1)
sys.exit(0 if s.connect_ex(('127.0.0.1', int(sys.argv[1]))) == 0 else 1)
" "$PORT"; then
  echo "port $PORT already has a listener; refusing to smoke against a foreign node" >&2
  exit 1
fi
SENDER=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil account 0 (public)
TMPDIR_SMOKE=$(mktemp -d)
anvil --port "$PORT" --silent > "$TMPDIR_SMOKE/anvil.log" 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true; rm -rf "$TMPDIR_SMOKE"' EXIT
READY=0
for _ in $(seq 1 40); do
  if ! kill -0 "$ANVIL_PID" 2>/dev/null; then
    echo "anvil exited during startup (port $PORT already in use?)" >&2
    cat "$TMPDIR_SMOKE/anvil.log" >&2 || true
    exit 1
  fi
  if cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then READY=1; break; fi
  sleep 0.5
done
[ "$READY" = 1 ] || { echo "anvil did not become ready on $RPC" >&2; exit 1; }
CHAIN_ID=$(cast chain-id --rpc-url "$RPC")
[ "$CHAIN_ID" = "31337" ] || { echo "expected anvil chain 31337, got $CHAIN_ID; refusing to broadcast" >&2; exit 1; }
kill -0 "$ANVIL_PID" 2>/dev/null || { echo "anvil died before deploy" >&2; exit 1; }

# Authority pk hash of the public test key (test/fixtures/e2e_permit.json).
PK_HASH=$(python3 -c "import json;print(json.load(open('test/fixtures/e2e_permit.json'))['authorityPkHash'])")
AUTHORITY_PK_HASH="$PK_HASH" forge script script/Deploy.s.sol \
  --rpc-url "$RPC" --broadcast --unlocked --sender "$SENDER" > "$TMPDIR_SMOKE/deploy.log" 2>&1
grep -A4 "Deployed contracts" "$TMPDIR_SMOKE/deploy.log"

PERMIT=$(python3 - <<'PY'
import json
d = json.load(open('broadcast/Deploy.s.sol/31337/run-latest.json'))
for t in d['transactions']:
    print(t['contractName'] or 'F1600Helper', t['contractAddress'])
PY
)
echo "$PERMIT"
PERMIT_ADDR=$(echo "$PERMIT" | awk '$1=="LaunchPermit"{print $2}')
case "$PERMIT_ADDR" in
  (0x[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]) ;;
  (*) echo "LaunchPermit address not found in broadcast record: '$PERMIT_ADDR'" >&2; exit 1;;
esac
# A stale broadcast record could name an address with no code here.
PERMIT_CODE=$(cast code "$PERMIT_ADDR" --rpc-url "$RPC")
[ "$PERMIT_CODE" != "0x" ] && [ -n "$PERMIT_CODE" ] || { echo "no code at LaunchPermit $PERMIT_ADDR" >&2; exit 1; }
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
  node tools/gen_permit_sig.mjs > "$TMPDIR_SMOKE/permit.json"
# Pass 46: paths go via argv, never interpolated into python source
# (a quote in TMPDIR broke out of the string literal).
read -r BLOB SIG PARAMS_HASH < <(python3 -c "
import json,sys; d=json.load(open(sys.argv[1]))
print(d['blob'], d['signature'], d['launchParamsHash'])" "$TMPDIR_SMOKE/permit.json")
case "$PARAMS_HASH" in (0x[0-9a-fA-F]*) [ "${#PARAMS_HASH}" = 66 ] || { echo "bad launchParamsHash shape" >&2; exit 1; };; (*) echo "bad launchParamsHash shape" >&2; exit 1;; esac
case "$BLOB" in (0x[0-9a-fA-F]*) ;; (*) echo "bad blob shape" >&2; exit 1;; esac
case "$SIG" in (0x[0-9a-fA-F]*) ;; (*) echo "bad signature shape" >&2; exit 1;; esac

echo "consumePermit (real ML-DSA-65 signature, 38KB expanded pk in calldata)..."
cast send "$PERMIT_ADDR" \
  "consumePermit(bytes,(address,bytes32,uint256,uint256),bytes)" \
  "$BLOB" "($SENDER,$PARAMS_HASH,1,1900000000)" "$SIG" \
  --rpc-url "$RPC" --unlocked --from "$SENDER" --json > "$TMPDIR_SMOKE/consume.json"
python3 -c "
import json,sys; r=json.load(open(sys.argv[1]))
print('consume status', r['status'], 'gasUsed', f\"{int(r['gasUsed'],16):,}\")" "$TMPDIR_SMOKE/consume.json"
USED=$(cast call "$PERMIT_ADDR" "nonceUsed(address,uint256)(bool)" "$SENDER" 1 --rpc-url "$RPC")
echo "nonceUsed(launcher,1) = $USED"
[ "$USED" = "true" ]

echo "replay must revert..."
if cast send "$PERMIT_ADDR" \
  "consumePermit(bytes,(address,bytes32,uint256,uint256),bytes)" \
  "$BLOB" "($SENDER,$PARAMS_HASH,1,1900000000)" "$SIG" \
  --rpc-url "$RPC" --unlocked --from "$SENDER" > "$TMPDIR_SMOKE/replay.log" 2>&1; then
  echo "FAIL: replay succeeded"; exit 1
fi
# Pass 46: any failure used to count as a pass — require the actual
# NonceAlreadyUsed revert, else a dead node would fake SMOKE OK.
if ! grep -q "NonceAlreadyUsed" "$TMPDIR_SMOKE/replay.log"; then
  echo "FAIL: replay failed for the wrong reason:" >&2
  tail -5 "$TMPDIR_SMOKE/replay.log" >&2
  exit 1
fi
grep -o "NonceAlreadyUsed[^)]*)" "$TMPDIR_SMOKE/replay.log" | head -1
echo "SMOKE OK"
