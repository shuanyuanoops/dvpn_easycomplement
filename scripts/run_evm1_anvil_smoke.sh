#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.foundry/bin:$PATH"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
export NO_PROXY="*"

for bin in forge anvil cast; do
  command -v "$bin" >/dev/null 2>&1 || { echo "FAIL: missing $bin (install Foundry first)"; exit 1; }
done

echo "== 1. Foundry unit + stateful invariant fuzz tests =="
forge test --root "$ROOT/contracts" -vv

echo "== 2. Start local Anvil node =="
PORT="${ANVIL_PORT:-18545}"
RPC="http://127.0.0.1:${PORT}"
TMP="/tmp/dvpn-evm1-anvil"
rm -rf "$TMP"
mkdir -p "$TMP"

anvil --host 127.0.0.1 --port "$PORT" --chain-id 31337 --silent > "$TMP/anvil.log" 2>&1 &
ANVIL_PID=$!
cleanup() {
  kill "$ANVIL_PID" 2>/dev/null || true
  wait "$ANVIL_PID" 2>/dev/null || true
  rm -rf "$ROOT/contracts/broadcast/Deploy.s.sol/31337"
}
trap cleanup EXIT

for _ in $(seq 1 30); do
  if cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
CHAIN_ID=$(cast chain-id --rpc-url "$RPC")
echo "Anvil ready: rpc=$RPC chain_id=$CHAIN_ID"

# Standard Anvil deterministic test accounts (test-only keys, NEVER mainnet)
ADMIN_ADDR="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
ADMIN_KEY="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
VVA_ADDR="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
VVA_KEY="0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
ALICE_ADDR="0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
ALICE_KEY="0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
REFUND_ADDR="0x90F79bf6EB2c4f870365E785982E1f101E93b906"

echo "== 3. Deploy DVPNVoucherTreasury via Deploy.s.sol =="
DEPLOY_OUT=$(
  cd "$ROOT/contracts" && \
  DEPLOYER_PRIVATE_KEY="$ADMIN_KEY" \
  TREASURY_ADMIN="$ADMIN_ADDR" \
  TREASURY_VVA="$VVA_ADDR" \
  SETTLEMENT_GRACE_SEC=60 \
  forge script script/Deploy.s.sol:Deploy \
    --rpc-url "$RPC" --broadcast --json 2>&1
)
CONTRACT_ADDR=$(python3 -c '
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        obj = json.loads(line)
    except Exception:
        continue
    ret = obj.get("returns") or (obj.get("data") or {}).get("returns") or {}
    val = (ret.get("treasury") or {}).get("value")
    if val and val != "0x0000000000000000000000000000000000000000":
        print(val)
        sys.exit(0)
sys.exit(1)
' <<<"$DEPLOY_OUT") || { echo "FAIL: deploy failed:"; echo "$DEPLOY_OUT" | tail -n 20; exit 1; }
echo "Deployed DVPNVoucherTreasury at $CONTRACT_ADDR (admin=$ADMIN_ADDR vva=$VVA_ADDR grace=60s)"

NOW=$(cast block latest --rpc-url "$RPC" --field timestamp)
KEY_NBF=$((NOW - 60))
KEY_EXP=$((NOW + 3600))
GRANT_EXP=$((NOW + 120))

KEY_ID="0x0102030405060708090a0b0c0d0e0f10"
PUBKEY_HASH=$(cast keccak "demo-rsa-2048-pub-der")
BATCH_ID=$(cast keccak "demo-batch-alice-1")
BATCH_COMM=$(cast keccak "demo-ordered-5-blinded-msgs")
NULL1=$(cast keccak "demo-nullifier-1")
NULL2=$(cast keccak "demo-nullifier-unused-2")
GRANT_HASH=$(cast keccak "demo-grant-hash-1")
NODE_PUB=$(cast keccak "demo-relay-ed25519-pub")
REDEEM_PUB=$(cast keccak "demo-ephemeral-redeem-pub")
ISSUER_PUB=$(cast keccak "demo-vva-ed25519-issuer-pub")
GRANT_ID="0xa1a2a3a4a5a6a7a8a9aaabacadaeafb0"
CIRC_ID="0xb1b2b3b4b5b6b7b8b9babbbcbdbebfc0"
AUTH_DIGEST=$(cast keccak "demo-redeem-auth-digest")
RCPT_DIGEST=$(cast keccak "demo-dual-signed-receipt-1")

echo "== 4. Live lifecycle on Anvil: Deposit -> RegisterKeySet -> User BuyBatch -> VVA Redeem -> Settle -> Replay -> Warp -> Refund =="
cast send --rpc-url "$RPC" --private-key "$ADMIN_KEY" "$CONTRACT_ADDR" \
  "registerKeySet(bytes16,uint64,uint64,uint64,bytes32)" \
  "$KEY_ID" 60000 "$KEY_NBF" "$KEY_EXP" "$PUBKEY_HASH" >/dev/null

cast send --rpc-url "$RPC" --private-key "$ADMIN_KEY" "$CONTRACT_ADDR" \
  "depositCredit(address,uint256)" "$ALICE_ADDR" 300000 >/dev/null

# User (ALICE) directly buys 5 vouchers on-chain (VVA cannot debit user balance!)
cast send --rpc-url "$RPC" --private-key "$ALICE_KEY" "$CONTRACT_ADDR" \
  "buyVoucherBatch(bytes16,uint32,bytes32,bytes32)" \
  "$KEY_ID" 5 "$BATCH_ID" "$BATCH_COMM" >/dev/null

# VVA redeems 1 voucher into a Grant (maxBytes=15000, price=3)
cast send --rpc-url "$RPC" --private-key "$VVA_KEY" "$CONTRACT_ADDR" \
  "redeemGrant((bytes32,bytes32,bytes16,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64,bytes16,bytes16,bytes32))" \
  "($NULL1,$GRANT_HASH,$KEY_ID,$NODE_PUB,$REDEEM_PUB,$ISSUER_PUB,15000,3,$NOW,$GRANT_EXP,$GRANT_ID,$CIRC_ID,$AUTH_DIGEST)" >/dev/null

# Relay read-only verification of authoritative on-chain Grant backing
BACKING=$(cast call --rpc-url "$RPC" "$CONTRACT_ADDR" \
  "verifyGrantBacking(bytes32,bytes32,bytes32,uint64,uint64,uint64)(bool,uint64,uint64)" \
  "$GRANT_HASH" "$NULL1" "$NODE_PUB" 15000 3 "$GRANT_EXP")
echo "Relay verifyGrantBacking: $(tr '\n' ' ' <<<"$BACKING")"
grep -q '^true' <<<"$BACKING" || { echo "FAIL: verifyGrantBacking returned false"; exit 1; }

# VVA settles 10,000 bytes * 3 = 30,000, then replays identically (must be idempotent)
cast send --rpc-url "$RPC" --private-key "$VVA_KEY" "$CONTRACT_ADDR" \
  "settleReceipt(bytes32,uint64,bytes32,uint64,uint64)" \
  "$GRANT_HASH" 1 "$RCPT_DIGEST" 10000 8 >/dev/null
cast send --rpc-url "$RPC" --private-key "$VVA_KEY" "$CONTRACT_ADDR" \
  "settleReceipt(bytes32,uint64,bytes32,uint64,uint64)" \
  "$GRANT_HASH" 1 "$RCPT_DIGEST" 10000 8 >/dev/null

# Advance Anvil clock strictly past expiresAt + grace (120 + 60 + 5 = 185s)
cast rpc --rpc-url "$RPC" evm_increaseTime 185 >/dev/null
cast rpc --rpc-url "$RPC" evm_mine >/dev/null

# VVA refunds unused Grant balance (60000 - 30000 = 30000) to fresh REFUND_ADDR
cast send --rpc-url "$RPC" --private-key "$VVA_KEY" "$CONTRACT_ADDR" \
  "claimGrantRefund(bytes32,address)" "$GRANT_HASH" "$REFUND_ADDR" >/dev/null

# VVA refunds 1 unused voucher (60000) to REFUND_ADDR
cast send --rpc-url "$RPC" --private-key "$VVA_KEY" "$CONTRACT_ADDR" \
  "refundUnusedVoucher(bytes32,bytes16,address)" "$NULL2" "$KEY_ID" "$REFUND_ADDR" >/dev/null

echo "== 5. Verify final on-chain balances & conservation =="
STATUS=$(cast call --rpc-url "$RPC" "$CONTRACT_ADDR" \
  "conservationStatus()(bool,uint256,uint256,uint256,uint256,uint256)")
RELAY_BAL=$(cast call --rpc-url "$RPC" "$CONTRACT_ADDR" "relayBalances(bytes32)(uint256)" "$NODE_PUB")
REFUND_BAL=$(cast call --rpc-url "$RPC" "$CONTRACT_ADDR" "accounts(address)(uint256)" "$REFUND_ADDR")

echo "conservationStatus:"
echo "$STATUS"
echo "relayBalance=$RELAY_BAL refundAccountBalance=$REFUND_BAL"

readarray -t LINES <<<"$STATUS"
[[ "${LINES[0]}" == "true" ]] || { echo "FAIL: not conserved"; exit 1; }
[[ "${LINES[1]%% *}" == "300000" ]] || { echo "FAIL: totalIssued=${LINES[1]}"; exit 1; }
[[ "${LINES[2]%% *}" == "90000" ]] || { echo "FAIL: totalAccounts=${LINES[2]}"; exit 1; }
[[ "${LINES[3]%% *}" == "180000" ]] || { echo "FAIL: totalReserve=${LINES[3]}"; exit 1; }
[[ "${LINES[4]%% *}" == "0" ]] || { echo "FAIL: totalGrantLocked=${LINES[4]}"; exit 1; }
[[ "${LINES[5]%% *}" == "30000" ]] || { echo "FAIL: totalRelay=${LINES[5]}"; exit 1; }
[[ "${RELAY_BAL%% *}" == "30000" ]] || { echo "FAIL: relayBal=$RELAY_BAL"; exit 1; }
[[ "${REFUND_BAL%% *}" == "90000" ]] || { echo "FAIL: refundBal=$REFUND_BAL"; exit 1; }

echo "OK: EVM-1 Anvil live smoke test passed (deposited=300000, relay=30000, refunded=90000, reserve=180000, locked=0, conserved=true)"
