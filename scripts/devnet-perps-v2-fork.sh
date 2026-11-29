#!/usr/bin/env bash
# End-to-end devnet run of the perps engine-v2 fork (docs/perps.md, "Engine v2 fork"): one
# validator whose genesis `perps` section schedules the fork at height FORK, every window proved
# with real proofs (V1 windows with the live image, windows ending at or past FORK with the V2
# image), and the supply invariant read at the end. A sibling of durian.market
# scripts/devnet-perps.sh, cut down to what the fork needs:
#
#   1. before FORK: two V1 deposits, a crossing trade, the windows that hold them proved (V1
#      image); then A's V1 withdrawal request, left unproved across FORK;
#   2. the drain: past FORK `withdrawals_paused` is true and B's withdrawal request is refused
#      UpgradePending; the prover proves the window holding A's request (paid), and the next block
#      opens with the Upgrade (`rand_getPerpInputs` words [6, pool_lo, pool_hi]);
#   3. under V2: B's new-form (refundable) deposit, a crossing trade, an out-of-band order the
#      engine refuses ("band"), and a paid withdrawal by A; every window proved (V2 image);
#   4. the supply audit (`rand_getSupply.invariant_holds`, the perps term) and a summary.
#
# Environment (defaults):
#   FULLNODE=<this repo>  RAND_BIN, NODE_BIN from $FULLNODE/target/release
#   DURIAN=../durian.market  PROVER_BIN, API_BIN from $DURIAN/target/release
#   IMAGE=$DURIAN/artifacts/perp-engine.image.bin  IMAGE_V2=$DURIAN/artifacts/perp-engine-v2.image.bin
#   FRI=production  D=/tmp/rand-perps-v2-devnet  RPC_ADDR=127.0.0.1:18645  VIEW_ADDR=127.0.0.1:18787
#   API_ADDR=127.0.0.1:18788  P2P_PORT=31399  CHAIN_ID=1930  BLOCK_MS=2000  FORK=260  WINDOW=2
#   MAX_TIER=18  DEPOSIT=500 (RAND)
# Nothing outside $D is written; every process started is killed on exit.
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
FULLNODE=$(cd "${FULLNODE:-$HERE}" && pwd)
DURIAN=$(cd "${DURIAN:-$HERE/../durian.market}" && pwd)
RAND_BIN=${RAND_BIN:-$FULLNODE/target/release/rand}
NODE_BIN=${NODE_BIN:-$FULLNODE/target/release/rand-node}
PROVER_BIN=${PROVER_BIN:-$DURIAN/target/release/perp-prover}
API_BIN=${API_BIN:-$DURIAN/target/release/perp-api}
IMAGE=${IMAGE:-$DURIAN/artifacts/perp-engine.image.bin}
IMAGE_V2=${IMAGE_V2:-$DURIAN/artifacts/perp-engine-v2.image.bin}
FRI=${FRI:-production}
D=${D:-/tmp/rand-perps-v2-devnet}
RPC_ADDR=${RPC_ADDR:-127.0.0.1:18645}
VIEW_ADDR=${VIEW_ADDR:-127.0.0.1:18787}
API_ADDR=${API_ADDR:-127.0.0.1:18788}
P2P_PORT=${P2P_PORT:-31399}
CHAIN_ID=${CHAIN_ID:-1930}
BLOCK_MS=${BLOCK_MS:-2000}
FORK=${FORK:-260}
WINDOW=${WINDOW:-2}
MAX_TIER=${MAX_TIER:-18}
DEPOSIT=${DEPOSIT:-500}
SIZE=1000000000          # 1 base unit = 1000 lots of 1000000
PRICE=2000000000000      # 2000 RAND per base unit
FAR=4000000000000        # twice the mark: outside the V2 band (mark ± 5 %)
WITHDRAW=1000000000      # 1 RAND
RPC="http://$RPC_ADDR"
export RAND_RPC=$RPC
case "$FRI" in production | test) ;; *) echo "FRI must be production or test" >&2; exit 2 ;; esac

MARK=.rand-perps-v2-devnet
case "$D" in "" | / | "$HOME" | "$HOME/" | "$HOME/.rand"*) echo "refusing D=$D" >&2; exit 2 ;; esac
if [ -e "$D" ]; then
    [ -f "$D/$MARK" ] || { echo "refusing to wipe $D: no $MARK marker" >&2; exit 2; }
    rm -rf "$D"
fi
mkdir -p "$D/prover"
touch "$D/$MARK"
LOG="$D/run.log"

PIDS=()
cleanup() {
    local p c
    for p in "${PIDS[@]:-}" $(pgrep -P $$ 2>/dev/null); do
        [ -n "$p" ] || continue
        for c in $(pgrep -P "$p" 2>/dev/null); do kill "$c" 2>/dev/null || true; done
        kill "$p" 2>/dev/null || true
    done
    for p in "${PIDS[@]:-}"; do [ -n "$p" ] && wait "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 130' INT TERM

T0=$(date +%s)
say() { printf '[%5ss] %s\n' "$(($(date +%s) - T0))" "$*" | tee -a "$LOG"; }
die() { say "FAILED: $*"; exit 1; }
port_free() { ! (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -q ":${1##*:} "; }
rpc() { curl -sf "$RPC" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" | jq -c '.result'; }
perps() { rpc rand_getPerps; }
num() { jq -r "$1 | tonumber"; }
head_h() { perps | num .head_height; }
rand() { "$RAND_BIN" --rpc "$RPC" "$@"; }
wait_head() { while [ "$(head_h)" -lt "$1" ]; do sleep 1; done; }

for a in "$RPC_ADDR" "$VIEW_ADDR" "$API_ADDR" "127.0.0.1:$P2P_PORT"; do
    port_free "$a" || { echo "port ${a##*:} is in use" >&2; exit 2; }
done
for b in "$RAND_BIN" "$NODE_BIN" "$PROVER_BIN" "$API_BIN" "$IMAGE" "$IMAGE_V2"; do [ -e "$b" ] || { echo "missing $b" >&2; exit 2; }; done
HC=$(tr -d '[:space:]' < "$IMAGE.hc"); HC2=$(tr -d '[:space:]' < "$IMAGE_V2.hc")
say "fullnode $(git -C "$FULLNODE" rev-parse --short HEAD 2>/dev/null || echo '?'), durian $(git -C "$DURIAN" rev-parse --short HEAD 2>/dev/null || echo '?'); fri $FRI; RAYON_NUM_THREADS=${RAYON_NUM_THREADS:-unset}"
say "V1 image hc $HC; V2 image hc $HC2 (sha256 $(sha256sum "$IMAGE_V2" | cut -c1-16)…); fork height $FORK"

cd "$D"
# --- genesis: the fork in the perps section -----------------------------------------------------
cat > perps-markets.json <<JSON
{"markets":[{"id":0,"symbol":"X-PERP","lot":1000000,"tick":1000000,"max_leverage":10,
  "maintenance_bps":500,"taker_fee_bps":5,"maker_fee_bps":2}]}
JSON
"$PROVER_BIN" genesis-state --markets perps-markets.json --out state0.json >> "$LOG"
ROOT=$("$RAND_BIN" perp genesis-root --state state0.json | tail -1)
jq --arg hc "$HC" --arg hc2 "$HC2" --arg root "$ROOT" --argjson t "$MAX_TIER" --argjson f "$FORK" \
    '{collateral_asset:0, max_tier:$t, max_window_blocks:8, max_block_inputs:24, min_deposit:0,
      engine_hc:$hc, genesis_root:$root, sparse_windows:true, max_window_heights:64, markets:.markets,
      engine_v2:{fork_height:$f, hc:$hc2, program_log_height:14, heartbeat_move_bps:62, heartbeat_min_heights:10}}' \
    perps-markets.json > perps.json
say "perps.json: $(jq -c '{max_tier, sparse_windows, max_window_heights, engine_v2}' perps.json)"
"$NODE_BIN" keygen --out validator.key.json > /dev/null
for k in payout treasury a b; do "$RAND_BIN" --key $k.key.json keygen > /dev/null; done
for k in a b; do "$RAND_BIN" perp keygen --out trade-$k.key.json > trade-$k.id; done
addr() { "$RAND_BIN" --key "$1.key.json" address | tail -1; }
ACCT_A=$(grep -Eo '[0-9a-f]{64}' trade-a.id | head -1); ACCT_B=$(grep -Eo '[0-9a-f]{64}' trade-b.id | head -1)
echo '{ "registration_fee": 1000000000, "mint_cap_per_day": 100000000000000, "tokens": [] }' > tokens.json
TESTFRI=()
if [ "$FRI" = test ]; then export RAND_ALLOW_TEST_FRI_PROFILE=1; TESTFRI=(--allow-test-fri-profile); fi
"$NODE_BIN" genesis --chain-id "$CHAIN_ID" \
    --validator "validator.key.json,1000,$(addr payout)" \
    --alloc "$(addr treasury)=1000000" --alloc "$(addr a)=10000" --alloc "$(addr b)=10000" \
    --faucet --fri-profile "$FRI" ${TESTFRI[@]+"${TESTFRI[@]}"} \
    --max-program-words 65535 --max-proof-bytes 4194304 --max-block-bytes 20971520 \
    --max-call-envelope-bytes 65536 --max-program-public-words 32768 \
    --tokens tokens.json --gas-price 100 --hardening-v6 --bundle-guest v3 --auth-guest \
    --program-state-cell-fee 10000000 --binding-domain 1 --proof-window-blocks 1024 \
    --perps perps.json --out genesis.json >> "$LOG" 2>&1
"$NODE_BIN" init --datadir data --genesis genesis.json ${TESTFRI[@]+"${TESTFRI[@]}"} >> "$LOG" 2>&1
"$NODE_BIN" run --datadir data --key validator.key.json --validator \
    --listen "/ip4/127.0.0.1/tcp/$P2P_PORT" --no-mdns --rpc "$RPC_ADDR" \
    --block-interval-ms "$BLOCK_MS" ${TESTFRI[@]+"${TESTFRI[@]}"} > node.log 2>&1 &
PIDS+=($!)
for _ in $(seq 60); do perps > /dev/null 2>&1 && break; sleep 1; done
perps > /dev/null || { tail -20 node.log >&2; die "the node did not answer"; }
say "node up: rand_getPerps.engine_v2 $(perps | jq -c .engine_v2), upgraded_height $(perps | jq .upgraded_height)"
"$RAND_BIN" --rpc "$RPC" perp oracle --node-key validator.key.json --price "0=$PRICE" --every 6 > oracle.log 2>&1 &
PIDS+=($!)
"$API_BIN" --rpc "$RPC" --data "$D/perp-api" --http "$API_ADDR" --every 2 > perp-api.log 2>&1 &
PIDS+=($!)

# One prover pass: the next window, the image chosen by its end (perp-prover `image_for`).
WINDOWS=0
prove_once() {
    local s rc=0
    s=$(date +%s)
    "$PROVER_BIN" run --rpc "$RPC" --image "$IMAGE" --image-v2 "$IMAGE_V2" --rand-bin "$RAND_BIN" --data "$D/prover" \
        --window "$WINDOW" --fri "$FRI" --once >> prove.log 2>&1 &
    wait $! || rc=$?
    local job res
    job=$(grep -Eo 'proving [0-9]+\.\.=[0-9]+ \([^)]*\)' prove.log | tail -1 | sed 's|image [^)]*/|image |' || true)
    res=$(grep -E '^proved [0-9]+\.\.=[0-9]+ at tier' prove.log | tail -1 || true)
    say "   pass rc=$rc in $(($(date +%s) - s)) s: $job; $res -> proved_height $(perps | num .proved_height)"
    [ $rc -eq 0 ] && WINDOWS=$((WINDOWS + 1))
    return $rc
}
prove_through() { # height: prove until proved_height >= height
    local fails=0
    while [ "$(perps | num .proved_height)" -lt "$1" ]; do
        prove_once || { fails=$((fails + 1)); [ $fails -ge 4 ] && die "prover failed 4 times; tail $D/prove.log"; sleep 2; }
    done
}

# --- 1. before the fork: V1 -----------------------------------------------------------------------
for _ in $(seq 60); do [ "$(perps | jq -r '.medians[0].price')" != 0 ] && break; sleep 2; done
say "1. V1: median $(perps | jq -c .medians); deposits $DEPOSIT RAND for A and B (plain PerpDeposit)"
rand --key a.key.json perp deposit --trading-key trade-a.key.json --amount "$DEPOSIT" > deposit-a.log 2>&1 || { cat deposit-a.log; die "A's deposit"; }
rand --key b.key.json perp deposit --trading-key trade-b.key.json --amount "$DEPOSIT" > deposit-b.log 2>&1 || { cat deposit-b.log; die "B's deposit"; }
grep -q refundable deposit-a.log && die "a refundable deposit before the upgrade"
rand perp order --trading-key trade-a.key.json --market 0 --side buy --size $SIZE --price $PRICE > order-a1.log 2>&1
rand perp order --trading-key trade-b.key.json --market 0 --side sell --size $SIZE --price $PRICE > order-b1.log 2>&1
TRADE1=$(head_h)
say "   A bought, B sold 1 unit @ 2000 RAND by height $TRADE1; proving the V1 windows"
prove_through "$TRADE1"
H=$(head_h)
[ "$H" -lt $((FORK - 3)) ] || die "head $H too close to the fork height $FORK for the V1 withdrawal; raise FORK"
rand --key a.key.json perp withdraw --trading-key trade-a.key.json --amount $WITHDRAW > withdraw-a1.log 2>&1 || { cat withdraw-a1.log; die "A's V1 withdrawal"; }
W1=$(head_h)
say "   A's V1 withdrawal request of 1 RAND by height $W1 (pending: $(perps | jq .pending_withdrawals)); left unproved across $FORK"
rand --key a.key.json balance > balance-a0.log 2>&1 || true

# --- 2. the drain and the upgrade ----------------------------------------------------------------
wait_head $((FORK + 2))
P=$(perps)
say "2. head $(jq .head_height <<< "$P"): withdrawals_paused $(jq .withdrawals_paused <<< "$P"), upgraded_height $(jq .upgraded_height <<< "$P"), pending $(jq .pending_withdrawals <<< "$P")"
[ "$(jq .withdrawals_paused <<< "$P")" = true ] || die "withdrawals are not paused past the fork height"
rc=0; rand --key b.key.json perp withdraw --trading-key trade-b.key.json --amount $WITHDRAW > withdraw-b-drain.log 2>&1 || rc=$?
say "   B's withdrawal in the drain: exit $rc, $(grep -Eio 'withdrawals are paused[^"]*' withdraw-b-drain.log | head -1)"
[ $rc -ne 0 ] && grep -qi 'withdrawals are paused' withdraw-b-drain.log || die "B's withdrawal was not refused UpgradePending"
DRAIN_FROM=$(date +%s)
prove_through "$W1"
for _ in $(seq 60); do [ "$(perps | jq .upgraded_height)" != null ] && break; sleep 1; done
UP=$(perps | jq -r .upgraded_height)
[ "$UP" != null ] || die "no upgrade after the last V1 request was proved"
wait_head "$UP"
WORDS=$(rpc rand_getPerpInputs "[$UP]" | jq -c '.words[0:3]')
say "   upgrade fixed: upgraded_height $UP (drain lasted $(($(date +%s) - DRAIN_FROM)) s after the head passed $((FORK + 2))); rand_getPerpInputs [$UP] opens $WORDS; collateral_held $(perps | jq .collateral_held)"
[ "$(jq '.[0]' <<< "$WORDS")" = 6 ] || die "block $UP does not open with the Upgrade"

# --- 3. under V2 -----------------------------------------------------------------------------------
say "3. V2: B deposits again (refundable form), a trade, an out-of-band order, A withdraws"
rand --key b.key.json perp deposit --trading-key trade-b.key.json --amount 100 > deposit-b2.log 2>&1 || { cat deposit-b2.log; die "B's V2 deposit"; }
say "   $(grep -E 'depositing|refund' deposit-b2.log | tr '\n' ' ')"
grep -q refundable deposit-b2.log || die "the V2 deposit was not the refundable form"
rand perp order --trading-key trade-b.key.json --market 0 --side buy --size $SIZE --price $PRICE > order-b2.log 2>&1
rand perp order --trading-key trade-a.key.json --market 0 --side sell --size $SIZE --price $PRICE > order-a2.log 2>&1
rand perp order --trading-key trade-a.key.json --market 0 --side buy --size $SIZE --price $FAR > order-a-far.log 2>&1
rand --key a.key.json perp withdraw --trading-key trade-a.key.json --amount $WITHDRAW > withdraw-a2.log 2>&1 || { cat withdraw-a2.log; die "A's V2 withdrawal"; }
W2=$(head_h)
say "   B bought, A sold 1 unit @ 2000; A's buy @ 4000 (out of band); A's withdrawal by height $W2"
prove_through "$W2"
for _ in $(seq 30); do [ "$(perps | jq '.pending_withdrawals | tonumber')" = 0 ] && break; sleep 2; done
rand --key a.key.json notes > notes-a.log 2>&1 || true
rand --key a.key.json balance > balance-a1.log 2>&1 || true
say "   A balance before the V1 request: $(head -1 balance-a0.log); now: $(head -1 balance-a1.log)"
say "   A's notes: $(awk 'NR>1' notes-a.log | tr -s ' ' | tr '\n' ';')"
for _ in $(seq 60); do curl -sf "http://$API_ADDR/v1/status" > api-status.json 2>/dev/null && [ "$(jq '.indexed // 0 | tonumber' api-status.json)" -ge "$W2" ] && break; sleep 2; done
curl -sf "http://$API_ADDR/v1/accounts/$ACCT_A/orders" > api-orders-a.json || true
say "   perp-api status $(jq -c '{indexed, engine}' api-status.json 2>/dev/null); A's refused orders: $(jq -c '[.[] | select(.status == "refused") | {nonce, price, reason}]' api-orders-a.json 2>/dev/null)"

# --- 4. the supply audit ---------------------------------------------------------------------------
S=$(rpc rand_getSupply)
P=$(perps)
say "4. supply: invariant_holds $(jq .invariant_holds <<< "$S"), perps_rand_held $(jq .perps_rand_held <<< "$S"), perps_rand_out $(jq .perps_rand_out <<< "$S"); perps collateral_in $(jq .collateral_in <<< "$P") out $(jq .collateral_out <<< "$P") held $(jq .collateral_held <<< "$P")"
say "   rand_getPerps: $(jq -c '{head_height, proved_height, upgraded_height, withdrawals_paused, marks, pending_withdrawals, pending_refunds}' <<< "$P")"
[ "$(jq .invariant_holds <<< "$S")" = true ] || die "the supply invariant does not hold"
TIERS=$(grep -Eo 'at tier [0-9]+' prove.log | awk '{print $3}' | sort -n | uniq -c | awk '{printf "%s%sx t%s", (NR>1?", ":""), $1, $2}')
IMAGES=$(grep -Eo 'image [^)]*\.bin\)' prove.log | sed 's/.*\///' | sort | uniq -c | tr '\n' ' ')
PSECS=$(grep -Eo 'bytes in [0-9.]+ s' prove.log | awk '{t+=$3; if($3>m)m=$3} END{printf "%.1f total, %.1f max", t, m}')
say "summary: fork $FORK, V1 request $W1, upgrade $UP, V2 withdrawal $W2, proved $(perps | num .proved_height) in $WINDOWS windows; tiers $TIERS; images $IMAGES; prove s $PSECS"
say "done in $(($(date +%s) - T0)) s; logs in $D"
