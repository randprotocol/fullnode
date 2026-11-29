#!/usr/bin/env bash
# Pre-flight for the perps engine-v2 fork (docs/perps.md, "Engine v2 fork", "Operator pre-flight").
# Read-only: a few public JSON-RPC calls (rand_getPerps, rand_getPerpAccounts) and, with --api,
# GETs against durian's perp-api. Run it against a node before picking F and again just before F.
#
#   deploy/check-perps-v2-preflight.sh http://127.0.0.1:8546
#   deploy/check-perps-v2-preflight.sh --max-age 64 --api http://127.0.0.1:8788 http://127.0.0.1:8546
#
# What passes:
#   - perps is enabled (rand_getPerps.enabled);
#   - no pending withdrawal request is older than --max-age blocks (default 100) at the head: an
#     old request is one no proof has paid, and the drain waits for every request to be proved;
#   - with --api: collateral_held is at least the engine's claims as perp-api reports them (the sum
#     of `equity` over the exchange's accounts). Without --api this is not checked: the ledger holds
#     no engine state, so what the engine owes is not on the node's RPC at all.
# It prints every value it reads. Exit 0 and a last line `perps-v2-preflight: ok`; exit 1 and
# `perps-v2-preflight: FAIL` with one `fail:` line per reason otherwise; exit 2 on usage or an
# unreachable RPC.
set -uo pipefail
MAX_AGE=100; API=""; RPC=""
usage() { echo "usage: check-perps-v2-preflight.sh [--max-age N] [--api URL] <rpc-url>" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --max-age) MAX_AGE=${2:?--max-age needs a value}; shift 2 ;;
    --api) API=${2:?--api needs a value}; shift 2 ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$RPC" ] || usage; RPC=$1; shift ;;
  esac
done
[ -n "$RPC" ] || usage
case "$MAX_AGE" in ''|*[!0-9]*) usage ;; esac
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

call() { # method params-json
  curl -sS --max-time 20 -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC"
}
FAILS=()
fail() { FAILS+=("$1"); }

perps=$(call rand_getPerps '[]') || { echo "rpc unreachable: $RPC" >&2; exit 2; }
if [ "$(jq -r 'has("result")' <<<"$perps" 2>/dev/null)" != true ]; then
  echo "rand_getPerps failed: $perps" >&2; exit 2
fi
p=$(jq '.result' <<<"$perps")
enabled=$(jq -r '.enabled' <<<"$p")
echo "rpc: $RPC"
echo "enabled: $enabled"
if [ "$enabled" != true ]; then
  fail "perps is not enabled on this chain"
else
  head=$(jq -r '.head_height' <<<"$p")
  proved=$(jq -r '.proved_height' <<<"$p")
  held=$(jq -r '.collateral_held // "null"' <<<"$p")
  echo "head_height: $head"
  echo "proved_height: $proved (lag $((head - proved)) blocks)"
  echo "pending_heights: $(jq '.pending_heights | length' <<<"$p")"
  echo "pending_withdrawals: $(jq -r '.pending_withdrawals' <<<"$p")"
  echo "collateral_held: $held"
  echo "engine_v2: $(jq -c '.engine_v2 // "absent (this build has no fork entry for the chain)"' <<<"$p")"
  echo "upgraded_height: $(jq -r '.upgraded_height // "null"' <<<"$p")"
  echo "withdrawals_paused: $(jq -r '.withdrawals_paused // "null"' <<<"$p")"
  echo "pending_refunds: $(jq -r '.pending_refunds // "null"' <<<"$p")"

  # Every account and its pending requests (the exchange holds at most 15: one page; follow `next`).
  after=null; accounts='[]'
  while :; do
    page=$(call rand_getPerpAccounts "[{\"after\":$after,\"limit\":1000}]") || { echo "rpc unreachable: $RPC" >&2; exit 2; }
    accounts=$(jq -c --argjson a "$accounts" '$a + .result.accounts' <<<"$page")
    next=$(jq -r '.result.next // empty' <<<"$page")
    [ -n "$next" ] || break
    after="\"$next\""
  done
  echo "accounts: $(jq length <<<"$accounts")"
  oldest=$(jq -r '[.[].withdrawals[]?.height] | min // empty' <<<"$accounts")
  while IFS=$'\t' read -r acct req amount h; do
    [ -n "$acct" ] || continue
    age=$((head - h))
    echo "withdrawal: account $acct request $req amount $amount height $h age $age"
    if [ "$age" -gt "$MAX_AGE" ]; then
      fail "withdrawal $req (account $acct) has waited $age blocks, over --max-age $MAX_AGE: prove or investigate it before F"
    fi
  done < <(jq -r '.[] | .account as $a | .withdrawals[]? | [$a, .request, .amount, .height] | @tsv' <<<"$accounts")
  echo "oldest_withdrawal_height: ${oldest:-none}"

  if [ -n "$API" ]; then
    # perp-api's view of what the engine owes: each account's equity (collateral plus unrealised
    # PnL). The insurance fund (account 0) holds no ledger account and is not summed; it is the
    # engine's own and nobody withdraws it, so the sum is what traders can claim.
    status=$(curl -sS --max-time 20 "$API/v1/status") || { fail "perp-api unreachable: $API"; status='{}'; }
    echo "perp-api status: $(jq -c . <<<"$status" 2>/dev/null || echo "$status")"
    [ "$(jq -r '.synced' <<<"$status" 2>/dev/null)" = true ] || fail "perp-api is not synced: its equity figures are not current"
    owed=0
    for id in $(jq -r '.[].account' <<<"$accounts"); do
      eq=$(curl -sS --max-time 20 "$API/v1/accounts/$id" | jq -r '.account.equity // empty')
      if [ -z "$eq" ]; then fail "perp-api gave no equity for account $id"; continue; fi
      echo "equity: account $id $eq"
      # A negative equity is a loss the engine absorbs; it is no claim.
      case "$eq" in -*) continue ;; esac
      owed=$(echo "$owed + $eq" | bc)
    done
    echo "engine_claims (sum of positive equity): $owed"
    if [ "$held" = null ] || [ "$(echo "$held < $owed" | bc)" = 1 ]; then
      fail "collateral_held $held is below the engine's claims $owed: the upgrade's pool would be short (the deficit is socialised by V2; decide before F)"
    fi
  else
    echo "engine_claims: not checked (no --api; the node's RPC has no engine state)"
  fi
fi

if [ ${#FAILS[@]} -eq 0 ]; then
  echo "perps-v2-preflight: ok"
  exit 0
fi
for f in "${FAILS[@]}"; do echo "fail: $f"; done
echo "perps-v2-preflight: FAIL"
exit 1
