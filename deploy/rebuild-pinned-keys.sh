#!/usr/bin/env bash
# Rebuild every pinned verifier key from source and compare it with its pins (monorepo #101).
#
# A node installs the msauth key and the perps state-proof keys from files, and accepts each file
# by its SHA-256 alone: the node can re-derive a key's shape, not the commitment inside it. So the
# pins are a trust root, and this script is how anyone checks them without trusting whoever made
# the files: it builds each key again with `rand-node`'s own keygen and holds the result to
#
#   - the pin compiled into that rand-node (`keygen-msauth-vk --print-pinned production`,
#     `keygen-perp-vk --print-pinned production`);
#   - the pin a genesis file names (`perps.state_proof_keys`), for each --genesis;
#   - the file committed in this tree (crates/randprotocol-zkvm/keys/), which a release ships.
#
#   cargo build --release --locked -p randprotocol-node
#   deploy/rebuild-pinned-keys.sh                       # target/release/rand-node, deploy/genesis-chain22.json
#   deploy/rebuild-pinned-keys.sh --node /path/to/rand-node --genesis deploy/genesis-chain22.json
#   SELFTEST=1 deploy/rebuild-pinned-keys.sh            # the comparison on a fake rand-node; builds nothing
#
# Options: --node PATH (or $NODE), --genesis FILE (repeatable; `--genesis none` for no genesis),
# --keys-dir DIR (the committed files; `none` to skip them), --out DIR (where the rebuilt files go;
# default a fresh temporary directory, removed afterwards), --keep (keep that directory).
#
# What it needs: about 4 GB of free memory and a few minutes per key (five keys; the keygen is
# single-threaded in a release rand-node). No network, no chain, no key material. A file's hash is
# taken with sha256sum/shasum on the rebuilt bytes, never read from the keygen's own output.
#
# Exit 0 and a last line `pinned-keys: ok` when every rebuilt key equals every pin it has; exit 1
# and `pinned-keys: MISMATCH` with one `fail:` line per reason otherwise. The `record:` line is
# what goes in docs/deploy.md, "Independent rebuild of the pinned keys".
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

# The genesis' state-proof key pins as "<file name> <sha256>" lines, in the file's order.
genesis_pins() {
  python3 - "$1" <<'PY'
import json, sys
g = json.load(open(sys.argv[1]))
for k in (g.get("perps") or {}).get("state_proof_keys") or []:
    print(f"perp-vk-production-t{k['tier']}-pg{k['program_log_height']}-in{k['input_log_height']}-pub{k['public_log_height']}-p2h{k['poseidon2_log_height']}.bin {k['sha256']}")
PY
}

run() {
  local node=${NODE:-target/release/rand-node} keys_dir=crates/randprotocol-zkvm/keys out="" keep=0
  local -a genesis=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --node) node=${2:?--node needs a path}; shift 2 ;;
      --genesis) genesis+=("${2:?--genesis needs a file}"); shift 2 ;;
      --keys-dir) keys_dir=${2:?--keys-dir needs a directory}; shift 2 ;;
      --out) out=${2:?--out needs a directory}; keep=1; shift 2 ;;
      --keep) keep=1; shift ;;
      *) echo "usage: rebuild-pinned-keys.sh [--node PATH] [--genesis FILE]... [--keys-dir DIR] [--out DIR] [--keep]" >&2; return 2 ;;
    esac
  done
  [ ${#genesis[@]} -gt 0 ] || genesis=(deploy/genesis-chain22.json)
  [ -x "$node" ] || { echo "rebuild-pinned-keys: $node is not an executable rand-node (cargo build --release --locked -p randprotocol-node, or --node PATH)" >&2; return 2; }
  if [ -z "$out" ]; then out=$(mktemp -d); else mkdir -p "$out"; fi
  [ -z "$(ls -A "$out" 2>/dev/null)" ] || { echo "rebuild-pinned-keys: $out is not empty; the keygen never writes over a file" >&2; return 2; }

  local -a fails=()
  local version msauth_pin perp_pins
  version=$("$node" --version 2>/dev/null | head -1)
  echo "pinned-keys: rebuilt $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -srm) with ${version:-an unnamed rand-node} ($node)"

  # ── the pins, before anything is built ──
  msauth_pin=$("$node" keygen-msauth-vk --print-pinned production 2>/dev/null)
  [[ $msauth_pin =~ ^[0-9a-f]{64}$ ]] || { fails+=("$node prints no msauth pin (keygen-msauth-vk --print-pinned production)"); msauth_pin=""; }
  perp_pins=$("$node" keygen-perp-vk --print-pinned production 2>/dev/null)
  [ -n "$perp_pins" ] || fails+=("$node prints no perps state-proof key pin (keygen-perp-vk --print-pinned production)")

  # ── the rebuild ──
  local t0=$SECONDS
  "$node" keygen-msauth-vk --profile production --out "$out/msauth-vk-production.bin" >"$out/.msauth.log" 2>&1 \
    || fails+=("the msauth key did not build: $(tail -1 "$out/.msauth.log")")
  echo "built: msauth-vk-production.bin in $((SECONDS - t0)) s"
  t0=$SECONDS
  "$node" keygen-perp-vk --profile production --out-dir "$out" >"$out/.perps.log" 2>&1 \
    || fails+=("the perps state-proof keys did not build: $(tail -1 "$out/.perps.log")")
  echo "built: $(find "$out" -name 'perp-vk-production-*.bin' | wc -l | tr -d ' ') perps state-proof key(s) in $((SECONDS - t0)) s"

  # ── every key against every pin it has ──
  # compare <file name> <pin> <where the pin is from>
  compare() {
    local name=$1 want=$2 where=$3 got
    if [ ! -f "$out/$name" ]; then echo "  $where: $want — NOT REBUILT"; fails+=("$name is pinned by $where and was not rebuilt (no build path for that shape in this rand-node?)"); return; fi
    got=$(sha "$out/$name")
    if [ "$got" = "$want" ]; then echo "  $where: $want — same"
    else echo "  $where: $want — DIFFERENT"; fails+=("$name: rebuilt $got, $where pins $want"); fi
  }
  committed() {
    local name=$1
    [ "$keys_dir" != none ] || return 0
    if [ -f "$keys_dir/$name" ]; then compare "$name" "$(sha "$keys_dir/$name")" "the committed file $keys_dir/$name"
    else echo "  the committed file $keys_dir/$name: absent"; fails+=("$keys_dir/$name is not in the tree"); fi
  }

  local name pin g gp
  local -a rebuilt=() summary=()
  name=msauth-vk-production.bin
  echo "$name"
  if [ -f "$out/$name" ]; then echo "  rebuilt: $(sha "$out/$name") ($(wc -c < "$out/$name" | tr -d ' ') bytes)"; rebuilt+=("$name"); summary+=("msauth $(sha "$out/$name")"); fi
  [ -z "$msauth_pin" ] || compare "$name" "$msauth_pin" "the build's pin"
  committed "$name"

  while read -r name pin; do
    [ -n "$name" ] || continue
    echo "$name"
    if [ -f "$out/$name" ]; then echo "  rebuilt: $(sha "$out/$name") ($(wc -c < "$out/$name" | tr -d ' ') bytes)"; rebuilt+=("$name"); summary+=("$(sed 's/.*-\(pub[0-9]*\)-.*/perps-\1/' <<<"$name") $(sha "$out/$name")"); fi
    compare "$name" "$pin" "the build's pin"
    for g in "${genesis[@]}"; do
      [ "$g" != none ] || continue
      [ -f "$g" ] || continue
      gp=$(genesis_pins "$g" | awk -v n="$name" '$1 == n { print $2 }')
      if [ -n "$gp" ]; then compare "$name" "$gp" "$g"; else echo "  $g: does not pin this key"; fi
    done
    committed "$name"
  done <<<"$perp_pins"

  # A key a genesis pins that the build does not: nothing above looked at it.
  for g in "${genesis[@]}"; do
    [ "$g" != none ] || continue
    [ -f "$g" ] || { fails+=("$g is not a file"); continue; }
    while read -r name pin; do
      [ -n "$name" ] || continue
      grep -q "^$name " <<<"$perp_pins" && continue
      echo "$name"; compare "$name" "$pin" "$g"
    done < <(genesis_pins "$g")
  done
  # A rebuilt key nothing pins is not a failure, but it is said.
  while read -r name; do
    [ -n "$name" ] || continue
    name=$(basename "$name")
    case " ${rebuilt[*]:-} " in *" $name "*) ;; *) echo "$name"; echo "  rebuilt: $(sha "$out/$name") — pinned by nothing checked here" ;; esac
  done < <(find "$out" -name '*.bin' | LC_ALL=C sort)

  echo "record: $(date -u +%Y-%m-%d) | $(uname -sm) | ${version:-rand-node} | ${summary[*]:-nothing rebuilt}"
  if [ "$keep" = 1 ]; then echo "kept: $out"; else rm -rf "$out"; fi
  if [ ${#fails[@]} -eq 0 ]; then echo "pinned-keys: ok"; return 0; fi
  for f in "${fails[@]}"; do echo "fail: $f"; done
  echo "pinned-keys: MISMATCH"
  return 1
}

# ══ SELFTEST: the comparison on a fake rand-node that "builds" fixed bytes ═══════════════════════
if [ "${SELFTEST:-}" = 1 ]; then
  ST=$(mktemp -d); trap 'rm -rf "$ST"' EXIT
  pass=0; failed=0
  ok() { pass=$((pass + 1)); echo "selftest: ok   — $1"; }
  bad() { failed=$((failed + 1)); echo "selftest: FAIL — $1"; }
  P7=perp-vk-production-t18-pg14-in16-pub7-p2h20.bin; P8=perp-vk-production-t18-pg14-in16-pub8-p2h20.bin
  hash_of() { printf '%s' "$1" > "$ST/h"; sha "$ST/h"; }
  # The fake: FAKE_MSAUTH / FAKE_P7 / FAKE_P8 are the bytes it "builds"; FAKE_PIN_* what it pins.
  cat > "$ST/rand-node" <<'FAKE'
#!/usr/bin/env bash
P7=perp-vk-production-t18-pg14-in16-pub7-p2h20.bin; P8=perp-vk-production-t18-pg14-in16-pub8-p2h20.bin
case "$1 $2" in
  "--version ") echo "rand-node 0.0.0-selftest" ;;
  "keygen-msauth-vk --print-pinned") echo "$FAKE_PIN_MSAUTH" ;;
  "keygen-perp-vk --print-pinned") printf '%s %s\n%s %s\n' "$P7" "$FAKE_PIN_P7" "$P8" "$FAKE_PIN_P8" ;;
  "keygen-msauth-vk --profile") [ -z "${FAKE_NO_BUILD:-}" ] || { echo "out of memory" >&2; exit 1; }; printf '%s' "$FAKE_MSAUTH" > "$5"; echo "sha256 0000 bytes 1" ;;
  "keygen-perp-vk --profile") printf '%s' "$FAKE_P7" > "$5/$P7"; [ -n "${FAKE_SKIP_P8:-}" ] || printf '%s' "$FAKE_P8" > "$5/$P8" ;;
  *) exit 2 ;;
esac
FAKE
  chmod +x "$ST/rand-node"
  mkdir "$ST/keys"; printf m > "$ST/keys/msauth-vk-production.bin"; printf seven > "$ST/keys/$P7"; printf eight > "$ST/keys/$P8"
  genesis() {  # <file> <pub7 sha> <pub8 sha> [an extra pub9 sha]
    python3 - "$@" <<'PY'
import json, sys
k = lambda pub, sha: {"tier": 18, "program_log_height": 14, "input_log_height": 16, "public_log_height": pub, "poseidon2_log_height": 20, "sha256": sha}
keys = [k(7, sys.argv[2]), k(8, sys.argv[3])] + ([k(9, sys.argv[4])] if len(sys.argv) > 4 else [])
json.dump({"chain_id": 22, "perps": {"state_proof_keys": keys}}, open(sys.argv[1], "w"))
PY
  }
  HM=$(hash_of m); H7=$(hash_of seven); H8=$(hash_of eight)
  genesis "$ST/g.json" "$H7" "$H8"
  export FAKE_MSAUTH=m FAKE_P7=seven FAKE_P8=eight FAKE_PIN_MSAUTH=$HM FAKE_PIN_P7=$H7 FAKE_PIN_P8=$H8
  check() {  # <what> <ok|refuse> <phrase> [VAR=value ...] [-- extra args]
    local what=$1 want=$2 phrase=$3; shift 3
    local -a envs=() args=(--node "$ST/rand-node" --genesis "$ST/g.json" --keys-dir "$ST/keys")
    while [ $# -gt 0 ] && [ "$1" != -- ]; do envs+=("$1"); shift; done
    [ $# -eq 0 ] || { shift; args=(--node "$ST/rand-node" "$@"); }
    env "${envs[@]}" SELFTEST=0 bash "$0" "${args[@]}" >"$ST/log" 2>&1; local rc=$?
    case "$want" in
      ok) if [ $rc -eq 0 ] && grep -qF -- "$phrase" "$ST/log" && [ "$(tail -1 "$ST/log")" = "pinned-keys: ok" ]; then ok "$what"; else bad "$what (exit $rc): $(tail -3 "$ST/log" | tr '\n' ' ')"; fi ;;
      *) if [ $rc -ne 0 ] && grep -qF -- "$phrase" "$ST/log"; then ok "$what — $(grep -m1 '^fail: \|^rebuild-pinned-keys: ' "$ST/log" | cut -c1-120)"; else bad "$what (exit $rc; wanted \"$phrase\"): $(tail -3 "$ST/log" | tr '\n' ' ')"; fi ;;
    esac
  }
  check "every rebuilt key equals the build's pin, the genesis' and the committed file" ok "$P8"
  if grep -q "^record: .* msauth $HM perps-pub7 $H7 perps-pub8 $H8\$" "$ST/log" && [ "$(grep -c ' — same$' "$ST/log")" = 8 ]; then ok "…with a record line naming each rebuilt hash, and eight comparisons"
  else bad "the record line or the comparison count: $(grep '^record:' "$ST/log")"; fi
  check "a rebuilt msauth key that is not the build's pin" refuse "msauth-vk-production.bin: rebuilt $(hash_of X), the build's pin pins $HM" FAKE_MSAUTH=X
  check "a rebuilt perps key that is not the genesis' pin" refuse "$P8: rebuilt $(hash_of other), $ST/g.json pins $H8" FAKE_P8=other FAKE_PIN_P8="$(hash_of other)"
  check "a build pin that is not what the source builds" refuse "$P7: rebuilt $H7, the build's pin pins $(hash_of stale)" FAKE_PIN_P7="$(hash_of stale)"
  printf tampered > "$ST/keys/$P7"
  check "a committed file that is not what the source builds" refuse "$P7: rebuilt $H7, the committed file $ST/keys/$P7 pins $(hash_of tampered)"
  printf seven > "$ST/keys/$P7"
  check "a key the build pins that did not build" refuse "$P8 is pinned by the build's pin and was not rebuilt" FAKE_SKIP_P8=1
  check "the msauth key failing to build" refuse "the msauth key did not build: out of memory" FAKE_NO_BUILD=1
  genesis "$ST/g9.json" "$H7" "$H8" "$(hash_of nine)"
  check "a genesis pinning a key this build has no shape for" refuse "pub9-p2h20.bin is pinned by $ST/g9.json and was not rebuilt" -- --genesis "$ST/g9.json" --keys-dir "$ST/keys"
  check "a genesis file that does not exist" refuse "$ST/gbad.json is not a file" -- --genesis "$ST/g.json" --genesis "$ST/gbad.json" --keys-dir "$ST/keys"
  genesis "$ST/gbad.json" "$(hash_of bad)" "$H8"
  check "two genesis files, one of them wrong" refuse "$P7: rebuilt $H7, $ST/gbad.json pins $(hash_of bad)" -- --genesis "$ST/g.json" --genesis "$ST/gbad.json" --keys-dir "$ST/keys"
  check "no genesis and no committed files: the build's pins alone" ok "pinned-keys: ok" -- --genesis none --keys-dir none
  check "a committed file missing from the tree" refuse "is not in the tree" -- --genesis "$ST/g.json" --keys-dir "$ST/nokeys"
  mkdir "$ST/full"; touch "$ST/full/x"
  check "an output directory that is not empty" refuse "is not empty" -- --genesis "$ST/g.json" --keys-dir "$ST/keys" --out "$ST/full"
  check "no rand-node" refuse "is not an executable rand-node" -- --node "$ST/absent"
  # The real tree: the committed files are the ones chain 22's genesis and the docs name (no build).
  real=1
  while read -r name pin; do
    [ "$(sha "crates/randprotocol-zkvm/keys/$name")" = "$pin" ] || { real=0; echo "selftest: $name is not deploy/genesis-chain22.json's pin"; }
    grep -q "$pin" docs/deploy.md || { real=0; echo "selftest: docs/deploy.md does not name $pin"; }
  done < <(genesis_pins deploy/genesis-chain22.json)
  [ "$(genesis_pins deploy/genesis-chain22.json | wc -l | tr -d ' ')" = 4 ] || real=0
  if [ "$real" = 1 ]; then ok "the four committed perps key files are chain 22's genesis pins, and docs/deploy.md names each"; else bad "the committed perps key files against deploy/genesis-chain22.json"; fi
  echo "selftest: $pass passed, $failed failed"
  [ "$failed" -eq 0 ]; exit $?
fi

run "$@"
