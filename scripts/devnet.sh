#!/bin/sh
# Loopback smoke test for the single-node devnet.
#
# Private testnet only. No mainnet exists and testnet coins have no value.
# The process listens on 127.0.0.1 only. The chain is in memory and is gone
# when this script exits.
#
# Usage:
#   scripts/devnet.sh [CONFIG]
#
# CONFIG defaults to devnet/scs-devnet.toml. Its hash_compare must be
# le-at-most (B-N5, provisional) and its listen line, if set, must be
# loopback. The script binds 127.0.0.1 on a free port either way.
# The sample sets single_node = true, so an omitted genesis_timestamp uses
# the process clock (PQC M2-0b). A multi-node config must set the timestamp.
#
# The same process, left running on the sample port:
#   cargo run -p scs-miner --bin scs-devnet -- --config devnet/scs-devnet.toml
#
# Startup builds a RandomX light-mode cache (256 MiB). The sample target is
# the trivial testnet target, so the template's header already meets it.

set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
config=${1:-devnet/scs-devnet.toml}

die() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

[ -f "$config" ] || die "config not found: $config"
grep -q 'hash_compare *= *"le-at-most"' "$config" || die "hash_compare must be le-at-most"

listen=$(awk -F'"' '/^[[:space:]]*listen[[:space:]]*=/ { print $2; exit }' "$config" || true)
case "$listen" in
    "" | 127.0.0.1 | 127.0.0.1:* | localhost | localhost:* | "[::1]" | "[::1]":*) ;;
    *) die "config listen is not a loopback address: $listen" ;;
esac

cargo build -p scs-miner --bin scs-devnet
bin="$root/target/debug/scs-devnet"
[ -x "$bin" ] || die "scs-devnet was not built"

log=$(mktemp)
err=$(mktemp)
"$bin" --config "$config" --listen 127.0.0.1:0 >"$log" 2>"$err" &
pid=$!
cleanup() {
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rm -f "$log" "$err"
}
trap cleanup EXIT INT TERM

addr=
i=0
while [ "$i" -lt 180 ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
        cat "$err" >&2
        die "scs-devnet exited before it was listening"
    fi
    addr=$(sed -n 's/^listening //p' "$log" | head -n 1)
    if [ -n "$addr" ]; then
        break
    fi
    i=$((i + 1))
    sleep 1
done
[ -n "$addr" ] || die "timed out waiting for scs-devnet"
case "$addr" in
    127.0.0.1:* | "[::1]":*) ;;
    *) die "scs-devnet bound a non-loopback address: $addr" ;;
esac

template=$(curl -fsS "http://${addr}/template") || die "GET /template failed"
printf '%s\n' "$template" | grep -q 'target_rule = "le-at-most"' || die "template is not le-at-most"
blob=$(printf '%s\n' "$template" | sed -n 's/^blob = "\(.*\)"/\1/p')
[ -n "$blob" ] || die "template has no blob"

accepted=$(curl -fsS --data-binary "$blob" "http://${addr}/submit") || die "POST /submit failed"
printf '%s\n' "$accepted" | grep -q 'height=1' || die "submit did not accept height 1"

tip=$(curl -fsS "http://${addr}/tip") || die "GET /tip failed"
printf '%s\n' "$tip" | grep -q 'height=1' || die "tip is not height 1"
printf '%s\n' "$tip" | grep -q 'hash_compare=le-at-most' || die "tip hash_compare is not le-at-most"

printf 'devnet smoke ok\n%s\n' "$tip"
