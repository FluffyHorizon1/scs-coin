#!/bin/sh
# SCS Coin testnet mining setup.
#
# Private testnet only (scs-testnet-1). No mainnet exists and testnet coins
# have no value. This script writes only this repository's target/
# directory, the miner's configuration file, and the --install-dir you name.
# It needs no root.
#
# It checks the build tools, builds scs-miner, writes a configuration for
# this machine, runs the RandomX self-test, and runs a short benchmark.
#
# Usage: scripts/setup-miner.sh [--mode light|fast] [--threads N]
#                               [--large-pages on|off] [--config PATH]
#                               [--force] [--skip-bench] [--install-dir DIR]
#
# --install-dir copies the built binary into DIR (for example ~/.local/bin).

set -eu

usage() {
    sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

init_args=""
config=""
skip_bench=0
install_dir=""

add_init_arg() {
    # Values are checked by scs-miner itself; refuse anything with spaces so
    # the word-split below stays exact.
    case "$1" in
        *[[:space:]]*) die "arguments may not contain spaces: '$1'" ;;
    esac
    init_args="$init_args $1"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --mode|--threads|--large-pages)
            [ $# -ge 2 ] || die "$1 needs a value"
            add_init_arg "$1"
            add_init_arg "$2"
            shift 2
            ;;
        --config)
            [ $# -ge 2 ] || die "--config needs a value"
            config="$2"
            shift 2
            ;;
        --force)
            add_init_arg "--force"
            shift
            ;;
        --skip-bench)
            skip_bench=1
            shift
            ;;
        --install-dir)
            [ $# -ge 2 ] || die "--install-dir needs a value"
            install_dir="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option '$1' (see --help)"
            ;;
    esac
done

if [ "$(id -u)" = "0" ]; then
    die "run this as an ordinary user, not root. The miner needs no privileges."
fi

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"
[ -f crates/scs-miner/Cargo.toml ] || die "run this from an scs-coin checkout"

echo "SCS testnet mining setup. Private testnet only; testnet coins have no value."
echo

missing=""
have() { command -v "$1" >/dev/null 2>&1; }
have cargo || missing="$missing cargo"
have cmake || missing="$missing cmake"
if ! have c++ && ! have g++ && ! have clang++; then
    missing="$missing c++-compiler"
fi
if [ -n "$missing" ]; then
    echo "Missing build tools:$missing"
    echo
    echo "RandomX is C++ and is built with CMake. Install the tools, then run this again:"
    echo "  Debian/Ubuntu:  sudo apt install build-essential cmake"
    echo "  Fedora:         sudo dnf install gcc-c++ cmake make"
    echo "  Arch:           sudo pacman -S base-devel cmake"
    echo "  macOS:          xcode-select --install; brew install cmake"
    echo "  Rust:           https://rustup.rs (the toolchain in rust-toolchain.toml installs itself)"
    exit 1
fi

echo "Building scs-miner (release). The first build compiles RandomX and takes a few minutes."
cargo build --release --locked -p scs-miner
bin="$repo_root/target/release/scs-miner"
[ -x "$bin" ] || die "build finished but $bin is missing"
echo

config_args=""
if [ -n "$config" ]; then
    case "$config" in
        *[[:space:]]*) die "--config paths may not contain spaces" ;;
    esac
    config_args="--config $config"
fi

# shellcheck disable=SC2086 # deliberate word splitting of checked arguments
"$bin" init $config_args $init_args || {
    echo
    echo "init did not write a configuration. If one already exists, keep it or pass --force."
}
echo

"$bin" selftest || die "the self-test failed; do not mine with this build"
echo

if [ "$skip_bench" -eq 0 ]; then
    # shellcheck disable=SC2086
    "$bin" bench $config_args --seconds 10
    echo
fi

if [ -n "$install_dir" ]; then
    mkdir -p "$install_dir"
    cp "$bin" "$install_dir/scs-miner"
    echo "Installed $install_dir/scs-miner"
    bin="$install_dir/scs-miner"
fi

echo "Done. The miner is $bin"
echo "Check this machine any time with: $bin doctor"
echo "There is no SCS node to mine against yet. To mine a job file, see docs/mining.md."
