#!/bin/sh
# Boot a throwaway virtual machine and test the generator there on vcan.
# Usage: run_vm.sh <kernel version> [path of tvcan.ko, to test on tvcan instead]
# The machine sees this computer's files read-only.
set -eu

cd "$(dirname "$0")/.."
cargo build --release

# vng's exit code is not relied upon: the last line must be printed.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
timeout 120 vng -r "/boot/vmlinuz-$1" --cpus 2 --memory 1G --user root --exec \
	"python3 -B tests/test_send.py ${2:-} 2>&1 && echo VM tests passed" 2>&1 | tee "$log"
grep -q '^VM tests passed' "$log"
