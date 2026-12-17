#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
target_dir=${CARGO_TARGET_DIR:-"$repo/target"}
runs=${RUNS:-1}

if [[ ! $runs =~ ^[1-9][0-9]*$ ]]; then
    echo "error: RUNS must be a positive integer" >&2
    exit 2
fi

echo "[1/2] build release memory harness"
cargo build --locked --release -p hypershell-gateway --example gateway_memory

echo "[2/2] run gateway memory measurements: runs=$runs"
binary="$target_dir/release/examples/gateway_memory"
for ((run = 1; run <= runs; run++)); do
    echo "RUN=$run"
    "$binary"
done
