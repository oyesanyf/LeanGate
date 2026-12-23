#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/leangate_wsl_target}"
cd /mnt/d/harfile/LeanGate
cargo test --locked "$@"
