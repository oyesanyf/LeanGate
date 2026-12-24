#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
cd /mnt/d/harfile/LeanGate
cargo build --release --locked --target-dir /tmp/leangate_wsl_target
install -m 755 /tmp/leangate_wsl_target/release/leangate "$HOME/.local/bin/leangate"
echo "Installed $HOME/.local/bin/leangate"
sha256sum "$HOME/.local/bin/leangate"
