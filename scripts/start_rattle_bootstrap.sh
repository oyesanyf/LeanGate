#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
RATTLE_DIR="$HOME/.leangate-tools/rattle"

if [ ! -d "$RATTLE_DIR/.git" ]; then
  git clone --depth 1 https://github.com/anthropics/rattle.git "$RATTLE_DIR"
fi

if [ ! -x "$RATTLE_DIR/rattle/bootstrap.sh" ]; then
  echo "bootstrap.sh not found in $RATTLE_DIR/rattle" >&2
  exit 1
fi

cd "$RATTLE_DIR/rattle"
./bootstrap.sh

if [ -x "$RATTLE_DIR/rattle/build/rattle" ]; then
  ln -sf "$RATTLE_DIR/rattle/build/rattle" "$HOME/.local/bin/rattle"
  echo "Linked $HOME/.local/bin/rattle -> $RATTLE_DIR/rattle/build/rattle"
elif [ -x "$RATTLE_DIR/rattle/bazel-bin/rattle" ]; then
  ln -sf "$RATTLE_DIR/rattle/bazel-bin/rattle" "$HOME/.local/bin/rattle"
  echo "Linked $HOME/.local/bin/rattle -> $RATTLE_DIR/rattle/bazel-bin/rattle"
fi
