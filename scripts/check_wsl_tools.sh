#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
if command -v opam >/dev/null 2>&1 && [ -d "$HOME/.opam" ]; then
  eval "$(opam env)" >/dev/null 2>&1 || true
fi

for tool in rustc cargo cargo-audit bazelisk bazel opam elan lean lake leanchecker charon aeneas antt rattle; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    printf 'OK      %-12s -> %s\n' "$tool" "$p"
  else
    printf 'MISSING %-12s\n' "$tool"
  fi
done
