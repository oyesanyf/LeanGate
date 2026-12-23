#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
eval "$(opam env)"

AENEAS_DIR="$HOME/.leangate-tools/aeneas"
cd "$AENEAS_DIR"

echo "=== Opam switch ==="
opam switch list
echo "=== Installing opam deps from charon/ and src/ ==="
if [ -d "$AENEAS_DIR/charon" ]; then
  ls -la "$AENEAS_DIR/charon/"*.opam "$AENEAS_DIR/src/"*.opam 2>/dev/null || true
fi
opam install "$AENEAS_DIR/charon" --deps-only -y || true
opam install "$AENEAS_DIR/src" --deps-only -y
eval "$(opam env)"
which dune
dune --version

echo "=== Building Charon & Aeneas ==="
make
mkdir -p "$HOME/.local/bin"
ln -sf "$AENEAS_DIR/charon/bin/charon" "$HOME/.local/bin/charon"
ln -sf "$AENEAS_DIR/charon/bin/charon-driver" "$HOME/.local/bin/charon-driver"
ln -sf "$AENEAS_DIR/bin/aeneas" "$HOME/.local/bin/aeneas"

echo "=== Installed ==="
"$HOME/.local/bin/charon" --version
"$HOME/.local/bin/aeneas" --version || true
