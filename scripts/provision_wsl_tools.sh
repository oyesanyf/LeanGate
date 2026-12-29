#!/usr/bin/env bash
set -euo pipefail

# LeanGate WSL2/Linux auto-provisioning script.
# Installs into $HOME/.local/bin, $HOME/.cargo/bin, and $HOME/.leangate-tools
# without modifying system-wide PATH or Windows registry settings.

MODE="${1:---all}"
TOOLS_ROOT="${LEANGATE_TOOLS_ROOT:-$HOME/.leangate-tools}"
LOCAL_BIN="$HOME/.local/bin"

mkdir -p "$LOCAL_BIN" "$TOOLS_ROOT"
export PATH="$HOME/.cargo/bin:$LOCAL_BIN:$HOME/.bun/bin:$HOME/.elan/bin:$PATH"

log() {
  printf '[leangate-provision] %s\n' "$*"
}

install_base() {
  log "Checking bazelisk / bazel..."
  if [ ! -x "$LOCAL_BIN/bazelisk" ]; then
    curl -sSfL -o "$LOCAL_BIN/bazelisk" \
      "https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-amd64"
    chmod +x "$LOCAL_BIN/bazelisk"
  fi
  ln -sf "$LOCAL_BIN/bazelisk" "$LOCAL_BIN/bazel"
  log "bazelisk: $("$LOCAL_BIN/bazelisk" --version)"

  log "Checking rustup / cargo..."
  if [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
  fi
  rustup target add x86_64-unknown-linux-musl >/dev/null 2>&1 || true
  log "rustc: $(rustc --version)"
  log "cargo: $(cargo --version)"

  log "Checking cargo-audit..."
  if [ ! -x "$HOME/.cargo/bin/cargo-audit" ]; then
    cargo install --locked cargo-audit
  fi
  log "cargo-audit: $(cargo audit --version)"
}

install_aeneas_and_charon() {
  log "Checking opam..."
  if ! command -v opam >/dev/null 2>&1; then
    curl -sSfL "https://raw.githubusercontent.com/ocaml/opam/master/shell/install.sh" -o "$TOOLS_ROOT/opam-install.sh"
    sh "$TOOLS_ROOT/opam-install.sh" --download-only >/dev/null 2>&1 || true
    # Prefer direct prebuilt opam binary in $LOCAL_BIN (no sudo required)
    local opam_ver
    opam_ver="2.3.0"
    curl -sSfL -o "$LOCAL_BIN/opam" \
      "https://github.com/ocaml/opam/releases/download/${opam_ver}/opam-${opam_ver}-x86_64-linux"
    chmod +x "$LOCAL_BIN/opam"
  fi
  log "opam: $(opam --version)"

  if [ ! -d "$HOME/.opam" ]; then
    opam init --bare --disable-sandboxing -y
  fi
  if ! opam switch list -s | grep -q '^5\.'; then
    opam switch create 5.3.0 -y
  fi
  eval "$(opam env)"

  local aeneas_dir="$TOOLS_ROOT/aeneas"
  if [ ! -d "$aeneas_dir/.git" ]; then
    log "Cloning AeneasVerif/aeneas..."
    git clone --depth 1 https://github.com/AeneasVerif/aeneas.git "$aeneas_dir"
  fi
  cd "$aeneas_dir"
  log "Setting up pinned Charon..."
  make setup-charon
  log "Installing OCaml dependencies for Charon & Aeneas..."
  opam install "$aeneas_dir/charon" --deps-only -y || true
  opam install "$aeneas_dir/src" --deps-only -y
  eval "$(opam env)"
  log "Building Charon and Aeneas..."
  make

  if [ -x "$aeneas_dir/charon/bin/charon" ]; then
    ln -sf "$aeneas_dir/charon/bin/charon" "$LOCAL_BIN/charon"
  elif [ -x "$aeneas_dir/charon/target/release/charon" ]; then
    ln -sf "$aeneas_dir/charon/target/release/charon" "$LOCAL_BIN/charon"
  fi
  if [ -x "$aeneas_dir/charon/bin/charon-driver" ]; then
    ln -sf "$aeneas_dir/charon/bin/charon-driver" "$LOCAL_BIN/charon-driver"
  elif [ -x "$aeneas_dir/charon/target/release/charon-driver" ]; then
    ln -sf "$aeneas_dir/charon/target/release/charon-driver" "$LOCAL_BIN/charon-driver"
  fi
  if [ -x "$aeneas_dir/bin/aeneas" ]; then
    ln -sf "$aeneas_dir/bin/aeneas" "$LOCAL_BIN/aeneas"
  fi
  log "charon: $(command -v charon || echo MISSING)"
  log "charon-driver: $(command -v charon-driver || echo MISSING)"
  log "aeneas: $(command -v aeneas || echo MISSING)"
}

install_rattle_and_antt() {
  local rattle_dir="$TOOLS_ROOT/rattle"
  if [ ! -d "$rattle_dir/.git" ]; then
    log "Cloning anthropics/rattle..."
    git clone --depth 1 https://github.com/anthropics/rattle.git "$rattle_dir"
  fi
  if [ -d "$rattle_dir/antt" ]; then
    log "Building AnTT proof checker (antt)..."
    (cd "$rattle_dir/antt" && rustup target add x86_64-unknown-linux-musl && cargo build --release)
    if [ -x "$rattle_dir/antt/target/release/antt" ]; then
      ln -sf "$rattle_dir/antt/target/release/antt" "$LOCAL_BIN/antt"
    fi
  fi
  if [ -x "$rattle_dir/rattle/bootstrap.sh" ]; then
    log "Starting Rattle bootstrap (note: upstream recommends ~32 GiB RAM, AVX2, and several hours)..."
    (cd "$rattle_dir/rattle" && ./bootstrap.sh)
    if [ -x "$rattle_dir/rattle/build/rattle" ]; then
      ln -sf "$rattle_dir/rattle/build/rattle" "$LOCAL_BIN/rattle"
    elif [ -x "$rattle_dir/rattle/bazel-bin/rattle" ]; then
      ln -sf "$rattle_dir/rattle/bazel-bin/rattle" "$LOCAL_BIN/rattle"
    fi
  fi
}

install_bend() {
  log "Checking bend (Bend 2)..."
  if [ -x "$HOME/.bend/bin/bend" ]; then
    ln -sf "$HOME/.bend/bin/bend" "$LOCAL_BIN/bend"
    log "bend: $LOCAL_BIN/bend ($("$HOME/.bend/bin/bend" version 2>/dev/null | head -n 1 || true))"
    return 0
  fi
  if command -v bend >/dev/null 2>&1; then
    log "bend: $(command -v bend) ($(bend version 2>/dev/null | head -n 1 || true))"
    return 0
  fi
  if [ -x "$LOCAL_BIN/bend" ]; then
    log "bend: $LOCAL_BIN/bend"
    return 0
  fi
  log "Installing bend via official Bend 2 user-scoped installer (no system PATH/Registry mutation)..."
  if ! curl -fsSL https://bend-lang.com/install.sh -o "$TOOLS_ROOT/bend-install.sh"; then
    log "ERROR: Failed to download https://bend-lang.com/install.sh"
    return 1
  fi
  HOME="$HOME" sh "$TOOLS_ROOT/bend-install.sh"
  export PATH="$HOME/.bend/bin:$HOME/.cargo/bin:$LOCAL_BIN:$HOME/.bun/bin:$HOME/.elan/bin:$PATH"
  if [ -x "$HOME/.bend/bin/bend" ]; then
    ln -sf "$HOME/.bend/bin/bend" "$LOCAL_BIN/bend"
  fi
  if ! command -v bend >/dev/null 2>&1 && [ ! -x "$LOCAL_BIN/bend" ]; then
    log "ERROR: Bend 2 binary not found after running install.sh (refusing to fall back to Bend 1 cargo crate bend-lang)."
    return 1
  fi
  log "bend: $(command -v bend || echo "$LOCAL_BIN/bend")"
  if command -v elan >/dev/null 2>&1; then
    if ! elan toolchain list | grep -q 'lean4:v4.34.0'; then
      log "Installing Lean v4.34.0 side-by-side (required by Bend 2 --verdict BendTT kernel)..."
      elan toolchain install leanprover/lean4:v4.34.0
    fi
  fi
}

case "$MODE" in
  --base)
    install_base
    ;;
  --aeneas)
    install_base
    install_aeneas_and_charon
    ;;
  --rattle)
    install_base
    install_rattle_and_antt
    ;;
  --bend)
    install_bend
    ;;
  --all)
    install_base
    install_aeneas_and_charon
    install_rattle_and_antt
    install_bend
    ;;
  *)
    echo "Usage: $0 [--all | --base | --aeneas | --rattle | --bend]" >&2
    exit 1
    ;;
esac
