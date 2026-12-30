#!/usr/bin/env bash
set -euo pipefail

# LeanGate unified test harness for WSL2 and Linux CI.
# Strictly process-scoped PATH; never mutates user/system PATH or Windows Registry.

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/.elan/bin:$PATH"
if command -v opam >/dev/null 2>&1 && [ -d "$HOME/.opam" ]; then
  eval "$(opam env)" >/dev/null 2>&1 || true
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -z "${CARGO_TARGET_DIR:-}" ]; then
  case "$REPO_ROOT" in
    /mnt/*)
      CARGO_TARGET_DIR="/tmp/leangate_wsl_target"
      ;;
    *)
      CARGO_TARGET_DIR="$REPO_ROOT/target"
      ;;
  esac
fi
export CARGO_TARGET_DIR

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

PASS_COUNT=0
SKIP_COUNT=0
FAIL_COUNT=0
SUMMARY_ENTRIES=()

record_pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  SUMMARY_ENTRIES+=("[PASS] $1")
  printf '[PASS] %s\n' "$1"
}

record_skip() {
  SKIP_COUNT=$((SKIP_COUNT + 1))
  SUMMARY_ENTRIES+=("[SKIP] $1")
  printf '[SKIP] %s\n' "$1"
}

record_fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  SUMMARY_ENTRIES+=("[FAIL] $1")
  printf '[FAIL] %s\n' "$1" >&2
}

print_summary() {
  printf '\n=== LeanGate Test Harness Summary ===\n'
  local entry
  for entry in "${SUMMARY_ENTRIES[@]}"; do
    printf '%s\n' "$entry"
  done
  printf 'Totals: %d passed, %d skipped, %d failed\n' "$PASS_COUNT" "$SKIP_COUNT" "$FAIL_COUNT"
}

fail_and_exit() {
  print_summary
  exit 1
}

printf '=== LeanGate Test Harness ===\n'
printf 'REPO_ROOT=%s\n' "$REPO_ROOT"
printf 'CARGO_TARGET_DIR=%s\n\n' "$CARGO_TARGET_DIR"

# Stage 1: Toolchain inventory
printf -- '--- Stage 1: Toolchain Inventory ---\n'
stage1_ok=1
for tool in rustc cargo lean lake python3; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    ver="$("$tool" --version 2>/dev/null | head -n 1 || true)"
    record_pass "Stage 1 (required): $tool -> $p ($ver)"
  else
    record_fail "Stage 1 (required): missing $tool"
    stage1_ok=0
  fi
done

for tool in charon aeneas rattle antt cargo-audit pip-audit; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    record_pass "Stage 1 (optional): $tool -> $p"
  else
    record_skip "Stage 1 (optional): $tool not installed"
  fi
done

if [ "$stage1_ok" -ne 1 ]; then
  fail_and_exit
fi

# Stage 2: Cargo check
printf '\n--- Stage 2: Cargo Check ---\n'
if cargo check --all-targets --locked --workspace; then
  record_pass "Stage 2: cargo check --all-targets --locked --workspace"
else
  record_fail "Stage 2: cargo check --all-targets --locked --workspace"
  fail_and_exit
fi

# Stage 3: Cargo build & workspace tests
printf '\n--- Stage 3: Cargo Build & Workspace Tests ---\n'
if cargo build --locked --bin leangate; then
  record_pass "Stage 3a: cargo build --locked --bin leangate"
else
  record_fail "Stage 3a: cargo build --locked --bin leangate"
  fail_and_exit
fi

if cargo test --locked --workspace; then
  record_pass "Stage 3b: cargo test --locked --workspace"
else
  record_fail "Stage 3b: cargo test --locked --workspace"
  fail_and_exit
fi

# Stage 4: Live CLI smoke checks using freshly built binary against REPO_ROOT
printf '\n--- Stage 4: Live CLI Smoke Checks ---\n'
LEANGATE_BIN="${CARGO_TARGET_DIR}/debug/leangate"
if [ ! -x "$LEANGATE_BIN" ]; then
  record_fail "Stage 4: freshly built binary not executable at $LEANGATE_BIN"
  fail_and_exit
fi

if "$LEANGATE_BIN" doctor > "$TMP_DIR/doctor.json" \
  && python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); assert isinstance(d.get("tools"), list) and len(d["tools"]) > 0' "$TMP_DIR/doctor.json"; then
  record_pass "Stage 4a: leangate doctor"
else
  record_fail "Stage 4a: leangate doctor"
  fail_and_exit
fi

if "$LEANGATE_BIN" security --no-cargo-audit > "$TMP_DIR/security.json" \
  && python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); assert d.get("passed") is True' "$TMP_DIR/security.json"; then
  record_pass "Stage 4b: leangate security --no-cargo-audit"
else
  record_fail "Stage 4b: leangate security --no-cargo-audit"
  fail_and_exit
fi

if "$LEANGATE_BIN" hygiene > "$TMP_DIR/hygiene.json" \
  && python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); assert d.get("ok") is True' "$TMP_DIR/hygiene.json"; then
  record_pass "Stage 4c: leangate hygiene"
else
  record_fail "Stage 4c: leangate hygiene"
  fail_and_exit
fi

if "$LEANGATE_BIN" verify --skip-extract --no-cargo-audit > "$TMP_DIR/verify.json" \
  && python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); assert d.get("verified") is True' "$TMP_DIR/verify.json"; then
  record_pass "Stage 4d: leangate verify --skip-extract --no-cargo-audit"
else
  record_fail "Stage 4d: leangate verify --skip-extract --no-cargo-audit"
  fail_and_exit
fi

if "$LEANGATE_BIN" init-mcp > "$TMP_DIR/init_mcp.json" \
  && python3 -c 'import json, os, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); cmd = d["mcpServers"]["leangate"]["command"]; assert os.path.realpath(cmd) == os.path.realpath(sys.argv[2]), (cmd, sys.argv[2])' "$TMP_DIR/init_mcp.json" "$LEANGATE_BIN"; then
  record_pass "Stage 4e: leangate init-mcp"
else
  record_fail "Stage 4e: leangate init-mcp"
  fail_and_exit
fi

if "$LEANGATE_BIN" provision --dry-run --mode all > "$TMP_DIR/provision.json" \
  && python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); assert d.get("passed") is True' "$TMP_DIR/provision.json"; then
  record_pass "Stage 4f: leangate provision --dry-run --mode all"
else
  record_fail "Stage 4f: leangate provision --dry-run --mode all"
  fail_and_exit
fi

# Stage 5: Skill validation
printf '\n--- Stage 5: Skill Validation ---\n'
if cargo test --locked --test skills_validation; then
  record_pass "Stage 5a: cargo test --locked --test skills_validation"
else
  record_fail "Stage 5a: cargo test --locked --test skills_validation"
  fail_and_exit
fi

if python3 - "$REPO_ROOT" <<'PY'
import glob
import os
import sys

root = sys.argv[1]
files = sorted(glob.glob(os.path.join(root, "skills", "*", "SKILL.md")))
if not files:
    sys.stderr.write("No skills/*/SKILL.md files found\n")
    sys.exit(1)

bad = []
for path in files:
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as f:
            text = f.read()
    except Exception as exc:
        bad.append(f"{path}: UTF-8 decode error: {exc}")
        continue
    for idx, ch in enumerate(text):
        code = ord(ch)
        if code == 0xFFFD or code == 0x7F or (code < 0x20 and ch not in ("\t", "\n", "\r")):
            bad.append(f"{path}: disallowed char U+{code:04X} at offset {idx}")
            break

if bad:
    for item in bad:
        sys.stderr.write(item + "\n")
    sys.exit(1)

print(f"Verified {len(files)} skill file(s) clean (UTF-8, zero control/U+FFFD chars).")
PY
then
  record_pass "Stage 5b: skills/*/SKILL.md zero control/U+FFFD char check"
else
  record_fail "Stage 5b: skills/*/SKILL.md zero control/U+FFFD char check"
  fail_and_exit
fi

if python3 "$REPO_ROOT/scripts/test_proof_orchestrator.py"; then
  record_pass "Stage 5c: scripts/test_proof_orchestrator.py"
else
  record_fail "Stage 5c: scripts/test_proof_orchestrator.py"
  fail_and_exit
fi

print_summary
