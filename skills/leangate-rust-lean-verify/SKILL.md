---
name: leangate-rust-lean-verify
description: Step-by-step Rust-to-Lean 4 formal verification workflow in LeanGate. Use when locking Spec.lean SHA-256 hashes, scanning Rust crates for unsafe/FFI/subprocess constructs, extracting LLBC/Lean via Charon and Aeneas, scanning Lean proofs for sorry/axioms, auditing AxiomAudit.lean, or configuring WSL2 Smart App Control fallback.
---

# LeanGate Rust-to-Lean 4 Verification Workflow

Use this workflow to run LeanGate's authoritative Rust-to-Lean 4 formal verification pipeline (`--backend lean4`, the default backend).

## Pipeline Stages (`stage_reached`)

`leangate verify` executes these fail-closed stages in order and stops immediately on the first failure:

1. **`spec_lock`**: Constant-time SHA-256 comparison of `spec_file` against `spec_hash_file`. When `spec_manifest_file` is configured, also verifies every entry and `manifest_sha256` across `Spec.lean`, `Target/Funs.lean`, `Target/Types.lean`, `lakefile.toml`, `lean-toolchain`, and optional `axiom_audit_file` (closing `--skip-extract` tampering while leaving `Target/Proof.lean` mutable). Missing lock files or hash mismatches fail closed.
2. **`rust_security_gate`**: Lexes all `.rs` files under `rust_crate_dir` (including `build.rs`, ignoring `target`, `.git`, `.lake`) and fails on:
   - `unsafe { ... }`, `unsafe fn`, `unsafe trait|impl|extern`
   - Raw pointers (`*mut`, `*const`, `&raw mut`, `&raw const`) and `from_raw`
   - Memory/bounds bypasses (`mem::transmute`, `mem::transmute_copy`, `core::ptr::*` / `std::ptr::*`, `assume_init`, `get_unchecked`, `get_unchecked_mut`)
   - Inline assembly (`asm!`, `global_asm!`)
   - FFI boundaries (`extern "..."`, `extern { ... }`, `#[no_mangle]`, `#[export_name]`, `#[link]`, `#[link_name]`, including spaced `# [...]` and `cfg_attr`)
   - Subprocesses (`Command::new`, `std|tokio|async_process::process::`), direct FS mutation (`std::fs::{remove_file,remove_dir_all,write,OpenOptions}`), and `std::env::{var,var_os,set_var,remove_var}`
   - Optional `cargo audit --quiet` (unless `--no-cargo-audit` or `"run_cargo_audit": false`)
3. **`charon_aeneas`** (skipped when `--skip-extract` or `"skip_extract": true`):
   - Runs `charon cargo --preset=aeneas --dest-file <llbc_output>` in `rust_crate_dir`.
   - Runs `aeneas -backend lean -dest <aeneas_output_dir> <llbc_output>` (defaults `aeneas_output_dir` to `<lean_project_dir>/Target`).
   - Fails closed if `charon` or `aeneas` is missing from `PATH`, `~/.elan/bin`, or `~/.cargo/bin`.
4. **`hygiene_scan`**: Scans all `.lean` files under `lean_project_dir` (excluding `.lake`, `.git`, and validated `exclude_lean_dirs`) with a comment/string/raw-string/interpolated-string-aware Lean lexer:
   - Always forbidden: `sorry`, `admit`, `native_decide`, `sorryAx`, `ofReduceBool`, `trustCompiler`, custom `axiom` declarations.
   - Forbidden in strict mode (`strict_hygiene: true`, default): `unsafe`, `implemented_by`, `@[extern ...]`, `partial def`. Pass `--no-strict-hygiene` only when partial definitions are intentionally permitted; core soundness tokens (`sorry`, `admit`, `native_decide`, `sorryAx`, `ofReduceBool`, `trustCompiler`, `axiom`) remain blocked.
5. **`lake_build`**: Runs `lake build --wfail` in `lean_project_dir` (warnings fail the build).
6. **`axiom_audit`**:
   - Validates `theorem_module` and `headline_theorem` with strict ASCII Lean identifier rules (blocks newlines, `#eval`, semicolons, spaces).
   - Runs `lake env lean --stdin` importing `theorem_module` and executing `#print axioms <headline_theorem>`.
   - When `axiom_audit_file` is configured (e.g., `AxiomAudit.lean`), verifies via canonical path check that it resides strictly inside `lean_project_dir` and does not start with `-`, runs `lake env lean <rel_path>`, parses the **full untruncated** output, requires at least one `#print axioms` match, and verifies all axioms belong to `{"propext", "Classical.choice", "Quot.sound"}`.
7. **`complete`**: Returns `"verified": true` with `axioms_used` and `elapsed_ms`. On failure, `VerificationReport` emits an additive structured `diagnostics` array (`stage`, `file`, `line`, `column`, `severity`, `code`, `message`) parsed from `lake build --wfail` and `hygiene_scan` (omitted when empty for backward compatibility).

## CLI & MCP Usage

```bash
# 1. Lock canonical specification (CLI-only, never exposed via MCP)
leangate lock-spec --config formal/leangate.json

# 2. Run individual gates during development
leangate security --config formal/leangate.json
leangate security --config formal/leangate.json --no-cargo-audit
leangate hygiene --config formal/leangate.json
leangate hygiene --config formal/leangate.json --no-strict-hygiene

# 3. Verify without re-running Charon/Aeneas extraction (hand-written or pre-extracted Lean)
leangate verify --config formal/leangate.json --skip-extract

# 4. Full verification including Charon + Aeneas extraction
leangate verify --config formal/leangate.json

# 5. Disable strict hygiene or cargo-audit explicitly on verify
leangate verify --config formal/leangate.json --skip-extract --no-strict-hygiene --no-cargo-audit
```

### MCP Tools for This Workflow

- `leangate_verify` (`{ "skip_extract": true }` or `{}` — effective skip is `cfg.skip_extract || skip_extract`)
- `leangate_security_scan` (`{}`)
- `leangate_check_hygiene` (`{}`)
- `leangate_audit_axioms` (`{}`)

## `exclude_lean_dirs` Safety Rules

`exclude_lean_dirs` accepts only simple directory names (for example `["mathlib_ext"]`). LeanGate fails closed if any entry is:
- Empty or whitespace
- `.` or `..`
- Contains `/`, `\`, or `\0`
- Equal to `AgentOctopusFormal` (case-insensitive)

## `AxiomAudit.lean` & Multiline Axiom Output

Lean 4 wraps long `#print axioms` dependency lists across multiple lines. LeanGate parses multiline `depends on axioms: [ ... ]` blocks across the entire untruncated `stdout` and `stderr` before truncating diagnostics to 4,000 characters, so late or wrapped custom axioms or `uses 'sorry'` warnings cannot hide past `MAX_DIAG_CHARS`.

## WSL2 Fallback & Line-Ending Hygiene on Windows

- **Smart App Control (`os error 4551` / `0xC0E90002`)**: If native Windows `lake.exe` is missing or blocked by Windows Smart App Control, set `"use_wsl": true` in `leangate.json`. LeanGate automatically converts paths via `wslpath -u` and invokes `$HOME/.elan/bin/lake` inside WSL2 without modifying Windows Registry or system `PATH`.
- **LF Line Endings**: Ensure `.gitattributes` enforces `eol=lf` on `*.lean` and `*.sha256` files. On Windows hosts with `core.autocrlf = true`, CRLF conversion on `Spec.lean` will otherwise mismatch `Spec.lean.sha256` inside WSL2.
