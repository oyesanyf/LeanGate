---
name: leangate-bend-verify
description: Bend 2 formal verification workflow in LeanGate. Use when locking LAWS.bend and BendTT Lean kernel files (bend-lock), enforcing bunfig.toml and .env isolation, scanning PROOF.bend and Bend modules for @unsafe or def f?(..) holes, or running external bend --verdict verification (bend, leangate_bend_verify).
---

# LeanGate Bend 2 Verification Workflow

This skill covers LeanGate's clean-room **Bend 2** integration (`src/bend.rs`):
- CLI lock command (CLI-only, omitted from MCP): `leangate bend-lock`
- CLI verify command: `leangate bend`
- MCP verify tool (read/verify-only): `leangate_bend_verify`

## Configuration (`bend` section in `leangate.json`)

```json
{
  "bend": {
    "enabled": true,
    "bend_project_dir": "./bend_target",
    "laws_file": "./bend_target/LAWS.bend",
    "proof_file": "./bend_target/PROOF.bend",
    "contract_lock_file": "./bend_target/bend_contracts.sha256.json",
    "use_wsl": false,
    "require_verdict": true,
    "allow_unsafe": false,
    "forbid_holes": true,
    "isolate_bun_env": true,
    "exclude_dirs": []
  }
}
```

## Verification Stages (`BendReport.stage_reached`)

1. **`bend_env_isolation`**:
   - When `isolate_bun_env` is `true` (default), fails closed if `bunfig.toml`, `.env`, or `.env.*` files exist inside `bend_project_dir`.
   - Always invokes the standalone `bend` binary directly (never `bun bend2/main.ts`) and strips `BUN_CONFIG_FILE` and `DOTENV_CONFIG_PATH` from the child process environment.
2. **`bend_contract_lock`**:
   - Verifies `bend_contracts.sha256.json` exists and matches the current `LAWS.bend` SHA-256 digest, extracted `def` law signatures, and any pinned `*.lean` BendTT kernel files (such as `bend2/bendtt.lean`) using constant-time digest comparison.
   - Verifies `PROOF.bend` exists before continuing.
3. **`bend_hygiene`**:
   - Strips `#` and `//` line comments and string literals while preserving line numbers.
   - Fails closed on:
     - `@unsafe` annotations (unless `allow_unsafe: true`)
     - Incomplete/unchecked `def f?(..)` hole definitions (when `forbid_holes: true`)
     - `foreign`, `extern`, `axiom`, `sorry`, and `admit` tokens
4. **`bend_verdict`**:
   - Executes `bend <proof_file> --verdict` (when `require_verdict: true`) to re-check proofs against the BendTT Lean 4 kernel.
   - On Windows hosts where Smart App Control (`os error 4551` / `0xC0E90002`) blocks unsigned native `.exe` execution, enable `bend.use_wsl: true` so `bend` runs inside WSL2 with user-scoped `PATH` (`$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.bun/bin:$HOME/.elan/bin:$PATH`) and zero Registry/system `PATH` mutation.
   - Requires exit code `0`, output containing `ALL PROOFS CHECK`, and zero `@unsafe`, `FAILED`, or `ERROR` markers.
5. **`complete`**: Returns `"passed": true` and `"verdict_verified": true` (when `require_verdict` is enabled).

## CLI & MCP Usage

```bash
# Pin LAWS.bend and BendTT Lean kernel files (CLI-only, omitted from MCP)
leangate bend-lock --config formal/leangate.json

# Verify isolation, lock, hygiene, and bend --verdict
leangate bend --config formal/leangate.json

# Preview Bend 2 provisioning plan without executing installs
leangate provision --mode bend --dry-run
```

- **MCP tool**: `leangate_bend_verify` (`{}`)
