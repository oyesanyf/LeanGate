---
name: leangate-python-rattle-verify
description: Python contract-locking and static security verification plus advisory Rattle/AnTT verification workflows in LeanGate. Use when pinning Python signatures and manifests (python-lock, python, leangate_python_verify) or pinning and verifying Rattle .rt contracts, Bazel build files, and .antt specifications (rattle-lock, rattle, --backend both|rattle, leangate_rattle_verify).
---

# LeanGate Python & Rattle/AnTT Verification Workflows

This skill covers LeanGate's two secondary verification tracks:
1. **Python verification** (`leangate python-lock`, `leangate python`, `leangate_python_verify`)
2. **Rattle / AnTT advisory verification** (`leangate rattle-lock`, `leangate rattle`, `--backend both|rattle`, `leangate_rattle_verify`)

---

## Part 1: Python Contract Lock & Static Security Gate

### Configuration (`python` section in `leangate.json`)

```json
{
  "python": {
    "python_project_dir": "./python_target",
    "contract_lock_file": "./python_target/python_contracts.sha256.json",
    "run_pip_audit": true,
    "require_type_annotations": true,
    "exclude_dirs": []
  }
}
```

### Verification Stages (`PythonReport.stage_reached`)

1. **`python_contract_lock`**:
   - Reads `python_contracts.sha256.json` and recomputes the manifest over `python_project_dir` (ignoring `.git`, `__pycache__`, `.venv`, `venv`, `node_modules`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, plus `exclude_dirs`).
   - Pins normalized `def` / `async def` signatures (`signature_sha256`) in all `.py` files and SHA-256 digests of project manifests (`pyproject.toml`, `requirements.txt`, `requirements.lock`, `setup.py`, `setup.cfg`).
   - Fails closed if the lock file is missing, zero `.py` files exist, any manifest changed, or any function signature changed.
2. **`python_security_gate`**:
   - Strips `#` comments, single/double-quoted strings, and triple-quoted strings/docstrings while preserving line numbers.
   - Blocks:
     - Dynamic code execution/imports: `eval(`, `exec(`, `compile(`, `__import__(`, `importlib.import_module(`
     - Subprocess & OS process/filesystem hazards: `subprocess.{Popen,run,call,check_output,check_call}(`, `os.{system,popen,exec*,spawn*,remove,unlink}(`, `shutil.rmtree(`, `shell=True`
     - Unsafe deserialization & YAML: `pickle.load(s)`, `marshal.load(s)`, `yaml.load(` (use `yaml.safe_load`)
     - Native FFI: `ctypes`, `cffi`
   - When `require_type_annotations` is `true` (default), requires every public function (not starting with `_`) to annotate all parameters (excluding `self`, `cls`, `/`, `*`) and its return type `-> ...`.
   - Runs `pip-audit` (or `pip-audit -r requirements.txt` if present) when `run_pip_audit: true` and `pip-audit` is installed.
3. **`complete`**: Returns `"passed": true`, `py_files_scanned`, `contracts_pinned`, and `audit_status`.

### Python CLI & MCP Commands

```bash
# Pin Python signatures and project manifests (CLI-only, omitted from MCP)
leangate python-lock --config formal/leangate.json

# Verify Python contract lock, static security, and type annotations
leangate python --config formal/leangate.json
```

- **MCP tool**: `leangate_python_verify` (`{}`)

---

## Part 2: Rattle & AnTT Advisory Research-Preview Verification

> **Research-Preview Disclaimer**: Per upstream `anthropics/rattle`, Rattle and AnTT are unaudited research previews. Every `RattleReport` returned by `leangate rattle`, `leangate verify --backend rattle`, `leangate verify --backend both`, and `leangate_rattle_verify` always sets `"advisory_research_preview": true`. Use `--backend lean4` as the authoritative formal verification gate.

### Configuration (`rattle` section in `leangate.json`)

```json
{
  "backend": "both",
  "rattle": {
    "enabled": true,
    "advisory_research_preview": true,
    "rattle_project_dir": "./rattle_target",
    "contract_lock_file": "./rattle_target/contracts.sha256.json",
    "use_wsl": false,
    "isolated_cache_dir": "./rattle_target/.rattle_isolated_cache",
    "require_total": true,
    "allow_unsafe": false
  }
}
```

### Verification Stages (`RattleReport.stage_reached`)

1. **`cache_isolation`**:
   - Rejects `isolated_cache_dir` values ending in `/.cache/bazel` or `/.cache/antt` to prevent shared cache poisoning across projects.
   - Sets process-scoped `XDG_CACHE_HOME` and `ANTT_CACHE_DIR` (`<cache>/antt`) when invoking `rattle` and `antt`.
2. **`contract_lock`**:
   - Verifies `contracts.sha256.json` against all `.rt` function contracts (`#[total]`, `requires { ... }`, `ensures { ... }`), Bazel build files (`BUILD`, `BUILD.bazel`, `WORKSPACE`, `WORKSPACE.bazel`, `MODULE.bazel`, `.bazelrc`), and `.antt` specs (ignoring `target`, `.git`, `.lake`, `bazel-*`).
   - Fails closed if the lock file is missing or any `.rt` contract, Bazel build file, or `.antt` file changed.
3. **`rattle_hygiene`**:
   - Scans `.rt` files for `extern "..."` C FFI assumptions, `todo!()`, `unimplemented!()`, `panic!()`, `std::process::Command`, `unsafe {` / `unsafe fn` (unless `allow_unsafe: true`), and missing `#[total]` on `pub fn` (when `require_total: true`).
   - Scans `.antt` files (comment/string-stripped) for `admit`, `sorry`, `unsafe`, `todo`.
4. **`toolchain_discovery`** (external `rattle` + `antt` execution):
   - Requires both `rattle` and `antt` binaries (or `rattle.use_wsl: true` on Windows with `$HOME/.local/bin` tools in WSL2).
   - Compiles `.rt` sources via `rattle mir --crate-name <name> --output <tmp>.mir <file.rt>` (with isolated temp output) and requires `antt-project.json` (e.g. `{"name": "app"}`) in `rattle_project_dir` (`antt_project_config_missing` if absent) and at least one `.antt` file, running `antt check --no-cache <target>` for each `.antt` target.
   - Under `leangate verify --backend both`, if Lean 4 passes and Rattle fails closed, `VerificationReport` sets `verified: false`, `stage_reached: "rattle:<stage>"`, `rattle_report.advisory_research_preview: true`, and preserves Lean 4 `axioms_used`.

### Rattle CLI & MCP Commands

```bash
# Pin .rt contracts, Bazel build files, and .antt specs (CLI-only, omitted from MCP)
leangate rattle-lock --config formal/leangate.json

# Run standalone Rattle/AnTT advisory verification
leangate rattle --config formal/leangate.json

# Run Lean 4 + Rattle together, or Rattle-only via verify
leangate verify --config formal/leangate.json --backend both --skip-extract
leangate verify --config formal/leangate.json --backend rattle
```

- **MCP tool**: `leangate_rattle_verify` (`{}`)
