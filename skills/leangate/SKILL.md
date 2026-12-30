---
name: leangate
description: Fail-closed Rust-to-Lean 4, Python, and advisory Rattle/AnTT formal verification harness, static security gatekeeper, toolchain provisioner, and stdio MCP server. Use when verifying Rust policy/containment crates (including AgentOctopus formal/rust_kernel via formal/leangate.json), verifying typed Python modules, checking Rattle/AnTT contracts, auditing Lean 4 axioms, provisioning WSL2/Linux toolchains, or configuring MCP clients.
---

# LeanGate

**LeanGate** (`d:\harfile\LeanGate`) is a fail-closed formal verification harness, static security scanner, contract-locking tool, and stdio JSON-RPC 2.0 MCP server for Rust, Lean 4, Python, and Rattle/AnTT projects.

## Architecture & Core Invariants

1. **Target the Containment Kernel Only (AgentOctopus)**: When verifying `AgentOctopus`, always pass `--config formal/leangate.json` targeting `formal/rust_kernel` (`agent_octopus_containment_kernel`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero Cargo dependencies) and `formal/` (`AgentOctopusFormal`). Never target a full workspace `Cargo.toml` directly.
2. **Never Weaken Locked Specifications**: `Spec.lean`, optional multi-file `spec_manifest_file` (pinning `Spec.lean`, `Target/Funs.lean`, `Target/Types.lean`, `lakefile.toml`, `lean-toolchain`, and optional `axiom_audit_file` while keeping `Target/Proof.lean` mutable), `contracts.sha256.json`, `python_contracts.sha256.json`, Rattle `.rt` contracts (`requires`/`ensures`), Bazel build files, `.antt` specs, and Python project manifests (`pyproject.toml`, `requirements.txt`) are SHA-256 pinned using constant-time digest comparison. Mutating lock/provision commands (`lock-spec`, `rattle-lock`, `python-lock`, `bend-lock`, `provision`) are **CLI-only** and intentionally omitted from MCP.
3. **Fail Closed on Every Stage**: Never bypass `sorry`, `admit`, `native_decide`, `sorryAx`, `ofReduceBool`, `trustCompiler`, custom `axiom`, `unsafe`, raw pointers, C FFI, subprocess calls, `exclude_lean_dirs` safety rules (`AgentOctopusFormal`, `.`, `..`, empty, and path separators are forbidden), or missing lock files.
4. **Foundational `#print axioms` Allowlist**: Both `headline_theorem` and every `#print axioms` declaration in `axiom_audit_file` (`AxiomAudit.lean`, parsed in full before any diagnostic truncation) must depend solely on `{propext, Classical.choice, Quot.sound}`.
5. **WSL2 & Windows 11 Smart App Control Fallback**: On Windows hosts where Smart App Control (`os error 4551` / `0xC0E90002`) blocks unsigned native `.exe` execution, set `"use_wsl": true` in `leangate.json` (and `"rattle": { "use_wsl": true }`) so `leangate` routes `lake build --wfail`, `lake env lean`, and Rattle/AnTT checks through WSL2 (`$HOME/.elan/bin/lake` Lean 4.36.0 / `$HOME/.local/bin`) with zero user/system `PATH` or Registry mutation.
6. **Rattle/AnTT Advisory Research-Preview Status**: Results from `leangate rattle`, `--backend rattle|both`, and `leangate_rattle_verify` always carry `"advisory_research_preview": true`. Rattle and AnTT are unaudited research previews; `--backend lean4` remains the authoritative formal verification gate. Real Rattle/AnTT toolchain execution requires both `rattle` and `antt` binaries, `antt-project.json`, `.rt` compilation (`rattle mir --crate-name <name> --output <tmp>.mir <file.rt>`), `.antt` proof checking (`antt check --no-cache <target>`), and isolated `XDG_CACHE_HOME` / `ANTT_CACHE_DIR` caches. Under `--backend both`, Lean 4 `axioms_used` are preserved even if the Rattle advisory stage fails closed.
7. **Process-Scoped Discovery & Zero PATH Mutation**: `leangate provision` installs strictly into user-scoped `$HOME/.local/bin`, `$HOME/.cargo/bin`, and `$HOME/.leangate-tools` (inside WSL2 on Windows). Tool discovery (`PATH`, `~/.elan/bin`, `~/.cargo/bin`) and child process environments never mutate Windows Registry or user/system `PATH`.

## Specialized Workflow Skills

- **`leangate-rust-lean-verify`** (`skills/leangate-rust-lean-verify/SKILL.md`): End-to-end Rust-to-Lean 4 verification (`lock-spec`, `security`, `hygiene`, `verify`, Charon/Aeneas extraction, `AxiomAudit.lean`, `exclude_lean_dirs`, WSL2 fallback).
- **`leangate-python-rattle-verify`** (`skills/leangate-python-rattle-verify/SKILL.md`): Python contract locking & static security (`python-lock`, `python`) and Rattle/AnTT advisory verification (`rattle-lock`, `rattle`, `--backend both|rattle`, `antt-project.json`, cache isolation).
- **`leangate-bend-verify`** (`skills/leangate-bend-verify/SKILL.md`): Bend 2 proof verification (`bend-lock`, `bend`, `LAWS.bend`, `PROOF.bend`, `bend --verdict`, `bunfig.toml`/`.env` isolation, `@unsafe` / `def f?(..)` hygiene, WSL2 fallback).
- **`leangate-mcp-and-provision`** (`skills/leangate-mcp-and-provision/SKILL.md`): Toolchain diagnostics (`doctor`), WSL2/Linux provisioning (`provision`), MCP client config generation (`init-mcp`), and stdio JSON-RPC 2.0 server (`mcp`).

## CLI Subcommands Reference

Syntax: `leangate` with optional flags and subcommand (default subcommand when omitted: `verify`):

| Subcommand | Purpose | MCP Exposed? |
|---|---|---|
| `lock-spec` | Write SHA-256 lock for `spec_file` -> `spec_hash_file` | No (CLI-only) |
| `security` | Static Rust safety scan (`unsafe`, FFI, raw ptrs, subprocess/FS/env) + optional `cargo-audit` | Yes (`leangate_security_scan`) |
| `hygiene` | Verify `spec_file` SHA-256 lock + scan `.lean` files for forbidden tokens | Yes (`leangate_check_hygiene`) |
| `verify` | Full fail-closed pipeline (Rust/Lean 4, Rattle, or `both` via `--backend`) | Yes (`leangate_verify`) |
| `rattle-lock` | Pin `.rt` contracts, Bazel build files, and `.antt` specs into `contracts.sha256.json` | No (CLI-only) |
| `rattle` | Run isolated-cache Rattle/AnTT advisory verification (`advisory_research_preview: true`) | Yes (`leangate_rattle_verify`) |
| `python-lock` | Pin `.py` function signatures and project manifests into `python_contracts.sha256.json` | No (CLI-only) |
| `python` | Verify Python contract lock, static security, type annotations, and optional `pip-audit` | Yes (`leangate_python_verify`) |
| `bend-lock` | Pin `LAWS.bend` and BendTT Lean kernel (`*.lean`) SHA-256 digests into `bend_contracts.sha256.json` | No (CLI-only) |
| `bend` | Verify Bend 2 isolation, `LAWS.bend` lock, `@unsafe`/`def f?(..)` hygiene, and `bend --verdict` | Yes (`leangate_bend_verify`) |
| `provision` | Auto-provision WSL2/Linux tools into user-scoped `$HOME` directories | No (CLI-only) |
| `mcp` | Start stdio JSON-RPC 2.0 MCP server (`protocolVersion: "2024-11-05"`) | Server entrypoint |
| `init-mcp` | Print `mcpServers.leangate` JSON configuration snippet (propagates `--config`) | No (CLI-only) |
| `doctor` | Probe local tools (5s timeout) and WSL2 `lean` / `rattle` / `antt` / `bend` / `bazel` availability | No (CLI-only) |
| `help` | Print CLI usage summary (equivalent to `-h` / `--help`) | No (CLI-only) |

### CLI Flags

| Flag | Applies To | Behavior |
|---|---|---|
| `--config <path>` | All subcommands | Load JSON configuration and resolve relative paths against its parent directory |
| `--backend <lean4\|rattle\|both>` | `verify` | Select backend (`lean4`, `rattle`, or `both`; aliases: `lean`, `antt`, `all`) |
| `--mode <base\|aeneas\|rattle\|bend\|all>` | `provision` | Select tool group to provision (aliases: `charon` -> `aeneas`, `antt` -> `rattle`, `bend2` -> `bend`) |
| `--dry-run` | `provision` | Print `ProvisionPlan` JSON without executing provisioning script |
| `--skip-extract` | `verify` | Skip Charon/Aeneas extraction and verify existing Lean files directly |
| `--no-cargo-audit` | `security`, `verify` | Skip `cargo audit --quiet` dependency advisory check |
| `--no-strict-hygiene` | `hygiene`, `verify` | Allow `unsafe`, `implemented_by`, `@[extern]`, `partial def` (still blocks `sorry`/`admit`/`native_decide`/`sorryAx`/`ofReduceBool`/`trustCompiler`/`axiom`) |
| `-h`, `--help` | Global | Print usage help and exit 0 |

## MCP Tools Reference (Read/Verify Only)

| Tool Name | Arguments | Description |
|---|---|---|
| `leangate_verify` | `{ "skip_extract"?: boolean }` | Full fail-closed verification (`cfg.skip_extract \|\| skip_extract`) |
| `leangate_security_scan` | `{}` | Rust static security scan + optional `cargo-audit` |
| `leangate_check_hygiene` | `{}` | `Spec.lean` SHA-256 lock check + Lean forbidden-token hygiene scan |
| `leangate_audit_axioms` | `{}` | `#print axioms` check for `headline_theorem` and optional `axiom_audit_file` |
| `leangate_rattle_verify` | `{}` | Advisory Rattle/AnTT verification (`advisory_research_preview: true`) |
| `leangate_python_verify` | `{}` | Python contract lock, static security, type-annotation check, and optional `pip-audit` |
| `leangate_bend_verify` | `{}` | Bend 2 isolation, `LAWS.bend` lock, hygiene, and `bend --verdict` verification |

## Common CLI Examples

```bash
leangate doctor
leangate lock-spec --config formal/leangate.json
leangate verify --config formal/leangate.json --skip-extract
leangate verify --config formal/leangate.json --backend both --no-cargo-audit
leangate rattle-lock --config formal/leangate.json
leangate rattle --config formal/leangate.json
leangate python-lock --config formal/leangate.json
leangate python --config formal/leangate.json
leangate bend-lock --config formal/leangate.json
leangate bend --config formal/leangate.json
leangate provision --mode base --dry-run
leangate --config formal/leangate.json init-mcp
leangate --config formal/leangate.json mcp
leangate help
```

## Configuration Schema (`leangate.json`)

- **Top-level fields** (`Config` in `src/config.rs`): `rust_crate_dir`, `lean_project_dir`, `llbc_output`, `aeneas_output_dir`, `spec_file`, `spec_hash_file`, `spec_manifest_file` (optional multi-file immutable lock manifest), `theorem_module`, `headline_theorem`, `axiom_audit_file`, `exclude_lean_dirs`, `skip_extract`, `use_wsl`, `strict_hygiene`, `run_cargo_audit`, `backend` (`"lean4" | "rattle" | "both"`).
- **Pre-gate proof orchestrator (outside trusted kernel)**: `scripts/proof_orchestrator.py` implements a clean-room Planner-Worker-Verifier loop strictly ahead of `leangate mcp` using local loopback Ollama/vLLM endpoints (`127.0.0.1`), runtime free-VRAM sizing (`Goedel-Prover-V2` `8B`/`32B` or optional `Leanstral-2603`), write-scope isolation (`Proof.lean`, `Target/Proof.lean`, `Proofs/*.lean`, `PROOF.bend`), and atomic snapshot rollback. `src/*.rs` remains strictly zero-LLM.
- **Nested `rattle` (`RattleConfig`)**: `enabled`, `advisory_research_preview` (defaults `true`), `rattle_project_dir`, `contract_lock_file`, `use_wsl`, `isolated_cache_dir`, `require_total`, `allow_unsafe`.
- **Nested `python` (`PythonConfig`)**: `python_project_dir`, `contract_lock_file`, `run_pip_audit`, `require_type_annotations`, `exclude_dirs`.
- **Nested `bend` (`BendConfig`)**: `enabled`, `bend_project_dir`, `laws_file`, `proof_file`, `contract_lock_file`, `use_wsl`, `require_verdict`, `allow_unsafe`, `forbid_holes`, `isolate_bun_env`, `exclude_dirs`.
