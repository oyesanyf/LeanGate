---
name: leangate
description: Fail-closed Rust-to-Lean 4 and Rattle/AnTT formal verification harness, security gatekeeper, and stdio MCP server. Use when verifying Rust policy/containment crates (including AgentOctopus formal/rust_kernel via formal/leangate.json), locking specifications, checking proof hygiene, auditing axioms (AxiomAudit.lean), coordinating with octopus-formal-verifier, or auto-provisioning WSL2 toolchains.
---

# LeanGate Skill

Use **LeanGate** (`d:\harfile\LeanGate`) to run fail-closed security and formal verification gates on Rust crates (including `d:\harfile\AgentOctopus\formal\rust_kernel` via `d:\harfile\AgentOctopus\formal\leangate.json`).

## Core Invariants (Always Enforce)
1. **Target the Containment Kernel Only (AgentOctopus)**: When verifying `AgentOctopus`, always pass `--config d:\harfile\AgentOctopus\formal\leangate.json`, targeting `formal/rust_kernel` (`agent_octopus_containment_kernel`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero Cargo dependencies) and `formal/` (`AgentOctopusFormal`). Never target `d:\harfile\AgentOctopus\Cargo.toml` directly.
2. **Never weaken locked specifications**: `Spec.lean` (`AgentOctopusFormal/AeneasContainment.lean`), `contracts.sha256.json`, Rattle `.rt` contracts (`requires`/`ensures`), `BUILD.bazel`, and `.antt` specs are SHA-256 pinned. Only humans/explicit CLI invocations may run `leangate lock-spec`, `leangate rattle-lock`, or `leangate provision` (these are intentionally **never** exposed via MCP).
3. **Fail closed on every stage**: Never bypass `sorry`, `admit`, `native_decide`, `sorryAx`, custom `axiom`, `unsafe`, raw pointers, C FFI, subprocess calls, `exclude_lean_dirs` safety rules (`AgentOctopusFormal` cannot be excluded), or missing lock files.
4. **Foundational `#print axioms` allowlist**: Both the configured `headline_theorem` and every `#print axioms` line in `axiom_audit_file` (`AgentOctopusFormal/AxiomAudit.lean`, parsed in full before any diagnostic truncation) must depend solely on `{propext, Classical.choice, Quot.sound}`.
5. **WSL2 & Windows 11 Smart App Control Fallback**: On Windows hosts where Smart App Control (`os error 4551` / `0xC0E90002`) blocks unsigned native `.exe` execution, set `"use_wsl": true` in `leangate.json` (or `rattle.use_wsl: true`) so `leangate` routes `lake build --wfail`, `lake env lean`, and Rattle/AnTT checks through WSL2 (`$HOME/.elan/bin/lake` Lean 4.36.0 / `$HOME/.local/bin`) with zero user/system `PATH` or Registry mutation.
6. **Rattle/AnTT research-preview disclaimer & `task-220` status**: Results from `leangate rattle`, `--backend rattle|both`, and `leangate_rattle_verify` always carry `"advisory_research_preview": true`. Under WSL2 `task-220` (`scripts/provision_wsl_tools.sh --rattle`), 13/14 tools are provisioned including `antt` (`$HOME/.local/bin/antt`), while upstream `rattle` (`bootstrap.sh` -> `build/rattle`) may still be pending. When `rattle` is absent, `--backend lean4` passes the authoritative Lean 4 gate, while `--backend rattle|both` fails closed at `stage_reached: "rattle:toolchain_discovery"` with `"advisory_research_preview": true`.
7. **Zero system PATH mutation**: Auto-provisioning installs strictly into user-scoped `$HOME/.local/bin`, `$HOME/.cargo/bin`, and `$HOME/.leangate-tools` (in WSL2 on Windows).

## CLI Commands & `octopus-formal-verifier` Coordination
```bash
# Inspect local + WSL2 toolchain status (5s bounded probe timeout)
leangate doctor

# Preview or execute tool auto-provisioning (WSL2/Linux)
leangate provision --dry-run --mode all
leangate provision --mode base      # bazelisk, bazel, cargo-audit
leangate provision --mode aeneas    # base + charon, aeneas (via opam OCaml 5)
leangate provision --mode rattle    # base + antt, rattle (long source bootstrap)

# Lock canonical specifications (CLI-only)
leangate lock-spec --config formal/leangate.json
leangate rattle-lock --config formal/leangate.json
leangate python-lock

# Run individual or full fail-closed verification gates
leangate security --config formal/leangate.json
leangate hygiene --config formal/leangate.json
leangate verify --config formal/leangate.json --skip-extract
leangate verify --config formal/leangate.json --backend both
leangate rattle --config formal/leangate.json
leangate python

# Coordinate with AgentOctopus multi-prover coordinator (octopus-formal-verifier)
cargo run --bin octopus-formal-verifier -- verify-leangate --config formal/leangate.json
cargo run --bin octopus-formal-verifier -- verify-kernel --backends lean4 --with-leangate

# Start stdio JSON-RPC 2.0 MCP server or print client config (propagates --config)
leangate --config formal/leangate.json mcp
leangate --config formal/leangate.json init-mcp
```

## MCP Tools (Read/Verify Only)
- `leangate_verify` (`skip_extract?: boolean`, honors `cfg.skip_extract || arg_skip_extract`)
- `leangate_security_scan`
- `leangate_check_hygiene`
- `leangate_audit_axioms` (audits `headline_theorem` and `axiom_audit_file` when configured)
- `leangate_rattle_verify` (`advisory_research_preview: true`, isolated `XDG_CACHE_HOME` & `ANTT_CACHE_DIR`)
- `leangate_python_verify` (verifies Python signature/manifest SHA-256 locks, static security hygiene, type annotations, and optional `pip-audit`)
