---
name: leangate-mcp-and-provision
description: LeanGate toolchain diagnostics (doctor), user-scoped WSL2/Linux provisioning (provision), MCP client configuration generation (init-mcp), and stdio JSON-RPC 2.0 MCP server protocol (mcp). Use when inspecting installed formal verification tools, provisioning Charon/Aeneas/Rattle/AnTT/Bend 2 in WSL2 without mutating PATH, generating MCP config JSON, or integrating LeanGate with MCP clients.
---

# LeanGate Diagnostics, Provisioning & Stdio MCP Server

Use this skill to inspect toolchains, provision WSL2/Linux verification dependencies safely, generate MCP client configuration, and operate the LeanGate stdio JSON-RPC 2.0 server.

## 1. Toolchain Diagnostics (`leangate doctor`)

`leangate doctor` probes local tools (with a 5-second per-tool timeout and process-scoped `PATH`) and emits JSON with `found`, `healthy`, `exit_code`, `path`, and `version` for all 16 tools:
`rustc`, `cargo`, `cargo-audit`, `charon`, `aeneas`, `elan`, `lake`, `lean`, `leanchecker`, `rattle`, `antt`, `bend`, `bazel`, `bazelisk`, `python3`, `pip-audit`.

- Probe flags: `charon --help`, `aeneas -help`, and `--version` for all other tools.
- Also includes non-mutating 400ms loopback probes under `local_inference` for Ollama (`http://127.0.0.1:11434/api/tags`) and optional vLLM (`http://127.0.0.1:8000/v1/models`). Never pulls models, spawns LLMs, or mutates `PATH`/Registry.
- On Windows (`cfg!(windows)`), `doctor` also populates `wsl_lean` (`$HOME/.elan/bin/lean --version`), `wsl_rattle` (`rattle`, `antt`, `bazel`/`bazelisk` under `$HOME/.local/bin:$HOME/.cargo/bin`), and `wsl_bend` (`bend` under `$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.bun/bin:$HOME/.elan/bin`).

```bash
leangate doctor
```

## 2. User-Scoped WSL2/Linux Provisioning (`leangate provision`)

`leangate provision` invokes `scripts/provision_wsl_tools.sh` (or its embedded copy when run from another directory) inside WSL2 on Windows or `bash` on Linux.

- **Environment safety**: Installs strictly into `$HOME/.local/bin`, `$HOME/.cargo/bin`, and `$HOME/.leangate-tools`. Never mutates Windows Registry or user/system `PATH`.
- **Tool allowlist (`KNOWN_PROVISION_TOOLS`)**: `bazelisk`, `bazel`, `rustup`, `cargo`, `cargo-audit`, `charon`, `aeneas`, `antt`, `rattle`, `bend`, `elan`, `lake`, `lean`, `leanchecker`.
- **CLI-only**: `provision` is intentionally omitted from MCP.

| `--mode` | Aliases | Tools Requested | Notes |
|---|---|---|---|
| `base` | — | `bazelisk`, `bazel`, `cargo-audit` | Lightweight build/audit base |
| `aeneas` | `charon` | `base` + `charon`, `aeneas` | Builds pinned Charon & Aeneas via `opam` OCaml 5 |
| `rattle` | `antt` | `base` + `antt`, `rattle` | Builds `antt` and runs `rattle/bootstrap.sh` (x86-64 Linux, AVX2, ~32 GiB RAM recommended, multi-hour build) |
| `bend` | `bend2` | `bend` | Installs Bend 2 into user-scoped `$HOME` directories |
| `all` | (default) | `base` + `charon`, `aeneas`, `antt`, `rattle`, `bend` | Provisions full toolchain suite |

```bash
# Preview the provisioning plan without executing installs
leangate provision --mode base --dry-run
leangate provision --mode aeneas --dry-run
leangate provision --mode rattle --dry-run
leangate provision --mode bend --dry-run
leangate provision --mode all --dry-run

# Execute provisioning
leangate provision --mode aeneas
```

## 3. MCP Client Configuration (`leangate init-mcp`)

`leangate init-mcp` prints a ready-to-paste `mcpServers.leangate` JSON configuration pointing to the current `leangate` binary and propagating `--config <path>` when supplied:

```bash
leangate init-mcp
leangate --config formal/leangate.json init-mcp
```

Example output:
```json
{
  "mcpServers": {
    "leangate": {
      "command": "/path/to/leangate",
      "args": ["mcp", "--config", "formal/leangate.json"]
    }
  }
}
```

## 4. Stdio JSON-RPC 2.0 MCP Server (`leangate mcp`)

Start the newline-delimited JSON-RPC 2.0 server over `stdin` / `stdout`:

```bash
leangate mcp
leangate --config formal/leangate.json mcp
```

### Protocol Behavior (`src/mcp.rs`)

- **`initialize`**: Returns `"protocolVersion": "2024-11-05"`, `"capabilities": { "tools": {} }`, and `"serverInfo": { "name": "leangate", "version": "<crate_version>" }`.
- **`ping`**: Returns `"result": {}`.
- **`notifications/initialized`** (or any message without `"id"`): Treated as a JSON-RPC notification; emits zero output lines. Blank/whitespace lines are ignored.
- **Error codes**:
  - `-32700` Parse error (invalid JSON)
  - `-32600` Invalid Request (non-object JSON, `"jsonrpc"` != `"2.0"`, or missing/non-string `"method"`)
  - `-32601` Method not found
  - `tools/call` unknown tool or verification/scan failure: returns JSON-RPC result with `"isError": true` and structured text payload.
- **Clean shutdown**: Exits `0` on `stdin` EOF.

### Exposed Read/Verify-Only MCP Tools (`tools/list`)

1. `leangate_verify` (`{ "skip_extract"?: boolean }`)
2. `leangate_security_scan` (`{}`)
3. `leangate_check_hygiene` (`{}`)
4. `leangate_audit_axioms` (`{}`)
5. `leangate_rattle_verify` (`{}`)
6. `leangate_python_verify` (`{}`)
7. `leangate_bend_verify` (`{}`)

**Security boundary**: Mutating CLI subcommands (`lock-spec`, `rattle-lock`, `python-lock`, `bend-lock`, `provision`) are never registered in `tools/list` or dispatchable via `tools/call`, ensuring AI agents cannot alter pinned SHA-256 specifications or install host software through MCP.
