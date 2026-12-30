#!/usr/bin/env python3
"""Clean-room Planner-Worker-Verifier proof orchestrator sitting ahead of LeanGate.

This script is intentionally separate from LeanGate's zero-LLM Rust verification
kernel (`src/*.rs`). It drafts candidate proof bodies using a local loopback
OpenAI-compatible inference server (Ollama or vLLM), writes strictly to an
allowlisted proof file (`Proof.lean`, `Target/Proof.lean`, `Proofs/*.lean`, or
`PROOF.bend`) with atomic snapshot rollback, and gates final acceptance through
`leangate mcp` (`leangate_check_hygiene`, `leangate_verify`, `leangate_audit_axioms`,
or `leangate_bend_verify` for Bend 2).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROBE_TIMEOUT_SEC = 0.4
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434/v1"
DEFAULT_VLLM_URL = "http://127.0.0.1:8000/v1"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

FORBIDDEN_FILENAMES = frozenset(
    {
        "spec.lean",
        "spec.lean.sha256",
        "funs.lean",
        "types.lean",
        "lakefile.toml",
        "lakefile.lean",
        "lean-toolchain",
        "axiomaudit.lean",
        "leangate.json",
        "laws.bend",
        "contracts.sha256.json",
        "python_contracts.sha256.json",
        "bend_contracts.sha256.json",
        "spec_manifest.sha256.json",
        "build.bazel",
        "module.bazel",
        "antt-project.json",
        "pyproject.toml",
    }
)


@dataclasses.dataclass
class ModelRecommendation:
    model_id: str
    engine: str
    context_limit: int
    tier: str
    free_vram_mb: Optional[int]
    warning: Optional[str] = None


def query_free_vram_mb() -> Optional[int]:
    """Query runtime free GPU VRAM (MB) via nvidia-smi. Never uses total memory."""
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=2.0,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0:
        return None
    values: List[int] = []
    for line in proc.stdout.splitlines():
        raw = line.strip()
        if raw.isdigit():
            values.append(int(raw))
    if not values:
        return None
    # Sum free VRAM across visible GPUs for multi-GPU workstation sizing.
    return sum(values)


def select_model_for_free_vram(free_vram_mb: Optional[int]) -> ModelRecommendation:
    """Select an offline local proof model strictly from runtime free VRAM."""
    if free_vram_mb is None:
        return ModelRecommendation(
            model_id="goedel-prover-v2:8b-q4_K_M",
            engine="ollama",
            context_limit=32768,
            tier="laptop_cpu_or_unknown_gpu",
            free_vram_mb=None,
            warning="nvidia-smi unavailable; defaulting to compact Q4 8B profile.",
        )
    if free_vram_mb >= 245_000:
        return ModelRecommendation(
            model_id="mistralai/Leanstral-2603",
            engine="vllm",
            context_limit=200_000,
            tier="workstation_bf16_agentic",
            free_vram_mb=free_vram_mb,
        )
    if free_vram_mb >= 65_000:
        return ModelRecommendation(
            model_id="mistralai/Leanstral-2603",
            engine="vllm",
            context_limit=200_000,
            tier="workstation_quantized_agentic",
            free_vram_mb=free_vram_mb,
        )
    if free_vram_mb >= 20_000:
        return ModelRecommendation(
            model_id="goedel-prover-v2:32b-q4_K_M",
            engine="ollama",
            context_limit=40_960,
            tier="single_gpu_24gb",
            free_vram_mb=free_vram_mb,
        )
    if free_vram_mb >= 6_000:
        return ModelRecommendation(
            model_id="goedel-prover-v2:8b-q4_K_M",
            engine="ollama",
            context_limit=32_768,
            tier="entry_gpu",
            free_vram_mb=free_vram_mb,
        )
    return ModelRecommendation(
        model_id="goedel-prover-v2:8b-q4_K_M",
        engine="ollama",
        context_limit=32_768,
        tier="low_vram",
        free_vram_mb=free_vram_mb,
        warning=f"Low free VRAM ({free_vram_mb} MB); expect CPU offload or OOM.",
    )


def validate_provider_url(provider_url: str, allow_external_api: bool) -> str:
    """Enforce loopback-only inference URLs unless external API is explicitly opted in."""
    parsed = urllib.parse.urlparse(provider_url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported provider URL scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Provider URL missing hostname: {provider_url!r}")
    if host not in LOOPBACK_HOSTS and not allow_external_api:
        raise ValueError(
            f"Refusing non-loopback provider host {host!r}. "
            "Pass --allow-external-api explicitly to opt in to external APIs."
        )
    return provider_url.rstrip("/")


def probe_endpoint(provider_url: str, timeout: float = PROBE_TIMEOUT_SEC) -> Dict[str, Any]:
    """Non-mutating loopback health probe with strict timeout (default 400ms)."""
    parsed = urllib.parse.urlparse(provider_url.rstrip("/"))
    base = f"{parsed.scheme}://{parsed.netloc}"
    candidates = [
        ("ollama", f"{base}/api/tags"),
        ("vllm", f"{base}/v1/models"),
    ]
    if parsed.port == 8000:
        candidates.reverse()

    last_error = ""
    start = time.monotonic()
    for service, probe_url in candidates:
        req = urllib.request.Request(probe_url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    payload = json.loads(resp.read().decode("utf-8"))
                    models: List[str] = []
                    for item in payload.get("models") or []:
                        if isinstance(item, dict) and isinstance(item.get("name"), str):
                            models.append(item["name"])
                    if not models:
                        for item in payload.get("data") or []:
                            if isinstance(item, dict) and isinstance(item.get("id"), str):
                                models.append(item["id"])
                    return {
                        "reachable": True,
                        "service": service,
                        "endpoint": probe_url,
                        "models": models,
                        "elapsed_ms": int((time.monotonic() - start) * 1000),
                    }
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_error = str(exc)

    return {
        "reachable": False,
        "service": "none",
        "endpoint": base,
        "models": [],
        "elapsed_ms": int((time.monotonic() - start) * 1000),
        "error": last_error,
    }


def validate_write_path(project_dir: Path, target_rel: str) -> Path:
    """Strictly restrict worker writes to Proof.lean, Target/Proof.lean, Proofs/*.lean, or PROOF.bend."""
    raw = target_rel.strip().replace("\\", "/")
    if not raw or raw.startswith("/") or ":" in raw or "\0" in raw:
        raise ValueError(f"Rejected unsafe target write path: {target_rel!r}")
    parts = Path(raw).parts
    if any(part in ("..", "") for part in parts):
        raise ValueError(f"Rejected path traversal in target write path: {target_rel!r}")

    norm = "/".join(p for p in parts if p != ".")
    lower = norm.lower()
    basename = parts[-1].lower()
    if basename in FORBIDDEN_FILENAMES or ".sha256" in lower:
        raise ValueError(f"Write refused: {norm!r} is a protected immutable file.")

    allowed = (
        lower == "proof.lean"
        or lower == "target/proof.lean"
        or (lower.startswith("proofs/") and lower.endswith(".lean"))
        or lower == "proof.bend"
    )
    if not allowed:
        raise ValueError(
            f"Write refused: {norm!r} is outside allowed proof scope "
            "(Proof.lean, Target/Proof.lean, Proofs/*.lean, PROOF.bend)."
        )

    root_resolved = project_dir.resolve()
    full_path = (root_resolved / norm).resolve()
    try:
        resolved_rel = full_path.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Write refused: resolved path escapes project root: {full_path}") from exc

    # Re-validate the resolved relative path so symlinks *inside* project_dir
    # cannot redirect writes to Spec.lean, Funs.lean, lakefile.toml, etc.
    resolved_norm = resolved_rel.as_posix()
    resolved_lower = resolved_norm.lower()
    resolved_base = resolved_rel.name.lower()
    if resolved_base in FORBIDDEN_FILENAMES or ".sha256" in resolved_lower:
        raise ValueError(f"Write refused: resolved path {resolved_norm!r} is a protected immutable file.")
    resolved_allowed = (
        resolved_lower == "proof.lean"
        or resolved_lower == "target/proof.lean"
        or (resolved_lower.startswith("proofs/") and resolved_lower.endswith(".lean"))
        or resolved_lower == "proof.bend"
    )
    if not resolved_allowed:
        raise ValueError(
            f"Write refused: resolved path {resolved_norm!r} is outside allowed proof scope."
        )
    return full_path


def validate_and_normalize_text(text: str) -> str:
    """Enforce UTF-8, LF line endings, and zero control/U+FFFD characters."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    for idx, ch in enumerate(normalized):
        code = ord(ch)
        if code == 0xFFFD or code == 0x7F or (code < 0x20 and ch not in ("\n", "\t")):
            raise ValueError(f"Rejected disallowed character U+{code:04X} at offset {idx}")
    return normalized


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically replace `path` via a sibling temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_bytes(data)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


class FileSnapshot:
    """Atomic byte-exact snapshot for rollback on failure or budget exhaustion."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.existed = path.exists()
        self.original_bytes = path.read_bytes() if self.existed else b""
        self.original_sha256 = sha256_bytes(self.original_bytes) if self.existed else None

    def restore(self) -> None:
        if self.existed:
            atomic_write_bytes(self.path, self.original_bytes)
        elif self.path.exists():
            self.path.unlink()


def extract_code_block(response_text: str, backend: str = "lean4") -> str:
    """Extract the last language-tagged code block, else last untagged fence, else raw text."""
    if backend == "bend":
        tagged_re = re.compile(r"```bend\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
    else:
        tagged_re = re.compile(r"```(?:lean4|lean)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
    tagged = tagged_re.findall(response_text)
    if tagged:
        return tagged[-1].strip() + "\n"

    untagged_re = re.compile(r"```\s*\n(.*?)```", re.DOTALL)
    untagged = untagged_re.findall(response_text)
    if untagged:
        return untagged[-1].strip() + "\n"
    return response_text.strip() + "\n"


def call_openai_chat(
    provider_url: str,
    model: str,
    messages: List[Dict[str, str]],
    timeout: float = 240.0,
    temperature: float = 0.2,
    max_tokens: int = 8192,
    api_key: Optional[str] = None,
) -> str:
    """Call an OpenAI-compatible /chat/completions endpoint using stdlib urllib."""
    endpoint = provider_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint = f"{endpoint}/chat/completions"

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    body = json.dumps(
        {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
    ).encode("utf-8")

    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    choices = data.get("choices") or []
    if not choices:
        raise ValueError("Inference response contained zero choices.")
    choice = choices[0]
    message = choice.get("message", {})
    content = message.get("content", "")
    if not isinstance(content, str) or not content.strip():
        finish_reason = choice.get("finish_reason")
        reasoning = message.get("reasoning") or message.get("reasoning_content") or ""
        usage = data.get("usage") or {}
        comp_tokens = usage.get("completion_tokens")
        if reasoning and finish_reason == "stop":
            # Some GGUF reasoning-model templates (e.g. Goedel-Prover-V2-8B) emit
            # the complete answer including fenced Lean code inside `reasoning`.
            return str(reasoning)
        if reasoning:
            raise ValueError(
                f"Inference response message content was empty "
                f"(finish_reason={finish_reason}, completion_tokens={comp_tokens}, max_tokens={max_tokens}; "
                f"model spent output budget in `reasoning`)."
            )
        raise ValueError(
            f"Inference response message content was empty (finish_reason={finish_reason})."
        )
    return content


class LeanGateMcpClient:
    """Minimal stdio JSON-RPC 2.0 client for `leangate mcp`."""

    def __init__(self, command: List[str]) -> None:
        self.command = command
        self._next_id = 1
        self._proc: Optional[subprocess.Popen[str]] = None

    def __enter__(self) -> "LeanGateMcpClient":
        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "leangate-proof-orchestrator", "version": "0.1.0"},
            },
        )
        self.notify("notifications/initialized")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()
            self._proc.wait(timeout=5)
        finally:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except OSError:
                        pass

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

        line = self._proc.stdout.readline()
        if not line:
            stderr_out = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"MCP server closed stdout unexpectedly: {stderr_out}")
        resp = json.loads(line)
        if "error" in resp:
            raise RuntimeError(f"MCP error on {method}: {resp['error']}")
        return resp["result"]

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any]]:
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        is_error = bool(result.get("isError", False))
        content = result.get("content") or []
        text = content[0].get("text", "{}") if content else "{}"
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = {"raw": text}
        return (not is_error), payload


def build_planner_prompt(spec_text: str, toolchain: str, backend: str) -> List[Dict[str, str]]:
    if backend == "bend":
        sys_msg = (
            "You are a formal proof planner for Bend 2. Decompose the laws into concise "
            "proof steps without modifying LAWS.bend. Never use @unsafe, holes, or sorry."
        )
    else:
        sys_msg = (
            f"You are a Lean 4 ({toolchain}) proof planner. Zero Mathlib dependencies are allowed. "
            "Decompose the theorem obligations into clean helper lemmas. Never suggest sorry, admit, "
            "native_decide, unsafe, partial def, implemented_by, extern, or custom axioms."
        )
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": f"Specification:\n```\n{spec_text}\n```\nList a concise proof plan."},
    ]


def build_worker_prompt(
    spec_text: str,
    context_files: Dict[str, str],
    whiteboard: str,
    current_proof: str,
    diagnostics_feedback: str,
    toolchain: str,
    backend: str,
) -> List[Dict[str, str]]:
    if backend == "bend":
        sys_msg = (
            "You are a Bend 2 proof author. Output ONLY the complete PROOF.bend file inside a "
            "fenced code block. Never use @unsafe, def f?(..) holes, foreign/extern, sorry, or admit."
        )
    else:
        sys_msg = (
            f"You are a Lean 4 ({toolchain}) proof author. Zero Mathlib is available. "
            "Output ONLY the complete Lean proof file inside a ```lean fenced code block. "
            "STRICTLY FORBIDDEN: sorry, admit, native_decide, sorryAx, ofReduceBool, trustCompiler, "
            "custom axiom, unsafe, implemented_by, @[extern], partial def."
        )
    parts = [f"Proof plan / whiteboard:\n{whiteboard}", f"Specification:\n```\n{spec_text}\n```"]
    for label, text in context_files.items():
        parts.append(f"Read-only context `{label}`:\n```\n{text}\n```")
    if current_proof.strip():
        parts.append(f"Current proof file:\n```\n{current_proof}\n```")
    if diagnostics_feedback.strip():
        parts.append(f"Verifier diagnostics from previous attempt (fix all):\n{diagnostics_feedback}")
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": "\n\n".join(parts)},
    ]


def run_authoritative_gate(
    mcp_cmd: List[str],
    backend: str,
) -> Tuple[bool, str, List[Dict[str, Any]]]:
    """Run LeanGate's authoritative fail-closed MCP verification sequence."""
    steps: List[Dict[str, Any]] = []
    with LeanGateMcpClient(mcp_cmd) as client:
        if backend == "bend":
            ok, payload = client.call_tool("leangate_bend_verify", {})
            steps.append({"tool": "leangate_bend_verify", "ok": ok, "payload": payload})
            if not ok:
                return False, json.dumps(payload, indent=2), steps
            return True, "", steps

        for tool_name, args in [
            ("leangate_check_hygiene", {}),
            ("leangate_verify", {"skip_extract": True}),
            ("leangate_audit_axioms", {}),
        ]:
            ok, payload = client.call_tool(tool_name, args)
            steps.append({"tool": tool_name, "ok": ok, "payload": payload})
            if not ok:
                return False, json.dumps(payload, indent=2), steps
            if tool_name == "leangate_verify" and payload.get("verified") is not True:
                return False, json.dumps(payload, indent=2), steps
    return True, "", steps


def run_orchestration(
    *,
    project_dir: Path,
    target_rel: str,
    spec_path: Path,
    context_paths: List[Path],
    provider_url: str,
    model: Optional[str],
    mcp_cmd: List[str],
    run_dir: Path,
    backend: str = "lean4",
    max_rounds: int = 5,
    allow_external_api: bool = False,
    api_key: Optional[str] = None,
    llm_timeout: float = 120.0,
) -> Dict[str, Any]:
    """Execute the bounded Planner-Worker-Verifier loop with atomic rollback."""
    safe_url = validate_provider_url(provider_url, allow_external_api)
    target_path = validate_write_path(project_dir, target_rel)

    probe = probe_endpoint(safe_url, timeout=PROBE_TIMEOUT_SEC)
    if not probe["reachable"]:
        return {
            "status": "FAILED_CLOSED",
            "reason": "inference_server_unreachable",
            "probe": probe,
            "verified": False,
            "rolled_back": False,
        }

    rec = select_model_for_free_vram(query_free_vram_mb())
    selected_model = model or rec.model_id

    toolchain_path = project_dir / "lean-toolchain"
    toolchain = (
        toolchain_path.read_text(encoding="utf-8").strip()
        if toolchain_path.is_file()
        else "leanprover/lean4:v4.36.0"
    )
    spec_text = spec_path.read_text(encoding="utf-8")
    context_files = {
        str(p.relative_to(project_dir)) if p.is_relative_to(project_dir) else p.name: p.read_text(encoding="utf-8")
        for p in context_paths
        if p.is_file()
    }

    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "THEOREM.md").write_text(
        validate_and_normalize_text(f"# Target Theorem\n\n```\n{spec_text}\n```\n"),
        encoding="utf-8",
    )

    snapshot = FileSnapshot(target_path)
    whiteboard = ""
    diagnostics_feedback = ""
    rounds: List[Dict[str, Any]] = []

    try:
        planner_raw = call_openai_chat(
            safe_url,
            selected_model,
            build_planner_prompt(spec_text, toolchain, backend),
            timeout=llm_timeout,
            api_key=api_key,
        )
        whiteboard = validate_and_normalize_text(planner_raw)
        (run_dir / "WHITEBOARD.md").write_text(whiteboard, encoding="utf-8")

        for round_idx in range(1, max_rounds + 1):
            current_proof = target_path.read_text(encoding="utf-8") if target_path.is_file() else ""
            worker_raw = call_openai_chat(
                safe_url,
                selected_model,
                build_worker_prompt(
                    spec_text,
                    context_files,
                    whiteboard,
                    current_proof,
                    diagnostics_feedback,
                    toolchain,
                    backend,
                ),
                timeout=llm_timeout,
                api_key=api_key,
            )
            candidate = validate_and_normalize_text(extract_code_block(worker_raw, backend))
            atomic_write_bytes(target_path, candidate.encode("utf-8"))

            passed, feedback, gate_steps = run_authoritative_gate(mcp_cmd, backend)
            rounds.append(
                {
                    "round": round_idx,
                    "passed": passed,
                    "candidate_sha256": sha256_bytes(candidate.encode("utf-8")),
                    "gate_steps": [s["tool"] for s in gate_steps],
                }
            )
            if passed:
                summary = {
                    "status": "VERIFIED",
                    "verified": True,
                    "model": selected_model,
                    "target_file": str(target_path),
                    "rounds": rounds,
                    "rolled_back": False,
                }
                (run_dir / "run_summary.json").write_text(
                    json.dumps(summary, indent=2) + "\n", encoding="utf-8"
                )
                return summary
            diagnostics_feedback = feedback
    except Exception as exc:
        snapshot.restore()
        summary = {
            "status": "FAILED_CLOSED",
            "verified": False,
            "reason": str(exc),
            "model": selected_model,
            "rounds": rounds,
            "rolled_back": True,
        }
        (run_dir / "run_summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
        return summary

    # Budget exhausted without passing LeanGate: restore snapshot atomically.
    snapshot.restore()
    summary = {
        "status": "FAILED_CLOSED",
        "verified": False,
        "reason": "max_rounds_exhausted",
        "model": selected_model,
        "rounds": rounds,
        "rolled_back": True,
    }
    (run_dir / "run_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Clean-room Planner-Worker-Verifier proof orchestrator ahead of `leangate mcp`."
    )
    parser.add_argument("--provider-url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--model", default=None)
    parser.add_argument("--allow-external-api", action="store_true")
    parser.add_argument("--probe-only", action="store_true")
    parser.add_argument("--project-dir", type=Path, default=Path("lean_verify"))
    parser.add_argument("--target", default="Target/Proof.lean")
    parser.add_argument("--spec", type=Path, default=None)
    parser.add_argument("--context", type=Path, action="append", default=[])
    parser.add_argument("--backend", choices=("lean4", "bend"), default="lean4")
    parser.add_argument("--leangate-bin", default="leangate")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--run-dir", type=Path, default=Path("runs/latest"))
    parser.add_argument("--max-rounds", type=int, default=5)
    args = parser.parse_args(argv)

    safe_url = validate_provider_url(args.provider_url, args.allow_external_api)
    if args.probe_only:
        rec = select_model_for_free_vram(query_free_vram_mb())
        probe = probe_endpoint(safe_url, timeout=PROBE_TIMEOUT_SEC)
        print(
            json.dumps(
                {
                    "provider_url": safe_url,
                    "probe": probe,
                    "recommended_model": dataclasses.asdict(rec),
                },
                indent=2,
            )
        )
        return 0 if probe["reachable"] else 1

    spec_path = args.spec or (args.project_dir / "Target" / "Spec.lean")
    mcp_cmd = [args.leangate_bin]
    if args.config is not None:
        mcp_cmd.extend(["--config", str(args.config)])
    mcp_cmd.append("mcp")

    api_key = os.environ.get("LEANGATE_PROVER_API_KEY") if args.allow_external_api else None
    result = run_orchestration(
        project_dir=args.project_dir,
        target_rel=args.target,
        spec_path=spec_path,
        context_paths=args.context,
        provider_url=safe_url,
        model=args.model,
        mcp_cmd=mcp_cmd,
        run_dir=args.run_dir,
        backend=args.backend,
        max_rounds=args.max_rounds,
        allow_external_api=args.allow_external_api,
        api_key=api_key,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("verified") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
