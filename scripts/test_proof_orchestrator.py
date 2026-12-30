#!/usr/bin/env python3
"""Unit and loopback integration tests for scripts/proof_orchestrator.py."""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import proof_orchestrator as po  # noqa: E402


class _LoopbackInferenceHandler(http.server.BaseHTTPRequestHandler):
    replies: List[str] = []
    call_idx: int = 0

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/tags":
            body = json.dumps({"models": [{"name": "goedel-prover-v2:8b-q4_K_M"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/models":
            body = json.dumps({"data": [{"id": "mistralai/Leanstral-2603"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        idx = self.__class__.call_idx
        self.__class__.call_idx += 1
        text = self.__class__.replies[min(idx, len(self.__class__.replies) - 1)]
        body = json.dumps(
            {
                "id": f"chatcmpl-{idx}",
                "choices": [{"message": {"role": "assistant", "content": text}}],
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


_FAKE_MCP_SERVER_CODE = r"""
import json, pathlib, sys
proof_path = pathlib.Path(sys.argv[1])
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if "id" not in req:
        continue
    rid = req["id"]
    method = req.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "test-leangate", "version": "0.1.0"}}}
    elif method == "tools/call":
        name = req["params"]["name"]
        content = proof_path.read_text(encoding="utf-8") if proof_path.exists() else ""
        has_sorry = "sorry" in content
        if name == "leangate_check_hygiene":
            is_err = has_sorry
            payload = {"ok": not has_sorry, "error": "sorry found" if has_sorry else ""}
        elif name == "leangate_verify":
            is_err = has_sorry
            payload = {"verified": not has_sorry, "stage_reached": "hygiene_scan" if has_sorry else "complete"}
        elif name == "leangate_audit_axioms":
            is_err = has_sorry
            payload = {"ok": not has_sorry, "axioms_used": ["propext"]}
        else:
            is_err = True
            payload = {"ok": False, "error": f"unexpected tool {name}"}
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": is_err}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


class ProofOrchestratorTests(unittest.TestCase):
    def test_vram_model_sizing_matrix(self) -> None:
        self.assertEqual(po.select_model_for_free_vram(None).model_id, "goedel-prover-v2:8b-q4_K_M")
        self.assertIsNotNone(po.select_model_for_free_vram(None).warning)
        self.assertIsNotNone(po.select_model_for_free_vram(4000).warning)
        self.assertEqual(po.select_model_for_free_vram(8000).model_id, "goedel-prover-v2:8b-q4_K_M")
        self.assertEqual(po.select_model_for_free_vram(24000).model_id, "goedel-prover-v2:32b-q4_K_M")
        self.assertEqual(po.select_model_for_free_vram(70000).model_id, "mistralai/Leanstral-2603")
        self.assertEqual(po.select_model_for_free_vram(250000).tier, "workstation_bf16_agentic")

    def test_loopback_enforcement(self) -> None:
        self.assertEqual(
            po.validate_provider_url("http://127.0.0.1:11434/v1/", False),
            "http://127.0.0.1:11434/v1",
        )
        self.assertEqual(
            po.validate_provider_url("http://localhost:8000/v1", False),
            "http://localhost:8000/v1",
        )
        with self.assertRaises(ValueError):
            po.validate_provider_url("https://api.mistral.ai/v1", False)
        self.assertEqual(
            po.validate_provider_url("https://api.mistral.ai/v1", True),
            "https://api.mistral.ai/v1",
        )

    def test_write_scope_guard_blocks_immutable_files_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertTrue(str(po.validate_write_path(root, "Proof.lean")).endswith("Proof.lean"))
            self.assertTrue(str(po.validate_write_path(root, "Target/Proof.lean")).endswith("Proof.lean"))
            self.assertTrue(str(po.validate_write_path(root, "Proofs/Lemma1.lean")).endswith("Lemma1.lean"))
            self.assertTrue(str(po.validate_write_path(root, "PROOF.bend")).endswith("PROOF.bend"))

            for bad in [
                "Spec.lean",
                "Target/Spec.lean",
                "Target/Spec.lean.sha256",
                "Target/Funs.lean",
                "Target/Types.lean",
                "lakefile.toml",
                "lean-toolchain",
                "AxiomAudit.lean",
                "LAWS.bend",
                "leangate.json",
                "../Proof.lean",
                "/etc/passwd",
                "C:\\Windows\\Proof.lean",
                "Target/Other.lean",
            ]:
                with self.assertRaises(ValueError, msg=f"expected rejection for {bad}"):
                    po.validate_write_path(root, bad)

    def test_validate_and_normalize_text(self) -> None:
        self.assertEqual(po.validate_and_normalize_text("a\r\nb\rc\n"), "a\nb\nc\n")
        for bad in ["bad\x00char", "bad\x07bell", "bad\ufffdrepl"]:
            with self.assertRaises(ValueError):
                po.validate_and_normalize_text(bad)

    def test_end_to_end_loopback_self_correction_and_rollback(self) -> None:
        server = http.server.HTTPServer(("127.0.0.1", 0), _LoopbackInferenceHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/v1"
            probe = po.probe_endpoint(url, timeout=0.4)
            self.assertTrue(probe["reachable"])
            self.assertIn("goedel-prover-v2:8b-q4_K_M", probe["models"])

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                lean_dir = root / "lean_verify"
                target_dir = lean_dir / "Target"
                target_dir.mkdir(parents=True)
                spec = target_dir / "Spec.lean"
                proof = target_dir / "Proof.lean"
                toolchain = lean_dir / "lean-toolchain"
                spec.write_text("theorem ok : True := trivial\n", encoding="utf-8")
                original_proof = "theorem stub : True := trivial\n"
                proof.write_text(original_proof, encoding="utf-8")
                toolchain.write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")

                spec_sha_before = po.sha256_bytes(spec.read_bytes())
                mcp_script = root / "fake_mcp.py"
                mcp_script.write_text(_FAKE_MCP_SERVER_CODE, encoding="utf-8")
                mcp_cmd = [sys.executable, str(mcp_script), str(proof)]

                # Case A: Round 1 emits sorry (rejected), Round 2 emits clean proof (accepted)
                _LoopbackInferenceHandler.call_idx = 0
                _LoopbackInferenceHandler.replies = [
                    "1. Use trivial.",
                    "```lean\ntheorem stub : True := by sorry\r\n```",
                    "```lean\ntheorem stub : True := by exact trivial\r\n```",
                ]
                res_ok = po.run_orchestration(
                    project_dir=lean_dir,
                    target_rel="Target/Proof.lean",
                    spec_path=spec,
                    context_paths=[],
                    provider_url=url,
                    model="goedel-prover-v2:8b-q4_K_M",
                    mcp_cmd=mcp_cmd,
                    run_dir=root / "run_ok",
                    max_rounds=3,
                )
                self.assertTrue(res_ok["verified"])
                self.assertFalse(res_ok["rolled_back"])
                self.assertEqual(len(res_ok["rounds"]), 2)
                self.assertFalse(res_ok["rounds"][0]["passed"])
                self.assertTrue(res_ok["rounds"][1]["passed"])
                self.assertEqual(po.sha256_bytes(spec.read_bytes()), spec_sha_before)
                # LF normalized
                self.assertNotIn(b"\r", proof.read_bytes())

                # Case B: Max rounds exhausted -> atomic snapshot rollback
                proof.write_text(original_proof, encoding="utf-8")
                _LoopbackInferenceHandler.call_idx = 0
                _LoopbackInferenceHandler.replies = [
                    "1. Plan.",
                    "```lean\ntheorem stub : True := by sorry\n```",
                    "```lean\ntheorem stub : True := by sorry\n```",
                ]
                res_fail = po.run_orchestration(
                    project_dir=lean_dir,
                    target_rel="Target/Proof.lean",
                    spec_path=spec,
                    context_paths=[],
                    provider_url=url,
                    model="goedel-prover-v2:8b-q4_K_M",
                    mcp_cmd=mcp_cmd,
                    run_dir=root / "run_fail",
                    max_rounds=2,
                )
                self.assertFalse(res_fail["verified"])
                self.assertTrue(res_fail["rolled_back"])
                self.assertEqual(res_fail["reason"], "max_rounds_exhausted")
                self.assertEqual(proof.read_text(encoding="utf-8"), original_proof)
        finally:
            server.shutdown()
            server.server_close()

    def test_closed_port_probe_fails_fast_without_touching_files(self) -> None:
        server = http.server.HTTPServer(("127.0.0.1", 0), _LoopbackInferenceHandler)
        closed_port = server.server_address[1]
        server.server_close()
        res = po.probe_endpoint(f"http://127.0.0.1:{closed_port}/v1", timeout=0.4)
        self.assertFalse(res["reachable"])

    def test_extract_code_block_handles_multiple_fences_bend_and_raw(self) -> None:
        multi = "Draft:\n```lean\n-- bad\n```\nFinal:\n```lean\ntheorem ok : True := trivial\n```"
        self.assertEqual(po.extract_code_block(multi, "lean4"), "theorem ok : True := trivial\n")
        trailing_untagged = "```lean\ntheorem keep : True := trivial\n```\nCompiler note:\n```\nno errors\n```"
        self.assertEqual(po.extract_code_block(trailing_untagged, "lean4"), "theorem keep : True := trivial\n")
        bend_src = "```bend\ndef id(x): return x\n```"
        self.assertEqual(po.extract_code_block(bend_src, "bend"), "def id(x): return x\n")
        self.assertEqual(po.extract_code_block("theorem raw : True := trivial", "lean4"), "theorem raw : True := trivial\n")

    def test_exception_during_inference_rolls_back_snapshot(self) -> None:
        class _Fail500Handler(_LoopbackInferenceHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.send_response(500)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _Fail500Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                lean_dir = root / "lean_verify"
                target_dir = lean_dir / "Target"
                target_dir.mkdir(parents=True)
                spec = target_dir / "Spec.lean"
                proof = target_dir / "Proof.lean"
                spec.write_text("theorem ok : True := trivial\n", encoding="utf-8")
                orig = "theorem keep_me : True := trivial\n"
                proof.write_text(orig, encoding="utf-8")
                mcp_script = root / "fake_mcp.py"
                mcp_script.write_text(_FAKE_MCP_SERVER_CODE, encoding="utf-8")

                res = po.run_orchestration(
                    project_dir=lean_dir,
                    target_rel="Target/Proof.lean",
                    spec_path=spec,
                    context_paths=[],
                    provider_url=f"http://127.0.0.1:{port}/v1",
                    model="goedel-prover-v2:8b-q4_K_M",
                    mcp_cmd=[sys.executable, str(mcp_script), str(proof)],
                    run_dir=root / "run_err",
                    max_rounds=2,
                )
                self.assertFalse(res["verified"])
                self.assertTrue(res["rolled_back"])
                self.assertEqual(proof.read_text(encoding="utf-8"), orig)
        finally:
            server.shutdown()
            server.server_close()

    def test_bend_backend_routes_to_leangate_bend_verify_and_probe_only_cli(self) -> None:
        bend_mcp_code = r"""
import json, pathlib, sys
proof_path = pathlib.Path(sys.argv[1])
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if "id" not in req:
        continue
    rid = req["id"]
    if req.get("method") == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "bend-test", "version": "0.1.0"}}}
    elif req.get("method") == "tools/call":
        name = req["params"]["name"]
        content = proof_path.read_text(encoding="utf-8") if proof_path.exists() else ""
        ok = (name == "leangate_bend_verify") and ("@unsafe" not in content)
        payload = {"passed": ok, "verdict": "ALL PROOFS CHECK" if ok else "REJECTED"}
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": not ok}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""
        server = http.server.HTTPServer(("127.0.0.1", 0), _LoopbackInferenceHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/v1"
            self.assertEqual(po.main(["--probe-only", "--provider-url", url]), 0)

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bend_dir = root / "bend_target"
                bend_dir.mkdir(parents=True)
                laws = bend_dir / "LAWS.bend"
                proof = bend_dir / "PROOF.bend"
                laws.write_text("law ok : True\n", encoding="utf-8")
                proof.write_text("def ok : True\n", encoding="utf-8")
                mcp_script = root / "bend_mcp.py"
                mcp_script.write_text(bend_mcp_code, encoding="utf-8")

                _LoopbackInferenceHandler.call_idx = 0
                _LoopbackInferenceHandler.replies = [
                    "Prove law ok.",
                    "```bend\n@unsafe def ok : True\n```",
                    "```bend\ndef ok : True := trivial\n```",
                ]
                res = po.run_orchestration(
                    project_dir=bend_dir,
                    target_rel="PROOF.bend",
                    spec_path=laws,
                    context_paths=[],
                    provider_url=url,
                    model="mistralai/Leanstral-2603",
                    mcp_cmd=[sys.executable, str(mcp_script), str(proof)],
                    run_dir=root / "run_bend",
                    backend="bend",
                    max_rounds=2,
                )
                self.assertTrue(res["verified"])
                self.assertEqual(res["rounds"][0]["gate_steps"], ["leangate_bend_verify"])
                self.assertFalse(res["rounds"][0]["passed"])
                self.assertTrue(res["rounds"][1]["passed"])
        finally:
            server.shutdown()
            server.server_close()

        closed = http.server.HTTPServer(("127.0.0.1", 0), _LoopbackInferenceHandler)
        closed_port = closed.server_address[1]
        closed.server_close()
        self.assertEqual(po.main(["--probe-only", "--provider-url", f"http://127.0.0.1:{closed_port}/v1"]), 1)

    def test_reasoning_fallback_requires_stop_finish_reason(self) -> None:
        class _ReasoningHandler(http.server.BaseHTTPRequestHandler):
            payload: dict = {}

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    _ = self.rfile.read(length)
                body = json.dumps(self.payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _ReasoningHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            _ReasoningHandler.payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "reasoning": "Thought.\n```lean4\ntheorem t : True := trivial\n```",
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"completion_tokens": 42},
            }
            out = po.call_openai_chat(
                f"http://127.0.0.1:{port}/v1",
                "goedel-prover-v2:8b-q4_K_M",
                [{"role": "user", "content": "prove"}],
            )
            self.assertIn("theorem t : True := trivial", out)

            _ReasoningHandler.payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "reasoning": "Truncated thought...",
                        },
                        "finish_reason": "length",
                    }
                ],
                "usage": {"completion_tokens": 8192},
            }
            with self.assertRaises(ValueError) as ctx:
                po.call_openai_chat(
                    f"http://127.0.0.1:{port}/v1",
                    "goedel-prover-v2:8b-q4_K_M",
                    [{"role": "user", "content": "prove"}],
                )
            self.assertIn("finish_reason=length", str(ctx.exception))
            self.assertIn("reasoning", str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()

    def test_symlink_escape_rejected_by_write_scope_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            outside = Path(tmp) / "outside.lean"
            root.mkdir()
            outside.write_text("secret\n", encoding="utf-8")
            link = root / "Proof.lean"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable in this environment")
            with self.assertRaises(ValueError):
                po.validate_write_path(root, "Proof.lean")

            # Also test symlink *inside* project_dir targeting protected Target/Spec.lean
            target_dir = root / "Target"
            target_dir.mkdir()
            spec = target_dir / "Spec.lean"
            spec.write_text("theorem spec : True := trivial\n", encoding="utf-8")
            proofs_dir = root / "Proofs"
            proofs_dir.mkdir()
            in_tree_link = proofs_dir / "Alias.lean"
            in_tree_link.symlink_to(spec)
            with self.assertRaises(ValueError):
                po.validate_write_path(root, "Proofs/Alias.lean")

    def test_run_orchestration_rejects_external_url_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = root / "Spec.lean"
            spec.write_text("theorem x : True := trivial\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                po.run_orchestration(
                    project_dir=root,
                    target_rel="Proof.lean",
                    spec_path=spec,
                    context_paths=[],
                    provider_url="https://api.mistral.ai/v1",
                    model=None,
                    mcp_cmd=["leangate", "mcp"],
                    run_dir=root / "run",
                )


if __name__ == "__main__":
    unittest.main()
