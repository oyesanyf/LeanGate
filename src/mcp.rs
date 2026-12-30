use crate::bend::run_bend_verification;
use crate::config::Config;
use crate::hygiene::{check_forbidden_tokens_with_excludes, verify_spec_and_manifest};
use crate::pipeline::{audit_axioms, run_full_verification};
use crate::python::run_python_verification;
use crate::rattle::run_rattle_verification;
use crate::security::scan_rust_security;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn invalid_request(id: Value, detail: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32600, "message": format!("Invalid Request: {}", detail) }
    })
}

fn process_line(cfg: &Config, line: &str) -> Result<Option<Value>> {
    if line.trim().is_empty() {
        return Ok(None);
    }

    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Ok(Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {}", e) }
            })));
        }
    };

    if !req.is_object() {
        return Ok(Some(invalid_request(
            Value::Null,
            "request must be a JSON object",
        )));
    }

    let id_opt = req.get("id").cloned();

    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Ok(Some(invalid_request(
            id_opt.unwrap_or(Value::Null),
            "\"jsonrpc\" must be \"2.0\"",
        )));
    }

    // JSON-RPC notifications have no `id` and must not receive a response.
    let Some(id) = id_opt else {
        return Ok(None);
    };

    let Some(method) = req.get("method").and_then(|m| m.as_str()) else {
        return Ok(Some(invalid_request(
            id,
            "\"method\" must be a string",
        )));
    };

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "leangate", "version": env!("CARGO_PKG_VERSION") }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "leangate_verify",
                        "description": "Runs full fail-closed verification: SHA-256 spec lock, Rust security gate, Charon/Aeneas extraction, forbidden-token hygiene scan, lake build --wfail, and #print axioms audit.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "skip_extract": {
                                    "type": "boolean",
                                    "description": "Skip Charon/Aeneas extraction and verify existing Lean files directly."
                                }
                            }
                        }
                    },
                    {
                        "name": "leangate_security_scan",
                        "description": "Scans the target Rust crate for unsafe blocks, raw pointers, FFI, subprocess/FS access, and runs cargo-audit if installed.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "leangate_check_hygiene",
                        "description": "Verifies Spec.lean SHA-256 lock and scans Lean files for sorry, admit, native_decide, sorryAx, or custom axioms.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "leangate_audit_axioms",
                        "description": "Runs `#print axioms` against the configured headline theorem and enforces the foundational axiom allowlist.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "leangate_rattle_verify",
                        "description": "Advisory research-preview Rattle/AnTT verification: checks isolated cache, pinned `.rt` contracts + Bazel build files, threat-model hygiene, and external rattle/antt binaries.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "leangate_python_verify",
                        "description": "Verifies Python contract/signature SHA-256 locks, project/dependency manifests, static security hygiene (eval/exec/subprocess/pickle/ctypes/shell=True), type annotations, and optional pip-audit.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "leangate_bend_verify",
                        "description": "Verifies Bend 2 proofs: enforces bunfig.toml/.env isolation, pinned LAWS.bend and BendTT Lean kernel SHA-256 locks, @unsafe / def f?(..) / escape-hatch hygiene, and external `bend --verdict`.",
                        "inputSchema": { "type": "object", "properties": {} }
                    }
                ]
            }
        }),
        "tools/call" => {
            let tool_name = req
                .pointer("/params/name")
                .and_then(|n| n.as_str())
                .unwrap_or("");

            let (is_error, payload) = match tool_name {
                "leangate_verify" => {
                    let arg_skip_extract = req
                        .pointer("/params/arguments/skip_extract")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let report = run_full_verification(cfg, cfg.skip_extract || arg_skip_extract);
                    (!report.verified, serde_json::to_string_pretty(&report)?)
                }
                "leangate_security_scan" => {
                    match scan_rust_security(&cfg.rust_crate_dir, cfg.run_cargo_audit) {
                        Ok(report) => (!report.passed, serde_json::to_string_pretty(&report)?),
                        Err(e) => (
                            true,
                            json!({ "ok": false, "error": e.to_string() }).to_string(),
                        ),
                    }
                }
                "leangate_check_hygiene" => {
                    match verify_spec_and_manifest(cfg).and_then(|_| {
                        check_forbidden_tokens_with_excludes(
                            &cfg.lean_project_dir,
                            cfg.strict_hygiene,
                            &cfg.exclude_lean_dirs,
                        )
                    }) {
                        Ok(scanned) => (
                            false,
                            json!({
                                "ok": true,
                                "scanned_files": scanned,
                                "message": "Spec lock and Lean hygiene passed."
                            })
                            .to_string(),
                        ),
                        Err(e) => (
                            true,
                            json!({ "ok": false, "error": e.to_string() }).to_string(),
                        ),
                    }
                }
                "leangate_audit_axioms" => match audit_axioms(cfg) {
                    Ok(axioms) => (
                        false,
                        json!({
                            "ok": true,
                            "theorem": cfg.headline_theorem,
                            "axioms_used": axioms
                        })
                        .to_string(),
                    ),
                    Err(e) => (
                        true,
                        json!({ "ok": false, "error": e.to_string() }).to_string(),
                    ),
                },
                "leangate_rattle_verify" => {
                    let report = run_rattle_verification(&cfg.rattle);
                    (!report.passed, serde_json::to_string_pretty(&report)?)
                }
                "leangate_python_verify" => {
                    let report = run_python_verification(&cfg.python);
                    (!report.passed, serde_json::to_string_pretty(&report)?)
                }
                "leangate_bend_verify" => {
                    let report = run_bend_verification(&cfg.bend);
                    (!report.passed, serde_json::to_string_pretty(&report)?)
                }
                _ => (
                    true,
                    json!({ "ok": false, "error": format!("Unknown tool: {}", tool_name) })
                        .to_string(),
                ),
            };

            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": payload }],
                    "isError": is_error
                }
            })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {}", method) }
        }),
    };

    Ok(Some(response))
}

pub fn serve_stdio(cfg: &Config) -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        if let Some(response) = process_line(cfg, &line)? {
            writeln!(stdout, "{}", response)?;
            stdout.flush()?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_jsonrpc_and_method_and_notifications() {
        let cfg = Config::default();

        // Malformed JSON -> -32700
        let parse_err = process_line(&cfg, "{bad json").unwrap().unwrap();
        assert_eq!(parse_err["error"]["code"], -32700);

        // Non-object -> -32600
        let non_obj = process_line(&cfg, "[1, 2]").unwrap().unwrap();
        assert_eq!(non_obj["error"]["code"], -32600);
        assert_eq!(non_obj["id"], Value::Null);

        // Wrong jsonrpc version -> -32600
        let bad_ver = process_line(&cfg, r#"{"jsonrpc":"1.0","id":7,"method":"ping"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(bad_ver["error"]["code"], -32600);
        assert_eq!(bad_ver["id"], 7);

        // Missing or non-string method with id -> -32600
        let no_method = process_line(&cfg, r#"{"jsonrpc":"2.0","id":8}"#)
            .unwrap()
            .unwrap();
        assert_eq!(no_method["error"]["code"], -32600);
        assert_eq!(no_method["id"], 8);

        let num_method = process_line(&cfg, r#"{"jsonrpc":"2.0","id":9,"method":123}"#)
            .unwrap()
            .unwrap();
        assert_eq!(num_method["error"]["code"], -32600);
        assert_eq!(num_method["id"], 9);

        // Notification -> silent (None)
        let notif = process_line(&cfg, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .unwrap();
        assert!(notif.is_none());

        // tools/list returns all 7 tools without lock-spec, rattle-lock, python-lock, or bend-lock
        let list = process_line(&cfg, r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#)
            .unwrap()
            .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 7);
        assert!(tools.iter().any(|t| t["name"] == "leangate_rattle_verify"));
        assert!(tools.iter().any(|t| t["name"] == "leangate_python_verify"));
        assert!(tools.iter().any(|t| t["name"] == "leangate_bend_verify"));
        assert!(!tools.iter().any(|t| t["name"] == "leangate_rattle_lock"));
        assert!(!tools.iter().any(|t| t["name"] == "leangate_python_lock"));
        assert!(!tools.iter().any(|t| t["name"] == "leangate_bend_lock"));
        assert!(!tools.iter().any(|t| t["name"] == "leangate_lock_spec"));
    }

    #[test]
    fn handles_blank_lines_unknown_methods_and_tool_call_paths() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let missing_root = std::env::temp_dir().join(format!("leangate_mcp_test_{}", nanos));

        let mut cfg = Config::default();
        cfg.rust_crate_dir = missing_root.join("missing_rust");
        cfg.lean_project_dir = missing_root.join("missing_lean");
        cfg.spec_file = missing_root.join("missing_Spec.lean");
        cfg.spec_hash_file = missing_root.join("missing_Spec.lean.sha256");
        cfg.theorem_module = "Bad\nModule".to_string();
        cfg.rattle.rattle_project_dir = missing_root.join("missing_rattle");
        cfg.rattle.contract_lock_file = missing_root.join("missing_rattle/contracts.sha256.json");
        cfg.python.python_project_dir = missing_root.join("missing_py");
        cfg.python.contract_lock_file = missing_root.join("missing_py/python_contracts.sha256.json");
        cfg.bend.bend_project_dir = missing_root.join("missing_bend");
        cfg.bend.laws_file = missing_root.join("missing_bend/LAWS.bend");
        cfg.bend.proof_file = missing_root.join("missing_bend/PROOF.bend");
        cfg.bend.contract_lock_file = missing_root.join("missing_bend/bend_contracts.sha256.json");

        // Blank / whitespace lines yield Ok(None)
        assert!(process_line(&cfg, "").unwrap().is_none());
        assert!(process_line(&cfg, "   \t  ").unwrap().is_none());

        // Unknown method yields -32601
        let unknown_method = process_line(&cfg, r#"{"jsonrpc":"2.0","id":11,"method":"tools/nope"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(unknown_method["error"]["code"], -32601);

        // leangate_rattle_verify fails closed with advisory_research_preview
        let rattle_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"leangate_rattle_verify","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(rattle_resp["result"]["isError"], true);
        let rattle_payload: Value =
            serde_json::from_str(rattle_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(rattle_payload["advisory_research_preview"], true);
        assert_eq!(rattle_payload["stage_reached"], "contract_lock");

        // leangate_python_verify fails closed on missing lock
        let py_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"leangate_python_verify","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(py_resp["result"]["isError"], true);
        let py_payload: Value =
            serde_json::from_str(py_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(py_payload["stage_reached"], "python_contract_lock");

        // leangate_bend_verify fails closed on missing project/env isolation
        let bend_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"leangate_bend_verify","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(bend_resp["result"]["isError"], true);
        let bend_payload: Value =
            serde_json::from_str(bend_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(bend_payload["stage_reached"], "bend_env_isolation");

        // leangate_check_hygiene error path
        let hyg_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"leangate_check_hygiene","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(hyg_resp["result"]["isError"], true);
        let hyg_payload: Value =
            serde_json::from_str(hyg_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(hyg_payload["ok"], false);

        // leangate_security_scan error path
        let sec_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"leangate_security_scan","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(sec_resp["result"]["isError"], true);
        let sec_payload: Value =
            serde_json::from_str(sec_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(sec_payload["ok"], false);

        // leangate_audit_axioms error path
        let audit_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"leangate_audit_axioms","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(audit_resp["result"]["isError"], true);
        let audit_payload: Value =
            serde_json::from_str(audit_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(audit_payload["ok"], false);

        // leangate_verify argument precedence: cfg.skip_extract || arg_skip_extract
        let ver_arg_true = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"leangate_verify","arguments":{"skip_extract":true}}}"#,
        )
        .unwrap()
        .unwrap();
        let p1: Value =
            serde_json::from_str(ver_arg_true["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(p1["extraction_skipped"], true);

        let mut cfg_skip = cfg.clone();
        cfg_skip.skip_extract = true;
        let ver_cfg_true = process_line(
            &cfg_skip,
            r#"{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"leangate_verify","arguments":{"skip_extract":false}}}"#,
        )
        .unwrap()
        .unwrap();
        let p2: Value =
            serde_json::from_str(ver_cfg_true["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(p2["extraction_skipped"], true);
    }

    #[test]
    fn check_hygiene_rejects_tampered_spec_manifest() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leangate_mcp_manifest_{}", nanos));
        let target_dir = dir.join("Target");
        std::fs::create_dir_all(&target_dir).unwrap();
        let spec = target_dir.join("Spec.lean");
        let funs = target_dir.join("Funs.lean");
        let hash = target_dir.join("Spec.lean.sha256");
        let manifest = dir.join("spec_manifest.sha256.json");

        std::fs::write(&spec, "theorem ok : True := trivial\n").unwrap();
        std::fs::write(&funs, "def f : Nat := 1\n").unwrap();
        crate::hygiene::lock_spec(&spec, &hash).unwrap();
        crate::hygiene::lock_spec_manifest(&dir, &spec, None, &manifest).unwrap();

        let cfg = Config {
            lean_project_dir: dir.clone(),
            spec_file: spec,
            spec_hash_file: hash,
            spec_manifest_file: Some(manifest),
            ..Config::default()
        };

        // Untampered passes
        let ok_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"leangate_check_hygiene","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok_resp["result"]["isError"], false);

        // Tamper Target/Funs.lean -> fails closed even though Spec.lean is intact
        std::fs::write(&funs, "def f : Nat := 2\n").unwrap();
        let bad_resp = process_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"leangate_check_hygiene","arguments":{}}}"#,
        )
        .unwrap()
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(bad_resp["result"]["isError"], true);
        let payload: Value =
            serde_json::from_str(bad_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload["ok"], false);
        assert!(payload["error"].as_str().unwrap().contains("Target/Funs.lean"));
    }
}
