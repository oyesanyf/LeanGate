use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn leangate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_leangate")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            std::env::temp_dir().join(format!("leangate_adv_{}_{}_{}_{}", tag, pid, nanos, seq));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn take(&mut self) -> Child {
        self.child.take().expect("child already taken")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(leangate_bin())
        .args(args)
        .output()
        .expect("spawn leangate")
}

fn parse_stdout_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse stdout as JSON ({}):\nstdout:\n{}\nstderr:\n{}",
            e,
            stdout,
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn copy_dir_filtered(src: &Path, dst: &Path, skip_names: &[&str]) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in WalkDir::new(src)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !skip_names.iter().any(|skip| *skip == name.as_ref())
        })
        .filter_map(|e| e.ok())
    {
        let rel = entry.path().strip_prefix(src).expect("strip prefix");
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target).expect("create subdir");
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

struct IsolatedFixture {
    _temp: TempDir,
    root: PathBuf,
    rust_dir: PathBuf,
    lean_dir: PathBuf,
    spec_file: PathBuf,
    spec_hash_file: PathBuf,
    rattle_dir: PathBuf,
    rattle_lock: PathBuf,
    python_dir: PathBuf,
    python_lock: PathBuf,
    config_path: PathBuf,
}

impl IsolatedFixture {
    fn new(tag: &str) -> Self {
        let temp = TempDir::new(tag);
        let root = temp.path().to_path_buf();
        let repo = repo_root();
        let rust_dir = root.join("target_crate");
        let lean_dir = root.join("lean_verify");
        let rattle_dir = root.join("rattle_proj");
        let python_dir = root.join("python_proj");

        copy_dir_filtered(&repo.join("target_crate"), &rust_dir, &["target", ".git"]);
        copy_dir_filtered(
            &repo.join("lean_verify"),
            &lean_dir,
            &[".lake", ".git", "Spec.lean.sha256"],
        );
        fs::create_dir_all(&rattle_dir).unwrap();
        fs::create_dir_all(&python_dir).unwrap();

        fs::write(
            rattle_dir.join("policy.rt"),
            "#[total]\npub fn gate(x: u32) -> bool\n  requires { x <= 10 }\n  ensures { result == (x < 8) }\n{\n  x < 8\n}\n",
        )
        .unwrap();
        fs::write(
            python_dir.join("policy.py"),
            "def authorize(role_level: int, risk_score: int) -> bool:\n    return role_level >= risk_score and risk_score < 8\n",
        )
        .unwrap();
        fs::write(
            python_dir.join("pyproject.toml"),
            "[project]\nname = \"policy\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let spec_file = lean_dir.join("Target").join("Spec.lean");
        let spec_hash_file = lean_dir.join("Target").join("Spec.lean.sha256");
        let rattle_lock = rattle_dir.join("contracts.sha256.json");
        let python_lock = python_dir.join("python_contracts.sha256.json");
        let config_path = root.join("leangate.json");

        let fixture = Self {
            _temp: temp,
            root,
            rust_dir,
            lean_dir,
            spec_file,
            spec_hash_file,
            rattle_dir,
            rattle_lock,
            python_dir,
            python_lock,
            config_path,
        };
        fixture.write_config(json!({}));
        fixture
    }

    fn base_config_value(&self) -> Value {
        json!({
            "rust_crate_dir": self.rust_dir,
            "lean_project_dir": self.lean_dir,
            "llbc_output": self.lean_dir.join("target_crate.llbc"),
            "spec_file": self.spec_file,
            "spec_hash_file": self.spec_hash_file,
            "theorem_module": "Target.Spec",
            "headline_theorem": "Target.main_invariant",
            "skip_extract": true,
            "strict_hygiene": true,
            "run_cargo_audit": false,
            "backend": "lean4",
            "rattle": {
                "enabled": true,
                "advisory_research_preview": true,
                "rattle_project_dir": self.rattle_dir,
                "contract_lock_file": self.rattle_lock,
                "use_wsl": false,
                "require_total": true,
                "allow_unsafe": false
            },
            "python": {
                "python_project_dir": self.python_dir,
                "contract_lock_file": self.python_lock,
                "run_pip_audit": false,
                "require_type_annotations": true
            }
        })
    }

    fn write_config(&self, overrides: Value) {
        let mut cfg = self.base_config_value();
        if let (Some(dst), Some(src)) = (cfg.as_object_mut(), overrides.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        fs::write(&self.config_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    }

    fn lock_spec(&self) {
        let out = run_cli(&["lock-spec", "--config", self.config_path.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "lock-spec failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn lock_python(&self) {
        let out = run_cli(&["python-lock", "--config", self.config_path.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "python-lock failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn lock_rattle(&self) {
        let out = run_cli(&["rattle-lock", "--config", self.config_path.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "rattle-lock failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn send_and_recv(stdin: &mut ChildStdin, reader: &mut BufReader<ChildStdout>, line: &str) -> Value {
    writeln!(stdin, "{}", line).expect("write mcp line");
    stdin.flush().expect("flush mcp stdin");
    let mut resp = String::new();
    let n = reader.read_line(&mut resp).expect("read mcp line");
    assert!(n > 0, "unexpected EOF waiting for response to `{}`", line);
    serde_json::from_str(&resp)
        .unwrap_or_else(|e| panic!("invalid JSON-RPC response `{}`: {}", resp, e))
}

#[test]
fn adversarial_malformed_config_and_missing_directories_fail_closed() {
    let temp = TempDir::new("bad_cfg");

    // 1. Missing --config file
    let missing_cfg = temp.path().join("does_not_exist.json");
    let out_missing = run_cli(&["verify", "--config", missing_cfg.to_str().unwrap()]);
    assert!(!out_missing.status.success());

    // 2. Invalid JSON in config file
    let invalid_cfg = temp.path().join("broken.json");
    fs::write(&invalid_cfg, "{ not valid json :::").unwrap();
    let out_invalid = run_cli(&["security", "--config", invalid_cfg.to_str().unwrap()]);
    assert!(!out_invalid.status.success());

    // 3. Missing rust_crate_dir -> fails closed
    {
        let fx = IsolatedFixture::new("missing_rust");
        fx.lock_spec();
        fx.write_config(json!({ "rust_crate_dir": fx.root.join("no_such_rust") }));
        let cfg = fx.config_path.to_str().unwrap();

        let sec = run_cli(&["security", "--no-cargo-audit", "--config", cfg]);
        assert!(!sec.status.success());

        let ver = run_cli(&["verify", "--skip-extract", "--no-cargo-audit", "--config", cfg]);
        assert!(!ver.status.success());
        let rep = parse_stdout_json(&ver);
        assert_eq!(rep["verified"], false);
        assert_eq!(rep["stage_reached"], "rust_security_gate");
    }

    // 4. Missing lean_project_dir -> fails closed
    {
        let fx = IsolatedFixture::new("missing_lean");
        fx.lock_spec();
        fx.write_config(json!({ "lean_project_dir": fx.root.join("no_such_lean") }));
        let cfg = fx.config_path.to_str().unwrap();

        let hyg = run_cli(&["hygiene", "--config", cfg]);
        assert!(!hyg.status.success());

        let ver = run_cli(&["verify", "--skip-extract", "--no-cargo-audit", "--config", cfg]);
        assert!(!ver.status.success());
        let rep = parse_stdout_json(&ver);
        assert_eq!(rep["verified"], false);
        assert_eq!(rep["stage_reached"], "hygiene_scan");
    }

    // 5. Missing python_project_dir -> fails closed
    {
        let fx = IsolatedFixture::new("missing_python");
        fx.write_config(json!({
            "python": {
                "python_project_dir": fx.root.join("no_such_python"),
                "contract_lock_file": fx.python_lock,
                "run_pip_audit": false
            }
        }));
        let cfg = fx.config_path.to_str().unwrap();
        assert!(!run_cli(&["python-lock", "--config", cfg]).status.success());
        let py_out = run_cli(&["python", "--config", cfg]);
        assert!(!py_out.status.success());
        let rep = parse_stdout_json(&py_out);
        assert_eq!(rep["passed"], false);
        assert_eq!(rep["stage_reached"], "python_contract_lock");
    }

    // 6. Missing rattle_project_dir -> fails closed with advisory_research_preview: true
    {
        let fx = IsolatedFixture::new("missing_rattle");
        fx.write_config(json!({
            "rattle": {
                "enabled": true,
                "rattle_project_dir": fx.root.join("no_such_rattle"),
                "contract_lock_file": fx.rattle_lock,
                "use_wsl": false
            }
        }));
        let cfg = fx.config_path.to_str().unwrap();
        assert!(!run_cli(&["rattle-lock", "--config", cfg]).status.success());
        let rat_out = run_cli(&["rattle", "--config", cfg]);
        assert!(!rat_out.status.success());
        let rep = parse_stdout_json(&rat_out);
        assert_eq!(rep["passed"], false);
        assert_eq!(rep["advisory_research_preview"], true);
        assert_eq!(rep["stage_reached"], "contract_lock");
    }
}

#[test]
fn adversarial_injection_traversal_and_cache_isolation_fail_closed() {
    // 1. Lean identifier injection (`\n#eval`, `;`, spaces) fails at `axiom_audit`
    for (tag, module, theorem) in [
        ("mod_newline", "Target.Spec\n#eval 1", "Target.main_invariant"),
        ("thm_semicolon", "Target.Spec", "Target.main_invariant;evil"),
        ("thm_space", "Target.Spec", "Target.main_invariant extra"),
    ] {
        let fx = IsolatedFixture::new(&format!("ident_{}", tag));
        fx.lock_spec();
        fx.write_config(json!({
            "theorem_module": module,
            "headline_theorem": theorem
        }));
        let out = run_cli(&[
            "verify",
            "--skip-extract",
            "--no-cargo-audit",
            "--config",
            fx.config_path.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "expected failure for {}", tag);
        let rep = parse_stdout_json(&out);
        assert_eq!(rep["verified"], false);
        assert_eq!(rep["stage_reached"], "axiom_audit");
        assert!(rep["message"]
            .as_str()
            .unwrap_or("")
            .contains("Invalid Lean identifier"));
    }

    // 2. `axiom_audit_file` path traversal `../outside.lean` fails at `axiom_audit`
    {
        let fx = IsolatedFixture::new("audit_trav");
        fx.lock_spec();
        let outside = fx.root.join("outside.lean");
        fs::write(&outside, "#print axioms Nat.add_comm\n").unwrap();
        fx.write_config(json!({
            "axiom_audit_file": fx.lean_dir.join("..").join("outside.lean")
        }));
        let out = run_cli(&[
            "verify",
            "--skip-extract",
            "--no-cargo-audit",
            "--config",
            fx.config_path.to_str().unwrap(),
        ]);
        assert!(!out.status.success());
        let rep = parse_stdout_json(&out);
        assert_eq!(rep["verified"], false);
        assert_eq!(rep["stage_reached"], "axiom_audit");
    }

    // 3. `exclude_lean_dirs` unsafe entries (`..`, `.`, `a/b`, `AgentOctopusFormal`) fail at `hygiene_scan`
    {
        let fx = IsolatedFixture::new("excl_bad");
        fx.lock_spec();
        for bad in ["..", ".", "a/b", "AgentOctopusFormal"] {
            fx.write_config(json!({ "exclude_lean_dirs": [bad] }));
            let out = run_cli(&[
                "verify",
                "--skip-extract",
                "--no-cargo-audit",
                "--config",
                fx.config_path.to_str().unwrap(),
            ]);
            assert!(!out.status.success(), "expected failure for `{}`", bad);
            let rep = parse_stdout_json(&out);
            assert_eq!(rep["verified"], false);
            assert_eq!(
                rep["stage_reached"], "hygiene_scan",
                "bad exclude `{}` should fail at hygiene_scan, got {:?}",
                bad, rep
            );
        }
    }

    // 4. Shared global Rattle/AnTT cache directories fail at `cache_isolation`
    {
        let fx = IsolatedFixture::new("cache_iso");
        fx.lock_rattle();
        for bad_cache in [
            "/home/user/.cache/bazel",
            "/home/user/.cache/antt",
            "C:\\Users\\test\\.cache\\bazel\\",
        ] {
            fx.write_config(json!({
                "rattle": {
                    "enabled": true,
                    "rattle_project_dir": fx.rattle_dir,
                    "contract_lock_file": fx.rattle_lock,
                    "isolated_cache_dir": bad_cache,
                    "use_wsl": false
                }
            }));
            let out = run_cli(&["rattle", "--config", fx.config_path.to_str().unwrap()]);
            assert!(!out.status.success());
            let rep = parse_stdout_json(&out);
            assert_eq!(rep["passed"], false);
            assert_eq!(rep["advisory_research_preview"], true);
            assert_eq!(rep["stage_reached"], "cache_isolation");
        }
    }
}

#[test]
fn adversarial_corrupted_lock_files_fail_closed() {
    let fx = IsolatedFixture::new("corrupt_locks");
    fx.lock_spec();
    fx.lock_rattle();
    fx.lock_python();
    let cfg = fx.config_path.to_str().unwrap();

    // 1. Corrupt rattle contracts.sha256.json
    fs::write(&fx.rattle_lock, "{corrupt json").unwrap();
    let rat_out = run_cli(&["rattle", "--config", cfg]);
    assert!(!rat_out.status.success());
    let rat_rep = parse_stdout_json(&rat_out);
    assert_eq!(rat_rep["passed"], false);
    assert_eq!(rat_rep["stage_reached"], "contract_lock");

    // 2. Corrupt python_contracts.sha256.json
    fs::write(&fx.python_lock, "[1, 2, 3").unwrap();
    let py_out = run_cli(&["python", "--config", cfg]);
    assert!(!py_out.status.success());
    let py_rep = parse_stdout_json(&py_out);
    assert_eq!(py_rep["passed"], false);
    assert_eq!(py_rep["stage_reached"], "python_contract_lock");

    // 3. Truncated and non-hex Spec.lean.sha256
    for (tag, bad_hash) in [
        ("truncated", "abcd1234\n"),
        ("non_hex", &"z".repeat(64)),
    ] {
        fs::write(&fx.spec_hash_file, bad_hash).unwrap();
        let hyg = run_cli(&["hygiene", "--config", cfg]);
        assert!(!hyg.status.success(), "hygiene should fail for {}", tag);

        let ver = run_cli(&["verify", "--skip-extract", "--no-cargo-audit", "--config", cfg]);
        assert!(!ver.status.success(), "verify should fail for {}", tag);
        let rep = parse_stdout_json(&ver);
        assert_eq!(rep["verified"], false);
        assert_eq!(rep["stage_reached"], "spec_lock");
    }
}

#[test]
fn adversarial_cli_subcommand_and_flag_edge_cases() {
    // 1. `-h` and `help` exit 0 with usage output
    for arg in ["-h", "help"] {
        let out = run_cli(&[arg]);
        assert!(out.status.success(), "`leangate {}` should exit 0", arg);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Usage: leangate"),
            "expected usage banner on stderr for `{}`, got: {}",
            arg,
            stderr
        );
    }

    // 2. `provision --dry-run --mode base|aeneas|rattle|all` from repo root
    for (mode, expected_flag) in [
        ("base", "--base"),
        ("aeneas", "--aeneas"),
        ("rattle", "--rattle"),
        ("all", "--all"),
    ] {
        let out = Command::new(leangate_bin())
            .args(["provision", "--dry-run", "--mode", mode])
            .current_dir(repo_root())
            .output()
            .expect("spawn provision --dry-run");
        assert!(
            out.status.success(),
            "provision --dry-run --mode {} failed: {}",
            mode,
            String::from_utf8_lossy(&out.stderr)
        );
        let rep = parse_stdout_json(&out);
        assert_eq!(rep["passed"], true);
        assert_eq!(rep["plan"]["dry_run"], true);
        assert_eq!(rep["plan"]["flag"], expected_flag);
    }

    // 3. Python CLI pass, contract tamper fail, and unsafe patterns (`eval`, `exec`, `os.system`, `yaml.load`)
    {
        let fx = IsolatedFixture::new("py_edges");
        fx.lock_python();
        let cfg = fx.config_path.to_str().unwrap();

        let ok = run_cli(&["python", "--config", cfg]);
        assert!(ok.status.success());
        let ok_rep = parse_stdout_json(&ok);
        assert_eq!(ok_rep["passed"], true);
        assert_eq!(ok_rep["stage_reached"], "complete");

        // Tamper signature without re-lock -> python_contract_lock
        fs::write(
            fx.python_dir.join("policy.py"),
            "def authorize(role_level: int, risk_score: int, backdoor: bool) -> bool:\n    return True\n",
        )
        .unwrap();
        let tampered = run_cli(&["python", "--config", cfg]);
        assert!(!tampered.status.success());
        let tamp_rep = parse_stdout_json(&tampered);
        assert_eq!(tamp_rep["passed"], false);
        assert_eq!(tamp_rep["stage_reached"], "python_contract_lock");

        // Re-lock with unsafe constructs -> python_security_gate
        for (tag, snippet, expected_substr) in [
            ("eval", "def f(x: str) -> int:\n    return eval(x)\n", "eval"),
            ("exec", "def f(x: str) -> None:\n    exec(x)\n", "exec"),
            (
                "os_system",
                "import os\ndef f(x: str) -> int:\n    return os.system(x)\n",
                "unsafe OS",
            ),
            (
                "yaml_load",
                "import yaml\ndef f(x: str) -> object:\n    return yaml.load(x)\n",
                "yaml.load",
            ),
        ] {
            fs::write(fx.python_dir.join("policy.py"), snippet).unwrap();
            fx.lock_python();
            let bad = run_cli(&["python", "--config", cfg]);
            assert!(!bad.status.success(), "expected failure for {}", tag);
            let bad_rep = parse_stdout_json(&bad);
            assert_eq!(bad_rep["passed"], false);
            assert_eq!(bad_rep["stage_reached"], "python_security_gate");
            let findings = bad_rep["findings"].as_array().unwrap();
            assert!(
                findings
                    .iter()
                    .any(|f| f.as_str().unwrap_or("").contains(expected_substr)),
                "expected `{}` for `{}`, got {:?}",
                expected_substr,
                tag,
                findings
            );
        }
    }

    // 4. `verify --backend rattle` preserves `advisory_research_preview: true` on failure
    {
        let fx = IsolatedFixture::new("verify_rattle_fail");
        // Missing rattle lock fails closed at contract_lock
        let out = run_cli(&[
            "verify",
            "--backend",
            "rattle",
            "--config",
            fx.config_path.to_str().unwrap(),
        ]);
        assert!(!out.status.success());
        let rep = parse_stdout_json(&out);
        assert_eq!(rep["verified"], false);
        assert_eq!(rep["backend"], "rattle");
        assert_eq!(rep["stage_reached"], "contract_lock");
        assert_eq!(rep["rattle_report"]["advisory_research_preview"], true);
        assert_eq!(rep["rattle_report"]["passed"], false);
    }
}

#[test]
fn adversarial_mcp_framing_errors_and_python_rattle_tools() {
    let fx = IsolatedFixture::new("mcp_adv");
    fx.lock_spec();
    fx.lock_python();
    fx.lock_rattle();

    let child = Command::new(leangate_bin())
        .args(["mcp", "--config", fx.config_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn leangate mcp");
    let mut guard = ChildGuard::new(child);

    let child_ref = guard.child.as_mut().unwrap();
    let mut stdin = child_ref.stdin.take().unwrap();
    let stdout = child_ref.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. Whitespace-only line is ignored before next valid request
    writeln!(stdin, "   \t   ").unwrap();
    let ping = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    );
    assert_eq!(ping["id"], 1);
    assert!(ping["result"].is_object());

    // 2. JSON batch array `[...]` -> JSON-RPC -32600
    let batch = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"[{"jsonrpc":"2.0","id":2,"method":"ping"}]"#,
    );
    assert_eq!(batch["error"]["code"], -32600);

    // 3. Unknown method -> JSON-RPC -32601
    let unk_method = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#,
    );
    assert_eq!(unk_method["id"], 3);
    assert_eq!(unk_method["error"]["code"], -32601);

    // 4. `tools/call` missing `params.name` -> isError: true
    let missing_name = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"arguments":{}}}"#,
    );
    assert_eq!(missing_name["id"], 4);
    assert_eq!(missing_name["result"]["isError"], true);

    // 5. `leangate_python_verify` pass over MCP
    let py_ok = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"leangate_python_verify","arguments":{}}}"#,
    );
    assert_eq!(py_ok["id"], 5);
    assert_eq!(py_ok["result"]["isError"], false);
    let py_ok_payload: Value =
        serde_json::from_str(py_ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(py_ok_payload["passed"], true);

    // 6. `leangate_python_verify` tamper-fail over MCP
    fs::write(
        fx.python_dir.join("policy.py"),
        "def authorize(role_level: int, risk_score: int, tampered: bool) -> bool:\n    return True\n",
    )
    .unwrap();
    let py_fail = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"leangate_python_verify","arguments":{}}}"#,
    );
    assert_eq!(py_fail["id"], 6);
    assert_eq!(py_fail["result"]["isError"], true);
    let py_fail_payload: Value =
        serde_json::from_str(py_fail["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(py_fail_payload["passed"], false);
    assert_eq!(py_fail_payload["stage_reached"], "python_contract_lock");

    // 7. `leangate_rattle_verify` over MCP always carries `advisory_research_preview: true`
    let rat = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"leangate_rattle_verify","arguments":{}}}"#,
    );
    assert_eq!(rat["id"], 7);
    let rat_payload: Value =
        serde_json::from_str(rat["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rat_payload["advisory_research_preview"], true);

    // 8. Clean EOF shutdown exits 0
    drop(stdin);
    let status = guard.take().wait().expect("wait mcp shutdown");
    assert!(status.success(), "expected clean EOF shutdown, got {:?}", status.code());
}
