use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
        let path = std::env::temp_dir().join(format!("leangate_it_{}_{}_{}_{}", tag, pid, nanos, seq));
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
        let rel = entry
            .path()
            .strip_prefix(src)
            .expect("strip prefix from walkdir entry");
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target).expect("create copied subdir");
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).expect("create copied parent dir");
            }
            fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

fn write_config(
    config_path: &Path,
    rust_crate_dir: &Path,
    lean_project_dir: &Path,
    spec_file: &Path,
    spec_hash_file: &Path,
) {
    let cfg = json!({
        "rust_crate_dir": rust_crate_dir,
        "lean_project_dir": lean_project_dir,
        "llbc_output": lean_project_dir.join("target_crate.llbc"),
        "spec_file": spec_file,
        "spec_hash_file": spec_hash_file,
        "theorem_module": "Target.Spec",
        "headline_theorem": "Target.main_invariant",
        "strict_hygiene": true,
        "run_cargo_audit": false
    });
    fs::write(
        config_path,
        serde_json::to_string_pretty(&cfg).expect("serialize config"),
    )
    .expect("write config json");
}

struct IsolatedProject {
    _temp: TempDir,
    config_path: PathBuf,
    spec_file: PathBuf,
    spec_hash_file: PathBuf,
}

impl IsolatedProject {
    fn new(tag: &str) -> Self {
        let temp = TempDir::new(tag);
        let root = repo_root();
        let rust_dir = temp.path().join("target_crate");
        let lean_dir = temp.path().join("lean_verify");

        copy_dir_filtered(&root.join("target_crate"), &rust_dir, &["target", ".git"]);
        copy_dir_filtered(
            &root.join("lean_verify"),
            &lean_dir,
            &[".lake", ".git", "Spec.lean.sha256"],
        );

        let spec_file = lean_dir.join("Target").join("Spec.lean");
        let spec_hash_file = lean_dir.join("Target").join("Spec.lean.sha256");
        let config_path = temp.path().join("leangate.json");
        write_config(&config_path, &rust_dir, &lean_dir, &spec_file, &spec_hash_file);

        Self {
            _temp: temp,
            config_path,
            spec_file,
            spec_hash_file,
        }
    }

    fn lock_spec(&self) {
        let out = run_cli(&["lock-spec", "--config", self.config_path.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "lock-spec failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(leangate_bin())
        .args(args)
        .output()
        .expect("spawn leangate binary")
}

fn filtered_path_without(excluded_bins: &[&str]) -> std::ffi::OsString {
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let kept: Vec<PathBuf> = std::env::split_paths(&existing)
        .filter(|dir| {
            !excluded_bins.iter().any(|bin| {
                dir.join(bin).is_file() || dir.join(format!("{}.exe", bin)).is_file()
            })
        })
        .collect();
    std::env::join_paths(kept).expect("join filtered PATH")
}

fn run_cli_isolated(args: &[&str], excluded_bins: &[&str]) -> Output {
    Command::new(leangate_bin())
        .args(args)
        .env("PATH", filtered_path_without(excluded_bins))
        .output()
        .expect("spawn leangate binary with isolated PATH")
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

fn sha256_hex(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for sha256");
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    format!("{:x}", hasher.finalize())
}

#[test]
fn cli_doctor_and_global_flag_parsing() {
    let out = run_cli(&["doctor"]);
    assert!(
        out.status.success(),
        "doctor exited with {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_stdout_json(&out);
    let tools = doc["tools"].as_array().expect("doctor tools array");

    for required_tool in ["rustc", "cargo", "elan", "lake", "lean"] {
        let entry = tools
            .iter()
            .find(|t| t["tool"].as_str() == Some(required_tool))
            .unwrap_or_else(|| panic!("missing tool `{}` in doctor output", required_tool));
        assert!(entry["healthy"].is_boolean(), "missing healthy bool on {}", required_tool);
        assert!(
            entry.as_object().unwrap().contains_key("exit_code"),
            "missing exit_code field on {}",
            required_tool
        );
        assert!(entry["found"].is_boolean(), "missing found bool on {}", required_tool);
    }

    if cfg!(windows) {
        let wsl = doc.get("wsl_lean").expect("wsl_lean object on Windows");
        assert!(wsl["available"].is_boolean());
        assert!(wsl["healthy"].is_boolean());
        assert!(wsl.as_object().unwrap().contains_key("exit_code"));
    }

    // Global flag `--config <path>` before subcommand succeeds
    let proj = IsolatedProject::new("global_flags");
    proj.lock_spec();
    let cfg_str = proj.config_path.to_str().unwrap();
    let verify_out = run_cli(&["--config", cfg_str, "verify", "--skip-extract"]);
    assert!(
        verify_out.status.success(),
        "verify with --config before subcommand failed: stderr={}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let report = parse_stdout_json(&verify_out);
    assert_eq!(report["verified"], true);
    assert_eq!(report["stage_reached"], "complete");

    // Missing `--config` value and unknown flags exit non-zero
    let missing_val = run_cli(&["--config"]);
    assert!(!missing_val.status.success());

    let unknown_flag = run_cli(&["--definitely-unknown-flag"]);
    assert!(!unknown_flag.status.success());

    let unknown_after = run_cli(&["doctor", "--definitely-unknown-flag"]);
    assert!(!unknown_after.status.success());
}

#[test]
fn cli_lock_spec_and_hygiene_on_isolated_lean_copy() {
    let proj = IsolatedProject::new("lock_and_hyg");
    let cfg_str = proj.config_path.to_str().unwrap();

    let lock_out = run_cli(&["lock-spec", "--config", cfg_str]);
    assert!(
        lock_out.status.success(),
        "lock-spec failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );

    assert!(proj.spec_hash_file.is_file());
    let recorded = fs::read_to_string(&proj.spec_hash_file)
        .expect("read lock file")
        .trim()
        .to_ascii_lowercase();
    let actual = sha256_hex(&proj.spec_file);
    assert_eq!(recorded, actual, "sha256 lock file mismatch");

    let hyg_out = run_cli(&["hygiene", "--config", cfg_str]);
    assert!(
        hyg_out.status.success(),
        "hygiene failed: {}",
        String::from_utf8_lossy(&hyg_out.stderr)
    );
    let hyg_json = parse_stdout_json(&hyg_out);
    assert_eq!(hyg_json["ok"], true);
    assert!(hyg_json["scanned_files"].as_u64().unwrap_or(0) >= 5);
}

#[test]
fn cli_security_passes_target_crate_and_fails_closed_on_unsafe_variants() {
    // Pass on repository `./target_crate` (read-only) with `--no-cargo-audit`
    let pass_temp = TempDir::new("sec_pass");
    let pass_cfg = pass_temp.path().join("cfg.json");
    let target_crate = repo_root().join("target_crate");
    let lean_dir = repo_root().join("lean_verify");
    write_config(
        &pass_cfg,
        &target_crate,
        &lean_dir,
        &lean_dir.join("Target").join("Spec.lean"),
        &lean_dir.join("Target").join("Spec.lean.sha256"),
    );

    let pass_out = run_cli(&[
        "security",
        "--config",
        pass_cfg.to_str().unwrap(),
        "--no-cargo-audit",
    ]);
    assert!(
        pass_out.status.success(),
        "expected target_crate security pass: stdout={} stderr={}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_json = parse_stdout_json(&pass_out);
    assert_eq!(pass_json["passed"], true);
    assert!(pass_json["scanned_files"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(pass_json["static_findings"].as_array().unwrap().len(), 0);

    // Fail closed on temp crates with forbidden constructs
    let cases: [(&str, &str, Option<&str>, &str); 7] = [
        (
            "unsafe_block",
            "pub fn f() { unsafe { } }\n",
            None,
            "unsafe block",
        ),
        (
            "raw_pointer",
            "pub fn f(x: u8) -> *const u8 { &x as *const u8 }\n",
            None,
            "raw pointer",
        ),
        (
            "command_new",
            "use std::process::Command;\npub fn f() { let _ = Command::new(\"id\"); }\n",
            None,
            "Command::new",
        ),
        (
            "extern_system_no_mangle",
            "#[no_mangle]\npub extern \"system\" fn evil() {}\n",
            None,
            "raw FFI boundary",
        ),
        (
            "raw_string_and_unsafe",
            "pub fn f() { let _s = r\"\\\"; unsafe { } }\n",
            None,
            "unsafe block",
        ),
        (
            "byte_char_and_unsafe",
            "pub fn f() { let _c = b'\"'; unsafe { } }\n",
            None,
            "unsafe block",
        ),
        (
            "unsafe_build_rs",
            "pub fn safe_only() -> u32 { 1 }\n",
            Some("fn main() { unsafe { } }\n"),
            "unsafe block",
        ),
    ];

    for (name, lib_code, build_rs_opt, expected_substr) in cases {
        let temp = TempDir::new(&format!("sec_fail_{}", name));
        let crate_dir = temp.path().join("crate");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"bad_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(crate_dir.join("src").join("lib.rs"), lib_code).unwrap();
        if let Some(build_rs) = build_rs_opt {
            fs::write(crate_dir.join("build.rs"), build_rs).unwrap();
        }

        let cfg_path = temp.path().join("cfg.json");
        write_config(
            &cfg_path,
            &crate_dir,
            &lean_dir,
            &lean_dir.join("Target").join("Spec.lean"),
            &lean_dir.join("Target").join("Spec.lean.sha256"),
        );

        let out = run_cli(&[
            "security",
            "--config",
            cfg_path.to_str().unwrap(),
            "--no-cargo-audit",
        ]);
        assert!(
            !out.status.success(),
            "expected security failure for `{}`",
            name
        );
        let report = parse_stdout_json(&out);
        assert_eq!(report["passed"], false, "expected passed=false for {}", name);
        let findings = report["static_findings"].as_array().unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.as_str().unwrap_or("").contains(expected_substr)),
            "expected `{}` in findings for `{}`, got {:?}",
            expected_substr,
            name,
            findings
        );
    }
}

#[test]
fn cli_hygiene_fails_closed_and_handles_clean_char_literal() {
    let dummy_crate = repo_root().join("target_crate");

    // 1. Forbidden Lean constructs must fail closed
    let bad_cases = [
        ("sorry", "theorem t : True := by sorry\n"),
        ("native_decide", "theorem t : 1 = 1 := by native_decide\n"),
        ("multiline_partial_def", "partial\ndef loop : Nat := loop\n"),
        ("multiline_attr_axiom", "@[simp]\naxiom cheat : False\n"),
    ];

    for (name, lean_src) in bad_cases {
        let temp = TempDir::new(&format!("hyg_bad_{}", name));
        let lean_dir = temp.path().join("lean_proj");
        fs::create_dir_all(&lean_dir).unwrap();
        let spec_file = lean_dir.join("Spec.lean");
        let spec_hash = lean_dir.join("Spec.lean.sha256");
        fs::write(&spec_file, lean_src).unwrap();

        let cfg_path = temp.path().join("cfg.json");
        write_config(&cfg_path, &dummy_crate, &lean_dir, &spec_file, &spec_hash);
        let cfg_str = cfg_path.to_str().unwrap();

        let lock_out = run_cli(&["lock-spec", "--config", cfg_str]);
        assert!(lock_out.status.success(), "lock-spec failed for {}", name);

        let hyg_out = run_cli(&["hygiene", "--config", cfg_str]);
        assert!(
            !hyg_out.status.success(),
            "expected hygiene failure for `{}`",
            name
        );
        let stderr = String::from_utf8_lossy(&hyg_out.stderr);
        assert!(
            stderr.contains("Hygiene violation"),
            "expected Hygiene violation in stderr for `{}`, got: {}",
            name,
            stderr
        );
    }

    // 2. Empty Lean dir (0 `.lean` files) must fail closed
    {
        let temp = TempDir::new("hyg_empty_dir");
        let empty_lean_dir = temp.path().join("empty_lean");
        fs::create_dir_all(&empty_lean_dir).unwrap();
        let external_spec = temp.path().join("Spec.lean");
        let external_hash = temp.path().join("Spec.lean.sha256");
        fs::write(&external_spec, "theorem ok : True := trivial\n").unwrap();

        let cfg_path = temp.path().join("cfg.json");
        write_config(
            &cfg_path,
            &dummy_crate,
            &empty_lean_dir,
            &external_spec,
            &external_hash,
        );
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
        let empty_out = run_cli(&["hygiene", "--config", cfg_str]);
        assert!(
            !empty_out.status.success(),
            "expected empty lean dir to fail closed"
        );
        let stderr = String::from_utf8_lossy(&empty_out.stderr);
        assert!(
            stderr.contains("No .lean files found"),
            "expected 'No .lean files found', got: {}",
            stderr
        );
    }

    // 3. Clean `'"'` char-literal case must pass hygiene
    {
        let temp = TempDir::new("hyg_char_literal_clean");
        let lean_dir = temp.path().join("lean_proj");
        fs::create_dir_all(&lean_dir).unwrap();
        let spec_file = lean_dir.join("Spec.lean");
        let spec_hash = lean_dir.join("Spec.lean.sha256");
        fs::write(
            &spec_file,
            "def quoteChar : Char := '\"'\n-- sorry in comment\ndef s := \"axiom in string\"\ntheorem clean_ok : True := trivial\n",
        )
        .unwrap();

        let cfg_path = temp.path().join("cfg.json");
        write_config(&cfg_path, &dummy_crate, &lean_dir, &spec_file, &spec_hash);
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
        let clean_out = run_cli(&["hygiene", "--config", cfg_str]);
        assert!(
            clean_out.status.success(),
            "expected clean char-literal Lean file to pass hygiene: {}",
            String::from_utf8_lossy(&clean_out.stderr)
        );
        let clean_json = parse_stdout_json(&clean_out);
        assert_eq!(clean_json["ok"], true);
        assert_eq!(clean_json["scanned_files"], 1);
    }
}

#[test]
fn cli_tamper_detection_blocks_hygiene_and_verify() {
    let proj = IsolatedProject::new("tamper");
    proj.lock_spec();
    let cfg_str = proj.config_path.to_str().unwrap();

    // Mutate Spec.lean after locking
    let mut spec = fs::read_to_string(&proj.spec_file).expect("read Spec.lean");
    spec.push_str("\n-- tampered line\n");
    fs::write(&proj.spec_file, spec).expect("write tampered Spec.lean");

    let hyg_out = run_cli(&["hygiene", "--config", cfg_str]);
    assert!(!hyg_out.status.success(), "hygiene must fail on tampered Spec.lean");
    let hyg_err = String::from_utf8_lossy(&hyg_out.stderr);
    assert!(
        hyg_err.contains("tampered"),
        "expected 'tampered' in hygiene stderr, got: {}",
        hyg_err
    );

    let verify_out = run_cli(&[
        "verify",
        "--skip-extract",
        "--no-cargo-audit",
        "--config",
        cfg_str,
    ]);
    assert_eq!(verify_out.status.code(), Some(1));
    let report = parse_stdout_json(&verify_out);
    assert_eq!(report["verified"], false);
    assert_eq!(report["stage_reached"], "spec_lock");
    let msg = report["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("tampered"),
        "expected 'tampered' in verify message, got: {}",
        msg
    );
}

#[test]
fn cli_verify_skip_extract_succeeds_end_to_end() {
    let proj = IsolatedProject::new("verify_skip_extract");
    proj.lock_spec();
    let cfg_str = proj.config_path.to_str().unwrap();

    let out = run_cli(&[
        "verify",
        "--skip-extract",
        "--no-cargo-audit",
        "--config",
        cfg_str,
    ]);
    assert!(
        out.status.success(),
        "verify --skip-extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_stdout_json(&out);
    assert_eq!(report["verified"], true);
    assert_eq!(report["stage_reached"], "complete");
    assert_eq!(report["extraction_skipped"], true);

    let allowed = ["propext", "Classical.choice", "Quot.sound"];
    let axioms = report["axioms_used"].as_array().expect("axioms_used array");
    for ax in axioms {
        let s = ax.as_str().expect("axiom string");
        assert!(
            allowed.contains(&s),
            "unexpected axiom `{}` in {:?}",
            s,
            axioms
        );
    }
}

#[test]
fn cli_verify_without_skip_extract_fails_closed_at_charon_aeneas() {
    let proj = IsolatedProject::new("verify_no_skip");
    proj.lock_spec();
    let cfg_str = proj.config_path.to_str().unwrap();

    // Isolate PATH so `charon` / `aeneas` are deterministically absent even if provisioned in ~/.local/bin.
    let doc = parse_stdout_json(&run_cli_isolated(&["doctor"], &["charon", "aeneas"]));
    let charon_found = doc["tools"]
        .as_array()
        .and_then(|arr| arr.iter().find(|t| t["tool"].as_str() == Some("charon")))
        .and_then(|t| t["found"].as_bool())
        .unwrap_or(false);
    assert!(
        !charon_found,
        "charon must be absent when excluded from isolated PATH"
    );

    let out = run_cli_isolated(
        &["verify", "--no-cargo-audit", "--config", cfg_str],
        &["charon", "aeneas"],
    );
    assert_eq!(out.status.code(), Some(1));
    let report = parse_stdout_json(&out);
    assert_eq!(report["verified"], false);
    assert_eq!(report["stage_reached"], "charon_aeneas");
    assert_eq!(report["extraction_skipped"], false);
}

fn send_and_recv(
    stdin: &mut ChildStdin,
    reader: &mut BufReader<ChildStdout>,
    line: &str,
) -> Value {
    writeln!(stdin, "{}", line).expect("write request line");
    stdin.flush().expect("flush request");
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).expect("read response line");
    assert!(n > 0, "unexpected EOF waiting for response to `{}`", line);
    serde_json::from_str(&resp_line)
        .unwrap_or_else(|e| panic!("invalid JSON response `{}`: {}", resp_line, e))
}

#[test]
fn mcp_stdio_jsonrpc_protocol_and_tools() {
    let proj = IsolatedProject::new("mcp_stdio");
    proj.lock_spec();

    let child = Command::new(leangate_bin())
        .args(["mcp", "--config", proj.config_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn leangate mcp");
    let mut guard = ChildGuard::new(child);

    let child_ref = guard.child.as_mut().unwrap();
    let mut stdin = child_ref.stdin.take().expect("mcp stdin");
    let stdout = child_ref.stdout.take().expect("mcp stdout");
    let mut reader = BufReader::new(stdout);

    // 1. initialize (id 1)
    let init = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    );
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert_eq!(init["result"]["serverInfo"]["name"], "leangate");

    // 2. notifications/initialized (no id -> zero output lines), followed by ping (id 2)
    writeln!(
        stdin,
        "{}",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
    )
    .expect("write notification");
    writeln!(stdin, "{}", r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#).expect("write ping");
    stdin.flush().expect("flush notification + ping");
    let mut next_line = String::new();
    let n = reader.read_line(&mut next_line).expect("read ping line");
    assert!(n > 0, "unexpected EOF on ping");
    let ping_resp: Value = serde_json::from_str(&next_line).expect("parse ping json");
    assert_eq!(
        ping_resp["id"], 2,
        "notifications/initialized must emit zero lines before ping response"
    );
    assert!(ping_resp["result"].is_object());

    // 3. tools/list (id 3)
    let list = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    );
    assert_eq!(list["id"], 3);
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(tools.len(), 7);
    for expected in [
        "leangate_verify",
        "leangate_security_scan",
        "leangate_check_hygiene",
        "leangate_audit_axioms",
        "leangate_rattle_verify",
        "leangate_python_verify",
        "leangate_bend_verify",
    ] {
        assert!(names.contains(&expected), "missing tool `{}`", expected);
    }
    assert!(!names.contains(&"leangate_lock_spec"));
    assert!(!names.contains(&"leangate_rattle_lock"));
    assert!(!names.contains(&"leangate_python_lock"));
    assert!(!names.contains(&"leangate_bend_lock"));
    assert!(!names.contains(&"leangate_provision"));

    // 4. tools/call leangate_security_scan (id 4)
    let sec = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"leangate_security_scan","arguments":{}}}"#,
    );
    assert_eq!(sec["id"], 4);
    assert_eq!(sec["result"]["isError"], false);
    let sec_payload: Value =
        serde_json::from_str(sec["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sec_payload["passed"], true);

    // 5. tools/call leangate_check_hygiene (id 5)
    let hyg = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"leangate_check_hygiene","arguments":{}}}"#,
    );
    assert_eq!(hyg["id"], 5);
    assert_eq!(hyg["result"]["isError"], false);
    let hyg_payload: Value =
        serde_json::from_str(hyg["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(hyg_payload["ok"], true);

    // 6. tools/call leangate_verify with skip_extract: true (id 6)
    let ver = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"leangate_verify","arguments":{"skip_extract":true}}}"#,
    );
    assert_eq!(ver["id"], 6);
    assert_eq!(ver["result"]["isError"], false);
    let ver_payload: Value =
        serde_json::from_str(ver["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ver_payload["verified"], true);
    assert_eq!(ver_payload["stage_reached"], "complete");

    // 7. tools/call unknown tool -> isError: true
    let unk = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}"#,
    );
    assert_eq!(unk["id"], 7);
    assert_eq!(unk["result"]["isError"], true);

    // 8. Malformed JSON -> -32700
    let parse_err = send_and_recv(&mut stdin, &mut reader, "{not valid json");
    assert_eq!(parse_err["error"]["code"], -32700);

    // 9. Invalid JSON-RPC requests -> -32600
    let missing_method = send_and_recv(&mut stdin, &mut reader, r#"{"jsonrpc":"2.0","id":8}"#);
    assert_eq!(missing_method["id"], 8);
    assert_eq!(missing_method["error"]["code"], -32600);

    let non_str_method = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":9,"method":123}"#,
    );
    assert_eq!(non_str_method["id"], 9);
    assert_eq!(non_str_method["error"]["code"], -32600);

    let bad_version = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"1.0","id":10,"method":"ping"}"#,
    );
    assert_eq!(bad_version["id"], 10);
    assert_eq!(bad_version["error"]["code"], -32600);

    // 10. leangate_verify on tampered Spec.lean -> isError: true, stage_reached: "spec_lock"
    let mut spec = fs::read_to_string(&proj.spec_file).expect("read Spec.lean");
    spec.push_str("\n-- mcp tamper test\n");
    fs::write(&proj.spec_file, spec).expect("tamper Spec.lean");

    let tampered = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"leangate_verify","arguments":{"skip_extract":true}}}"#,
    );
    assert_eq!(tampered["id"], 11);
    assert_eq!(tampered["result"]["isError"], true);
    let tampered_payload: Value =
        serde_json::from_str(tampered["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(tampered_payload["verified"], false);
    assert_eq!(tampered_payload["stage_reached"], "spec_lock");
    assert!(tampered_payload["message"]
        .as_str()
        .unwrap_or("")
        .contains("tampered"));

    // Close stdin and verify server exits cleanly
    drop(stdin);
    let status = guard.take().wait().expect("wait for mcp child");
    assert!(status.success(), "mcp server exited with {:?}", status.code());
}

#[test]
fn cli_relative_config_paths_resolve_against_config_parent_from_other_cwd() {
    let temp = TempDir::new("rel_cfg");
    let nested = temp.path().join("nested").join("formal");
    let rust_dir = nested.join("rust_kernel");
    let other_cwd = temp.path().join("elsewhere");
    fs::create_dir_all(&other_cwd).unwrap();

    let root = repo_root();
    copy_dir_filtered(&root.join("target_crate"), &rust_dir, &["target", ".git"]);
    copy_dir_filtered(
        &root.join("lean_verify"),
        &nested,
        &[".lake", ".git", "Spec.lean.sha256"],
    );

    let audit_file = nested.join("Target").join("AxiomAudit.lean");
    fs::write(
        &audit_file,
        "import Target.Spec\n#print axioms Target.main_invariant\n#print axioms Target.fail_closed_denial\n",
    )
    .unwrap();

    let cfg_path = nested.join("leangate.json");
    let cfg = json!({
        "rust_crate_dir": "./rust_kernel",
        "lean_project_dir": ".",
        "llbc_output": "./.lake/extract/out.llbc",
        "aeneas_output_dir": "./.lake/extract/lean",
        "spec_file": "./Target/Spec.lean",
        "spec_hash_file": "./Target/Spec.lean.sha256",
        "theorem_module": "Target.Spec",
        "headline_theorem": "Target.main_invariant",
        "axiom_audit_file": "./Target/AxiomAudit.lean",
        "exclude_lean_dirs": ["mathlib_ext"],
        "skip_extract": true,
        "strict_hygiene": true,
        "run_cargo_audit": false
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    let lock_out = Command::new(leangate_bin())
        .args(["lock-spec", "--config", cfg_str])
        .current_dir(&other_cwd)
        .output()
        .expect("spawn lock-spec");
    assert!(
        lock_out.status.success(),
        "lock-spec failed from unrelated cwd: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(nested.join("Target").join("Spec.lean.sha256").is_file());

    let verify_out = Command::new(leangate_bin())
        .args(["verify", "--config", cfg_str])
        .current_dir(&other_cwd)
        .output()
        .expect("spawn verify");
    assert!(
        verify_out.status.success(),
        "verify with relative config failed from unrelated cwd: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let report = parse_stdout_json(&verify_out);
    assert_eq!(report["verified"], true);
    assert_eq!(report["stage_reached"], "complete");
    assert_eq!(report["extraction_skipped"], true);
}

#[test]
fn cli_exclude_lean_dirs_allows_excluded_and_fails_closed_on_invalid_or_non_excluded() {
    let temp = TempDir::new("exclude_dirs");
    let dummy_crate = repo_root().join("target_crate");
    let lean_dir = temp.path().join("lean_proj");
    let core_dir = lean_dir.join("AgentOctopusFormal");
    let ext_dir = lean_dir.join("mathlib_ext");
    fs::create_dir_all(&core_dir).unwrap();
    fs::create_dir_all(&ext_dir).unwrap();

    let spec_file = core_dir.join("Spec.lean");
    let spec_hash = core_dir.join("Spec.lean.sha256");
    fs::write(&spec_file, "theorem clean_core : True := trivial\n").unwrap();
    fs::write(ext_dir.join("External.lean"), "theorem ext_wip : True := by sorry\n").unwrap();

    let write_excl_cfg = |cfg_path: &Path, excludes: &[&str]| {
        let cfg = json!({
            "rust_crate_dir": dummy_crate,
            "lean_project_dir": lean_dir,
            "llbc_output": lean_dir.join("out.llbc"),
            "spec_file": spec_file,
            "spec_hash_file": spec_hash,
            "exclude_lean_dirs": excludes,
            "strict_hygiene": true,
            "run_cargo_audit": false
        });
        fs::write(cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    };

    let ok_cfg = temp.path().join("ok.json");
    write_excl_cfg(&ok_cfg, &["mathlib_ext"]);
    assert!(run_cli(&["lock-spec", "--config", ok_cfg.to_str().unwrap()]).status.success());

    // Excluded dir containing `sorry` passes hygiene
    let ok_hyg = run_cli(&["hygiene", "--config", ok_cfg.to_str().unwrap()]);
    assert!(
        ok_hyg.status.success(),
        "expected mathlib_ext exclusion to pass: {}",
        String::from_utf8_lossy(&ok_hyg.stderr)
    );

    // Invalid exclude_lean_dirs entries must fail closed
    for bad in ["", ".", "..", "a/b", "a\\b", "AgentOctopusFormal"] {
        let bad_cfg = temp.path().join("bad_excl.json");
        write_excl_cfg(&bad_cfg, &[bad]);
        let out = run_cli(&["hygiene", "--config", bad_cfg.to_str().unwrap()]);
        assert!(
            !out.status.success(),
            "expected invalid exclude_lean_dirs `{}` to fail closed",
            bad
        );
    }

    // Non-excluded Lean file with `sorry` must still fail closed
    let non_excl = core_dir.join("Sneaky.lean");
    fs::write(&non_excl, "theorem sneak : True := by sorry\n").unwrap();
    let fail_hyg = run_cli(&["hygiene", "--config", ok_cfg.to_str().unwrap()]);
    assert!(
        !fail_hyg.status.success(),
        "non-excluded Lean file with sorry must fail hygiene"
    );
}

#[test]
fn cli_and_mcp_axiom_audit_file_enforces_allowlist_and_containment() {
    let proj = IsolatedProject::new("axiom_audit");
    let lean_dir = proj._temp.path().join("lean_verify");
    let audit_file = lean_dir.join("Target").join("AxiomAudit.lean");
    let mut cfg: Value = serde_json::from_str(&fs::read_to_string(&proj.config_path).unwrap()).unwrap();
    cfg["axiom_audit_file"] = json!("./lean_verify/Target/AxiomAudit.lean");
    cfg["exclude_lean_dirs"] = json!(["mathlib_ext"]);
    fs::write(&proj.config_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    proj.lock_spec();
    let cfg_str = proj.config_path.to_str().unwrap();

    // 1. Valid multi-theorem AxiomAudit.lean passes both CLI verify and MCP leangate_audit_axioms
    fs::write(
        &audit_file,
        "import Target.Spec\n#print axioms Target.main_invariant\n#print axioms Target.fail_closed_denial\n",
    )
    .unwrap();
    let pass_out = run_cli(&["verify", "--skip-extract", "--no-cargo-audit", "--config", cfg_str]);
    assert!(
        pass_out.status.success(),
        "valid AxiomAudit.lean should pass: stdout={} stderr={}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_report = parse_stdout_json(&pass_out);
    assert_eq!(pass_report["verified"], true);
    assert_eq!(pass_report["stage_reached"], "complete");

    // Verify MCP `leangate_audit_axioms` also succeeds on multi-theorem AxiomAudit.lean
    {
        let child = Command::new(leangate_bin())
            .args(["mcp", "--config", cfg_str])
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
        let mcp_audit = send_and_recv(
            &mut stdin,
            &mut reader,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"leangate_audit_axioms","arguments":{}}}"#,
        );
        assert_eq!(mcp_audit["result"]["isError"], false);
        let payload: Value =
            serde_json::from_str(mcp_audit["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload["ok"], true);
        drop(stdin);
        assert!(guard.take().wait().unwrap().success());
    }

    // 2. Zero `#print axioms` matches fails closed at axiom_audit
    fs::write(&audit_file, "import Target.Spec\n#check Target.main_invariant\n").unwrap();
    let zero_out = run_cli(&["verify", "--skip-extract", "--no-cargo-audit", "--config", cfg_str]);
    assert!(!zero_out.status.success());
    let zero_report = parse_stdout_json(&zero_out);
    assert_eq!(zero_report["verified"], false);
    assert_eq!(zero_report["stage_reached"], "axiom_audit");

    // 3. Excluded dir holding disallowed axiom / sorryAx still gets caught at `axiom_audit`
    let ext_dir = lean_dir.join("mathlib_ext");
    fs::create_dir_all(&ext_dir).unwrap();
    for (tag, body) in [
        ("custom_axiom", "axiom evil_ax : False\ntheorem bad : False := evil_ax\n#print axioms bad\n"),
        ("sorry_ax", "theorem s : True := by sorry\n#print axioms s\n"),
    ] {
        let ext_audit = ext_dir.join(format!("{}.lean", tag));
        fs::write(&ext_audit, body).unwrap();
        let mut bad_cfg = cfg.clone();
        bad_cfg["axiom_audit_file"] = json!(format!("./lean_verify/mathlib_ext/{}.lean", tag));
        let bad_cfg_path = proj._temp.path().join(format!("{}.json", tag));
        fs::write(&bad_cfg_path, serde_json::to_string_pretty(&bad_cfg).unwrap()).unwrap();

        let out = run_cli(&[
            "verify",
            "--skip-extract",
            "--no-cargo-audit",
            "--config",
            bad_cfg_path.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "expected {} to fail", tag);
        let rep = parse_stdout_json(&out);
        assert_eq!(rep["verified"], false);
        assert_eq!(rep["stage_reached"], "axiom_audit");
    }

    // 4. Path traversal outside lean_project_dir fails closed at axiom_audit
    let outside = proj._temp.path().join("outside_audit.lean");
    fs::write(&outside, "#print axioms Nat.add_comm\n").unwrap();
    let mut trav_cfg = cfg.clone();
    trav_cfg["axiom_audit_file"] = json!("./outside_audit.lean");
    let trav_cfg_path = proj._temp.path().join("trav.json");
    fs::write(&trav_cfg_path, serde_json::to_string_pretty(&trav_cfg).unwrap()).unwrap();
    let trav_out = run_cli(&[
        "verify",
        "--skip-extract",
        "--no-cargo-audit",
        "--config",
        trav_cfg_path.to_str().unwrap(),
    ]);
    assert!(!trav_out.status.success());
    let trav_rep = parse_stdout_json(&trav_out);
    assert_eq!(trav_rep["verified"], false);
    assert_eq!(trav_rep["stage_reached"], "axiom_audit");
}

#[test]
fn cli_init_mcp_propagates_config_when_specified_and_stays_backward_compatible() {
    let default_out = run_cli(&["init-mcp"]);
    assert!(default_out.status.success());
    let default_json = parse_stdout_json(&default_out);
    let default_args = default_json["mcpServers"]["leangate"]["args"]
        .as_array()
        .expect("args array");
    assert_eq!(default_args, &vec![json!("mcp")]);

    let custom_cfg = repo_root().join("tests").join("nonexistent_for_init.json");
    let custom_str = custom_cfg.to_str().unwrap();
    let proj = IsolatedProject::new("init_mcp_cfg");
    let cfg_str = proj.config_path.to_str().unwrap();
    let _ = custom_str;
    let with_cfg_out = run_cli(&["--config", cfg_str, "init-mcp"]);
    assert!(
        with_cfg_out.status.success(),
        "init-mcp with --config failed: {}",
        String::from_utf8_lossy(&with_cfg_out.stderr)
    );
    let with_cfg_json = parse_stdout_json(&with_cfg_out);
    let with_cfg_args = with_cfg_json["mcpServers"]["leangate"]["args"]
        .as_array()
        .expect("args array");
    assert_eq!(
        with_cfg_args,
        &vec![json!("mcp"), json!("--config"), json!(cfg_str)]
    );
}

#[test]
fn cli_and_mcp_honor_config_skip_extract_true() {
    let proj = IsolatedProject::new("cfg_skip_extract");
    let mut cfg: Value = serde_json::from_str(&fs::read_to_string(&proj.config_path).unwrap()).unwrap();
    cfg["skip_extract"] = json!(true);
    fs::write(&proj.config_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    proj.lock_spec();
    let cfg_str = proj.config_path.to_str().unwrap();

    // CLI verify without `--skip-extract` flag succeeds when `skip_extract: true` in JSON
    let cli_out = run_cli_isolated(&["verify", "--config", cfg_str], &["charon", "aeneas"]);
    assert!(
        cli_out.status.success(),
        "CLI verify with cfg.skip_extract=true failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_out.stdout),
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_rep = parse_stdout_json(&cli_out);
    assert_eq!(cli_rep["verified"], true);
    assert_eq!(cli_rep["extraction_skipped"], true);
    assert_eq!(cli_rep["stage_reached"], "complete");

    // MCP `leangate_verify` with empty arguments `{}` also honors `cfg.skip_extract = true`
    let child = Command::new(leangate_bin())
        .args(["mcp", "--config", cfg_str])
        .env("PATH", filtered_path_without(&["charon", "aeneas"]))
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

    let ver = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"leangate_verify","arguments":{}}}"#,
    );
    assert_eq!(ver["result"]["isError"], false);
    let payload: Value =
        serde_json::from_str(ver["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["verified"], true);
    assert_eq!(payload["extraction_skipped"], true);
    assert_eq!(payload["stage_reached"], "complete");

    drop(stdin);
    assert!(guard.take().wait().unwrap().success());
}
