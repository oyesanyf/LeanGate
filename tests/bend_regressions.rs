use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn leangate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_leangate")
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
            std::env::temp_dir().join(format!("leangate_bend_it_{}_{}_{}_{}", tag, pid, nanos, seq));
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

fn write_bend_config(
    temp: &Path,
    bend_dir: &Path,
    laws: &Path,
    proof: &Path,
    lock: &Path,
) -> PathBuf {
    let cfg_path = temp.join("leangate.json");
    let cfg = json!({
        "bend": {
            "enabled": true,
            "bend_project_dir": bend_dir,
            "laws_file": laws,
            "proof_file": proof,
            "contract_lock_file": lock,
            "use_wsl": false,
            "require_verdict": true,
            "allow_unsafe": false,
            "forbid_holes": true,
            "isolate_bun_env": true
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    cfg_path
}

#[test]
fn bend_isolation_blocks_bunfig_and_dotenv() {
    for (tag, bad_file, contents) in [
        ("bunfig", "bunfig.toml", "[install]\nauto = \"disable\"\n"),
        ("dotenv", ".env", "API_KEY=secret\n"),
        ("dotenv_local", ".env.local", "TOKEN=abc\n"),
    ] {
        let temp = TempDir::new(tag);
        let bend_dir = temp.path().join("bend");
        let laws = bend_dir.join("LAWS.bend");
        let proof = bend_dir.join("PROOF.bend");
        let lock = bend_dir.join("bend_contracts.sha256.json");
        fs::create_dir_all(&bend_dir).unwrap();
        fs::write(&laws, "def law_ok(x: Nat): Nat\n").unwrap();
        fs::write(&proof, "def law_ok(x: Nat) -> Nat:\n  x\n").unwrap();
        fs::write(bend_dir.join(bad_file), contents).unwrap();

        let cfg = write_bend_config(temp.path(), &bend_dir, &laws, &proof, &lock);
        let cfg_s = cfg.to_str().unwrap();

        let lock_out = run_cli(&["bend-lock", "--config", cfg_s]);
        assert!(lock_out.status.success(), "bend-lock failed: {:?}", lock_out);

        let ver_out = run_cli(&["bend", "--config", cfg_s]);
        assert!(!ver_out.status.success());
        let rep = parse_stdout_json(&ver_out);
        assert_eq!(rep["passed"], false);
        assert_eq!(rep["stage_reached"], "bend_env_isolation");
    }
}

#[test]
fn bend_lock_missing_tampered_laws_and_kernel_fail_closed() {
    let temp = TempDir::new("tamper");
    let bend_dir = temp.path().join("bend");
    let laws = bend_dir.join("LAWS.bend");
    let proof = bend_dir.join("PROOF.bend");
    let kernel = bend_dir.join("bendtt.lean");
    let lock = bend_dir.join("bend_contracts.sha256.json");
    fs::create_dir_all(&bend_dir).unwrap();
    fs::write(&laws, "def law_safe(n: Nat): Nat\n").unwrap();
    fs::write(&proof, "def law_safe(n: Nat) -> Nat:\n  n\n").unwrap();
    fs::write(&kernel, "-- BendTT kernel pin\n").unwrap();

    let cfg = write_bend_config(temp.path(), &bend_dir, &laws, &proof, &lock);
    let cfg_s = cfg.to_str().unwrap();

    // Missing lock file fails closed
    let missing_out = run_cli(&["bend", "--config", cfg_s]);
    assert!(!missing_out.status.success());
    assert_eq!(
        parse_stdout_json(&missing_out)["stage_reached"],
        "bend_contract_lock"
    );

    // Lock succeeds
    assert!(run_cli(&["bend-lock", "--config", cfg_s]).status.success());

    // Tampered LAWS.bend fails closed
    fs::write(&laws, "def law_safe(n: Nat): Unit\n").unwrap();
    let tampered_laws = run_cli(&["bend", "--config", cfg_s]);
    assert!(!tampered_laws.status.success());
    let rep_laws = parse_stdout_json(&tampered_laws);
    assert_eq!(rep_laws["stage_reached"], "bend_contract_lock");
    assert!(rep_laws["message"].as_str().unwrap().contains("LAWS.bend"));

    // Restore LAWS.bend and tamper kernel .lean file
    fs::write(&laws, "def law_safe(n: Nat): Nat\n").unwrap();
    fs::write(&kernel, "-- tampered kernel\n").unwrap();
    let tampered_kernel = run_cli(&["bend", "--config", cfg_s]);
    assert!(!tampered_kernel.status.success());
    let rep_kernel = parse_stdout_json(&tampered_kernel);
    assert_eq!(rep_kernel["stage_reached"], "bend_contract_lock");
    assert!(rep_kernel["message"].as_str().unwrap().contains("kernel"));
}

#[test]
fn bend_hygiene_rejects_unsafe_holes_and_escape_hatches() {
    for (tag, proof_src, expected_substr) in [
        ("unsafe_attr", "@unsafe\ndef f(x) = x\n", "@unsafe"),
        ("hole_def", "def cheat?(x: Nat) = x\n", "def f?(..)"),
        ("foreign_tok", "def f = foreign 1\n", "foreign"),
        ("extern_tok", "def f = extern 1\n", "extern"),
        ("axiom_tok", "axiom bogus : Nat\n", "axiom"),
        ("sorry_tok", "def f = sorry\n", "sorry"),
        ("admit_tok", "def f = admit\n", "admit"),
    ] {
        let temp = TempDir::new(tag);
        let bend_dir = temp.path().join("bend");
        let laws = bend_dir.join("LAWS.bend");
        let proof = bend_dir.join("PROOF.bend");
        let lock = bend_dir.join("bend_contracts.sha256.json");
        fs::create_dir_all(&bend_dir).unwrap();
        fs::write(&laws, "def law_ok(x: Nat): Nat\n").unwrap();
        fs::write(&proof, proof_src).unwrap();

        let cfg = write_bend_config(temp.path(), &bend_dir, &laws, &proof, &lock);
        let cfg_s = cfg.to_str().unwrap();

        assert!(run_cli(&["bend-lock", "--config", cfg_s]).status.success());
        let out = run_cli(&["bend", "--config", cfg_s]);
        assert!(!out.status.success(), "{} bypassed bend_hygiene", tag);
        let rep = parse_stdout_json(&out);
        assert_eq!(rep["stage_reached"], "bend_hygiene");
        let findings = rep["findings"].as_array().unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.as_str().unwrap_or("").contains(expected_substr)),
            "expected finding containing `{}` for `{}`, got {:?}",
            expected_substr,
            tag,
            findings
        );
    }
}

#[test]
fn bend_doctor_provision_and_mcp_exposure_rules() {
    // doctor includes bend
    let doc_out = run_cli(&["doctor"]);
    assert!(doc_out.status.success());
    let doc = parse_stdout_json(&doc_out);
    let tools = doc["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["tool"] == "bend"));

    // provision --mode bend --dry-run
    let prov_out = run_cli(&["provision", "--mode", "bend", "--dry-run"]);
    assert!(prov_out.status.success());
    let prov = parse_stdout_json(&prov_out);
    assert_eq!(prov["passed"], true);
    assert_eq!(prov["plan"]["flag"], "--bend");
    assert_eq!(prov["plan"]["tools_requested"], json!(["bend"]));

    // MCP exposes leangate_bend_verify and omits leangate_bend_lock
    let mut child = Command::new(leangate_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn leangate mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc":"2.0",
            "id":2,
            "method":"tools/call",
            "params":{"name":"leangate_bend_lock","arguments":{}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let mut line1 = String::new();
    let mut line2 = String::new();
    reader.read_line(&mut line1).unwrap();
    reader.read_line(&mut line2).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success());

    let list_resp: Value = serde_json::from_str(&line1).unwrap();
    let mcp_tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(mcp_tools.len(), 7);
    assert!(mcp_tools.iter().any(|t| t["name"] == "leangate_bend_verify"));
    assert!(!mcp_tools.iter().any(|t| t["name"] == "leangate_bend_lock"));

    let lock_call: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(lock_call["result"]["isError"], true);
}
