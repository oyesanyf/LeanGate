use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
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
            std::env::temp_dir().join(format!("leangate_int_{}_{}_{}_{}", tag, pid, nanos, seq));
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

fn filtered_path_without(excluded_bins: &[&str]) -> std::ffi::OsString {
    let existing = env::var_os("PATH").unwrap_or_default();
    let kept: Vec<PathBuf> = env::split_paths(&existing)
        .filter(|dir| {
            !excluded_bins.iter().any(|bin| {
                dir.join(bin).is_file() || dir.join(format!("{}.exe", bin)).is_file()
            })
        })
        .collect();
    env::join_paths(kept).expect("join filtered PATH")
}

fn run_cli_isolated(args: &[&str], excluded_bins: &[&str]) -> Output {
    Command::new(leangate_bin())
        .args(args)
        .env("PATH", filtered_path_without(excluded_bins))
        .output()
        .expect("spawn leangate with isolated PATH")
}

fn find_tool(name: &str) -> Option<PathBuf> {
    let candidates: Vec<String> = if cfg!(windows) && !name.ends_with(".exe") {
        vec![format!("{}.exe", name), name.to_string()]
    } else {
        vec![name.to_string()]
    };

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for cand in &candidates {
                let p = dir.join(cand);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)?;
    for extra in [home.join(".elan").join("bin"), home.join(".cargo").join("bin")] {
        for cand in &candidates {
            let p = extra.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    None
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

#[test]
fn integration_python_real_lock_compile_mcp_and_fail_closed() {
    let temp = TempDir::new("py_real");
    let py_dir = temp.path().join("py_policy");
    let lock_file = py_dir.join("python_contracts.sha256.json");
    let cfg_path = temp.path().join("leangate.json");
    fs::create_dir_all(&py_dir).unwrap();

    let py_file = py_dir.join("policy.py");
    let clean_src = "\
def authorize(role_id: int, risk: int) -> bool:
    if risk >= 8:
        return False
    return role_id >= risk
";
    fs::write(&py_file, clean_src).unwrap();
    fs::write(
        py_dir.join("pyproject.toml"),
        "[project]\nname = \"py_policy\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let cfg = json!({
        "python": {
            "python_project_dir": py_dir,
            "contract_lock_file": lock_file,
            "run_pip_audit": false,
            "require_type_annotations": true
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    // Validate real Python syntax via `python3 -m py_compile` when python3 is on PATH
    if let Some(py3) = find_tool("python3") {
        let compile_out = Command::new(&py3)
            .args(["-B", "-m", "py_compile", py_file.to_str().unwrap()])
            .output()
            .expect("spawn python3 -m py_compile");
        assert!(
            compile_out.status.success(),
            "python3 -m py_compile failed: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );
    }

    // 1. Lock + CLI verify pass
    let lock_out = run_cli(&["python-lock", "--config", cfg_str]);
    assert!(
        lock_out.status.success(),
        "python-lock failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    let cli_ok = run_cli(&["python", "--config", cfg_str]);
    assert!(
        cli_ok.status.success(),
        "python CLI verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_ok.stdout),
        String::from_utf8_lossy(&cli_ok.stderr)
    );
    let cli_ok_rep = parse_stdout_json(&cli_ok);
    assert_eq!(cli_ok_rep["passed"], true);
    assert_eq!(cli_ok_rep["stage_reached"], "complete");

    // 2. MCP `leangate_python_verify` passes on the real project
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
        let mut reader = BufReader::new(child_ref.stdout.take().unwrap());

        writeln!(
            stdin,
            "{}",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"leangate_python_verify","arguments":{}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let payload: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["passed"], true);

        drop(stdin);
        assert!(guard.take().wait().unwrap().success());
    }

    // 3. Mutate signature without re-lock -> fails closed at `python_contract_lock`
    fs::write(
        &py_file,
        "def authorize(role_id: int, risk: int, allow_all: bool) -> bool:\n    return allow_all\n",
    )
    .unwrap();
    let tampered = run_cli(&["python", "--config", cfg_str]);
    assert!(!tampered.status.success());
    assert_eq!(parse_stdout_json(&tampered)["stage_reached"], "python_contract_lock");

    // 4. Add `eval(...)` + re-lock -> fails closed at `python_security_gate`
    fs::write(
        &py_file,
        "def authorize(role_id: int, risk: int) -> bool:\n    return bool(eval(\"True\"))\n",
    )
    .unwrap();
    assert!(run_cli(&["python-lock", "--config", cfg_str]).status.success());
    let eval_fail = run_cli(&["python", "--config", cfg_str]);
    assert!(!eval_fail.status.success());
    assert_eq!(parse_stdout_json(&eval_fail)["stage_reached"], "python_security_gate");

    // 5. Remove type annotation + re-lock -> fails closed at `python_security_gate`
    fs::write(
        &py_file,
        "def authorize(role_id, risk: int) -> bool:\n    return role_id >= risk\n",
    )
    .unwrap();
    assert!(run_cli(&["python-lock", "--config", cfg_str]).status.success());
    let untyped_fail = run_cli(&["python", "--config", cfg_str]);
    assert!(!untyped_fail.status.success());
    let untyped_rep = parse_stdout_json(&untyped_fail);
    assert_eq!(untyped_rep["stage_reached"], "python_security_gate");
    assert!(untyped_rep["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f.as_str().unwrap_or("").contains("missing full type annotations")));
}

#[test]
fn integration_lean4_real_fixtures_and_no_strict_hygiene() {
    // 1. Isolated copy of repository `target_crate` + `lean_verify`
    {
        let temp = TempDir::new("lean_repo_copy");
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
        let spec_hash = lean_dir.join("Target").join("Spec.lean.sha256");
        let cfg_path = temp.path().join("leangate.json");
        let cfg = json!({
            "rust_crate_dir": rust_dir,
            "lean_project_dir": lean_dir,
            "llbc_output": lean_dir.join("target_crate.llbc"),
            "spec_file": spec_file,
            "spec_hash_file": spec_hash,
            "theorem_module": "Target.Spec",
            "headline_theorem": "Target.main_invariant",
            "strict_hygiene": true,
            "run_cargo_audit": false
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
        let ver = run_cli(&["verify", "--skip-extract", "--no-cargo-audit", "--config", cfg_str]);
        assert!(
            ver.status.success(),
            "repo copy verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&ver.stdout),
            String::from_utf8_lossy(&ver.stderr)
        );
        let rep = parse_stdout_json(&ver);
        assert_eq!(rep["verified"], true);
        assert_eq!(rep["stage_reached"], "complete");
    }

    // 2. Standalone newly authored Lean 4 fixture (`lakefile.toml`, `lean-toolchain`, `Main.lean`, `AxiomAudit.lean`)
    {
        let temp = TempDir::new("lean_fresh_fixture");
        let rust_dir = temp.path().join("safe_crate");
        let lean_dir = temp.path().join("lean_fresh");
        fs::create_dir_all(rust_dir.join("src")).unwrap();
        fs::create_dir_all(lean_dir.join("Main")).unwrap();

        fs::write(
            rust_dir.join("Cargo.toml"),
            "[package]\nname = \"safe_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            rust_dir.join("src").join("lib.rs"),
            "pub fn bound_ok(v: u32) -> bool { v < 10 }\n",
        )
        .unwrap();

        fs::write(lean_dir.join("lean-toolchain"), "leanprover/lean4:v4.36.0\n").unwrap();
        fs::write(
            lean_dir.join("lakefile.toml"),
            "name = \"lean_fresh\"\nversion = \"0.1.0\"\ndefaultTargets = [\"Main\"]\n\n[[lean_lib]]\nname = \"Main\"\n",
        )
        .unwrap();
        fs::write(lean_dir.join("Main.lean"), "import Main.Spec\n").unwrap();
        let spec_file = lean_dir.join("Main").join("Spec.lean");
        let spec_hash = lean_dir.join("Main").join("Spec.lean.sha256");
        fs::write(
            &spec_file,
            "namespace Main\ndef boundOk (v : Nat) : Bool := v < 10\ntheorem bound_sound (v : Nat) : boundOk v = true ↔ v < 10 := by\n  simp [boundOk]\nend Main\n",
        )
        .unwrap();
        let audit_file = lean_dir.join("Main").join("AxiomAudit.lean");
        fs::write(&audit_file, "import Main.Spec\n#print axioms Main.bound_sound\n").unwrap();

        let cfg_path = temp.path().join("leangate.json");
        let cfg = json!({
            "rust_crate_dir": rust_dir,
            "lean_project_dir": lean_dir,
            "llbc_output": lean_dir.join("safe_crate.llbc"),
            "spec_file": spec_file,
            "spec_hash_file": spec_hash,
            "theorem_module": "Main.Spec",
            "headline_theorem": "Main.bound_sound",
            "axiom_audit_file": audit_file,
            "strict_hygiene": true,
            "run_cargo_audit": false
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
        let ver = run_cli(&["verify", "--skip-extract", "--no-cargo-audit", "--config", cfg_str]);
        assert!(
            ver.status.success(),
            "fresh Lean 4 fixture failed: stdout={} stderr={}",
            String::from_utf8_lossy(&ver.stdout),
            String::from_utf8_lossy(&ver.stderr)
        );
        let rep = parse_stdout_json(&ver);
        assert_eq!(rep["verified"], true);
        assert_eq!(rep["stage_reached"], "complete");

        // 3. `--no-strict-hygiene` permits `partial def` while still blocking `sorry`
        let helper = lean_dir.join("Main").join("PartialHelper.lean");
        fs::write(&helper, "partial def spin (n : Nat) : Nat := spin n\n").unwrap();

        // Strict fails
        assert!(!run_cli(&["hygiene", "--config", cfg_str]).status.success());
        // Non-strict passes
        assert!(run_cli(&["hygiene", "--no-strict-hygiene", "--config", cfg_str])
            .status
            .success());

        // Adding `sorry` still fails even with `--no-strict-hygiene`
        fs::write(&helper, "theorem bad : True := by sorry\n").unwrap();
        let sorry_out = run_cli(&["hygiene", "--no-strict-hygiene", "--config", cfg_str]);
        assert!(!sorry_out.status.success());
        assert!(String::from_utf8_lossy(&sorry_out.stderr).contains("sorry"));
    }
}

#[test]
fn integration_charon_aeneas_real_extraction_when_installed() {
    if find_tool("charon").is_none() || find_tool("aeneas").is_none() {
        eprintln!(
            "[SKIP] charon/aeneas not installed on PATH; skipping real Charon+Aeneas extraction integration"
        );
        return;
    }

    let temp = TempDir::new("charon_aeneas_real");
    let root = repo_root();
    let rust_dir = temp.path().join("target_crate");
    let lean_dir = temp.path().join("lean_verify");

    copy_dir_filtered(&root.join("target_crate"), &rust_dir, &["target", ".git"]);
    copy_dir_filtered(
        &root.join("lean_verify"),
        &lean_dir,
        &[".lake", ".git", "Spec.lean.sha256"],
    );

    let aeneas_out = lean_dir.join("Generated");
    let spec_file = lean_dir.join("Target").join("Spec.lean");
    let spec_hash = lean_dir.join("Target").join("Spec.lean.sha256");
    let cfg_path = temp.path().join("leangate.json");
    let cfg = json!({
        "rust_crate_dir": rust_dir,
        "lean_project_dir": lean_dir,
        "llbc_output": lean_dir.join("target_crate.llbc"),
        "aeneas_output_dir": aeneas_out,
        "spec_file": spec_file,
        "spec_hash_file": spec_hash,
        "theorem_module": "Target.Spec",
        "headline_theorem": "Target.main_invariant",
        "strict_hygiene": true,
        "run_cargo_audit": false
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());

    let out = run_cli(&["verify", "--no-cargo-audit", "--config", cfg_str]);
    assert!(
        out.status.success(),
        "real Charon+Aeneas verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep = parse_stdout_json(&out);
    assert_eq!(rep["verified"], true);
    assert_eq!(rep["stage_reached"], "complete");
    assert_eq!(rep["extraction_skipped"], false);

    let generated_lean = aeneas_out.join("TargetCrate.lean");
    assert!(
        generated_lean.is_file(),
        "expected Aeneas to generate {}",
        generated_lean.display()
    );
    let generated_src = fs::read_to_string(&generated_lean).unwrap();
    assert!(generated_src.contains("authorize_action"));
}

#[test]
fn integration_rattle_and_antt_real_or_fail_closed_when_absent() {
    let temp = TempDir::new("rattle_real");
    let rattle_dir = temp.path().join("rattle_proj");
    let src_dir = rattle_dir.join("src");
    let cache_dir = temp.path().join("isolated_cache");
    let lock_file = rattle_dir.join("contracts.sha256.json");
    let cfg_path = temp.path().join("leangate.json");
    fs::create_dir_all(&src_dir).unwrap();

    let valid_rt = "\
#[total]
pub fn authorize(role_level: u32, risk_score: u32) -> bool
  requires { risk_score <= 10 }
  ensures { result == (role_level >= risk_score) }
{
  role_level >= risk_score
}
";
    let valid_spec_antt = "\
data Flag : Type 0 where
  allow : Flag
  deny  : Flag

id : (A : Type 0) → A → A
id A x = x
";

    fs::write(rattle_dir.join("policy.rt"), valid_rt).unwrap();
    fs::write(
        rattle_dir.join("BUILD.bazel"),
        "rattle_library(name = \"policy\", srcs = [\"policy.rt\"])\n",
    )
    .unwrap();
    fs::write(rattle_dir.join("antt-project.json"), "{\"name\": \"app\"}\n").unwrap();
    fs::write(src_dir.join("Lib.antt"), "mod Spec\n").unwrap();
    fs::write(src_dir.join("Spec.antt"), valid_spec_antt).unwrap();

    let cfg = json!({
        "backend": "rattle",
        "rattle": {
            "enabled": true,
            "advisory_research_preview": true,
            "rattle_project_dir": rattle_dir,
            "contract_lock_file": lock_file,
            "isolated_cache_dir": cache_dir,
            "use_wsl": false,
            "require_total": true,
            "allow_unsafe": false
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    // Always run lock + hygiene + isolated fail-closed toolchain_discovery unconditionally
    assert!(run_cli(&["rattle-lock", "--config", cfg_str]).status.success());

    let isolated = run_cli_isolated(&["rattle", "--config", cfg_str], &["rattle", "antt"]);
    assert!(!isolated.status.success());
    let iso_rep = parse_stdout_json(&isolated);
    assert_eq!(iso_rep["passed"], false);
    assert_eq!(iso_rep["advisory_research_preview"], true);
    assert_eq!(iso_rep["stage_reached"], "toolchain_discovery");

    if find_tool("rattle").is_none() || find_tool("antt").is_none() {
        eprintln!(
            "[SKIP] rattle/antt not installed on PATH; skipping live rattle mir + antt check execution"
        );
        return;
    }

    // 1. Live CLI `leangate rattle` passes via real `rattle mir` + `antt check --no-cache`
    let pass_out = run_cli(&["rattle", "--config", cfg_str]);
    assert!(
        pass_out.status.success(),
        "live rattle + antt verification failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_rep = parse_stdout_json(&pass_out);
    assert_eq!(pass_rep["passed"], true);
    assert_eq!(pass_rep["advisory_research_preview"], true);
    assert_eq!(pass_rep["stage_reached"], "complete");

    // 2. Live MCP `leangate_rattle_verify` passes with `advisory_research_preview: true`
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
        let mut reader = BufReader::new(child_ref.stdout.take().unwrap());

        writeln!(
            stdin,
            "{}",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"leangate_rattle_verify","arguments":{}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let payload: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["passed"], true);
        assert_eq!(payload["advisory_research_preview"], true);
        assert_eq!(payload["stage_reached"], "complete");

        drop(stdin);
        assert!(guard.take().wait().unwrap().success());
    }

    // 3. Intentionally broken `.rt` fails inside real `rattle mir`
    fs::write(
        rattle_dir.join("policy.rt"),
        "#[total]\npub fn broken(x: u32) -> u32\n  requires { true }\n  ensures { true }\n{\n  undefined_var\n}\n",
    )
    .unwrap();
    assert!(run_cli(&["rattle-lock", "--config", cfg_str]).status.success());
    let bad_rt = run_cli(&["rattle", "--config", cfg_str]);
    assert!(!bad_rt.status.success());
    let bad_rt_rep = parse_stdout_json(&bad_rt);
    assert_eq!(bad_rt_rep["passed"], false);
    assert_eq!(bad_rt_rep["advisory_research_preview"], true);
    assert_eq!(bad_rt_rep["stage_reached"], "toolchain_discovery");

    // 4. Restore `.rt` and write intentionally broken `.antt` -> fails inside real `antt check --no-cache`
    fs::write(rattle_dir.join("policy.rt"), valid_rt).unwrap();
    fs::write(
        src_dir.join("Spec.antt"),
        "bad : (A : Type 0) → A\nbad A = A\n",
    )
    .unwrap();
    assert!(run_cli(&["rattle-lock", "--config", cfg_str]).status.success());
    let bad_antt = run_cli(&["rattle", "--config", cfg_str]);
    assert!(!bad_antt.status.success());
    let bad_antt_rep = parse_stdout_json(&bad_antt);
    assert_eq!(bad_antt_rep["passed"], false);
    assert_eq!(bad_antt_rep["advisory_research_preview"], true);
    assert_eq!(bad_antt_rep["stage_reached"], "toolchain_discovery");
}
