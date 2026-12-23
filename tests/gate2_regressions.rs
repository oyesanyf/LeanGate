use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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
            std::env::temp_dir().join(format!("leangate_g2_{}_{}_{}_{}", tag, pid, nanos, seq));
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

fn write_sec_config(temp: &Path, crate_dir: &Path) -> PathBuf {
    let lean_dir = repo_root().join("lean_verify");
    let cfg_path = temp.join("cfg.json");
    let cfg = json!({
        "rust_crate_dir": crate_dir,
        "lean_project_dir": lean_dir,
        "llbc_output": lean_dir.join("target_crate.llbc"),
        "spec_file": lean_dir.join("Target").join("Spec.lean"),
        "spec_hash_file": lean_dir.join("Target").join("Spec.lean.sha256"),
        "run_cargo_audit": false
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    cfg_path
}

fn write_hyg_config(temp: &Path, lean_dir: &Path, spec_file: &Path, spec_hash: &Path) -> PathBuf {
    let cfg_path = temp.join("cfg.json");
    let cfg = json!({
        "rust_crate_dir": repo_root().join("target_crate"),
        "lean_project_dir": lean_dir,
        "llbc_output": lean_dir.join("target_crate.llbc"),
        "spec_file": spec_file,
        "spec_hash_file": spec_hash,
        "strict_hygiene": true,
        "run_cargo_audit": false
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    cfg_path
}

#[test]
fn regression_security_catches_spaced_ffi_attr_cfg_attr_and_raw_borrow() {
    let cases = [
        ("space_after_hash_no_mangle", "# [no_mangle]\npub fn f() {}\n"),
        (
            "space_after_hash_export_name",
            "# [export_name = \"evil\"]\npub fn f() {}\n",
        ),
        (
            "cfg_attr_no_mangle",
            "#[cfg_attr(all(), no_mangle)]\npub fn f() {}\n",
        ),
        (
            "raw_borrow_const",
            "pub fn f(x: u32) -> bool { let p = &raw const x; !p.is_null() }\n",
        ),
        (
            "raw_borrow_mut",
            "pub fn f(mut x: u32) -> bool { let p = &raw mut x; !p.is_null() }\n",
        ),
    ];

    for (name, code) in cases {
        let temp = TempDir::new(name);
        let crate_dir = temp.path().join("crate");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(crate_dir.join("src").join("lib.rs"), code).unwrap();
        let cfg_path = write_sec_config(temp.path(), &crate_dir);

        let out = run_cli(&[
            "security",
            "--no-cargo-audit",
            "--config",
            cfg_path.to_str().unwrap(),
        ]);
        let report: Value = serde_json::from_slice(&out.stdout).expect("json report");
        assert!(
            !out.status.success() && report["passed"] == false,
            "security gate bypassed for `{}`: stdout={}",
            name,
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn regression_security_avoids_false_positives_on_ffi_strings_and_raw_ident_struct() {
    let cases = [
        (
            "log_string_with_ffi_tokens",
            "pub fn log() { println!(\"usage: extern \\\"C\\\" #[no_mangle]\"); }\n",
        ),
        (
            "raw_ident_struct_unsafe",
            "pub struct r#unsafe { pub x: i32 }\n",
        ),
    ];

    for (name, code) in cases {
        let temp = TempDir::new(name);
        let crate_dir = temp.path().join("crate");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(crate_dir.join("src").join("lib.rs"), code).unwrap();
        let cfg_path = write_sec_config(temp.path(), &crate_dir);

        let out = run_cli(&[
            "security",
            "--no-cargo-audit",
            "--config",
            cfg_path.to_str().unwrap(),
        ]);
        let report: Value = serde_json::from_slice(&out.stdout).expect("json report");
        assert!(
            out.status.success() && report["passed"] == true,
            "false positive on safe Rust `{}`: stdout={}",
            name,
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn regression_hygiene_catches_spaced_and_multi_attribute_extern() {
    let cases = [
        ("extern_space_attr", "@[ extern \"c_fn\" ] opaque foo : Nat\n"),
        (
            "extern_inline_attr",
            "@[inline, extern \"c_fn\"] def foo (n : Nat) : Nat := n\n",
        ),
    ];

    for (name, lean_src) in cases {
        let temp = TempDir::new(name);
        let lean_dir = temp.path().join("lean_proj");
        fs::create_dir_all(&lean_dir).unwrap();
        let spec = lean_dir.join("Spec.lean");
        let spec_hash = lean_dir.join("Spec.lean.sha256");
        fs::write(&spec, lean_src).unwrap();
        let cfg_path = write_hyg_config(temp.path(), &lean_dir, &spec, &spec_hash);
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
        let hyg = run_cli(&["hygiene", "--config", cfg_str]);
        assert!(
            !hyg.status.success(),
            "hygiene gate bypassed for `{}`: stdout={}",
            name,
            String::from_utf8_lossy(&hyg.stdout)
        );
    }
}

#[test]
fn regression_rattle_hygiene_catches_multiline_unsafe_block() {
    let temp = TempDir::new("rattle_multiline_unsafe");
    let rattle_dir = temp.path().join("rattle_proj");
    fs::create_dir_all(&rattle_dir).unwrap();
    fs::write(
        rattle_dir.join("policy.rt"),
        "#[total]\npub fn auth(x: u32) -> u32\n  requires { true }\n  ensures { result == x }\n{\n  unsafe\n  {\n    x\n  }\n}\n",
    )
    .unwrap();
    let lock_file = rattle_dir.join("contracts.sha256.json");
    let cfg_path = temp.path().join("cfg.json");
    let cfg = json!({
        "backend": "rattle",
        "rattle": {
            "enabled": true,
            "rattle_project_dir": rattle_dir,
            "contract_lock_file": lock_file,
            "require_total": true,
            "allow_unsafe": false
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    assert!(run_cli(&["rattle-lock", "--config", cfg_str]).status.success());
    let out = run_cli(&["rattle", "--config", cfg_str]);
    assert!(!out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).expect("rattle report json");
    assert_eq!(
        report["stage_reached"], "rattle_hygiene",
        "expected rattle_hygiene to reject multiline unsafe block, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn regression_lean_raw_and_interpolated_strings() {
    let cases: [(&str, &str, bool); 4] = [
        (
            "raw_string_ignored",
            "def s : String := r#\"sorry admit axiom unsafe\"#\ndef s2 : String := r##\"#[extern]\"##\ntheorem ok : True := trivial\n",
            true,
        ),
        (
            "raw_string_plus_real_sorry",
            "def s : String := r#\"ok\"#\ntheorem bad : True := by sorry\n",
            false,
        ),
        (
            "interpolated_literal_ignored",
            "def s (x : Nat) : String := s!\"sorry {x} axiom\"\ntheorem ok : True := trivial\n",
            true,
        ),
        (
            "interpolated_expr_real_sorry",
            "def bad : String := s!\"val {by sorry}\"\n",
            false,
        ),
    ];

    for (name, lean_src, expect_pass) in cases {
        let temp = TempDir::new(name);
        let lean_dir = temp.path().join("lean_proj");
        fs::create_dir_all(&lean_dir).unwrap();
        let spec = lean_dir.join("Spec.lean");
        let spec_hash = lean_dir.join("Spec.lean.sha256");
        fs::write(&spec, lean_src).unwrap();
        let cfg_path = write_hyg_config(temp.path(), &lean_dir, &spec, &spec_hash);
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
        let hyg = run_cli(&["hygiene", "--config", cfg_str]);
        assert_eq!(
            hyg.status.success(),
            expect_pass,
            "unexpected hygiene outcome for `{}`: stdout={} stderr={}",
            name,
            String::from_utf8_lossy(&hyg.stdout),
            String::from_utf8_lossy(&hyg.stderr)
        );
    }
}

#[test]
fn regression_antt_comment_stripping_and_contract_pinning() {
    let temp = TempDir::new("antt_lock_hyg");
    let rattle_dir = temp.path().join("rattle_proj");
    let antt_dir = rattle_dir.join("antt");
    fs::create_dir_all(&antt_dir).unwrap();
    fs::write(
        rattle_dir.join("policy.rt"),
        "#[total]\npub fn auth(x: u32) -> u32\n  requires { true }\n  ensures { result == x }\n{ x }\n",
    )
    .unwrap();
    let antt_file = antt_dir.join("Spec.antt");
    let clean_antt = "-- admit sorry unsafe todo in line comment\n/- admit sorry unsafe todo -/\ndef msg : String := \"admit sorry\"\ndef ok : Nat := 1\n";
    fs::write(&antt_file, clean_antt).unwrap();

    let lock_file = rattle_dir.join("contracts.sha256.json");
    let cfg_path = temp.path().join("cfg.json");
    let cfg = json!({
        "backend": "rattle",
        "rattle": {
            "enabled": true,
            "advisory_research_preview": true,
            "rattle_project_dir": rattle_dir,
            "contract_lock_file": lock_file,
            "use_wsl": false,
            "require_total": true,
            "allow_unsafe": false
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    assert!(run_cli(&["rattle-lock", "--config", cfg_str]).status.success());
    let manifest: Value = serde_json::from_str(&fs::read_to_string(&lock_file).unwrap()).unwrap();
    assert!(manifest["antt_files"]["antt/Spec.antt"].is_string());

    // Clean .antt passes hygiene and reaches toolchain_discovery (when rattle is excluded from PATH)
    let clean_out = run_cli_isolated(&["rattle", "--config", cfg_str], &["rattle"]);
    assert!(!clean_out.status.success());
    let clean_rep: Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert_eq!(clean_rep["stage_reached"], "toolchain_discovery");
    assert_eq!(clean_rep["advisory_research_preview"], true);

    // Tampering .antt triggers contract_lock failure
    fs::write(&antt_file, "-- modified\ndef ok : Nat := 2\n").unwrap();
    let tamper_out = run_cli_isolated(&["rattle", "--config", cfg_str], &["rattle"]);
    let tamper_rep: Value = serde_json::from_slice(&tamper_out.stdout).unwrap();
    assert_eq!(tamper_rep["stage_reached"], "contract_lock");

    // Re-lock with forbidden .antt keywords -> must fail at rattle_hygiene
    for kw in ["admit", "sorry", "unsafe", "todo"] {
        fs::write(&antt_file, format!("def bad : Nat := {}\n", kw)).unwrap();
        assert!(run_cli(&["rattle-lock", "--config", cfg_str]).status.success());
        let bad_out = run_cli_isolated(&["rattle", "--config", cfg_str], &["rattle"]);
        let bad_rep: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
        assert_eq!(
            bad_rep["stage_reached"], "rattle_hygiene",
            "expected `{}` in .antt to fail rattle_hygiene: {:?}",
            kw, bad_rep
        );
    }
}

#[test]
fn regression_task220_missing_rattle_advisory_and_backend_both_preserves_axioms() {
    let temp = TempDir::new("task220_both");
    let root = repo_root();
    let rust_dir = temp.path().join("target_crate");
    let lean_dir = temp.path().join("lean_verify");
    let rattle_dir = temp.path().join("rattle_proj");
    fs::create_dir_all(&rattle_dir).unwrap();

    // Copy target_crate and lean_verify cleanly
    for (src, dst) in [
        (root.join("target_crate"), &rust_dir),
        (root.join("lean_verify"), &lean_dir),
    ] {
        for entry in walkdir::WalkDir::new(&src)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                n != "target" && n != ".lake" && n != ".git" && n != "Spec.lean.sha256"
            })
            .filter_map(|e| e.ok())
        {
            let rel = entry.path().strip_prefix(&src).unwrap();
            if rel.as_os_str().is_empty() {
                continue;
            }
            let target = dst.join(rel);
            if entry.file_type().is_dir() {
                fs::create_dir_all(&target).unwrap();
            } else if entry.file_type().is_file() {
                if let Some(p) = target.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }

    fs::write(
        rattle_dir.join("policy.rt"),
        "#[total]\npub fn auth(x: u32) -> u32\n  requires { true }\n  ensures { result == x }\n{ x }\n",
    )
    .unwrap();
    let lock_file = rattle_dir.join("contracts.sha256.json");
    let spec_file = lean_dir.join("Target").join("Spec.lean");
    let spec_hash = lean_dir.join("Target").join("Spec.lean.sha256");

    let cfg_path = temp.path().join("cfg.json");
    let cfg = json!({
        "rust_crate_dir": rust_dir,
        "lean_project_dir": lean_dir,
        "llbc_output": lean_dir.join("target_crate.llbc"),
        "spec_file": spec_file,
        "spec_hash_file": spec_hash,
        "theorem_module": "Target.Spec",
        "headline_theorem": "Target.main_invariant",
        "skip_extract": true,
        "strict_hygiene": true,
        "run_cargo_audit": false,
        "backend": "both",
        "rattle": {
            "enabled": true,
            "advisory_research_preview": true,
            "rattle_project_dir": rattle_dir,
            "contract_lock_file": lock_file,
            "use_wsl": false,
            "require_total": true,
            "allow_unsafe": false
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
    assert!(run_cli(&["rattle-lock", "--config", cfg_str]).status.success());

    // First verify pure Lean 4 axioms for comparison
    let lean_only = run_cli(&[
        "verify",
        "--backend",
        "lean4",
        "--skip-extract",
        "--config",
        cfg_str,
    ]);
    assert!(lean_only.status.success());
    let lean_rep: Value = serde_json::from_slice(&lean_only.stdout).unwrap();

    // Now run `--backend both` with `rattle` isolated out of PATH
    let both_out = run_cli_isolated(&["verify", "--backend", "both", "--config", cfg_str], &["rattle"]);
    assert!(!both_out.status.success());
    let both_rep: Value = serde_json::from_slice(&both_out.stdout).unwrap();
    assert_eq!(both_rep["verified"], false);
    assert_eq!(both_rep["stage_reached"], "rattle:toolchain_discovery");
    assert_eq!(both_rep["rattle_report"]["advisory_research_preview"], true);
    assert!(both_rep["rattle_report"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("rattle binary missing"));
    assert_eq!(
        both_rep["axioms_used"], lean_rep["axioms_used"],
        "Lean 4 axioms_used must be preserved under --backend both when Rattle fails closed"
    );
}

#[test]
fn regression_axiom_audit_catches_multiline_wrapped_custom_axiom() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    let temp = TempDir::new("multiline_axiom_audit");
    let root = repo_root();
    let rust_dir = temp.path().join("target_crate");
    let lean_dir = temp.path().join("lean_verify");

    for (src, dst) in [
        (root.join("target_crate"), &rust_dir),
        (root.join("lean_verify"), &lean_dir),
    ] {
        for entry in walkdir::WalkDir::new(&src)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                n != "target" && n != ".lake" && n != ".git" && n != "Spec.lean.sha256"
            })
            .filter_map(|e| e.ok())
        {
            let rel = entry.path().strip_prefix(&src).unwrap();
            if rel.as_os_str().is_empty() {
                continue;
            }
            let target = dst.join(rel);
            if entry.file_type().is_dir() {
                fs::create_dir_all(&target).unwrap();
            } else if entry.file_type().is_file() {
                if let Some(p) = target.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }

    let spec_file = lean_dir.join("Target").join("Spec.lean");
    let spec_hash = lean_dir.join("Target").join("Spec.lean.sha256");
    let audit_file = lean_dir.join("Target").join("AxiomAudit.lean");

    let cfg_path = temp.path().join("cfg.json");
    let cfg = json!({
        "rust_crate_dir": rust_dir,
        "lean_project_dir": lean_dir,
        "llbc_output": lean_dir.join("target_crate.llbc"),
        "spec_file": spec_file,
        "spec_hash_file": spec_hash,
        "theorem_module": "Target.Spec",
        "headline_theorem": "Target.main_invariant",
        "skip_extract": true,
        "strict_hygiene": true,
        "run_cargo_audit": false,
        "backend": "lean4"
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let cfg_str = cfg_path.to_str().unwrap();

    // Build Target.Spec first via normal verification
    assert!(run_cli(&["lock-spec", "--config", cfg_str]).status.success());
    let base_verify = run_cli(&["verify", "--skip-extract", "--config", cfg_str]);
    assert!(
        base_verify.status.success(),
        "baseline lean_verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&base_verify.stdout),
        String::from_utf8_lossy(&base_verify.stderr)
    );

    // Add AxiomAudit.lean with a long theorem name so Lean 4 wraps `[evil_..., \n propext]`
    // across multiple lines, and point `axiom_audit_file` at it.
    fs::write(
        &audit_file,
        "import Target.Spec\naxiom evil_hidden_axiom_for_multiline_wrap_test : False\ntheorem very_long_theorem_name_that_forces_lean4_pretty_printer_to_wrap_the_axiom_list_across_multiple_lines : False := by\n  have _ := propext (Iff.rfl : True ↔ True)\n  exact evil_hidden_axiom_for_multiline_wrap_test\n#print axioms Target.main_invariant\n#print axioms very_long_theorem_name_that_forces_lean4_pretty_printer_to_wrap_the_axiom_list_across_multiple_lines\n",
    )
    .unwrap();

    let cfg_with_audit = json!({
        "rust_crate_dir": rust_dir,
        "lean_project_dir": lean_dir,
        "llbc_output": lean_dir.join("target_crate.llbc"),
        "spec_file": spec_file,
        "spec_hash_file": spec_hash,
        "theorem_module": "Target.Spec",
        "headline_theorem": "Target.main_invariant",
        "axiom_audit_file": audit_file,
        "skip_extract": true,
        "strict_hygiene": true,
        "run_cargo_audit": false,
        "backend": "lean4"
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_with_audit).unwrap()).unwrap();

    let mut child = Command::new(leangate_bin())
        .args(["mcp", "--config", cfg_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn leangate mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": { "name": "leangate_audit_axioms", "arguments": {} }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "expected JSON-RPC response from leangate_audit_axioms");
    let status = child.wait().unwrap();
    assert!(status.success());

    let resp: Value = serde_json::from_str(&line).expect("valid JSON-RPC response");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert_eq!(
        resp["result"]["isError"],
        true,
        "leangate_audit_axioms bypassed multiline wrapped #print axioms! resp={}",
        line
    );
    assert!(
        text.contains("evil_hidden_axiom_for_multiline_wrap_test"),
        "expected unexpected axiom name in error output, got: {}",
        text
    );
}
