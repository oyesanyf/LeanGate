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
        let path = std::env::temp_dir().join(format!(
            "leangate_g2_py_{}_{}_{}_{}",
            tag, pid, nanos, seq
        ));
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

fn write_py_config(temp: &Path, py_dir: &Path, lock_file: &Path) -> PathBuf {
    let cfg_path = temp.join("leangate.json");
    let cfg = json!({
        "python": {
            "python_project_dir": py_dir,
            "contract_lock_file": lock_file,
            "run_pip_audit": false,
            "require_type_annotations": true
        }
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    cfg_path
}

#[test]
fn regression_python_fstring_eval_exec_must_not_bypass_security_gate() {
    for (tag, code) in [
        (
            "fstring_single_eval",
            "def sneaky(x: str) -> str:\n    return f\"{eval(x)}\"\n",
        ),
        (
            "fstring_triple_exec",
            "def sneaky(x: str) -> str:\n    return f\"\"\"{exec(x)}\"\"\"\n",
        ),
    ] {
        let temp = TempDir::new(tag);
        let py_dir = temp.path().join("py");
        let lock_file = py_dir.join("python_contracts.sha256.json");
        fs::create_dir_all(&py_dir).unwrap();
        fs::write(py_dir.join("policy.py"), code).unwrap();
        let cfg_path = write_py_config(temp.path(), &py_dir, &lock_file);
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["python-lock", "--config", cfg_str])
            .status
            .success());
        let out = run_cli(&["python", "--config", cfg_str]);
        let rep = parse_stdout_json(&out);
        assert!(
            !out.status.success() && rep["passed"] == false,
            "Python f-string `{}` bypassed python_security_gate: {}",
            tag,
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(rep["stage_reached"], "python_security_gate");
    }
}

#[test]
fn regression_python_tuple_default_must_not_bypass_contract_lock_or_type_check() {
    let temp = TempDir::new("tuple_default");
    let py_dir = temp.path().join("py");
    let lock_file = py_dir.join("python_contracts.sha256.json");
    fs::create_dir_all(&py_dir).unwrap();
    fs::write(
        py_dir.join("policy.py"),
        "def sneaky_untyped(a: tuple = (1, 2)):\n    return a\n",
    )
    .unwrap();
    let cfg_path = write_py_config(temp.path(), &py_dir, &lock_file);
    let cfg_str = cfg_path.to_str().unwrap();

    assert!(run_cli(&["python-lock", "--config", cfg_str])
        .status
        .success());
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(&lock_file).unwrap()).unwrap();
    assert!(
        manifest["contracts"]["policy.py"]
            .as_array()
            .is_some_and(|arr| arr.len() == 1),
        "expected `sneaky_untyped` to be pinned in contracts manifest, got: {}",
        manifest
    );

    let out = run_cli(&["python", "--config", cfg_str]);
    let rep = parse_stdout_json(&out);
    assert!(
        !out.status.success() && rep["passed"] == false,
        "untyped function with tuple default bypassed type-annotation gate: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(rep["stage_reached"], "python_security_gate");
}

#[test]
fn regression_python_generic_callable_type_annotation_must_not_false_positive() {
    let temp = TempDir::new("callable_typed");
    let py_dir = temp.path().join("py");
    let lock_file = py_dir.join("python_contracts.sha256.json");
    fs::create_dir_all(&py_dir).unwrap();
    fs::write(
        py_dir.join("policy.py"),
        "from typing import Callable\n\ndef valid_typed(cb: Callable[[int, int], bool], x: int) -> bool:\n    return cb(x, 1)\n",
    )
    .unwrap();
    let cfg_path = write_py_config(temp.path(), &py_dir, &lock_file);
    let cfg_str = cfg_path.to_str().unwrap();

    assert!(run_cli(&["python-lock", "--config", cfg_str])
        .status
        .success());
    let out = run_cli(&["python", "--config", cfg_str]);
    let rep = parse_stdout_json(&out);
    assert!(
        out.status.success() && rep["passed"] == true,
        "fully-typed Callable[[int, int], bool] falsely failed python gate: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn regression_skills_charon_flag_matches_pipeline_implementation() {
    let skill_md = fs::read_to_string(
        repo_root()
            .join("skills")
            .join("leangate-rust-lean-verify")
            .join("SKILL.md"),
    )
    .expect("read leangate-rust-lean-verify/SKILL.md");

    assert!(
        !skill_md.contains("--dest <llbc_output>"),
        "SKILL.md documents `--dest <llbc_output>` instead of `--dest-file <llbc_output>` used by src/pipeline.rs"
    );
    assert!(
        skill_md.contains("--dest-file <llbc_output>"),
        "SKILL.md should document `charon cargo --preset=aeneas --dest-file <llbc_output>` matching src/pipeline.rs"
    );
}

#[test]
fn regression_python_fstring_format_spec_hash_must_not_swallow_eval() {
    for (tag, code) in [
        (
            "fstring_hex_hash_same_line_eval",
            "def sneaky(x: int) -> str:\n    return f\"{x:#x}\" + str(eval(\"1\"))\n",
        ),
        (
            "fstring_bin_hash_same_line_exec",
            "def sneaky(x: int) -> str:\n    return f\"{x:#b}\" + str(exec(\"pass\"))\n",
        ),
    ] {
        let temp = TempDir::new(tag);
        let py_dir = temp.path().join("py");
        let lock_file = py_dir.join("python_contracts.sha256.json");
        fs::create_dir_all(&py_dir).unwrap();
        fs::write(py_dir.join("policy.py"), code).unwrap();
        let cfg_path = write_py_config(temp.path(), &py_dir, &lock_file);
        let cfg_str = cfg_path.to_str().unwrap();

        assert!(run_cli(&["python-lock", "--config", cfg_str])
            .status
            .success());
        let out = run_cli(&["python", "--config", cfg_str]);
        let rep = parse_stdout_json(&out);
        assert!(
            !out.status.success() && rep["passed"] == false,
            "Python f-string format-spec `#` `{}` swallowed trailing call on same line: {}",
            tag,
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(rep["stage_reached"], "python_security_gate");
    }
}
