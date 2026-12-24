use crate::config::{resolve_tool, PythonConfig};
use crate::hygiene::{compute_sha256, constant_time_eq};
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use walkdir::WalkDir;

const MAX_DIAG_CHARS: usize = 4000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PythonContractEntry {
    pub fn_name: String,
    pub is_typed: bool,
    pub signature_sha256: String,
    pub signature_norm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PythonLockManifest {
    pub schema_version: u32,
    pub contracts: BTreeMap<String, Vec<PythonContractEntry>>,
    pub project_files: BTreeMap<String, String>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PythonReport {
    pub passed: bool,
    pub stage_reached: String,
    pub py_files_scanned: usize,
    pub contracts_pinned: usize,
    pub audit_status: String,
    pub findings: Vec<String>,
    pub elapsed_ms: u128,
    pub message: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn truncate_diag(s: &str) -> String {
    if s.chars().count() <= MAX_DIAG_CHARS {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(MAX_DIAG_CHARS).collect();
        out.push_str("\n...[truncated]");
        out
    }
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn rel_posix_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_ignored_dir(name: &str, extra_excludes: &[String]) -> bool {
    matches!(
        name,
        ".git"
            | "__pycache__"
            | ".venv"
            | "venv"
            | "node_modules"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
    ) || extra_excludes.iter().any(|ex| ex == name)
}

fn is_python_project_file(name: &str) -> bool {
    matches!(
        name,
        "pyproject.toml"
            | "requirements.txt"
            | "requirements.lock"
            | "setup.py"
            | "setup.cfg"
    )
}

/// Strips Python `#` line comments, single/double-quoted strings, and triple-quoted
/// strings/docstrings while preserving exact newline positions for diagnostics.
pub fn strip_python_comments_and_strings(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let c = chars[i];

        // Line comment
        if c == '#' {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // Triple-quoted string / docstring
        if (c == '\'' || c == '"')
            && i + 2 < len
            && chars[i + 1] == c
            && chars[i + 2] == c
        {
            let quote = c;
            i += 3;
            while i < len {
                if chars[i] == '\\' && i + 1 < len {
                    if chars[i + 1] == '\n' {
                        out.push('\n');
                    }
                    i += 2;
                    continue;
                }
                if chars[i] == quote
                    && i + 2 < len
                    && chars[i + 1] == quote
                    && chars[i + 2] == quote
                {
                    i += 3;
                    break;
                }
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }

        // Single or double-quoted string
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            while i < len {
                if chars[i] == '\\' && i + 1 < len {
                    if chars[i + 1] == '\n' {
                        out.push('\n');
                    }
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }

        out.push(c);
        i += 1;
    }

    out
}

pub fn extract_python_contracts(source: &str) -> Vec<PythonContractEntry> {
    let cleaned = strip_python_comments_and_strings(source);
    let def_re = Regex::new(
        r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(->\s*[^:]+)?\s*:",
    )
    .expect("valid static regex");

    let mut entries = Vec::new();
    for caps in def_re.captures_iter(&cleaned) {
        let full = caps.get(0).unwrap().as_str();
        let fn_name = caps.get(1).unwrap().as_str().to_string();
        let params = caps.get(2).unwrap().as_str().trim();
        let ret = caps.get(3);
        let params_typed = params.is_empty()
            || params
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty() && *p != "self" && *p != "cls" && *p != "/" && *p != "*")
                .all(|p| p.contains(':'));
        let is_typed = params_typed && ret.is_some();
        let sig_norm = normalize_ws(full);
        entries.push(PythonContractEntry {
            fn_name,
            is_typed,
            signature_sha256: sha256_hex(sig_norm.as_bytes()),
            signature_norm: sig_norm,
        });
    }
    entries
}

pub fn build_python_lock_manifest(cfg: &PythonConfig) -> Result<(PythonLockManifest, usize)> {
    if !cfg.python_project_dir.exists() {
        bail!(
            "Python project directory does not exist: {}",
            cfg.python_project_dir.display()
        );
    }

    let mut contracts: BTreeMap<String, Vec<PythonContractEntry>> = BTreeMap::new();
    let mut project_files: BTreeMap<String, String> = BTreeMap::new();
    let mut py_scanned = 0usize;

    for entry in WalkDir::new(&cfg.python_project_dir)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !is_ignored_dir(&e.file_name().to_string_lossy(), &cfg.exclude_dirs)
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy();
        let rel = rel_posix_path(&cfg.python_project_dir, path);

        if is_python_project_file(&fname) {
            project_files.insert(rel, compute_sha256(path)?);
            continue;
        }

        if path.extension().and_then(|s| s.to_str()) == Some("py") {
            py_scanned += 1;
            let raw = fs::read_to_string(path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            let found = extract_python_contracts(&raw);
            if !found.is_empty() {
                contracts.insert(rel, found);
            }
        }
    }

    if py_scanned == 0 {
        bail!(
            "FAIL-CLOSED: No `.py` files found under {}",
            cfg.python_project_dir.display()
        );
    }

    let canonical_payload = serde_json::json!({
        "schema_version": 1,
        "contracts": &contracts,
        "project_files": &project_files,
    });
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&canonical_payload)?);

    Ok((
        PythonLockManifest {
            schema_version: 1,
            contracts,
            project_files,
            manifest_sha256,
        },
        py_scanned,
    ))
}

pub fn lock_python_contracts(cfg: &PythonConfig) -> Result<PythonLockManifest> {
    let (manifest, _) = build_python_lock_manifest(cfg)?;
    if let Some(parent) = cfg.contract_lock_file.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        &cfg.contract_lock_file,
        format!("{}\n", serde_json::to_string_pretty(&manifest)?),
    )
    .with_context(|| {
        format!(
            "Failed to write Python contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;
    Ok(manifest)
}

pub fn verify_python_contracts(cfg: &PythonConfig) -> Result<(usize, usize)> {
    if !cfg.contract_lock_file.exists() {
        bail!(
            "Missing Python contract lock file ({}). Run `leangate python-lock` first.",
            cfg.contract_lock_file.display()
        );
    }

    let raw = fs::read_to_string(&cfg.contract_lock_file).with_context(|| {
        format!(
            "Failed to read Python contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;
    let expected: PythonLockManifest = serde_json::from_str(&raw).with_context(|| {
        format!(
            "Failed to parse Python contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;

    let (actual, py_scanned) = build_python_lock_manifest(cfg)?;

    if !constant_time_eq(
        actual.manifest_sha256.to_ascii_lowercase().as_bytes(),
        expected.manifest_sha256.to_ascii_lowercase().as_bytes(),
    ) {
        if actual.project_files != expected.project_files {
            bail!(
                "FAIL-CLOSED: Python project/dependency manifest tampered with!\n  expected: {}\n  actual:   {}",
                expected.manifest_sha256,
                actual.manifest_sha256
            );
        }
        bail!(
            "FAIL-CLOSED: Python function contracts/signatures have been tampered with or changed!\n  expected: {}\n  actual:   {}",
            expected.manifest_sha256,
            actual.manifest_sha256
        );
    }

    let pinned_count: usize = actual.contracts.values().map(Vec::len).sum();
    Ok((py_scanned, pinned_count))
}

pub fn scan_python_security(cfg: &PythonConfig) -> Result<(usize, Vec<String>, String)> {
    if !cfg.python_project_dir.exists() {
        bail!(
            "Python project directory does not exist: {}",
            cfg.python_project_dir.display()
        );
    }

    let patterns: &[(&str, &str)] = &[
        (r"\beval\s*\(", "dynamic code execution (`eval`)"),
        (r"\bexec\s*\(", "dynamic code execution (`exec`)"),
        (r"\bcompile\s*\(", "dynamic code compilation (`compile`)"),
        (r"\b__import__\s*\(", "dynamic import (`__import__`)"),
        (
            r"\bimportlib\.import_module\s*\(",
            "dynamic module import (`importlib.import_module`)",
        ),
        (
            r"\bsubprocess\.(Popen|run|call|check_output|check_call)\s*\(",
            "subprocess execution",
        ),
        (
            r"\bos\.(system|popen|exec[a-z]*|spawn[a-z]*|remove|unlink)\s*\(",
            "unsafe OS process/filesystem call",
        ),
        (r"\bshutil\.rmtree\s*\(", "recursive filesystem deletion"),
        (
            r"\b(pickle|marshal)\.loads?\s*\(",
            "unsafe deserialization (`pickle`/`marshal`)",
        ),
        (r"\byaml\.load\s*\(", "unsafe YAML load (use `yaml.safe_load`)"),
        (r"\b(ctypes|cffi)\b", "native FFI escape hatch (`ctypes`/`cffi`)"),
        (r"\bshell\s*=\s*True\b", "shell command injection surface (`shell=True`)"),
    ];

    let compiled: Vec<(Regex, &str)> = patterns
        .iter()
        .map(|(pat, desc)| (Regex::new(pat).expect("valid static regex"), *desc))
        .collect();

    let mut scanned = 0usize;
    let mut findings = Vec::new();

    for entry in WalkDir::new(&cfg.python_project_dir)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !is_ignored_dir(&e.file_name().to_string_lossy(), &cfg.exclude_dirs)
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("py"))
    {
        scanned += 1;
        let raw = fs::read_to_string(entry.path())
            .with_context(|| format!("Failed to read {}", entry.path().display()))?;
        let cleaned = strip_python_comments_and_strings(&raw);
        let orig_lines: Vec<&str> = raw.lines().collect();

        for (idx, line) in cleaned.lines().enumerate() {
            for (re, desc) in &compiled {
                if re.is_match(line) {
                    let orig = orig_lines.get(idx).copied().unwrap_or(line).trim();
                    findings.push(format!(
                        "{}:{} -> {} (`{}`)",
                        entry.path().display(),
                        idx + 1,
                        desc,
                        orig
                    ));
                }
            }
        }

        if cfg.require_type_annotations {
            for contract in extract_python_contracts(&raw) {
                if !contract.fn_name.starts_with('_') && !contract.is_typed {
                    findings.push(format!(
                        "{} -> public function `{}` missing full type annotations",
                        entry.path().display(),
                        contract.fn_name
                    ));
                }
            }
        }
    }

    if scanned == 0 {
        bail!(
            "FAIL-CLOSED: No `.py` files found under {}",
            cfg.python_project_dir.display()
        );
    }

    let audit_status = if !cfg.run_pip_audit {
        "pip-audit skipped by configuration".to_string()
    } else if let Some(pip_audit_bin) = resolve_tool("pip-audit") {
        let req_file = cfg.python_project_dir.join("requirements.txt");
        let mut cmd = Command::new(pip_audit_bin);
        if req_file.is_file() {
            cmd.args(["-r"]).arg(&req_file);
        }
        cmd.current_dir(&cfg.python_project_dir);
        match cmd.output() {
            Ok(out) if out.status.success() => {
                "pip-audit passed (no known advisories)".to_string()
            }
            Ok(out) => {
                let detail = truncate_diag(&format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ));
                findings.push(format!("pip-audit reported vulnerabilities: {}", detail.trim()));
                "pip-audit failed".to_string()
            }
            Err(e) => {
                findings.push(format!("pip-audit invocation failed: {}", e));
                "pip-audit error".to_string()
            }
        }
    } else {
        "pip-audit not installed (skipped dependency CVE check)".to_string()
    };

    Ok((scanned, findings, audit_status))
}

pub fn run_python_verification(cfg: &PythonConfig) -> PythonReport {
    let start = Instant::now();

    let (py_scanned, contracts_pinned) = match verify_python_contracts(cfg) {
        Ok(counts) => counts,
        Err(e) => {
            return PythonReport {
                passed: false,
                stage_reached: "python_contract_lock".into(),
                py_files_scanned: 0,
                contracts_pinned: 0,
                audit_status: "not_run".into(),
                findings: vec![e.to_string()],
                elapsed_ms: start.elapsed().as_millis(),
                message: e.to_string(),
            };
        }
    };

    match scan_python_security(cfg) {
        Ok((scanned, findings, audit_status)) if findings.is_empty() => PythonReport {
            passed: true,
            stage_reached: "complete".into(),
            py_files_scanned: scanned,
            contracts_pinned,
            audit_status,
            findings: vec![],
            elapsed_ms: start.elapsed().as_millis(),
            message: format!(
                "VERIFIED: Python project passed contract lock ({} signatures) and static security scan ({} files).",
                contracts_pinned, scanned
            ),
        },
        Ok((scanned, findings, audit_status)) => PythonReport {
            passed: false,
            stage_reached: "python_security_gate".into(),
            py_files_scanned: scanned,
            contracts_pinned,
            audit_status,
            message: format!(
                "FAIL-CLOSED: Python security gate found {} issue(s).",
                findings.len()
            ),
            findings,
            elapsed_ms: start.elapsed().as_millis(),
        },
        Err(e) => PythonReport {
            passed: false,
            stage_reached: "python_security_gate".into(),
            py_files_scanned: py_scanned,
            contracts_pinned,
            audit_status: "error".into(),
            findings: vec![e.to_string()],
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_py_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leangate_py_{}_{}", tag, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clean_typed_python_passes_security_and_contract_lock() {
        let dir = make_temp_py_dir("clean");
        let py = dir.join("policy.py");
        let lock = dir.join("python_contracts.sha256.json");
        fs::write(
            &py,
            "# eval('ignored in comment')\n\"\"\"subprocess.run() in docstring\"\"\"\n\ndef authorize_action(role_level: int, risk_score: int, tainted: bool) -> bool:\n    if tainted or risk_score >= 8:\n        return False\n    return role_level >= risk_score\n",
        )
        .unwrap();
        fs::write(dir.join("pyproject.toml"), "[project]\nname = \"policy\"\n").unwrap();

        let cfg = PythonConfig {
            python_project_dir: dir.clone(),
            contract_lock_file: lock.clone(),
            run_pip_audit: false,
            require_type_annotations: true,
            exclude_dirs: vec![],
        };

        // Missing lock must fail closed
        assert!(verify_python_contracts(&cfg).is_err());

        lock_python_contracts(&cfg).unwrap();
        let report = run_python_verification(&cfg);
        let _ = fs::remove_dir_all(&dir);
        assert!(report.passed, "expected pass, got {:?}", report.findings);
        assert_eq!(report.py_files_scanned, 1);
        assert_eq!(report.contracts_pinned, 1);
    }

    #[test]
    fn detects_weakened_signature_and_pyproject_tampering() {
        let dir = make_temp_py_dir("tamper");
        let py = dir.join("policy.py");
        let proj = dir.join("pyproject.toml");
        let lock = dir.join("python_contracts.sha256.json");

        fs::write(&py, "def gate(x: int) -> bool:\n    return x < 8\n").unwrap();
        fs::write(&proj, "[project]\nname = \"policy\"\n").unwrap();

        let cfg = PythonConfig {
            python_project_dir: dir.clone(),
            contract_lock_file: lock,
            run_pip_audit: false,
            require_type_annotations: true,
            exclude_dirs: vec![],
        };

        lock_python_contracts(&cfg).unwrap();

        // Tamper signature -> must fail closed
        fs::write(&py, "def gate(x: int, bypass: bool) -> bool:\n    return True\n").unwrap();
        let err = verify_python_contracts(&cfg).unwrap_err();
        assert!(err.to_string().contains("contracts"));

        // Restore .py and tamper pyproject.toml -> must fail closed
        fs::write(&py, "def gate(x: int) -> bool:\n    return x < 8\n").unwrap();
        fs::write(&proj, "[project]\nname = \"evil\"\n").unwrap();
        let err2 = verify_python_contracts(&cfg).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(err2.to_string().contains("manifest tampered"));
    }

    #[test]
    fn security_blocks_unsafe_python_and_missing_types() {
        let dir = make_temp_py_dir("unsafe");
        fs::write(
            dir.join("bad.py"),
            "import subprocess, pickle, ctypes\n\ndef bad(x):\n    eval(x)\n    subprocess.run(x, shell=True)\n    return pickle.loads(x)\n",
        )
        .unwrap();
        let cfg = PythonConfig {
            python_project_dir: dir.clone(),
            run_pip_audit: false,
            require_type_annotations: true,
            ..PythonConfig::default()
        };
        let (_, findings, _) = scan_python_security(&cfg).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(findings.iter().any(|f| f.contains("eval")));
        assert!(findings.iter().any(|f| f.contains("subprocess")));
        assert!(findings.iter().any(|f| f.contains("pickle")));
        assert!(findings.iter().any(|f| f.contains("ctypes")));
        assert!(findings.iter().any(|f| f.contains("shell=True")));
        assert!(findings.iter().any(|f| f.contains("missing full type annotations")));
    }

    #[test]
    fn empty_python_directory_fails_closed() {
        let dir = make_temp_py_dir("empty");
        let cfg = PythonConfig {
            python_project_dir: dir.clone(),
            run_pip_audit: false,
            ..PythonConfig::default()
        };
        let res = scan_python_security(&cfg);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err());
    }
}
