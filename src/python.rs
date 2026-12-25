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

fn is_python_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn parse_python_string_prefix(chars: &[char], i: usize) -> Option<(usize, bool, bool)> {
    let len = chars.len();
    let at_boundary = i == 0 || !is_python_ident_char(chars[i - 1]);
    if !at_boundary {
        return None;
    }

    for plen in [2usize, 1usize, 0usize] {
        if i + plen >= len {
            continue;
        }
        let q = chars[i + plen];
        if q != '\'' && q != '"' {
            continue;
        }
        let valid_prefix = match plen {
            0 => true,
            1 => matches!(chars[i], 'f' | 'F' | 'r' | 'R' | 'u' | 'U' | 'b' | 'B'),
            2 => {
                let a = chars[i].to_ascii_lowercase();
                let b = chars[i + 1].to_ascii_lowercase();
                matches!(
                    (a, b),
                    ('f', 'r') | ('r', 'f') | ('b', 'r') | ('r', 'b')
                )
            }
            _ => false,
        };
        if valid_prefix {
            let is_fstring = (0..plen).any(|k| matches!(chars[i + k], 'f' | 'F'));
            let is_raw = (0..plen).any(|k| matches!(chars[i + k], 'r' | 'R'));
            return Some((plen, is_fstring, is_raw));
        }
    }
    None
}

fn lex_python_code(chars: &[char], i: &mut usize, out: &mut String, stop_at_rbrace: bool) {
    let len = chars.len();
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_format_spec = false;

    while *i < len {
        let c = chars[*i];

        if stop_at_rbrace && in_format_spec {
            if c == '{' {
                *i += 1;
                out.push(' ');
                lex_python_code(chars, i, out, true);
                if *i < len && chars[*i] == '}' {
                    *i += 1;
                }
                out.push(' ');
                continue;
            }
            if c == '}' {
                return;
            }
            if c == '\n' {
                out.push('\n');
            } else {
                out.push(' ');
            }
            *i += 1;
            continue;
        }

        if stop_at_rbrace {
            if c == '{' {
                brace_depth += 1;
                out.push('{');
                *i += 1;
                continue;
            }
            if c == '}' {
                if brace_depth == 0 {
                    return;
                }
                brace_depth -= 1;
                out.push('}');
                *i += 1;
                continue;
            }
            if c == '(' {
                paren_depth += 1;
                out.push('(');
                *i += 1;
                continue;
            }
            if c == ')' {
                paren_depth = paren_depth.saturating_sub(1);
                out.push(')');
                *i += 1;
                continue;
            }
            if c == '[' {
                bracket_depth += 1;
                out.push('[');
                *i += 1;
                continue;
            }
            if c == ']' {
                bracket_depth = bracket_depth.saturating_sub(1);
                out.push(']');
                *i += 1;
                continue;
            }
            if c == ':'
                && paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0
                && chars.get(*i + 1) != Some(&'=')
            {
                in_format_spec = true;
                out.push(' ');
                *i += 1;
                continue;
            }
        }

        // Line comment
        if c == '#' {
            while *i < len && chars[*i] != '\n' {
                *i += 1;
            }
            continue;
        }

        // String / f-string / raw / triple-quoted literals
        if let Some((plen, is_fstring, is_raw)) = parse_python_string_prefix(chars, *i) {
            *i += plen;
            let quote = chars[*i];
            let is_triple = *i + 2 < len && chars[*i + 1] == quote && chars[*i + 2] == quote;
            *i += if is_triple { 3 } else { 1 };

            if is_fstring {
                out.push(' ');
                while *i < len {
                    let sc = chars[*i];
                    if sc == '\\' && *i + 1 < len {
                        if chars[*i + 1] == '{' || chars[*i + 1] == '}' {
                            *i += 1;
                            continue;
                        }
                        if chars[*i + 1] == '\n' {
                            out.push('\n');
                        } else if is_raw && chars[*i + 1] != quote && chars[*i + 1] != '\\' {
                            *i += 1;
                            continue;
                        }
                        *i += 2;
                        continue;
                    }
                    if is_triple {
                        if sc == quote
                            && *i + 2 < len
                            && chars[*i + 1] == quote
                            && chars[*i + 2] == quote
                        {
                            *i += 3;
                            break;
                        }
                    } else if sc == quote {
                        *i += 1;
                        break;
                    }
                    if sc == '{' {
                        if *i + 1 < len && chars[*i + 1] == '{' {
                            *i += 2;
                            continue;
                        }
                        *i += 1;
                        out.push(' ');
                        lex_python_code(chars, i, out, true);
                        if *i < len && chars[*i] == '}' {
                            *i += 1;
                        }
                        out.push(' ');
                        continue;
                    }
                    if sc == '}' && *i + 1 < len && chars[*i + 1] == '}' {
                        *i += 2;
                        continue;
                    }
                    if sc == '\n' {
                        out.push('\n');
                    }
                    *i += 1;
                }
                out.push(' ');
            } else {
                out.push(quote);
                while *i < len {
                    let sc = chars[*i];
                    if sc == '\\' && *i + 1 < len {
                        if chars[*i + 1] == '{' || chars[*i + 1] == '}' {
                            *i += 1;
                            continue;
                        }
                        if chars[*i + 1] == '\n' {
                            out.push('\n');
                        } else if is_raw && chars[*i + 1] != quote && chars[*i + 1] != '\\' {
                            *i += 1;
                            continue;
                        }
                        *i += 2;
                        continue;
                    }
                    if is_triple {
                        if sc == quote
                            && *i + 2 < len
                            && chars[*i + 1] == quote
                            && chars[*i + 2] == quote
                        {
                            *i += 3;
                            break;
                        }
                    } else if sc == quote {
                        *i += 1;
                        break;
                    }
                    if sc == '\n' {
                        out.push('\n');
                    }
                    *i += 1;
                }
                out.push(quote);
            }
            continue;
        }

        out.push(c);
        *i += 1;
    }
}

/// Strips Python `#` line comments, single/double-quoted strings, and triple-quoted
/// strings/docstrings while preserving exact newline positions for diagnostics and
/// exposing `{...}` interpolation expressions inside Python f-strings.
pub fn strip_python_comments_and_strings(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let mut i = 0;
    lex_python_code(&chars, &mut i, &mut out, false);
    out
}

fn split_params_top_level(params: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;

    for (idx, b) in params.bytes().enumerate() {
        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b',' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                parts.push(&params[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&params[start..]);
    parts
}

fn has_top_level_annotation(param: &str) -> bool {
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;

    for b in param.bytes() {
        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b':' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                return true;
            }
            b'=' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                return false;
            }
            _ => {}
        }
    }
    false
}

pub fn extract_python_contracts(source: &str) -> Vec<PythonContractEntry> {
    let cleaned = strip_python_comments_and_strings(source);
    let def_head_re = Regex::new(
        r"(?m)^[ \t]*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
    )
    .expect("valid static regex");

    let bytes = cleaned.as_bytes();
    let mut entries = Vec::new();

    for caps in def_head_re.captures_iter(&cleaned) {
        let full_head = caps.get(0).unwrap();
        let header_start = full_head.start();
        let fn_name = caps.get(1).unwrap().as_str().to_string();
        let open_paren = full_head.end() - 1;
        let param_start = open_paren + 1;

        let mut pos = param_start;
        let mut paren_depth = 1usize;
        let mut param_end = None;
        while pos < bytes.len() {
            match bytes[pos] {
                b'(' => paren_depth += 1,
                b')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        param_end = Some(pos);
                        break;
                    }
                }
                _ => {}
            }
            pos += 1;
        }
        let Some(param_end) = param_end else {
            continue;
        };

        pos = param_end + 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }

        let mut has_ret = false;
        let sig_end;
        if cleaned[pos..].starts_with("->") {
            pos += 2;
            let ret_start = pos;
            let mut p_depth = 0usize;
            let mut b_depth = 0usize;
            let mut c_depth = 0usize;
            let mut colon_pos = None;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'(' => p_depth += 1,
                    b')' => p_depth = p_depth.saturating_sub(1),
                    b'[' => b_depth += 1,
                    b']' => b_depth = b_depth.saturating_sub(1),
                    b'{' => c_depth += 1,
                    b'}' => c_depth = c_depth.saturating_sub(1),
                    b':' if p_depth == 0 && b_depth == 0 && c_depth == 0 => {
                        colon_pos = Some(pos);
                        break;
                    }
                    _ => {}
                }
                pos += 1;
            }
            let Some(cp) = colon_pos else {
                continue;
            };
            has_ret = !cleaned[ret_start..cp].trim().is_empty();
            sig_end = cp + 1;
        } else if bytes.get(pos) == Some(&b':') {
            sig_end = pos + 1;
        } else {
            continue;
        }

        let params = cleaned[param_start..param_end].trim();
        let params_typed = params.is_empty()
            || split_params_top_level(params)
                .into_iter()
                .map(str::trim)
                .filter(|p| {
                    !p.is_empty() && *p != "self" && *p != "cls" && *p != "/" && *p != "*"
                })
                .all(has_top_level_annotation);
        let is_typed = params_typed && has_ret;
        let sig_norm = normalize_ws(&cleaned[header_start..sig_end]);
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

    #[test]
    fn strips_escaped_quotes_hashes_and_docstrings_cleanly() {
        let src = r#"
s1 = "escaped \" eval('nope') # not comment"
s2 = 'single \' exec("nope") # still string'
doc1 = """
eval("inside triple double")
exec("also ignored")
"""
doc2 = '''
subprocess.run("inside triple single")
'''
def ok(x: int) -> int:
    return x + 1
"#;
        let cleaned = strip_python_comments_and_strings(src);
        assert!(!cleaned.contains("eval"));
        assert!(!cleaned.contains("exec"));
        assert!(!cleaned.contains("subprocess"));
        assert!(cleaned.contains("def ok(x: int) -> int:"));
    }

    #[test]
    fn extracts_async_methods_pos_kw_multiline_and_private_helpers() {
        let src = r#"
class Guard:
    async def check(
        self,
        level: int,
        /,
        risk: int,
        *,
        tainted: bool,
    ) -> bool:
        return not tainted and level >= risk

    @classmethod
    def from_cfg(cls, raw: str) -> "Guard":
        return cls()

def _private_helper(x):
    return x

def public_untyped(x):
    return x
"#;
        let contracts = extract_python_contracts(src);
        assert_eq!(contracts.len(), 4);
        assert_eq!(contracts[0].fn_name, "check");
        assert!(contracts[0].is_typed);
        assert_eq!(contracts[1].fn_name, "from_cfg");
        assert!(contracts[1].is_typed);
        assert_eq!(contracts[2].fn_name, "_private_helper");
        assert!(!contracts[2].is_typed);
        assert_eq!(contracts[3].fn_name, "public_untyped");
        assert!(!contracts[3].is_typed);

        let dir = make_temp_py_dir("private_vs_public");
        fs::write(
            dir.join("mod.py"),
            "def _private_helper(x):\n    return x\n\ndef public_ok(x: int) -> int:\n    return _private_helper(x)\n",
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
        assert!(findings.is_empty(), "expected private helper to be allowed: {:?}", findings);
    }

    #[test]
    fn detects_adversarial_python_bypasses_and_honors_excludes() {
        let bad_snippets = [
            ("exec", "def f(x: str) -> None:\n    exec(x)\n", "exec"),
            ("compile", "def f(x: str) -> object:\n    return compile(x, '<m>', 'eval')\n", "compile"),
            ("dunder_import", "def f(x: str) -> object:\n    return __import__(x)\n", "__import__"),
            ("importlib", "import importlib\ndef f(x: str) -> object:\n    return importlib.import_module(x)\n", "importlib.import_module"),
            ("os_system", "import os\ndef f(x: str) -> int:\n    return os.system(x)\n", "unsafe OS"),
            ("os_popen", "import os\ndef f(x: str) -> object:\n    return os.popen(x)\n", "unsafe OS"),
            ("os_remove", "import os\ndef f(x: str) -> None:\n    os.remove(x)\n", "unsafe OS"),
            ("shutil_rmtree", "import shutil\ndef f(x: str) -> None:\n    shutil.rmtree(x)\n", "shutil"),
            ("marshal_loads", "import marshal\ndef f(b: bytes) -> object:\n    return marshal.loads(b)\n", "marshal"),
            ("yaml_load", "import yaml\ndef f(s: str) -> object:\n    return yaml.load(s)\n", "unsafe YAML"),
            ("cffi", "import cffi\ndef f() -> None:\n    pass\n", "cffi"),
        ];

        for (tag, code, expected) in bad_snippets {
            let dir = make_temp_py_dir(tag);
            fs::write(dir.join("bad.py"), code).unwrap();
            let cfg = PythonConfig {
                python_project_dir: dir.clone(),
                run_pip_audit: false,
                require_type_annotations: true,
                ..PythonConfig::default()
            };
            let (_, findings, _) = scan_python_security(&cfg).unwrap();
            let _ = fs::remove_dir_all(&dir);
            assert!(
                findings.iter().any(|f| f.contains(expected) || f.to_ascii_lowercase().contains(&expected.to_ascii_lowercase())),
                "expected `{}` in findings for `{}`, got {:?}",
                expected,
                tag,
                findings
            );
        }

        // yaml.safe_load passes, and .venv / __pycache__ / custom excluded dirs are ignored
        let dir = make_temp_py_dir("safe_yaml_and_excludes");
        fs::create_dir_all(dir.join(".venv")).unwrap();
        fs::create_dir_all(dir.join("__pycache__")).unwrap();
        fs::create_dir_all(dir.join("vendor_ignored")).unwrap();
        fs::write(dir.join(".venv/evil.py"), "eval('bad')\n").unwrap();
        fs::write(dir.join("__pycache__/evil.py"), "exec('bad')\n").unwrap();
        fs::write(dir.join("vendor_ignored/evil.py"), "os.system('bad')\n").unwrap();
        fs::write(
            dir.join("clean.py"),
            "import yaml\n\ndef parse_cfg(raw: str) -> object:\n    return yaml.safe_load(raw)\n",
        )
        .unwrap();

        let cfg = PythonConfig {
            python_project_dir: dir.clone(),
            run_pip_audit: false,
            require_type_annotations: true,
            exclude_dirs: vec!["vendor_ignored".to_string()],
            ..PythonConfig::default()
        };
        let (scanned, findings, _) = scan_python_security(&cfg).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(scanned, 1);
        assert!(findings.is_empty(), "expected pass, got {:?}", findings);
    }

    #[test]
    fn fstrings_expose_interpolations_without_false_positives_on_escaped_braces() {
        let src = r#"
a = f"plain {{eval(x)}} literal"
b = rf"{eval(y)}"
c = F"""
{ {'k': exec(z)} }
"""
d = fr'{__import__("os")}'
"#;
        let stripped = strip_python_comments_and_strings(src);
        assert!(!stripped.contains("plain"));
        assert!(!stripped.contains("eval(x)"));
        assert!(stripped.contains("eval(y)"));
        assert!(stripped.contains("exec(z)"));
        assert!(stripped.contains("__import__("));

        for (tag, code) in [
            ("f_eval", "def g(x: str) -> str:\n    return f\"{eval(x)}\"\n"),
            ("rf_exec", "def g(x: str) -> str:\n    return rf\"\"\"{exec(x)}\"\"\"\n"),
            ("f_fmt_hash_eval", "def g(x: int) -> str:\n    return f\"{x:#x}\" + str(eval(\"1\"))\n"),
            ("f_fmt_quote_eval", "def g(x: int) -> str:\n    return f\"{x:'^10}\" + str(eval(\"1\"))\n"),
            ("f_fmt_nested_eval", "def g(x: int, w: str) -> str:\n    return f\"{x:#{eval(w)}x}\"\n"),
            ("f_fmt_triple_nl_eval", "def g(x: int) -> str:\n    return f\"\"\"{x:#x}\n\"\"\" + str(eval(\"1\"))\n"),
        ] {
            let dir = make_temp_py_dir(tag);
            fs::write(dir.join("fstr.py"), code).unwrap();
            let cfg = PythonConfig {
                python_project_dir: dir.clone(),
                run_pip_audit: false,
                require_type_annotations: true,
                ..PythonConfig::default()
            };
            let (_, findings, _) = scan_python_security(&cfg).unwrap();
            let _ = fs::remove_dir_all(&dir);
            assert!(!findings.is_empty(), "expected f-string finding for {}", tag);
        }

        // Slices, lambdas, and dicts inside f-string expressions do not mis-trigger format_spec
        let safe_f = r#"
def ok(a: list[int], d: dict[str, int]) -> str:
    return f"{a[1:2]} {(lambda y: y)(1)} {d['k']}"
"#;
        let stripped_safe = strip_python_comments_and_strings(safe_f);
        assert!(stripped_safe.contains("a[1:2]"));
        assert!(stripped_safe.contains("(lambda y: y)(1)"));
    }

    #[test]
    fn balanced_param_scanning_and_depth_aware_splitting() {
        let src = r#"
def untyped_tuple_default(a: tuple = (1, 2)):
    return a

def untyped_dict_default(a = {1: 2}) -> int:
    return 1

def valid_generic(
    cb: Callable[[int, int], bool],
    mapping: dict[str, tuple[int, str]],
    x: int = (1 + 2),
) -> tuple[bool, int]:
    return (cb(x, 1), x)
"#;
        let contracts = extract_python_contracts(src);
        assert_eq!(contracts.len(), 3);
        assert_eq!(contracts[0].fn_name, "untyped_tuple_default");
        assert!(!contracts[0].is_typed);
        assert_eq!(contracts[1].fn_name, "untyped_dict_default");
        assert!(!contracts[1].is_typed);
        assert_eq!(contracts[2].fn_name, "valid_generic");
        assert!(contracts[2].is_typed);
    }
}
