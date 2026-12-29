use crate::config::{child_path_with_tool, resolve_tool, BendConfig};
use crate::hygiene::{compute_sha256, constant_time_eq};
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Instant;
use walkdir::WalkDir;

const MAX_DIAG_CHARS: usize = 4000;
const WIN_SMART_APP_CONTROL_EXIT: i32 = -1058471934; // 0xC0E90002
const WIN_SMART_APP_CONTROL_OS_ERROR: i32 = 4551;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BendLawEntry {
    pub name: String,
    pub signature_sha256: String,
    pub signature_norm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BendLockManifest {
    pub schema_version: u32,
    pub laws_file: String,
    pub laws_sha256: String,
    pub laws: Vec<BendLawEntry>,
    #[serde(default)]
    pub kernel_files: BTreeMap<String, String>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BendReport {
    pub passed: bool,
    pub stage_reached: String,
    pub bend_files_scanned: usize,
    pub laws_pinned: usize,
    pub verdict_verified: bool,
    pub toolchain_status: String,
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

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset].bytes().filter(|&b| b == b'\n').count() + 1
}

fn is_ignored_dir(name: &str, extra_excludes: &[String]) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | ".lake" | "target" | ".venv" | "venv" | "__pycache__"
    ) || extra_excludes.iter().any(|ex| ex == name)
}

fn is_smart_app_control_block(output: &Output) -> bool {
    cfg!(windows) && output.status.code() == Some(WIN_SMART_APP_CONTROL_EXIT)
}

fn is_smart_app_control_spawn_err(err: &std::io::Error) -> bool {
    cfg!(windows) && err.raw_os_error() == Some(WIN_SMART_APP_CONTROL_OS_ERROR)
}

fn strip_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", unc)
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    }
}

fn to_wsl_path(win_path: &Path) -> Result<String> {
    let canonical = fs::canonicalize(win_path)
        .with_context(|| format!("Failed to canonicalize {}", win_path.display()))?;
    let clean = strip_verbatim_prefix(&canonical);
    let out = Command::new("wsl")
        .args(["-e", "wslpath", "-u"])
        .arg(&clean)
        .output()
        .context("Failed to spawn `wsl -e wslpath -u`")?;
    if !out.status.success() {
        bail!(
            "wslpath failed for {}: {}",
            clean,
            truncate_diag(&String::from_utf8_lossy(&out.stderr))
        );
    }
    let converted = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if converted.is_empty() {
        bail!("wslpath returned empty path for {}", clean);
    }
    Ok(converted)
}

/// Clean-room comment and string stripper for Bend source files.
/// Preserves newlines so line numbers map accurately back to the original source.
/// Strips `# ...` and `// ...` line comments as well as `"..."` / `'...'` string literals.
pub fn strip_bend_comments_and_strings(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;

    while i < len {
        let c = chars[i];
        let next = if i + 1 < len { Some(chars[i + 1]) } else { None };

        // Bend line comment `# ...`
        if c == '#' {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // C-style line comment `// ...`
        if c == '/' && next == Some('/') {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // String literal `"..."` or `'...'` (skip `'` when part of a primed identifier like `x'`)
        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        let is_prime_ident =
            c == '\'' && prev.is_some_and(|p| p.is_ascii_alphanumeric() || p == '_');
        if c == '"' || (c == '\'' && !is_prime_ident) {
            let quote = c;
            out.push(' ');
            i += 1;
            while i < len {
                let sc = chars[i];
                if sc == '\\' {
                    if i + 1 < len && chars[i + 1] == '\n' {
                        out.push('\n');
                    }
                    i += 2;
                    continue;
                }
                if sc == '\n' {
                    out.push('\n');
                }
                i += 1;
                if sc == quote {
                    break;
                }
            }
            continue;
        }

        out.push(c);
        i += 1;
    }

    out
}

/// Extracts canonical `law` blocks (including indented multi-line bodies) and
/// `def` signatures from a Bend 2 `LAWS.bend` file. Clean-room parser operating
/// strictly on comment/string-stripped Bend source.
pub fn extract_bend_laws(source: &str) -> Vec<BendLawEntry> {
    let cleaned = strip_bend_comments_and_strings(source);
    let head_re = Regex::new(
        r"^\s*(law|def)\s+([A-Za-z_][A-Za-z0-9_?'.]*)\b",
    )
    .expect("valid static regex");

    let lines: Vec<&str> = cleaned.lines().collect();
    let mut entries = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let Some(caps) = head_re.captures(line) else {
            i += 1;
            continue;
        };
        let kind = caps.get(1).unwrap().as_str();
        let name = caps.get(2).unwrap().as_str().to_string();
        let base_indent = line.len() - line.trim_start().len();

        let mut parts = vec![line.trim()];
        let mut j = i + 1;
        if kind == "law" {
            while j < lines.len() {
                let next = lines[j];
                if next.trim().is_empty() {
                    j += 1;
                    continue;
                }
                let next_indent = next.len() - next.trim_start().len();
                if next_indent > base_indent {
                    parts.push(next.trim());
                    j += 1;
                } else {
                    break;
                }
            }
        }
        i = j;

        let sig_norm = normalize_ws(&parts.join(" "));
        entries.push(BendLawEntry {
            name,
            signature_sha256: sha256_hex(sig_norm.as_bytes()),
            signature_norm: sig_norm,
        });
    }
    entries
}

/// Enforces `bunfig.toml` / `.env` isolation inside `bend_project_dir`.
/// Bend 2's CLI ignores local `bunfig.toml` and `.env`, whereas running via
/// `bun bend2/main.ts` would load them. LeanGate fails closed when untrusted
/// project directories contain those files while `isolate_bun_env` is enabled.
pub fn check_bun_env_isolation(cfg: &BendConfig) -> Result<()> {
    if !cfg.isolate_bun_env {
        return Ok(());
    }
    if !cfg.bend_project_dir.exists() {
        bail!(
            "Bend project directory does not exist: {}",
            cfg.bend_project_dir.display()
        );
    }

    let mut violations = Vec::new();
    for entry in WalkDir::new(&cfg.bend_project_dir)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !is_ignored_dir(&e.file_name().to_string_lossy(), &cfg.exclude_dirs)
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let fname = entry.file_name().to_string_lossy();
        let is_bunfig = fname.eq_ignore_ascii_case("bunfig.toml");
        let is_dotenv = fname == ".env" || fname.starts_with(".env.");
        if is_bunfig || is_dotenv {
            violations.push(rel_posix_path(&cfg.bend_project_dir, entry.path()));
        }
    }

    if !violations.is_empty() {
        violations.sort();
        bail!(
            "FAIL-CLOSED: Bend Bun/env isolation violation! Found forbidden config/env file(s) inside {}: {}. Remove them or invoke only the isolated `bend` binary (never `bun bend2/main.ts`).",
            cfg.bend_project_dir.display(),
            violations.join(", ")
        );
    }
    Ok(())
}

pub fn build_lock_manifest(cfg: &BendConfig) -> Result<(BendLockManifest, usize)> {
    if !cfg.bend_project_dir.exists() {
        bail!(
            "Bend project directory does not exist: {}",
            cfg.bend_project_dir.display()
        );
    }
    if !cfg.laws_file.is_file() {
        bail!(
            "Bend laws file does not exist: {}",
            cfg.laws_file.display()
        );
    }

    let laws_raw = fs::read_to_string(&cfg.laws_file)
        .with_context(|| format!("Failed to read {}", cfg.laws_file.display()))?;
    let laws_sha256 = compute_sha256(&cfg.laws_file)?;
    let laws = extract_bend_laws(&laws_raw);
    let laws_rel = rel_posix_path(&cfg.bend_project_dir, &cfg.laws_file);

    let mut kernel_files: BTreeMap<String, String> = BTreeMap::new();
    let mut bend_files_scanned = 0usize;

    for entry in WalkDir::new(&cfg.bend_project_dir)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !is_ignored_dir(&e.file_name().to_string_lossy(), &cfg.exclude_dirs)
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        match path.extension().and_then(|s| s.to_str()) {
            Some("bend") => {
                bend_files_scanned += 1;
            }
            Some("lean") => {
                let rel = rel_posix_path(&cfg.bend_project_dir, path);
                kernel_files.insert(rel, compute_sha256(path)?);
            }
            _ => {}
        }
    }

    let payload = serde_json::json!({
        "schema_version": 1,
        "laws_file": &laws_rel,
        "laws_sha256": &laws_sha256,
        "laws": &laws,
        "kernel_files": &kernel_files,
    });
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&payload)?);

    Ok((
        BendLockManifest {
            schema_version: 1,
            laws_file: laws_rel,
            laws_sha256,
            laws,
            kernel_files,
            manifest_sha256,
        },
        bend_files_scanned,
    ))
}

pub fn lock_bend_contracts(cfg: &BendConfig) -> Result<BendLockManifest> {
    let (manifest, _) = build_lock_manifest(cfg)?;
    if let Some(parent) = cfg.contract_lock_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(&manifest)?;
    fs::write(&cfg.contract_lock_file, format!("{}\n", json)).with_context(|| {
        format!(
            "Failed to write Bend contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;
    Ok(manifest)
}

pub fn verify_bend_contracts(cfg: &BendConfig) -> Result<(usize, usize)> {
    if !cfg.contract_lock_file.exists() {
        bail!(
            "Missing Bend contract lock file ({}). Run `leangate bend-lock` first.",
            cfg.contract_lock_file.display()
        );
    }
    if !cfg.proof_file.is_file() {
        bail!(
            "Missing Bend proof file ({}). Provide PROOF.bend before verifying.",
            cfg.proof_file.display()
        );
    }

    let raw = fs::read_to_string(&cfg.contract_lock_file).with_context(|| {
        format!(
            "Failed to read Bend contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;
    let expected: BendLockManifest = serde_json::from_str(&raw).with_context(|| {
        format!(
            "Failed to parse Bend contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;

    let (actual, bend_scanned) = build_lock_manifest(cfg)?;

    if !constant_time_eq(
        actual.manifest_sha256.to_ascii_lowercase().as_bytes(),
        expected.manifest_sha256.to_ascii_lowercase().as_bytes(),
    ) {
        if actual.kernel_files != expected.kernel_files {
            bail!(
                "FAIL-CLOSED: BendTT Lean kernel file(s) (`*.lean`) have been modified!\n  expected manifest: {}\n  actual manifest:   {}",
                expected.manifest_sha256,
                actual.manifest_sha256
            );
        }
        bail!(
            "FAIL-CLOSED: Bend `LAWS.bend` has been tampered with or changed!\n  expected manifest: {}\n  actual manifest:   {}",
            expected.manifest_sha256,
            actual.manifest_sha256
        );
    }

    Ok((bend_scanned, actual.laws.len()))
}

/// Scans `.bend` files for soundness escape hatches and incomplete proofs:
/// - `@unsafe` annotations (blocked unless `cfg.allow_unsafe` is true)
/// - `def <name>?` hole/partial definitions (blocked when `cfg.forbid_holes` is true)
/// - `foreign`, `extern`, `axiom`, `sorry`, `admit` tokens
pub fn scan_bend_hygiene(cfg: &BendConfig) -> Result<Vec<String>> {
    let mut rules: Vec<(&str, &str)> = vec![
        (r"\bforeign\b", "foreign/FFI escape hatch disallowed in Bend proof check"),
        (r"\bextern\b", "extern escape hatch disallowed in Bend proof check"),
        (r"\baxiom\b", "unchecked axiom declaration disallowed"),
        (r"\bsorry\b", "sorry proof placeholder disallowed"),
        (r"\badmit\b", "admit proof placeholder disallowed"),
    ];
    if !cfg.allow_unsafe {
        rules.push((r"@unsafe\b", "`@unsafe` annotation bypasses Bend termination/soundness checks"));
    }
    if cfg.forbid_holes {
        rules.push((
            r"\bdef\s+[A-Za-z_][A-Za-z0-9_']*\?",
            "incomplete/unchecked `def f?(..)` hole definition disallowed",
        ));
    }

    let compiled: Vec<(Regex, &str)> = rules
        .iter()
        .map(|(pat, desc)| (Regex::new(pat).expect("valid static regex"), *desc))
        .collect();

    let mut findings = Vec::new();
    for entry in WalkDir::new(&cfg.bend_project_dir)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !is_ignored_dir(&e.file_name().to_string_lossy(), &cfg.exclude_dirs)
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        if entry.path().extension().and_then(|s| s.to_str()) != Some("bend") {
            continue;
        }
        let raw = fs::read_to_string(entry.path())
            .with_context(|| format!("Failed to read {}", entry.path().display()))?;
        let cleaned = strip_bend_comments_and_strings(&raw);
        let orig_lines: Vec<&str> = raw.lines().collect();

        let mut file_hits: BTreeSet<(usize, &str)> = BTreeSet::new();
        for (re, desc) in &compiled {
            for m in re.find_iter(&cleaned) {
                let line_num = line_number_at(&cleaned, m.start());
                file_hits.insert((line_num, *desc));
            }
        }
        for (line_num, desc) in file_hits {
            let orig = orig_lines.get(line_num - 1).copied().unwrap_or("").trim();
            findings.push(format!(
                "{}:{} -> {} (`{}`)",
                entry.path().display(),
                line_num,
                desc,
                orig
            ));
        }
    }

    Ok(findings)
}

pub fn parse_bend_verdict_output(stdout: &str, stderr: &str, require_verdict: bool) -> Result<()> {
    let combined = format!("{}\n{}", stdout, stderr);
    if combined.contains("@unsafe") {
        bail!(
            "FAIL-CLOSED: Bend output referenced `@unsafe`:\n{}",
            truncate_diag(&combined)
        );
    }
    if combined.contains("SOME PROOFS FAIL")
        || combined.contains("FAILED")
        || combined.contains("ERROR")
    {
        bail!(
            "FAIL-CLOSED: Bend reported failure:\n{}",
            truncate_diag(&combined)
        );
    }
    if !combined.contains("ALL PROOFS CHECK") {
        if require_verdict {
            bail!(
                "FAIL-CLOSED: `bend --verdict` did not emit `ALL PROOFS CHECK`:\n{}",
                truncate_diag(&combined)
            );
        }
        bail!(
            "FAIL-CLOSED: `bend` did not emit `ALL PROOFS CHECK`:\n{}",
            truncate_diag(&combined)
        );
    }
    Ok(())
}

pub fn probe_wsl_bend() -> serde_json::Value {
    match Command::new("wsl")
        .args([
            "-e",
            "sh",
            "-c",
            r#"export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.bun/bin:$HOME/.elan/bin:$PATH"; p=$(command -v bend 2>/dev/null || true); if [ -n "$p" ]; then v=$("$p" --version 2>/dev/null | head -n 1 || true); printf '1|%s|%s\n' "$p" "$v"; else printf '0||\n'; fi"#,
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = line.trim().split('|').collect();
            let found = parts.first().copied() == Some("1");
            let path = parts.get(1).copied().unwrap_or("");
            let version = parts.get(2).copied().unwrap_or("");
            serde_json::json!({
                "bend_found": found,
                "bend_path": path,
                "version": version,
            })
        }
        _ => serde_json::json!({
            "bend_found": false,
            "bend_path": "",
            "version": "",
        }),
    }
}

fn run_wsl_bend(cfg: &BendConfig) -> Result<String> {
    let wsl_proj = to_wsl_path(&cfg.bend_project_dir)?;
    let wsl_proof = to_wsl_path(&cfg.proof_file)?;
    let flag = if cfg.require_verdict { "--verdict" } else { "" };
    let script = r#"
set -e
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.bun/bin:$HOME/.elan/bin:$PATH"
unset BUN_CONFIG_FILE DOTENV_CONFIG_PATH
if ! command -v bend >/dev/null 2>&1; then
  echo "bend binary missing on WSL2 PATH (run leangate provision --mode bend)" >&2
  exit 127
fi
cd "$1"
if [ -n "$3" ]; then
  exec bend "$2" "$3"
else
  exec bend "$2"
fi
"#;
    let out = Command::new("wsl")
        .args(["-e", "sh", "-c", script, "_", &wsl_proj, &wsl_proof, flag])
        .output()
        .context("Failed to spawn WSL2 `bend` runner")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        bail!(
            "WSL2 `bend` failed (exit {:?}):\n{}\n{}",
            out.status.code(),
            truncate_diag(&stdout),
            truncate_diag(&stderr)
        );
    }
    parse_bend_verdict_output(&stdout, &stderr, cfg.require_verdict)?;
    Ok(if cfg.require_verdict {
        "bend --verdict passed via WSL2".to_string()
    } else {
        "bend proof check passed via WSL2".to_string()
    })
}

fn run_bend_toolchain(cfg: &BendConfig) -> Result<String> {
    if cfg!(windows) && cfg.use_wsl {
        return run_wsl_bend(cfg);
    }

    let Some(bend_bin) = resolve_tool("bend") else {
        if cfg!(windows) {
            return run_wsl_bend(cfg);
        }
        bail!("bend binary missing on PATH or in ~/.local/bin; run `leangate provision --mode bend`");
    };

    let proof_arg = fs::canonicalize(&cfg.proof_file).unwrap_or_else(|_| cfg.proof_file.clone());
    let mut cmd = Command::new(&bend_bin);
    cmd.arg(&proof_arg)
        .current_dir(&cfg.bend_project_dir)
        .env("PATH", child_path_with_tool(&bend_bin))
        .env_remove("BUN_CONFIG_FILE")
        .env_remove("DOTENV_CONFIG_PATH");
    if cfg.require_verdict {
        cmd.arg("--verdict");
    }

    match cmd.output() {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            parse_bend_verdict_output(&stdout, &stderr, cfg.require_verdict)?;
            Ok(if cfg.require_verdict {
                "bend --verdict passed (BendTT Lean 4 kernel verified)".to_string()
            } else {
                "bend proof check passed".to_string()
            })
        }
        Ok(out) if is_smart_app_control_block(&out) => run_wsl_bend(cfg),
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
                "`bend` failed (exit {:?}):\n{}\n{}",
                out.status.code(),
                truncate_diag(&stdout),
                truncate_diag(&stderr)
            );
        }
        Err(e) if is_smart_app_control_spawn_err(&e) => run_wsl_bend(cfg),
        Err(e) => bail!("Failed to spawn `bend`: {}", e),
    }
}

pub fn run_bend_verification(cfg: &BendConfig) -> BendReport {
    let start = Instant::now();

    if let Err(e) = check_bun_env_isolation(cfg) {
        return BendReport {
            passed: false,
            stage_reached: "bend_env_isolation".to_string(),
            bend_files_scanned: 0,
            laws_pinned: 0,
            verdict_verified: false,
            toolchain_status: "not_run".to_string(),
            findings: vec![e.to_string()],
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        };
    }

    let (bend_files_scanned, laws_pinned) = match verify_bend_contracts(cfg) {
        Ok(counts) => counts,
        Err(e) => {
            return BendReport {
                passed: false,
                stage_reached: "bend_contract_lock".to_string(),
                bend_files_scanned: 0,
                laws_pinned: 0,
                verdict_verified: false,
                toolchain_status: "not_run".to_string(),
                findings: vec![e.to_string()],
                elapsed_ms: start.elapsed().as_millis(),
                message: e.to_string(),
            };
        }
    };

    match scan_bend_hygiene(cfg) {
        Ok(findings) if !findings.is_empty() => {
            let msg = format!(
                "FAIL-CLOSED: Bend hygiene gate found {} violation(s).",
                findings.len()
            );
            return BendReport {
                passed: false,
                stage_reached: "bend_hygiene".to_string(),
                bend_files_scanned,
                laws_pinned,
                verdict_verified: false,
                toolchain_status: "not_run".to_string(),
                findings,
                elapsed_ms: start.elapsed().as_millis(),
                message: msg,
            };
        }
        Err(e) => {
            return BendReport {
                passed: false,
                stage_reached: "bend_hygiene".to_string(),
                bend_files_scanned,
                laws_pinned,
                verdict_verified: false,
                toolchain_status: "not_run".to_string(),
                findings: vec![e.to_string()],
                elapsed_ms: start.elapsed().as_millis(),
                message: e.to_string(),
            };
        }
        Ok(_) => {}
    }

    match run_bend_toolchain(cfg) {
        Ok(status) => BendReport {
            passed: true,
            stage_reached: "complete".to_string(),
            bend_files_scanned,
            laws_pinned,
            verdict_verified: cfg.require_verdict,
            toolchain_status: status.clone(),
            findings: vec![],
            elapsed_ms: start.elapsed().as_millis(),
            message: format!("VERIFIED: {}", status),
        },
        Err(e) => BendReport {
            passed: false,
            stage_reached: "bend_verdict".to_string(),
            bend_files_scanned,
            laws_pinned,
            verdict_verified: false,
            toolchain_status: "failed".to_string(),
            findings: vec![e.to_string()],
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "leangate_bend_unit_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_cfg(dir: &Path) -> BendConfig {
        BendConfig {
            enabled: true,
            bend_project_dir: dir.to_path_buf(),
            laws_file: dir.join("LAWS.bend"),
            proof_file: dir.join("PROOF.bend"),
            contract_lock_file: dir.join("bend_contracts.sha256.json"),
            use_wsl: false,
            require_verdict: true,
            allow_unsafe: false,
            forbid_holes: true,
            isolate_bun_env: true,
            exclude_dirs: vec![],
        }
    }

    #[test]
    fn strip_comments_and_strings_preserves_lines() {
        let src = "# @unsafe comment\n// sorry comment\ndef ok(x) = \"@unsafe literal\"\ndef real = 1\n";
        let cleaned = strip_bend_comments_and_strings(src);
        assert!(!cleaned.contains("@unsafe"));
        assert!(!cleaned.contains("sorry"));
        assert_eq!(cleaned.lines().count(), 4);
        assert!(cleaned.contains("def ok(x) ="));
        assert!(cleaned.contains("def real = 1"));
    }

    #[test]
    fn extracts_bend_laws_from_clean_source() {
        let src = "# def fake_comment_law: Nat\ndef law_add_zero(n: Nat): Equal(Nat, add(n, 0), n)\ndef law_id(x: Nat): Nat\n";
        let laws = extract_bend_laws(src);
        assert_eq!(laws.len(), 2);
        assert_eq!(laws[0].name, "law_add_zero");
        assert_eq!(laws[1].name, "law_id");
    }

    #[test]
    fn bun_env_isolation_blocks_bunfig_and_dotenv() {
        let dir = make_temp_dir("bun_env");
        let cfg = sample_cfg(&dir);
        fs::write(dir.join("LAWS.bend"), "def law_ok: Nat\n").unwrap();
        fs::write(dir.join("PROOF.bend"), "def law_ok = 0\n").unwrap();

        fs::write(dir.join("bunfig.toml"), "[install]\n").unwrap();
        assert!(check_bun_env_isolation(&cfg).is_err());
        let rep = run_bend_verification(&cfg);
        assert!(!rep.passed);
        assert_eq!(rep.stage_reached, "bend_env_isolation");

        fs::remove_file(dir.join("bunfig.toml")).unwrap();
        fs::write(dir.join(".env.local"), "SECRET=1\n").unwrap();
        assert!(check_bun_env_isolation(&cfg).is_err());

        let mut lax = cfg.clone();
        lax.isolate_bun_env = false;
        assert!(check_bun_env_isolation(&lax).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_and_verify_detects_tampered_laws_and_kernel() {
        let dir = make_temp_dir("lock");
        let cfg = sample_cfg(&dir);
        fs::write(dir.join("LAWS.bend"), "def law_safe(n: Nat): Nat\n").unwrap();
        fs::write(dir.join("PROOF.bend"), "def law_safe(n) = n\n").unwrap();
        fs::write(dir.join("bendtt.lean"), "-- kernel stub\n").unwrap();

        let manifest = lock_bend_contracts(&cfg).unwrap();
        assert_eq!(manifest.laws.len(), 1);
        assert!(manifest.kernel_files.contains_key("bendtt.lean"));
        let (scanned, pinned) = verify_bend_contracts(&cfg).unwrap();
        assert_eq!(scanned, 2);
        assert_eq!(pinned, 1);

        // Tamper LAWS.bend
        fs::write(dir.join("LAWS.bend"), "def law_safe(n: Nat): Unit\n").unwrap();
        let err = verify_bend_contracts(&cfg).unwrap_err();
        assert!(err.to_string().contains("LAWS.bend"));

        // Restore LAWS.bend and tamper kernel .lean file
        fs::write(dir.join("LAWS.bend"), "def law_safe(n: Nat): Nat\n").unwrap();
        fs::write(dir.join("bendtt.lean"), "-- tampered\n").unwrap();
        let kerr = verify_bend_contracts(&cfg).unwrap_err();
        assert!(kerr.to_string().contains("kernel"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hygiene_catches_unsafe_holes_and_escape_hatches() {
        let dir = make_temp_dir("hygiene");
        let cfg = sample_cfg(&dir);
        fs::write(
            dir.join("LAWS.bend"),
            "# @unsafe in comment is fine\ndef law_ok: Nat\n",
        )
        .unwrap();
        fs::write(
            dir.join("PROOF.bend"),
            "@unsafe\ndef cheat?(x) = x\ndef bad = sorry\n",
        )
        .unwrap();

        let findings = scan_bend_hygiene(&cfg).unwrap();
        assert!(findings.iter().any(|f| f.contains("@unsafe")));
        assert!(findings.iter().any(|f| f.contains("def f?(..)")));
        assert!(findings.iter().any(|f| f.contains("sorry")));

        let mut allow_unsafe_cfg = cfg.clone();
        allow_unsafe_cfg.allow_unsafe = true;
        let f2 = scan_bend_hygiene(&allow_unsafe_cfg).unwrap();
        assert!(!f2.iter().any(|f| f.contains("@unsafe")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strip_comments_and_strings_preserves_primed_identifiers() {
        let src = "def x' = 1\n@unsafe\ndef evil = foreign 1\n";
        let cleaned = strip_bend_comments_and_strings(src);
        assert!(cleaned.contains("def x' = 1"));
        assert!(cleaned.contains("@unsafe"));
        assert!(cleaned.contains("foreign"));
    }

    #[test]
    fn parse_verdict_output_is_fail_closed() {
        assert!(parse_bend_verdict_output("ALL PROOFS CHECK\n", "", true).is_ok());
        assert!(parse_bend_verdict_output("", "ALL PROOFS CHECK\n", true).is_ok());
        assert!(parse_bend_verdict_output("ok", "", true).is_err());
        assert!(parse_bend_verdict_output("SOME PROOFS FAIL", "", true).is_err());
        assert!(parse_bend_verdict_output("ALL PROOFS CHECK (@unsafe)", "", true).is_err());
        assert!(parse_bend_verdict_output("ALL PROOFS CHECK\nERROR", "", true).is_err());
    }
}
