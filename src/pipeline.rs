use crate::config::{
    child_path_with_tool, resolve_tool, validate_lean_identifier, Backend, Config, ALLOWED_AXIOMS,
};
use crate::hygiene::{check_forbidden_tokens_with_excludes, verify_spec_integrity};
use crate::rattle::{run_rattle_verification, RattleReport};
use crate::security::enforce_security_gate;
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Instant;

const MAX_DIAG_CHARS: usize = 4000;
const WIN_SMART_APP_CONTROL_EXIT: i32 = -1058471934; // 0xC0E90002
const WIN_SMART_APP_CONTROL_OS_ERROR: i32 = 4551;

#[derive(Debug, Clone, Serialize)]
pub struct VerificationReport {
    pub verified: bool,
    pub backend: String,
    pub stage_reached: String,
    pub extraction_skipped: bool,
    pub axioms_used: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rattle_report: Option<RattleReport>,
    pub elapsed_ms: u128,
    pub message: String,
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

fn format_exit_status(output: &Output) -> String {
    match output.status.code() {
        Some(code) => format!("{} (0x{:08X})", code, code as u32),
        None => "terminated by signal".to_string(),
    }
}

fn is_smart_app_control_block(output: &Output) -> bool {
    cfg!(windows) && output.status.code() == Some(WIN_SMART_APP_CONTROL_EXIT)
}

fn is_smart_app_control_spawn_err(err: &std::io::Error) -> bool {
    cfg!(windows) && err.raw_os_error() == Some(WIN_SMART_APP_CONTROL_OS_ERROR)
}

fn strip_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc_rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", unc_rest)
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    }
}

fn to_wsl_path(win_dir: &Path) -> Result<String> {
    let canonical = fs::canonicalize(win_dir)
        .with_context(|| format!("Failed to canonicalize {}", win_dir.display()))?;
    let clean_win = strip_verbatim_prefix(&canonical);
    let out = Command::new("wsl")
        .args(["-e", "wslpath", "-u"])
        .arg(&clean_win)
        .output()
        .context("Failed to spawn `wsl -e wslpath -u`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "wslpath failed (exit code {}): {}",
            format_exit_status(&out),
            truncate_diag(&stderr)
        );
    }
    let wsl_dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if wsl_dir.is_empty() {
        bail!("wslpath returned empty path for {}", clean_win);
    }
    Ok(wsl_dir)
}

fn run_wsl_lake(lean_dir: &Path, lake_args: &[&str], stdin_data: Option<&[u8]>) -> Result<Output> {
    let wsl_dir = to_wsl_path(lean_dir)?;
    let mut cmd = Command::new("wsl");
    match lake_args {
        ["build", "--wfail"] => {
            cmd.args([
                "-e",
                "sh",
                "-c",
                r#"cd "$1" && exec "$HOME/.elan/bin/lake" build --wfail"#,
                "_",
                &wsl_dir,
            ]);
        }
        ["env", "lean", "--stdin"] => {
            cmd.args([
                "-e",
                "sh",
                "-c",
                r#"cd "$1" && exec "$HOME/.elan/bin/lake" env lean --stdin"#,
                "_",
                &wsl_dir,
            ]);
        }
        ["env", "lean", rel_path] => {
            cmd.args([
                "-e",
                "sh",
                "-c",
                r#"cd "$1" && exec "$HOME/.elan/bin/lake" env lean "$2""#,
                "_",
                &wsl_dir,
                rel_path,
            ]);
        }
        _ => bail!("Unsupported WSL lake subcommand arguments"),
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }

    let mut child = cmd.spawn().context("Failed to spawn `wsl` for Lean fallback")?;
    if let Some(bytes) = stdin_data {
        child
            .stdin
            .as_mut()
            .context("Failed to open stdin for WSL Lean fallback")?
            .write_all(bytes)?;
    }
    child
        .wait_with_output()
        .context("Failed waiting for WSL Lean fallback")
}

fn run_native_lake(
    lake_bin: &Path,
    lean_dir: &Path,
    lake_args: &[&str],
    stdin_data: Option<&[u8]>,
) -> std::io::Result<Output> {
    let mut cmd = Command::new(lake_bin);
    cmd.args(lake_args)
        .env("PATH", child_path_with_tool(lake_bin))
        .current_dir(lean_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }

    let mut child = cmd.spawn()?;
    if let Some(bytes) = stdin_data {
        if let Some(stdin) = child.stdin.as_mut() {
            stdin.write_all(bytes)?;
        }
    }
    child.wait_with_output()
}

fn run_lake_command(
    cfg: &Config,
    lake_args: &[&str],
    stdin_data: Option<&[u8]>,
    label: &str,
) -> Result<Output> {
    if cfg!(windows) && cfg.use_wsl {
        let wsl_out = run_wsl_lake(&cfg.lean_project_dir, lake_args, stdin_data)?;
        if wsl_out.status.success() {
            return Ok(wsl_out);
        }
        let stdout = String::from_utf8_lossy(&wsl_out.stdout);
        let stderr = String::from_utf8_lossy(&wsl_out.stderr);
        bail!(
            "{} failed via WSL2 Lean 4 (exit code {}):\n{}\n{}",
            label,
            format_exit_status(&wsl_out),
            truncate_diag(&stdout),
            truncate_diag(&stderr)
        );
    }

    let lake_bin_opt = resolve_tool("lake");
    let Some(lake_bin) = lake_bin_opt else {
        if cfg!(windows) {
            let wsl_out = run_wsl_lake(&cfg.lean_project_dir, lake_args, stdin_data)?;
            if wsl_out.status.success() {
                return Ok(wsl_out);
            }
            let stdout = String::from_utf8_lossy(&wsl_out.stdout);
            let stderr = String::from_utf8_lossy(&wsl_out.stderr);
            bail!(
                "Native `lake` missing; WSL2 Lean 4 fallback for {} failed (exit code {}):\n{}\n{}",
                label,
                format_exit_status(&wsl_out),
                truncate_diag(&stdout),
                truncate_diag(&stderr)
            );
        }
        bail!("Missing `lake` binary on PATH or in ~/.elan/bin");
    };

    match run_native_lake(&lake_bin, &cfg.lean_project_dir, lake_args, stdin_data) {
        Ok(output) if output.status.success() => Ok(output),
        Ok(output) if is_smart_app_control_block(&output) => {
            let native_diag = format!(
                "Native `lake` blocked at launch (exit code {} - Windows Smart App Control 0xC0E90002)",
                format_exit_status(&output)
            );
            match run_wsl_lake(&cfg.lean_project_dir, lake_args, stdin_data) {
                Ok(wsl_out) if wsl_out.status.success() => Ok(wsl_out),
                Ok(wsl_out) => {
                    let stdout = String::from_utf8_lossy(&wsl_out.stdout);
                    let stderr = String::from_utf8_lossy(&wsl_out.stderr);
                    bail!(
                        "{}; WSL Lean 4 fallback for {} failed (exit code {}):\n{}\n{}",
                        native_diag,
                        label,
                        format_exit_status(&wsl_out),
                        truncate_diag(&stdout),
                        truncate_diag(&stderr)
                    );
                }
                Err(e) => bail!("{}; WSL Lean 4 fallback unavailable: {}", native_diag, e),
            }
        }
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "{} failed (exit code {}):\n{}\n{}",
                label,
                format_exit_status(&output),
                truncate_diag(&stdout),
                truncate_diag(&stderr)
            );
        }
        Err(e) if is_smart_app_control_spawn_err(&e) => {
            let native_diag = format!(
                "Native `lake` spawn blocked (os error 4551 - Windows Smart App Control: {})",
                e
            );
            match run_wsl_lake(&cfg.lean_project_dir, lake_args, stdin_data) {
                Ok(wsl_out) if wsl_out.status.success() => Ok(wsl_out),
                Ok(wsl_out) => {
                    let stdout = String::from_utf8_lossy(&wsl_out.stdout);
                    let stderr = String::from_utf8_lossy(&wsl_out.stderr);
                    bail!(
                        "{}; WSL Lean 4 fallback for {} failed (exit code {}):\n{}\n{}",
                        native_diag,
                        label,
                        format_exit_status(&wsl_out),
                        truncate_diag(&stdout),
                        truncate_diag(&stderr)
                    );
                }
                Err(we) => bail!("{}; WSL Lean 4 fallback unavailable: {}", native_diag, we),
            }
        }
        Err(e) => bail!("Failed to spawn {}: {}", label, e),
    }
}

pub fn probe_wsl_lean() -> serde_json::Value {
    match Command::new("wsl")
        .args([
            "-e",
            "sh",
            "-c",
            r#"if [ -x "$HOME/.elan/bin/lean" ]; then "$HOME/.elan/bin/lean" --version; else exit 1; fi"#,
        ])
        .output()
    {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let first = stdout.lines().next().unwrap_or("").trim();
            let version = if first.is_empty() {
                String::from_utf8_lossy(&o.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            } else {
                first.to_string()
            };
            serde_json::json!({
                "available": o.status.success(),
                "healthy": o.status.success(),
                "exit_code": o.status.code(),
                "version": version
            })
        }
        Err(_) => serde_json::json!({
            "available": false,
            "healthy": false,
            "exit_code": serde_json::Value::Null
        }),
    }
}

fn run_cmd(label: &str, mut cmd: Command) -> Result<()> {
    let output = cmd
        .output()
        .with_context(|| format!("Failed to spawn: {}", label))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "{} failed (exit code {}):\n{}\n{}",
            label,
            format_exit_status(&output),
            truncate_diag(&stdout),
            truncate_diag(&stderr)
        );
    }
    Ok(())
}

pub fn extract_and_translate(cfg: &Config) -> Result<()> {
    let charon_bin = resolve_tool("charon").context(
        "Missing `charon` binary on PATH. Install Charon/Aeneas or pass `--skip-extract` to verify pre-generated/hand-written Lean proofs.",
    )?;
    let aeneas_bin = resolve_tool("aeneas").context(
        "Missing `aeneas` binary on PATH. Install Aeneas or pass `--skip-extract` to verify pre-generated/hand-written Lean proofs.",
    )?;

    if let Some(parent) = cfg.llbc_output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let aeneas_dest = cfg
        .aeneas_output_dir
        .clone()
        .unwrap_or_else(|| cfg.lean_project_dir.join("Target"));
    fs::create_dir_all(&aeneas_dest)?;

    let mut charon = Command::new(&charon_bin);
    charon
        .args(["cargo", "--preset=aeneas", "--dest-file"])
        .arg(&cfg.llbc_output)
        .env("PATH", child_path_with_tool(&charon_bin))
        .current_dir(&cfg.rust_crate_dir);
    run_cmd("Charon MIR extraction", charon)?;

    let mut aeneas = Command::new(&aeneas_bin);
    aeneas
        .args(["-backend", "lean", "-dest"])
        .arg(&aeneas_dest)
        .arg(&cfg.llbc_output)
        .env("PATH", child_path_with_tool(&aeneas_bin));
    run_cmd("Aeneas Rust-to-Lean translation", aeneas)?;
    Ok(())
}

pub fn parse_and_check_axioms(stdout: &str, theorem: &str) -> Result<Vec<String>> {
    if stdout.contains("uses 'sorry'") || stdout.contains("sorryAx") {
        bail!(
            "FAIL-CLOSED: `sorry` / `sorryAx` detected for {}:\n{}",
            theorem,
            truncate_diag(stdout)
        );
    }

    let re = Regex::new(r"depends on axioms:\s*\[([^\]]*)\]")?;
    let allowed: BTreeSet<&str> = ALLOWED_AXIOMS.iter().copied().collect();
    let mut found_axioms = Vec::new();

    if let Some(caps) = re.captures(stdout) {
        let mut unexpected = Vec::new();
        for item in caps[1].split(',').map(str::trim).filter(|s| !s.is_empty()) {
            found_axioms.push(item.to_string());
            if !allowed.contains(item) {
                unexpected.push(item.to_string());
            }
        }
        if !unexpected.is_empty() {
            bail!(
                "FAIL-CLOSED: Unexpected axioms detected for {}: {:?}",
                theorem,
                unexpected
            );
        }
        Ok(found_axioms)
    } else if stdout.contains("does not depend on any axioms") {
        Ok(found_axioms)
    } else {
        bail!(
            "Unexpected output from `#print axioms`:\n{}",
            truncate_diag(stdout)
        );
    }
}

pub fn parse_axiom_audit_output(stdout: &str, stderr: &str) -> Result<Vec<String>> {
    if stdout.contains("uses 'sorry'")
        || stderr.contains("uses 'sorry'")
        || stdout.contains("sorryAx")
        || stderr.contains("sorryAx")
    {
        bail!(
            "FAIL-CLOSED: `uses 'sorry'` or `sorryAx` detected in axiom audit output:\n{}\n{}",
            truncate_diag(stdout),
            truncate_diag(stderr)
        );
    }

    let re = Regex::new(r"depends on axioms:\s*\[([^\]]*)\]")?;
    let no_axioms_re = Regex::new(r"does\s+not\s+depend\s+on\s+any\s+axioms")?;
    let allowed: BTreeSet<&str> = ALLOWED_AXIOMS.iter().copied().collect();
    let mut all_axioms = BTreeSet::new();
    let mut unexpected = Vec::new();
    let mut matched_blocks = 0usize;

    for caps in re.captures_iter(stdout) {
        matched_blocks += 1;
        let snippet_norm = caps[0].split_whitespace().collect::<Vec<_>>().join(" ");
        for item in caps[1].split(',').map(str::trim).filter(|s| !s.is_empty()) {
            all_axioms.insert(item.to_string());
            if !allowed.contains(item) {
                unexpected.push(format!("{} (`{}`)", item, snippet_norm));
            }
        }
    }
    matched_blocks += no_axioms_re.find_iter(stdout).count();

    if matched_blocks == 0 {
        bail!(
            "FAIL-CLOSED: axiom_audit_file produced zero `#print axioms` matches:\n{}\n{}",
            truncate_diag(stdout),
            truncate_diag(stderr)
        );
    }

    if !unexpected.is_empty() {
        bail!(
            "FAIL-CLOSED: Unexpected axioms detected in axiom_audit_file: {}",
            truncate_diag(&unexpected.join("; "))
        );
    }

    Ok(all_axioms.into_iter().collect())
}

fn derive_audit_rel_path(lean_project_dir: &Path, audit_file: &Path) -> Result<String> {
    let canonical_lean_dir = fs::canonicalize(lean_project_dir).with_context(|| {
        format!(
            "Failed to canonicalize lean_project_dir {}",
            lean_project_dir.display()
        )
    })?;
    let canonical_audit = fs::canonicalize(audit_file).with_context(|| {
        format!(
            "Failed to canonicalize axiom_audit_file {}",
            audit_file.display()
        )
    })?;

    if !canonical_audit.starts_with(&canonical_lean_dir) {
        bail!(
            "FAIL-CLOSED: axiom_audit_file ({}) must reside inside lean_project_dir ({})",
            canonical_audit.display(),
            canonical_lean_dir.display()
        );
    }
    if !canonical_audit.is_file() {
        bail!(
            "FAIL-CLOSED: axiom_audit_file ({}) is not a file",
            canonical_audit.display()
        );
    }

    let rel = canonical_audit
        .strip_prefix(&canonical_lean_dir)
        .context("Failed to strip lean_project_dir prefix from axiom_audit_file")?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    if rel_posix.is_empty() || rel_posix.starts_with('-') {
        bail!(
            "FAIL-CLOSED: Invalid relative axiom_audit_file path `{}`",
            rel_posix
        );
    }
    Ok(rel_posix)
}

fn run_lake_build(cfg: &Config) -> Result<()> {
    run_lake_command(cfg, &["build", "--wfail"], None, "Lake build (--wfail)")?;
    Ok(())
}

pub fn audit_axioms(cfg: &Config) -> Result<Vec<String>> {
    validate_lean_identifier(&cfg.theorem_module)?;
    validate_lean_identifier(&cfg.headline_theorem)?;

    let snippet = format!(
        "import {}\n#print axioms {}\n",
        cfg.theorem_module, cfg.headline_theorem
    );

    let output = run_lake_command(
        cfg,
        &["env", "lean", "--stdin"],
        Some(snippet.as_bytes()),
        "Axiom audit (`lake env lean --stdin`)",
    )?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("uses 'sorry'") {
        bail!(
            "FAIL-CLOSED: `uses 'sorry'` detected for {}:\n{}",
            cfg.headline_theorem,
            truncate_diag(&stderr)
        );
    }
    let headline_axioms = parse_and_check_axioms(&stdout, &cfg.headline_theorem)?;

    if let Some(ref audit_path) = cfg.axiom_audit_file {
        let rel_path = derive_audit_rel_path(&cfg.lean_project_dir, audit_path)?;
        let audit_out = run_lake_command(
            cfg,
            &["env", "lean", &rel_path],
            None,
            "Axiom audit file (`lake env lean`)",
        )?;
        let audit_stdout = String::from_utf8_lossy(&audit_out.stdout);
        let audit_stderr = String::from_utf8_lossy(&audit_out.stderr);
        let file_axioms = parse_axiom_audit_output(&audit_stdout, &audit_stderr)?;

        let mut merged = BTreeSet::new();
        for ax in headline_axioms {
            merged.insert(ax);
        }
        for ax in file_axioms {
            merged.insert(ax);
        }
        return Ok(merged.into_iter().collect());
    }

    Ok(headline_axioms)
}

pub fn run_full_verification(cfg: &Config, skip_extract: bool) -> VerificationReport {
    let start = Instant::now();
    let backend_name = cfg.backend.as_str().to_string();
    let effective_skip_extract = cfg.skip_extract || skip_extract;

    if cfg.backend == Backend::Rattle {
        let rattle_report = run_rattle_verification(&cfg.rattle);
        let verified = rattle_report.passed;
        let stage_reached = rattle_report.stage_reached.clone();
        let message = rattle_report.message.clone();
        return VerificationReport {
            verified,
            backend: backend_name,
            stage_reached,
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: Some(rattle_report),
            elapsed_ms: start.elapsed().as_millis(),
            message,
        };
    }

    if let Err(e) = verify_spec_integrity(&cfg.spec_file, &cfg.spec_hash_file) {
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "spec_lock".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        };
    }

    if let Err(e) = enforce_security_gate(&cfg.rust_crate_dir, cfg.run_cargo_audit) {
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "rust_security_gate".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        };
    }

    if !effective_skip_extract {
        if let Err(e) = extract_and_translate(cfg) {
            return VerificationReport {
                verified: false,
                backend: backend_name,
                stage_reached: "charon_aeneas".into(),
                extraction_skipped: false,
                axioms_used: vec![],
                rattle_report: None,
                elapsed_ms: start.elapsed().as_millis(),
                message: e.to_string(),
            };
        }
    }

    if let Err(e) = check_forbidden_tokens_with_excludes(
        &cfg.lean_project_dir,
        cfg.strict_hygiene,
        &cfg.exclude_lean_dirs,
    ) {
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "hygiene_scan".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        };
    }

    if let Err(e) = run_lake_build(cfg) {
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "lake_build".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        };
    }

    let axioms = match audit_axioms(cfg) {
        Ok(a) => a,
        Err(e) => {
            return VerificationReport {
                verified: false,
                backend: backend_name,
                stage_reached: "axiom_audit".into(),
                extraction_skipped: effective_skip_extract,
                axioms_used: vec![],
                rattle_report: None,
                elapsed_ms: start.elapsed().as_millis(),
                message: e.to_string(),
            };
        }
    };

    let rattle_report = if cfg.backend == Backend::Both {
        Some(run_rattle_verification(&cfg.rattle))
    } else {
        None
    };

    if let Some(ref rr) = rattle_report {
        if !rr.passed {
            let stage_reached = format!("rattle:{}", rr.stage_reached);
            let message = format!(
                "Lean 4 gate passed, but Rattle advisory backend failed closed: {}",
                rr.message
            );
            return VerificationReport {
                verified: false,
                backend: backend_name,
                stage_reached,
                extraction_skipped: effective_skip_extract,
                axioms_used: axioms,
                rattle_report,
                elapsed_ms: start.elapsed().as_millis(),
                message,
            };
        }
    }

    VerificationReport {
        verified: true,
        backend: backend_name,
        stage_reached: "complete".into(),
        extraction_skipped: effective_skip_extract,
        axioms_used: axioms,
        rattle_report,
        elapsed_ms: start.elapsed().as_millis(),
        message: if effective_skip_extract {
            "VERIFIED (extraction skipped): Rust security gate, spec lock, hygiene, lake build, and axiom gates passed.".into()
        } else {
            "VERIFIED: Rust crate passed spec lock, security gate, extraction, hygiene, build, and axiom gates.".into()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_no_axioms() {
        let out = "'Target.main_invariant' does not depend on any axioms\n";
        let axioms = parse_and_check_axioms(out, "Target.main_invariant").unwrap();
        assert!(axioms.is_empty());
    }

    #[test]
    fn parses_allowed_axioms() {
        let out = "'Target.main_invariant' depends on axioms: [propext, Classical.choice, Quot.sound]\n";
        let axioms = parse_and_check_axioms(out, "Target.main_invariant").unwrap();
        assert_eq!(axioms, vec!["propext", "Classical.choice", "Quot.sound"]);
    }

    #[test]
    fn rejects_unexpected_axioms() {
        let out = "'Target.main_invariant' depends on axioms: [propext, sorryAx]\n";
        let err = parse_and_check_axioms(out, "Target.main_invariant").unwrap_err();
        assert!(err.to_string().contains("sorryAx"));
    }

    #[test]
    fn parse_axiom_audit_output_checks_full_untruncated_stdout() {
        let mut big = String::new();
        for idx in 0..120 {
            big.push_str(&format!(
                "'AgentOctopusFormal.thm_{}' depends on axioms: [propext, Classical.choice]\n",
                idx
            ));
        }
        assert!(big.len() > MAX_DIAG_CHARS);

        // Clean full output passes
        let clean = parse_axiom_audit_output(&big, "").unwrap();
        assert_eq!(clean, vec!["Classical.choice", "propext"]);

        // Disallowed axiom past MAX_DIAG_CHARS is still caught
        let mut with_custom = big.clone();
        with_custom.push_str("'AgentOctopusFormal.late_evil' depends on axioms: [propext, EvilAxiom]\n");
        let err = parse_axiom_audit_output(&with_custom, "").unwrap_err();
        assert!(err.to_string().contains("EvilAxiom"));

        // uses 'sorry' on stderr fails closed
        let err_sorry = parse_axiom_audit_output(&big, "warning: declaration uses 'sorry'").unwrap_err();
        assert!(err_sorry.to_string().contains("sorry"));

        // Zero matches fails closed
        assert!(parse_axiom_audit_output("unrelated output\n", "").is_err());

        // Multiline wrapped `#print axioms` output (allowed + unexpected)
        let multiline_ok = "'AgentOctopusFormal.very_long_theorem_name' depends on axioms:\n  [propext,\n   Classical.choice,\n   Quot.sound]\n";
        let ml_axioms = parse_axiom_audit_output(multiline_ok, "").unwrap();
        assert_eq!(ml_axioms, vec!["Classical.choice", "Quot.sound", "propext"]);

        let multiline_bad = "'AgentOctopusFormal.very_long_theorem_name' depends on axioms:\n  [propext,\n   evil_custom_axiom]\n";
        let ml_err = parse_axiom_audit_output(multiline_bad, "").unwrap_err();
        assert!(ml_err.to_string().contains("evil_custom_axiom"));
    }

    #[test]
    fn derive_audit_rel_path_enforces_containment_and_prefix() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("leangate_audit_rel_{}", nanos));
        let lean_dir = root.join("formal");
        let sub_dir = lean_dir.join("AgentOctopusFormal");
        let outside = root.join("outside.lean");
        let inside = sub_dir.join("AxiomAudit.lean");
        let dash_file = sub_dir.join("-bad.lean");

        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(&outside, "").unwrap();
        fs::write(&inside, "").unwrap();
        fs::write(&dash_file, "").unwrap();

        assert_eq!(
            derive_audit_rel_path(&lean_dir, &inside).unwrap(),
            "AgentOctopusFormal/AxiomAudit.lean"
        );
        assert!(derive_audit_rel_path(&lean_dir, &outside).is_err());
        assert!(derive_audit_rel_path(&lean_dir, &lean_dir).is_err());
        let dash_root_file = lean_dir.join("-flag.lean");
        fs::write(&dash_root_file, "").unwrap();
        assert!(derive_audit_rel_path(&lean_dir, &dash_root_file).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn strips_windows_verbatim_prefix() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\D:\harfile\LeanGate\lean_verify")),
            r"D:\harfile\LeanGate\lean_verify"
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\lean_verify")),
            r"\\server\share\lean_verify"
        );
    }

    #[test]
    fn audit_axioms_rejects_invalid_identifiers_before_spawning() {
        let cfg = Config {
            theorem_module: "Target.Spec\n#eval 1".to_string(),
            ..Config::default()
        };
        let err = audit_axioms(&cfg).unwrap_err();
        assert!(err.to_string().contains("Invalid Lean identifier"));
    }

    #[test]
    fn wsl_path_conversion_preserves_backslashes() {
        if cfg!(windows) {
            let wsl = to_wsl_path(Path::new(".")).unwrap();
            assert!(
                wsl.starts_with("/mnt/") && wsl.contains('/'),
                "expected /mnt/... WSL path, got {}",
                wsl
            );
        }
    }

    #[test]
    fn truncate_diag_preserves_utf8_boundaries() {
        let mut s = "a".repeat(MAX_DIAG_CHARS - 1);
        s.push('→');
        s.push_str("tail");
        let truncated = truncate_diag(&s);
        assert!(truncated.ends_with("\n...[truncated]"));
        assert!(truncated.contains('→'));
        assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());

        let exact = "é".repeat(MAX_DIAG_CHARS);
        assert_eq!(truncate_diag(&exact), exact);
    }

    #[test]
    fn parse_and_check_axioms_handles_sorry_unexpected_and_empty_list() {
        let empty_list = "'Target.main_invariant' depends on axioms: []\n";
        assert!(parse_and_check_axioms(empty_list, "Target.main_invariant")
            .unwrap()
            .is_empty());

        let uses_sorry = "declaration uses 'sorry'\n'Target.main_invariant' depends on axioms: [propext]\n";
        assert!(parse_and_check_axioms(uses_sorry, "Target.main_invariant").is_err());

        let unexpected_fmt = "Lean failed to elaborate theorem\n";
        assert!(parse_and_check_axioms(unexpected_fmt, "Target.main_invariant").is_err());
    }

    #[test]
    fn run_full_verification_rattle_backend_returns_advisory_report() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let missing_dir = std::env::temp_dir().join(format!("leangate_pipe_rattle_{}", nanos));
        let mut cfg = Config {
            backend: Backend::Rattle,
            ..Config::default()
        };
        cfg.rattle.rattle_project_dir = missing_dir.clone();
        cfg.rattle.contract_lock_file = missing_dir.join("contracts.sha256.json");

        let report = run_full_verification(&cfg, true);
        assert!(!report.verified);
        assert_eq!(report.backend, "rattle");
        assert_eq!(report.stage_reached, "contract_lock");
        let rr = report.rattle_report.expect("rattle_report must be present");
        assert!(rr.advisory_research_preview);
        assert!(!rr.passed);
    }
}
