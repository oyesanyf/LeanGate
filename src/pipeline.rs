use crate::config::{
    child_path_with_tool, resolve_tool, validate_lean_identifier, Backend, Config, ALLOWED_AXIOMS,
};
use crate::hygiene::{check_forbidden_tokens_with_excludes, verify_spec_and_manifest};
use crate::rattle::{run_rattle_verification, RattleReport};
use crate::security::enforce_security_gate;
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const MAX_DIAG_CHARS: usize = 4000;
const MAX_PROBE_BYTES: usize = 262_144;
pub const LOOPBACK_PROBE_TIMEOUT_MS: u64 = 400;
const WIN_SMART_APP_CONTROL_EXIT: i32 = -1058471934; // 0xC0E90002
const WIN_SMART_APP_CONTROL_OS_ERROR: i32 = 4551;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticItem {
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerificationReport {
    pub verified: bool,
    pub backend: String,
    pub stage_reached: String,
    pub extraction_skipped: bool,
    pub axioms_used: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rattle_report: Option<RattleReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<DiagnosticItem>,
    pub elapsed_ms: u128,
    pub message: String,
}

/// Parses Lean 4 / Lake diagnostic lines (`<file>:<line>:<col>: <severity>: <message>`)
/// into structured `DiagnosticItem` records. Supports both POSIX and Windows drive-letter paths.
pub fn parse_lake_diagnostics(output: &str) -> Vec<DiagnosticItem> {
    let re = Regex::new(
        r"(?m)^(?:error|warning):\s*((?:[A-Za-z]:[\\/])?[^:\r\n]+):(\d+):(\d+):\s*(.+)$|^((?:[A-Za-z]:[\\/])?[^:\r\n]+):(\d+):(\d+):\s*(error|warning|info)(?:\(([^)]+)\))?:\s*(.+)$",
    )
    .expect("valid diagnostic regex");

    let mut items = Vec::new();
    for caps in re.captures_iter(output) {
        if let (Some(file), Some(line), Some(col), Some(msg)) =
            (caps.get(1), caps.get(2), caps.get(3), caps.get(4))
        {
            let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let severity = if full.starts_with("warning:") {
                "warning"
            } else {
                "error"
            };
            items.push(DiagnosticItem {
                stage: "lake_build".to_string(),
                file: Some(file.as_str().trim().to_string()),
                line: line.as_str().parse().ok(),
                column: col.as_str().parse().ok(),
                severity: severity.to_string(),
                code: None,
                message: truncate_diag(msg.as_str().trim()),
            });
        } else if let (Some(file), Some(line), Some(col), Some(sev), Some(msg)) = (
            caps.get(5),
            caps.get(6),
            caps.get(7),
            caps.get(8),
            caps.get(10),
        ) {
            items.push(DiagnosticItem {
                stage: "lake_build".to_string(),
                file: Some(file.as_str().trim().to_string()),
                line: line.as_str().parse().ok(),
                column: col.as_str().parse().ok(),
                severity: sev.as_str().to_string(),
                code: caps.get(9).map(|m| m.as_str().trim().to_string()),
                message: truncate_diag(msg.as_str().trim()),
            });
        }
    }
    items
}

/// Parses a `hygiene_scan` violation string into a structured `DiagnosticItem`.
pub fn parse_hygiene_diagnostic(err_msg: &str) -> Vec<DiagnosticItem> {
    let re = Regex::new(r"Hygiene violation in (.+):(\d+)\s*->\s*(.+)")
        .expect("valid hygiene diagnostic regex");
    if let Some(caps) = re.captures(err_msg) {
        vec![DiagnosticItem {
            stage: "hygiene_scan".to_string(),
            file: Some(caps[1].trim().to_string()),
            line: caps[2].parse().ok(),
            column: None,
            severity: "error".to_string(),
            code: Some("hygiene_violation".to_string()),
            message: truncate_diag(caps[3].trim()),
        }]
    } else {
        vec![fallback_diagnostic("hygiene_scan", err_msg)]
    }
}

fn fallback_diagnostic(stage: &str, message: &str) -> DiagnosticItem {
    DiagnosticItem {
        stage: stage.to_string(),
        file: None,
        line: None,
        column: None,
        severity: "error".to_string(),
        code: None,
        message: truncate_diag(message),
    }
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[pos..pos + line_end]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        pos += line_end + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        if pos + chunk_len > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Some(out)
}

/// Non-mutating loopback-only (`127.0.0.1`) HTTP GET JSON probe with strict timeout.
/// Never pulls models, spawns LLMs, or mutates host environment.
pub fn probe_loopback_json(port: u16, path: &str, service: &str, timeout_ms: u64) -> serde_json::Value {
    let start = Instant::now();
    let endpoint = format!("http://127.0.0.1:{}{}", port, path);
    let timeout = Duration::from_millis(timeout_ms);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "service": service,
                "endpoint": endpoint,
                "reachable": false,
                "models": [],
                "timeout_ms": timeout_ms,
                "elapsed_ms": start.elapsed().as_millis(),
                "error": e.to_string()
            });
        }
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        path, port
    );
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return serde_json::json!({
            "service": service,
            "endpoint": endpoint,
            "reachable": false,
            "models": [],
            "timeout_ms": timeout_ms,
            "elapsed_ms": start.elapsed().as_millis(),
            "error": e.to_string()
        });
    }

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = start + timeout;
    while buf.len() < MAX_PROBE_BYTES {
        let now = Instant::now();
        if now >= deadline {
            return serde_json::json!({
                "service": service,
                "endpoint": endpoint,
                "reachable": false,
                "models": [],
                "timeout_ms": timeout_ms,
                "elapsed_ms": start.elapsed().as_millis(),
                "error": "probe deadline exceeded"
            });
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_PROBE_BYTES - buf.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Err(_) => break,
        }
    }

    let header_end = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(idx) => idx,
        None => {
            return serde_json::json!({
                "service": service,
                "endpoint": endpoint,
                "reachable": false,
                "models": [],
                "timeout_ms": timeout_ms,
                "elapsed_ms": start.elapsed().as_millis(),
                "error": "incomplete HTTP response"
            });
        }
    };

    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let status_ok = headers
        .lines()
        .next()
        .map(|l| l.split_whitespace().nth(1) == Some("200"))
        .unwrap_or(false);
    let is_chunked = headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let raw_body = &buf[header_end + 4..];
    let body_bytes = if is_chunked {
        match decode_chunked_body(raw_body) {
            Some(decoded) => decoded,
            None => {
                return serde_json::json!({
                    "service": service,
                    "endpoint": endpoint,
                    "reachable": false,
                    "models": [],
                    "timeout_ms": timeout_ms,
                    "elapsed_ms": start.elapsed().as_millis(),
                    "error": "malformed chunked HTTP body"
                });
            }
        }
    } else {
        raw_body.to_vec()
    };

    let mut models: Vec<String> = Vec::new();
    if status_ok {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
            // Ollama /api/tags format: { "models": [{ "name": "..." }] }
            if let Some(arr) = val.get("models").and_then(|m| m.as_array()) {
                for item in arr {
                    if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                        models.push(name.to_string());
                    }
                }
            }
            // OpenAI / vLLM /v1/models format: { "data": [{ "id": "..." }] }
            if models.is_empty() {
                if let Some(arr) = val.get("data").and_then(|d| d.as_array()) {
                    for item in arr {
                        if let Some(id) = item.get("id").and_then(|n| n.as_str()) {
                            models.push(id.to_string());
                        }
                    }
                }
            }
        }
    }

    serde_json::json!({
        "service": service,
        "endpoint": endpoint,
        "reachable": status_ok,
        "models": models,
        "timeout_ms": timeout_ms,
        "elapsed_ms": start.elapsed().as_millis()
    })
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
        let diagnostics = if verified {
            vec![]
        } else {
            vec![fallback_diagnostic(&stage_reached, &message)]
        };
        return VerificationReport {
            verified,
            backend: backend_name,
            stage_reached,
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: Some(rattle_report),
            diagnostics,
            elapsed_ms: start.elapsed().as_millis(),
            message,
        };
    }

    if let Err(e) = verify_spec_and_manifest(cfg) {
        let msg = e.to_string();
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "spec_lock".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            diagnostics: vec![fallback_diagnostic("spec_lock", &msg)],
            elapsed_ms: start.elapsed().as_millis(),
            message: msg,
        };
    }

    if let Err(e) = enforce_security_gate(&cfg.rust_crate_dir, cfg.run_cargo_audit) {
        let msg = e.to_string();
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "rust_security_gate".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            diagnostics: vec![fallback_diagnostic("rust_security_gate", &msg)],
            elapsed_ms: start.elapsed().as_millis(),
            message: msg,
        };
    }

    if !effective_skip_extract {
        if let Err(e) = extract_and_translate(cfg) {
            let msg = e.to_string();
            return VerificationReport {
                verified: false,
                backend: backend_name,
                stage_reached: "charon_aeneas".into(),
                extraction_skipped: false,
                axioms_used: vec![],
                rattle_report: None,
                diagnostics: vec![fallback_diagnostic("charon_aeneas", &msg)],
                elapsed_ms: start.elapsed().as_millis(),
                message: msg,
            };
        }
    }

    if let Err(e) = check_forbidden_tokens_with_excludes(
        &cfg.lean_project_dir,
        cfg.strict_hygiene,
        &cfg.exclude_lean_dirs,
    ) {
        let msg = e.to_string();
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "hygiene_scan".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            diagnostics: parse_hygiene_diagnostic(&msg),
            elapsed_ms: start.elapsed().as_millis(),
            message: msg,
        };
    }

    if let Err(e) = run_lake_build(cfg) {
        let msg = e.to_string();
        let mut diagnostics = parse_lake_diagnostics(&msg);
        if diagnostics.is_empty() {
            diagnostics.push(fallback_diagnostic("lake_build", &msg));
        }
        return VerificationReport {
            verified: false,
            backend: backend_name,
            stage_reached: "lake_build".into(),
            extraction_skipped: effective_skip_extract,
            axioms_used: vec![],
            rattle_report: None,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis(),
            message: msg,
        };
    }

    let axioms = match audit_axioms(cfg) {
        Ok(a) => a,
        Err(e) => {
            let msg = e.to_string();
            return VerificationReport {
                verified: false,
                backend: backend_name,
                stage_reached: "axiom_audit".into(),
                extraction_skipped: effective_skip_extract,
                axioms_used: vec![],
                rattle_report: None,
                diagnostics: vec![fallback_diagnostic("axiom_audit", &msg)],
                elapsed_ms: start.elapsed().as_millis(),
                message: msg,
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
            let diag = fallback_diagnostic(&stage_reached, &message);
            return VerificationReport {
                verified: false,
                backend: backend_name,
                stage_reached,
                extraction_skipped: effective_skip_extract,
                axioms_used: axioms,
                rattle_report,
                diagnostics: vec![diag],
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
        diagnostics: vec![],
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
        assert_eq!(report.diagnostics.len(), 1);
    }

    #[test]
    fn parse_lake_and_hygiene_diagnostics_extract_structured_fields() {
        let lake_out = "\
error: Target/Proof.lean:14:2: type mismatch\n\
Target/Spec.lean:42:10: error(lean.unknownIdentifier): unknown identifier 'foo'\n\
Target/Proof.lean:18:0: warning: unused variable `x`\n";
        let items = parse_lake_diagnostics(lake_out);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].stage, "lake_build");
        assert_eq!(items[0].file.as_deref(), Some("Target/Proof.lean"));
        assert_eq!(items[0].line, Some(14));
        assert_eq!(items[0].column, Some(2));
        assert_eq!(items[0].severity, "error");
        assert!(items[0].message.contains("type mismatch"));

        assert_eq!(items[1].code.as_deref(), Some("lean.unknownIdentifier"));
        assert_eq!(items[1].line, Some(42));
        assert_eq!(items[2].severity, "warning");

        assert!(parse_lake_diagnostics("all good, no errors").is_empty());

        let hyg = parse_hygiene_diagnostic(
            "Hygiene violation in lean_verify/Target/Proof.lean:9 -> sorry placeholder (`sorry`)",
        );
        assert_eq!(hyg.len(), 1);
        assert_eq!(hyg[0].stage, "hygiene_scan");
        assert_eq!(hyg[0].file.as_deref(), Some("lean_verify/Target/Proof.lean"));
        assert_eq!(hyg[0].line, Some(9));
        assert_eq!(hyg[0].code.as_deref(), Some("hygiene_violation"));

        // Windows drive-letter paths
        let win_out = "D:\\harfile\\LeanGate\\lean_verify\\Target\\Proof.lean:14:2: error: type mismatch\n\
                       error: D:/harfile/LeanGate/lean_verify/Target/Proof.lean:21:5: unknown constant\n";
        let win_items = parse_lake_diagnostics(win_out);
        assert_eq!(win_items.len(), 2);
        assert_eq!(
            win_items[0].file.as_deref(),
            Some("D:\\harfile\\LeanGate\\lean_verify\\Target\\Proof.lean")
        );
        assert_eq!(win_items[0].line, Some(14));
        assert_eq!(win_items[0].column, Some(2));
        assert_eq!(
            win_items[1].file.as_deref(),
            Some("D:/harfile/LeanGate/lean_verify/Target/Proof.lean")
        );
        assert_eq!(win_items[1].line, Some(21));
        assert_eq!(win_items[1].column, Some(5));
    }

    #[test]
    fn run_full_verification_rejects_tampered_spec_manifest_with_diagnostics() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leangate_pipe_manifest_{}", nanos));
        let target_dir = dir.join("Target");
        fs::create_dir_all(&target_dir).unwrap();
        let spec = target_dir.join("Spec.lean");
        let funs = target_dir.join("Funs.lean");
        let hash = target_dir.join("Spec.lean.sha256");
        let manifest = dir.join("spec_manifest.sha256.json");

        fs::write(&spec, "theorem ok : True := trivial\n").unwrap();
        fs::write(&funs, "def f : Nat := 1\n").unwrap();
        crate::hygiene::lock_spec(&spec, &hash).unwrap();
        crate::hygiene::lock_spec_manifest(&dir, &spec, None, &manifest).unwrap();

        // Tamper Funs.lean while leaving Spec.lean untouched
        fs::write(&funs, "def f : Nat := 999\n").unwrap();

        let cfg = Config {
            lean_project_dir: dir.clone(),
            spec_file: spec,
            spec_hash_file: hash,
            spec_manifest_file: Some(manifest),
            skip_extract: true,
            ..Config::default()
        };
        let report = run_full_verification(&cfg, true);
        let _ = fs::remove_dir_all(&dir);

        assert!(!report.verified);
        assert_eq!(report.stage_reached, "spec_lock");
        assert!(report.message.contains("Target/Funs.lean"));
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].stage, "spec_lock");
    }

    #[test]
    fn probe_loopback_json_parses_ollama_and_vllm_and_times_out_cleanly() {
        use std::net::TcpListener;
        use std::thread;

        // 1. Live loopback Ollama-format response
        let ollama_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ollama_port = ollama_listener.local_addr().unwrap().port();
        let t1 = thread::spawn(move || {
            if let Ok((mut sock, _)) = ollama_listener.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let body = r#"{"models":[{"name":"goedel-prover-v2:8b-q4_K_M"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        let ollama_res = probe_loopback_json(ollama_port, "/api/tags", "ollama", LOOPBACK_PROBE_TIMEOUT_MS);
        t1.join().unwrap();
        assert_eq!(ollama_res["reachable"], true);
        assert_eq!(ollama_res["models"][0], "goedel-prover-v2:8b-q4_K_M");

        // 2. Live loopback vLLM-format response
        let vllm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let vllm_port = vllm_listener.local_addr().unwrap().port();
        let t2 = thread::spawn(move || {
            if let Ok((mut sock, _)) = vllm_listener.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let body = r#"{"data":[{"id":"mistralai/Leanstral-2603"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        let vllm_res = probe_loopback_json(vllm_port, "/v1/models", "vllm", LOOPBACK_PROBE_TIMEOUT_MS);
        t2.join().unwrap();
        assert_eq!(vllm_res["reachable"], true);
        assert_eq!(vllm_res["models"][0], "mistralai/Leanstral-2603");

        // 3. Closed loopback port fails cleanly without mutating PATH
        let path_before = std::env::var_os("PATH");
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let t_start = Instant::now();
        let closed_res = probe_loopback_json(closed_port, "/api/tags", "ollama", LOOPBACK_PROBE_TIMEOUT_MS);
        assert_eq!(closed_res["reachable"], false);
        assert!(
            t_start.elapsed() < Duration::from_secs(3),
            "closed port probe took too long: {:?}",
            t_start.elapsed()
        );
        assert_eq!(std::env::var_os("PATH"), path_before);
    }

    #[test]
    fn decode_chunked_body_and_probe_edge_cases() {
        use std::net::TcpListener;
        use std::thread;

        // Valid multi-chunk with chunk extension
        let chunked = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked).as_deref(), Some(b"hello world".as_slice()));
        // Truncated chunk returns None
        assert!(decode_chunked_body(b"a\r\nshort\r\n").is_none());

        // Chunked HTTP/1.1 Ollama response
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let body = r#"{"models":[{"name":"goedel-prover-v2:32b-q4_K_M"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        let res = probe_loopback_json(port, "/api/tags", "ollama", LOOPBACK_PROBE_TIMEOUT_MS);
        t.join().unwrap();
        assert_eq!(res["reachable"], true);
        assert_eq!(res["models"][0], "goedel-prover-v2:32b-q4_K_M");

        // Non-200 HTTP response -> reachable: false
        let l500 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p500 = l500.local_addr().unwrap().port();
        let t500 = thread::spawn(move || {
            if let Ok((mut sock, _)) = l500.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        });
        let r500 = probe_loopback_json(p500, "/v1/models", "vllm", LOOPBACK_PROBE_TIMEOUT_MS);
        t500.join().unwrap();
        assert_eq!(r500["reachable"], false);
        assert_eq!(r500["models"].as_array().unwrap().len(), 0);

        // Hanging socket respects strict timeout (~400ms)
        let lhang = TcpListener::bind("127.0.0.1:0").unwrap();
        let phang = lhang.local_addr().unwrap().port();
        let thang = thread::spawn(move || {
            if let Ok((_sock, _)) = lhang.accept() {
                thread::sleep(Duration::from_millis(900));
            }
        });
        let start = Instant::now();
        let rhang = probe_loopback_json(phang, "/api/tags", "ollama", LOOPBACK_PROBE_TIMEOUT_MS);
        let elapsed = start.elapsed();
        thang.join().unwrap();
        assert_eq!(rhang["reachable"], false);
        assert!(elapsed < Duration::from_millis(1200), "hang probe exceeded budget: {:?}", elapsed);

        // Bare `HTTP/1.1 200` (no trailing reason phrase) parses accurately
        let lbare = TcpListener::bind("127.0.0.1:0").unwrap();
        let pbare = lbare.local_addr().unwrap().port();
        let tbare = thread::spawn(move || {
            if let Ok((mut sock, _)) = lbare.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let body = r#"{"models":[{"name":"goedel-prover-v2:8b"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        let rbare = probe_loopback_json(pbare, "/api/tags", "ollama", LOOPBACK_PROBE_TIMEOUT_MS);
        tbare.join().unwrap();
        assert_eq!(rbare["reachable"], true);
        assert_eq!(rbare["models"][0], "goedel-prover-v2:8b");

        // Malformed chunked body fails cleanly (reachable: false)
        let lbadc = TcpListener::bind("127.0.0.1:0").unwrap();
        let pbadc = lbadc.local_addr().unwrap().port();
        let tbadc = thread::spawn(move || {
            if let Ok((mut sock, _)) = lbadc.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let _ = sock.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nzzz\r\nbad\r\n",
                );
            }
        });
        let rbadc = probe_loopback_json(pbadc, "/api/tags", "ollama", LOOPBACK_PROBE_TIMEOUT_MS);
        tbadc.join().unwrap();
        assert_eq!(rbadc["reachable"], false);
        assert!(rbadc["error"].as_str().unwrap_or("").contains("chunked"));
    }

    #[test]
    fn diagnostics_fallback_and_serialization_backward_compat() {
        let hyg_fallback = parse_hygiene_diagnostic("FAIL-CLOSED: No .lean files found");
        assert_eq!(hyg_fallback.len(), 1);
        assert_eq!(hyg_fallback[0].stage, "hygiene_scan");
        assert!(hyg_fallback[0].file.is_none());

        let warn_prefixed = "warning: Target/Proof.lean:7:3: unused variable `h`\n";
        let parsed = parse_lake_diagnostics(warn_prefixed);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].severity, "warning");
        assert_eq!(parsed[0].line, Some(7));
        assert_eq!(parsed[0].column, Some(3));

        // Passing report omits `diagnostics` field for backward compatibility
        let passing = VerificationReport {
            verified: true,
            backend: "lean4".into(),
            stage_reached: "complete".into(),
            extraction_skipped: true,
            axioms_used: vec!["propext".into()],
            rattle_report: None,
            diagnostics: vec![],
            elapsed_ms: 1,
            message: "ok".into(),
        };
        let passing_json = serde_json::to_value(&passing).unwrap();
        assert!(passing_json.get("diagnostics").is_none());

        // Failing report includes `diagnostics`
        let failing = VerificationReport {
            verified: false,
            diagnostics: parsed,
            ..passing
        };
        let failing_json = serde_json::to_value(&failing).unwrap();
        assert_eq!(failing_json["diagnostics"].as_array().unwrap().len(), 1);
    }
}
