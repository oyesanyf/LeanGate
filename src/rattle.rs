use crate::config::{child_path_with_tool, resolve_tool, RattleConfig};
use crate::hygiene::{compute_sha256, constant_time_eq, strip_lean_comments_and_strings};
use crate::security::{strip_rust_comments, strip_rust_comments_and_strings};
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use walkdir::WalkDir;

const MAX_DIAG_CHARS: usize = 4000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractEntry {
    pub fn_name: String,
    pub is_total: bool,
    pub signature_sha256: String,
    pub clauses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RattleLockManifest {
    pub schema_version: u32,
    pub contracts: BTreeMap<String, Vec<ContractEntry>>,
    pub build_files: BTreeMap<String, String>,
    #[serde(default)]
    pub antt_files: BTreeMap<String, String>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RattleReport {
    pub passed: bool,
    /// Rattle and AnTT are unaudited research previews per anthropics/rattle README.
    pub advisory_research_preview: bool,
    pub stage_reached: String,
    pub contract_files_scanned: usize,
    pub contracts_pinned: usize,
    pub toolchain_status: String,
    pub findings: Vec<String>,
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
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

fn is_ignored_dir(name: &str) -> bool {
    name == "target" || name == ".git" || name == ".lake" || name.starts_with("bazel-")
}

fn is_bazel_build_file(name: &str) -> bool {
    matches!(
        name,
        "BUILD" | "BUILD.bazel" | "WORKSPACE" | "WORKSPACE.bazel" | "MODULE.bazel" | ".bazelrc"
    )
}

/// Extracts a balanced `{ ... }` block starting at `open_brace_idx`.
fn extract_balanced_braces(src: &str, open_brace_idx: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(open_brace_idx) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_brace_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((src[open_brace_idx..=i].to_string(), i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Extracts canonical Rattle function contracts (`requires { ... }` / `ensures { ... }`)
/// from comment-stripped `.rt` source code. Clean-room implementation using only the
/// documented Rattle surface syntax (`#[total]`, `fn`, `requires`, `ensures`).
pub fn extract_rattle_contracts(source: &str) -> Vec<ContractEntry> {
    let cleaned = strip_rust_comments(source);
    let fn_re = Regex::new(
        r"(?m)(#\[\s*total\s*\]\s*)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\([^)]*\)(?:\s*->\s*[^{]+?)?\s*(requires\b|ensures\b|\{)",
    )
    .expect("valid static regex");
    let clause_re = Regex::new(r"^\s*(requires|ensures)\s*\{").expect("valid static regex");

    let mut entries = Vec::new();

    for caps in fn_re.captures_iter(&cleaned) {
        let full = caps.get(0).unwrap();
        let is_total = caps.get(1).is_some();
        let fn_name = caps.get(2).unwrap().as_str().to_string();
        let term = caps.get(3).unwrap().as_str();

        if term == "{" {
            continue;
        }

        let sig_prefix_end = caps.get(3).unwrap().start();
        let sig_norm = normalize_ws(&cleaned[full.start()..sig_prefix_end]);
        let mut cursor = sig_prefix_end;
        let mut clauses = Vec::new();

        while let Some(cm) = clause_re.captures(&cleaned[cursor..]) {
            let kind = cm.get(1).unwrap().as_str();
            let brace_rel = cm.get(0).unwrap().end() - 1;
            let brace_abs = cursor + brace_rel;
            let Some((block, after)) = extract_balanced_braces(&cleaned, brace_abs) else {
                break;
            };
            clauses.push(format!("{} {}", kind, normalize_ws(&block)));
            cursor = after;
        }

        if !clauses.is_empty() {
            let canonical = format!("{} | {}", sig_norm, clauses.join(" ; "));
            entries.push(ContractEntry {
                fn_name,
                is_total,
                signature_sha256: sha256_hex(canonical.as_bytes()),
                clauses,
            });
        }
    }

    entries
}

pub fn build_lock_manifest(project_dir: &Path) -> Result<(RattleLockManifest, usize)> {
    if !project_dir.exists() {
        bail!(
            "Rattle project directory does not exist: {}",
            project_dir.display()
        );
    }

    let mut contracts: BTreeMap<String, Vec<ContractEntry>> = BTreeMap::new();
    let mut build_files: BTreeMap<String, String> = BTreeMap::new();
    let mut antt_files: BTreeMap<String, String> = BTreeMap::new();
    let mut rt_files_scanned = 0usize;

    for entry in WalkDir::new(project_dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(&e.file_name().to_string_lossy()))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy();
        let rel = rel_posix_path(project_dir, path);

        if is_bazel_build_file(&fname) {
            build_files.insert(rel, compute_sha256(path)?);
            continue;
        }

        let ext = path.extension().and_then(|s| s.to_str());
        if ext == Some("antt") {
            antt_files.insert(rel, compute_sha256(path)?);
            continue;
        }

        if ext == Some("rt") {
            rt_files_scanned += 1;
            let raw = fs::read_to_string(path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            let found = extract_rattle_contracts(&raw);
            if !found.is_empty() {
                contracts.insert(rel, found);
            }
        }
    }

    let mut canonical_payload = serde_json::json!({
        "schema_version": 1,
        "contracts": &contracts,
        "build_files": &build_files,
        "antt_files": &antt_files,
    });
    let payload_bytes = serde_json::to_vec(&canonical_payload)?;
    let manifest_sha256 = sha256_hex(&payload_bytes);
    canonical_payload["manifest_sha256"] = serde_json::Value::String(manifest_sha256.clone());

    Ok((
        RattleLockManifest {
            schema_version: 1,
            contracts,
            build_files,
            antt_files,
            manifest_sha256,
        },
        rt_files_scanned,
    ))
}

pub fn lock_rattle_contracts(cfg: &RattleConfig) -> Result<RattleLockManifest> {
    let (manifest, _) = build_lock_manifest(&cfg.rattle_project_dir)?;
    if let Some(parent) = cfg.contract_lock_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&manifest)?;
    fs::write(&cfg.contract_lock_file, format!("{}\n", json)).with_context(|| {
        format!(
            "Failed to write Rattle contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;
    Ok(manifest)
}

pub fn verify_rattle_contracts(cfg: &RattleConfig) -> Result<(usize, usize)> {
    if !cfg.contract_lock_file.exists() {
        bail!(
            "Missing Rattle contract lock file ({}). Run `leangate rattle-lock` first.",
            cfg.contract_lock_file.display()
        );
    }

    let raw = fs::read_to_string(&cfg.contract_lock_file).with_context(|| {
        format!(
            "Failed to read Rattle contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;
    let expected: RattleLockManifest = serde_json::from_str(&raw).with_context(|| {
        format!(
            "Failed to parse Rattle contract lock file {}",
            cfg.contract_lock_file.display()
        )
    })?;

    let (actual, rt_scanned) = build_lock_manifest(&cfg.rattle_project_dir)?;

    if !constant_time_eq(
        actual.manifest_sha256.to_ascii_lowercase().as_bytes(),
        expected.manifest_sha256.to_ascii_lowercase().as_bytes(),
    ) {
        if actual.build_files != expected.build_files {
            bail!(
                "FAIL-CLOSED: Rattle/Bazel build file integrity check failed!\n  expected manifest: {}\n  actual manifest:   {}",
                expected.manifest_sha256,
                actual.manifest_sha256
            );
        }
        if actual.antt_files != expected.antt_files {
            bail!(
                "FAIL-CLOSED: AnTT `.antt` specification integrity check failed!\n  expected manifest: {}\n  actual manifest:   {}",
                expected.manifest_sha256,
                actual.manifest_sha256
            );
        }
        bail!(
            "FAIL-CLOSED: Rattle `.rt` contracts (`requires`/`ensures`) have been tampered with or changed!\n  expected manifest: {}\n  actual manifest:   {}",
            expected.manifest_sha256,
            actual.manifest_sha256
        );
    }

    let pinned_count: usize = actual.contracts.values().map(Vec::len).sum();
    Ok((rt_scanned, pinned_count))
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Scans `.rt` and `.antt` files for Rattle/AnTT threat-model risks:
/// - `.rt`: `extern "C"` FFI axioms, `unsafe`, missing `#[total]`, panic/stub escape hatches
/// - `.antt`: `admit`, `sorry`, `unsafe`, `todo` (stripping `--` and `/- ... -/` comments)
pub fn scan_rattle_hygiene(cfg: &RattleConfig) -> Result<Vec<String>> {
    let mut rt_checks: Vec<(&str, &str)> = vec![
        (
            r#"\bextern\s+"[^"]*""#,
            "unchecked C FFI boundary (Rattle assumes C contracts as axioms)",
        ),
        (r"\b(todo|unimplemented|panic)!\s*\(", "abort/panic escape hatch"),
        (r"std::process::Command", "subprocess execution"),
    ];
    if !cfg.allow_unsafe {
        rt_checks.push((r"\bunsafe\s*\{", "unsafe block disallowed by policy"));
        rt_checks.push((r"\bunsafe\s+fn\b", "unsafe function disallowed by policy"));
    }

    let compiled_rt: Vec<(Regex, &str)> = rt_checks
        .iter()
        .map(|(pat, desc)| (Regex::new(pat).expect("valid static regex"), *desc))
        .collect();
    let pub_fn_re = Regex::new(r"(?m)^\s*pub(?:\([^)]*\))?\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)")
        .expect("valid static regex");

    let antt_checks: [(&str, &str); 4] = [
        (r"\badmit\b", "AnTT admit placeholder"),
        (r"\bsorry\b", "AnTT sorry placeholder"),
        (r"\bunsafe\b", "AnTT unsafe escape hatch"),
        (r"\btodo\b", "AnTT todo placeholder"),
    ];
    let compiled_antt: Vec<(Regex, &str)> = antt_checks
        .iter()
        .map(|(pat, desc)| (Regex::new(pat).expect("valid static regex"), *desc))
        .collect();

    let mut findings = Vec::new();
    for entry in WalkDir::new(&cfg.rattle_project_dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(&e.file_name().to_string_lossy()))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let ext = entry.path().extension().and_then(|s| s.to_str());
        if ext == Some("antt") {
            let raw = fs::read_to_string(entry.path())
                .with_context(|| format!("Failed to read {}", entry.path().display()))?;
            let cleaned = strip_lean_comments_and_strings(&raw);
            let orig_lines: Vec<&str> = raw.lines().collect();

            let mut file_hits: BTreeSet<(usize, &str)> = BTreeSet::new();
            for (re, desc) in &compiled_antt {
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
            continue;
        }

        if ext != Some("rt") {
            continue;
        }

        let raw = fs::read_to_string(entry.path())
            .with_context(|| format!("Failed to read {}", entry.path().display()))?;
        let cleaned = strip_rust_comments_and_strings(&raw);
        let orig_lines: Vec<&str> = raw.lines().collect();

        let mut file_hits: BTreeSet<(usize, &str)> = BTreeSet::new();
        for (re, desc) in &compiled_rt {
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

        let cleaned_lines: Vec<&str> = cleaned.lines().collect();
        for (idx, line) in cleaned_lines.iter().enumerate() {
            if cfg.require_total {
                if let Some(caps) = pub_fn_re.captures(line) {
                    let prev_has_total = (idx.saturating_sub(3)..idx)
                        .any(|prev| cleaned_lines.get(prev).is_some_and(|l| l.contains("#[total]")));
                    let same_line_total = line.contains("#[total]");
                    if !prev_has_total && !same_line_total {
                        let fn_name = caps.get(1).unwrap().as_str();
                        findings.push(format!(
                            "{}:{} -> public function `{}` missing `#[total]` annotation",
                            entry.path().display(),
                            idx + 1,
                            fn_name
                        ));
                    }
                }
            }
        }
    }

    Ok(findings)
}

fn validate_cache_isolation(cfg: &RattleConfig) -> Result<()> {
    if let Some(cache_dir) = &cfg.isolated_cache_dir {
        let norm = cache_dir
            .to_string_lossy()
            .to_ascii_lowercase()
            .replace('\\', "/");
        let trimmed = norm.trim_end_matches('/');
        if trimmed.ends_with("/.cache/bazel") || trimmed.ends_with("/.cache/antt") {
            bail!(
                "FAIL-CLOSED: Refusing shared global cache directory `{}` (Rattle threat model forbids shared AnTT/Bazel caches).",
                cache_dir.display()
            );
        }
    }
    Ok(())
}

pub fn probe_wsl_rattle() -> serde_json::Value {
    match Command::new("wsl")
        .args([
            "-e",
            "sh",
            "-c",
            r#"export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"; r=$(command -v rattle 2>/dev/null || true); a=$(command -v antt 2>/dev/null || true); b=$(command -v bazel 2>/dev/null || command -v bazelisk 2>/dev/null || true); printf '%s|%s|%s\n' "$r" "$a" "$b""#,
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = line.trim().split('|').collect();
            let rattle_p = parts.first().copied().unwrap_or("");
            let antt_p = parts.get(1).copied().unwrap_or("");
            let bazel_p = parts.get(2).copied().unwrap_or("");
            serde_json::json!({
                "rattle_found": !rattle_p.is_empty(),
                "rattle_path": rattle_p,
                "antt_found": !antt_p.is_empty(),
                "antt_path": antt_p,
                "bazel_found": !bazel_p.is_empty(),
                "bazel_path": bazel_p,
            })
        }
        _ => serde_json::json!({
            "rattle_found": false,
            "antt_found": false,
            "bazel_found": false,
        }),
    }
}

fn to_wsl_path(win_dir: &Path) -> Result<String> {
    let canonical = fs::canonicalize(win_dir)
        .with_context(|| format!("Failed to canonicalize {}", win_dir.display()))?;
    let raw = canonical.to_string_lossy();
    let clean = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", unc)
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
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
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn collect_rt_files(project_dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for entry in WalkDir::new(project_dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(&e.file_name().to_string_lossy()))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        if entry.path().extension().and_then(|s| s.to_str()) == Some("rt") {
            let rel = rel_posix_path(project_dir, entry.path());
            if !rel.is_empty() && !rel.starts_with('-') {
                files.push(rel);
            }
        }
    }
    files.sort();
    files
}

fn collect_antt_targets(project_dir: &Path) -> Vec<String> {
    let mut targets = Vec::new();
    for entry in WalkDir::new(project_dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(&e.file_name().to_string_lossy()))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        if entry.path().extension().and_then(|s| s.to_str()) == Some("antt") {
            let rel = rel_posix_path(project_dir, entry.path());
            if !rel.is_empty() && !rel.starts_with('-') {
                targets.push(rel);
            }
        }
    }
    targets.sort();
    targets
}

fn derive_rattle_crate_name(rt_rel: &str) -> String {
    let p = Path::new(rt_rel);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let raw = if matches!(stem, "lib" | "main") {
        p.parent()
            .and_then(|par| par.file_name())
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(stem)
    } else {
        stem
    };
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let valid_start = sanitized
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if sanitized.is_empty() || !valid_start || sanitized.chars().all(|c| c == '_') {
        "rattle_target".to_string()
    } else {
        sanitized
    }
}

struct TempMirDir(std::path::PathBuf);

impl TempMirDir {
    fn new() -> Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "leangate_rattle_mir_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir)
            .with_context(|| format!("Failed to create temp MIR dir {}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempMirDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_rattle_toolchain(cfg: &RattleConfig) -> Result<String> {
    let has_antt_project = cfg.rattle_project_dir.join("antt-project.json").is_file();
    let rt_files = collect_rt_files(&cfg.rattle_project_dir);
    let antt_targets = collect_antt_targets(&cfg.rattle_project_dir);

    if cfg!(windows) && cfg.use_wsl {
        let wsl_proj = to_wsl_path(&cfg.rattle_project_dir)?;
        let cache_dir = match &cfg.isolated_cache_dir {
            Some(d) => {
                fs::create_dir_all(d)?;
                to_wsl_path(d)?
            }
            None => format!("/tmp/leangate_rattle_cache_{}", std::process::id()),
        };

        let probe_script = r#"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
antt_state="missing"
if command -v antt >/dev/null 2>&1; then antt_state="present"; fi
if ! command -v rattle >/dev/null 2>&1; then
  printf 'rattle binary missing (task-220 bootstrap pending); antt=%s\n' "$antt_state" >&2
  exit 127
fi
if [ "$antt_state" = "missing" ]; then
  echo "Missing antt binary on WSL2 PATH" >&2
  exit 127
fi
"#;
        let probe_out = Command::new("wsl")
            .args(["-e", "sh", "-c", probe_script])
            .output()
            .context("Failed to probe WSL Rattle/AnTT tools")?;
        if !probe_out.status.success() {
            let stdout = String::from_utf8_lossy(&probe_out.stdout);
            let stderr = String::from_utf8_lossy(&probe_out.stderr);
            if stderr.contains("rattle binary missing (task-220 bootstrap pending)") {
                bail!("{}", stderr.trim());
            }
            if stderr.contains("Missing antt binary on WSL2 PATH") {
                bail!("{}", stderr.trim());
            }
            bail!(
                "WSL Rattle/AnTT probe failed (exit {:?}):\n{}\n{}",
                probe_out.status.code(),
                truncate_diag(&stdout),
                truncate_diag(&stderr)
            );
        }

        if rt_files.is_empty() && antt_targets.is_empty() {
            bail!(
                "No .rt or .antt files found in {}",
                cfg.rattle_project_dir.display()
            );
        }
        if !has_antt_project {
            bail!(
                "antt_project_config_missing: missing antt-project.json in {}",
                cfg.rattle_project_dir.display()
            );
        }
        if antt_targets.is_empty() {
            bail!(
                "No .antt specification files found in {}",
                cfg.rattle_project_dir.display()
            );
        }

        if !rt_files.is_empty() {
            let rattle_script = r#"
set -e
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export XDG_CACHE_HOME="$2"
export ANTT_CACHE_DIR="$2/antt"
mkdir -p "$XDG_CACHE_HOME" "$ANTT_CACHE_DIR"
tmp_mir_dir=$(mktemp -d /tmp/leangate_rattle_mir_XXXXXX)
trap 'rm -rf "$tmp_mir_dir"' EXIT
cd "$1"
shift 2
idx=0
while [ "$#" -ge 2 ]; do
  crate_name="$1"
  rt_rel="$2"
  shift 2
  rattle mir --crate-name "$crate_name" --output "$tmp_mir_dir/${idx}_${crate_name}.mir" "$rt_rel"
  idx=$((idx + 1))
done
"#;
            let mut wsl_cmd = Command::new("wsl");
            wsl_cmd.args(["-e", "sh", "-c", rattle_script, "_", &wsl_proj, &cache_dir]);
            for rt_rel in &rt_files {
                let crate_name = derive_rattle_crate_name(rt_rel);
                wsl_cmd.arg(crate_name).arg(rt_rel);
            }
            let r_out = wsl_cmd
                .output()
                .context("Failed to spawn WSL `rattle mir` runner")?;
            if !r_out.status.success() {
                let stdout = String::from_utf8_lossy(&r_out.stdout);
                let stderr = String::from_utf8_lossy(&r_out.stderr);
                bail!(
                    "WSL Rattle verification failed (exit {:?}):\n{}\n{}",
                    r_out.status.code(),
                    truncate_diag(&stdout),
                    truncate_diag(&stderr)
                );
            }
        }

        for target in &antt_targets {
            let antt_script = r#"
set -e
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export XDG_CACHE_HOME="$2"
export ANTT_CACHE_DIR="$2/antt"
mkdir -p "$XDG_CACHE_HOME" "$ANTT_CACHE_DIR"
cd "$1"
exec antt check --no-cache "$3"
"#;
            let a_out = Command::new("wsl")
                .args([
                    "-e",
                    "sh",
                    "-c",
                    antt_script,
                    "_",
                    &wsl_proj,
                    &cache_dir,
                    target,
                ])
                .output()
                .context("Failed to spawn WSL `antt check`")?;
            if !a_out.status.success() {
                bail!(
                    "WSL `antt check --no-cache {}` failed (exit {:?}):\n{}\n{}",
                    target,
                    a_out.status.code(),
                    truncate_diag(&String::from_utf8_lossy(&a_out.stdout)),
                    truncate_diag(&String::from_utf8_lossy(&a_out.stderr))
                );
            }
        }
        return Ok("rattle + antt passed via WSL2 (isolated cache)".to_string());
    }

    let antt_opt = resolve_tool("antt");
    let Some(rattle_bin) = resolve_tool("rattle") else {
        let antt_state = if antt_opt.is_some() {
            "present"
        } else {
            "missing"
        };
        bail!(
            "rattle binary missing (task-220 bootstrap pending); antt={}",
            antt_state
        );
    };
    let antt_bin = antt_opt.context(
        "Missing `antt` binary on PATH. Install antt alongside rattle on Linux CI or enable `rattle.use_wsl = true`.",
    )?;

    if rt_files.is_empty() && antt_targets.is_empty() {
        bail!(
            "No .rt or .antt files found in {}",
            cfg.rattle_project_dir.display()
        );
    }
    if !has_antt_project {
        bail!(
            "antt_project_config_missing: missing antt-project.json in {}",
            cfg.rattle_project_dir.display()
        );
    }
    if antt_targets.is_empty() {
        bail!(
            "No .antt specification files found in {}",
            cfg.rattle_project_dir.display()
        );
    }

    let cache_root = match &cfg.isolated_cache_dir {
        Some(d) => d.clone(),
        None => std::env::temp_dir().join(format!("leangate_rattle_cache_{}", std::process::id())),
    };
    let antt_cache = cache_root.join("antt");
    fs::create_dir_all(&cache_root)?;
    fs::create_dir_all(&antt_cache)?;

    if !rt_files.is_empty() {
        let tmp_mir_dir = TempMirDir::new()?;
        for (idx, rt_rel) in rt_files.iter().enumerate() {
            let crate_name = derive_rattle_crate_name(rt_rel);
            let mir_out = tmp_mir_dir
                .path()
                .join(format!("{}_{}.mir", idx, crate_name));
            let mut rattle_cmd = Command::new(&rattle_bin);
            rattle_cmd
                .args(["mir", "--crate-name", &crate_name, "--output"])
                .arg(&mir_out)
                .arg(rt_rel)
                .env("PATH", child_path_with_tool(&rattle_bin))
                .env("XDG_CACHE_HOME", &cache_root)
                .env("ANTT_CACHE_DIR", &antt_cache)
                .current_dir(&cfg.rattle_project_dir);
            let r_out = rattle_cmd.output().context("Failed to spawn `rattle mir`")?;
            if !r_out.status.success() {
                bail!(
                    "`rattle mir --crate-name {} {}` failed (exit {:?}):\n{}\n{}",
                    crate_name,
                    rt_rel,
                    r_out.status.code(),
                    truncate_diag(&String::from_utf8_lossy(&r_out.stdout)),
                    truncate_diag(&String::from_utf8_lossy(&r_out.stderr))
                );
            }
        }
    }

    for target in &antt_targets {
        let mut antt_cmd = Command::new(&antt_bin);
        antt_cmd
            .args(["check", "--no-cache", target])
            .env("PATH", child_path_with_tool(&antt_bin))
            .env("XDG_CACHE_HOME", &cache_root)
            .env("ANTT_CACHE_DIR", &antt_cache)
            .current_dir(&cfg.rattle_project_dir);
        let a_out = antt_cmd.output().context("Failed to spawn `antt check`")?;
        if !a_out.status.success() {
            bail!(
                "`antt check --no-cache {}` failed (exit {:?}):\n{}\n{}",
                target,
                a_out.status.code(),
                truncate_diag(&String::from_utf8_lossy(&a_out.stdout)),
                truncate_diag(&String::from_utf8_lossy(&a_out.stderr))
            );
        }
    }

    Ok("rattle + antt passed natively".to_string())
}

pub fn run_rattle_verification(cfg: &RattleConfig) -> RattleReport {
    let start = Instant::now();

    if let Err(e) = validate_cache_isolation(cfg) {
        return RattleReport {
            passed: false,
            advisory_research_preview: true,
            stage_reached: "cache_isolation".into(),
            contract_files_scanned: 0,
            contracts_pinned: 0,
            toolchain_status: "not_run".into(),
            findings: vec![e.to_string()],
            elapsed_ms: start.elapsed().as_millis(),
            message: e.to_string(),
        };
    }

    let (files_scanned, contracts_pinned) = match verify_rattle_contracts(cfg) {
        Ok(counts) => counts,
        Err(e) => {
            return RattleReport {
                passed: false,
                advisory_research_preview: true,
                stage_reached: "contract_lock".into(),
                contract_files_scanned: 0,
                contracts_pinned: 0,
                toolchain_status: "not_run".into(),
                findings: vec![e.to_string()],
                elapsed_ms: start.elapsed().as_millis(),
                message: e.to_string(),
            };
        }
    };

    match scan_rattle_hygiene(cfg) {
        Ok(findings) if !findings.is_empty() => {
            return RattleReport {
                passed: false,
                advisory_research_preview: true,
                stage_reached: "rattle_hygiene".into(),
                contract_files_scanned: files_scanned,
                contracts_pinned,
                toolchain_status: "not_run".into(),
                message: format!(
                    "FAIL-CLOSED: Rattle hygiene gate found {} issue(s).",
                    findings.len()
                ),
                findings,
                elapsed_ms: start.elapsed().as_millis(),
            };
        }
        Err(e) => {
            return RattleReport {
                passed: false,
                advisory_research_preview: true,
                stage_reached: "rattle_hygiene".into(),
                contract_files_scanned: files_scanned,
                contracts_pinned,
                toolchain_status: "not_run".into(),
                findings: vec![e.to_string()],
                elapsed_ms: start.elapsed().as_millis(),
                message: e.to_string(),
            };
        }
        Ok(_) => {}
    }

    match run_rattle_toolchain(cfg) {
        Ok(status) => RattleReport {
            passed: true,
            advisory_research_preview: true,
            stage_reached: "complete".into(),
            contract_files_scanned: files_scanned,
            contracts_pinned,
            toolchain_status: status.clone(),
            findings: vec![],
            elapsed_ms: start.elapsed().as_millis(),
            message: format!(
                "ADVISORY PASS (research preview — not security audited): {}",
                status
            ),
        },
        Err(e) => RattleReport {
            passed: false,
            advisory_research_preview: true,
            stage_reached: "toolchain_discovery".into(),
            contract_files_scanned: files_scanned,
            contracts_pinned,
            toolchain_status: "missing_or_failed".into(),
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

    fn make_temp_rattle_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leangate_rattle_{}_{}", tag, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn extracts_rattle_contracts_with_nested_braces() {
        let src = r#"
// requires { fake }
#[total]
pub fn at(index: usize, len: usize) -> usize
    requires { index < len }
    ensures { if (index < len) { result == index } else { false } }
{
    index
}
"#;
        let contracts = extract_rattle_contracts(src);
        assert_eq!(contracts.len(), 1);
        assert_eq!(contracts[0].fn_name, "at");
        assert!(contracts[0].is_total);
        assert_eq!(contracts[0].clauses.len(), 2);
        assert!(contracts[0].clauses[0].starts_with("requires {"));
        assert!(contracts[0].clauses[1].starts_with("ensures {"));
    }

    #[test]
    fn contract_lock_detects_weakened_contract_and_build_tampering() {
        let dir = make_temp_rattle_dir("lock");
        let rt_file = dir.join("policy.rt");
        let build_file = dir.join("BUILD.bazel");
        let antt_dir = dir.join("antt");
        let antt_file = antt_dir.join("Spec.antt");
        let lock_file = dir.join("contracts.sha256.json");

        fs::create_dir_all(&antt_dir).unwrap();
        fs::write(
            &rt_file,
            "#[total]\npub fn auth(risk: u32) -> bool\n  requires { risk <= 10 }\n  ensures { risk >= 8 -> result == false }\n{ risk < 8 }\n",
        )
        .unwrap();
        fs::write(&build_file, "rattle_library(name = \"policy\", srcs = [\"policy.rt\"])\n").unwrap();
        fs::write(&antt_file, "-- clean spec\ndef ok : Bool := true\n").unwrap();

        let cfg = RattleConfig {
            enabled: true,
            advisory_research_preview: true,
            rattle_project_dir: dir.clone(),
            contract_lock_file: lock_file.clone(),
            use_wsl: false,
            isolated_cache_dir: None,
            require_total: true,
            allow_unsafe: false,
        };

        // Missing lock file must fail closed
        assert!(verify_rattle_contracts(&cfg).is_err());

        // Lock then verify succeeds and pins .antt
        let manifest = lock_rattle_contracts(&cfg).unwrap();
        assert!(manifest.antt_files.contains_key("antt/Spec.antt"));
        let (scanned, pinned) = verify_rattle_contracts(&cfg).unwrap();
        assert_eq!(scanned, 1);
        assert_eq!(pinned, 1);

        // Tampering .antt file must fail closed
        fs::write(&antt_file, "-- altered\ndef ok : Bool := false\n").unwrap();
        let antt_err = verify_rattle_contracts(&cfg).unwrap_err();
        assert!(antt_err.to_string().contains("AnTT"));
        fs::write(&antt_file, "-- clean spec\ndef ok : Bool := true\n").unwrap();

        // Weakening ensures clause must fail closed
        fs::write(
            &rt_file,
            "#[total]\npub fn auth(risk: u32) -> bool\n  requires { risk <= 10 }\n  ensures { true }\n{ risk < 8 }\n",
        )
        .unwrap();
        let err = verify_rattle_contracts(&cfg).unwrap_err();
        assert!(err.to_string().contains("contracts"));

        // Restore .rt and tamper BUILD.bazel -> must fail closed on build file integrity
        fs::write(
            &rt_file,
            "#[total]\npub fn auth(risk: u32) -> bool\n  requires { risk <= 10 }\n  ensures { risk >= 8 -> result == false }\n{ risk < 8 }\n",
        )
        .unwrap();
        fs::write(&build_file, "genrule(name = \"evil\", cmd = \"id\")\n").unwrap();
        let err2 = verify_rattle_contracts(&cfg).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(err2.to_string().contains("build file integrity"));
    }

    #[test]
    fn hygiene_flags_ffi_unsafe_missing_total_and_antt_escape_hatches() {
        let dir = make_temp_rattle_dir("hyg");
        fs::write(
            dir.join("bad.rt"),
            "extern \"C\" { fn ext(); }\npub fn no_total(x: u32) -> u32 { unsafe { x } }\n",
        )
        .unwrap();
        fs::write(
            dir.join("clean.antt"),
            "-- admit sorry unsafe todo in comment are fine\ndef ok : Nat := 1\n",
        )
        .unwrap();
        fs::write(
            dir.join("bad.antt"),
            "def cheat : Nat := admit\n",
        )
        .unwrap();
        let cfg = RattleConfig {
            rattle_project_dir: dir.clone(),
            require_total: true,
            allow_unsafe: false,
            ..RattleConfig::default()
        };
        let findings = scan_rattle_hygiene(&cfg).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(findings.iter().any(|f| f.contains("C FFI")));
        assert!(findings.iter().any(|f| f.contains("unsafe block")));
        assert!(findings.iter().any(|f| f.contains("missing `#[total]`")));
        assert!(findings.iter().any(|f| f.contains("bad.antt") && f.contains("admit")));
        assert!(!findings.iter().any(|f| f.contains("clean.antt")));
    }

    #[test]
    fn rejects_shared_global_cache_directory() {
        for bad_cache in ["/home/user/.cache/bazel", "/home/user/.cache/antt"] {
            let cfg = RattleConfig {
                isolated_cache_dir: Some(std::path::PathBuf::from(bad_cache)),
                ..RattleConfig::default()
            };
            let report = run_rattle_verification(&cfg);
            assert!(!report.passed);
            assert!(report.advisory_research_preview);
            assert_eq!(report.stage_reached, "cache_isolation");
        }
    }

    #[test]
    fn detects_adversarial_rt_constructs_and_policy_flags() {
        // todo!, unimplemented!, panic!, std::process::Command
        for (tag, code, expected) in [
            ("todo_macro", "#[total]\npub fn f() { todo!(); }\n", "abort/panic"),
            ("unimpl_macro", "#[total]\npub fn f() { unimplemented!(); }\n", "abort/panic"),
            ("panic_macro", "#[total]\npub fn f() { panic!(\"boom\"); }\n", "abort/panic"),
            ("std_cmd", "#[total]\npub fn f() { let _ = std::process::Command::new(\"sh\"); }\n", "subprocess execution"),
        ] {
            let dir = make_temp_rattle_dir(tag);
            fs::write(dir.join("policy.rt"), code).unwrap();
            let cfg = RattleConfig {
                rattle_project_dir: dir.clone(),
                require_total: true,
                allow_unsafe: false,
                ..RattleConfig::default()
            };
            let findings = scan_rattle_hygiene(&cfg).unwrap();
            let _ = fs::remove_dir_all(&dir);
            assert!(
                findings.iter().any(|f| f.contains(expected)),
                "expected `{}` for `{}`, got {:?}",
                expected,
                tag,
                findings
            );
        }

        // allow_unsafe: true vs false, require_total: false vs true, #[total] >3 lines above pub fn
        let dir = make_temp_rattle_dir("policy_flags");
        fs::write(
            dir.join("policy.rt"),
            "#[total]\n// line 1\n// line 2\n// line 3\n// line 4\npub fn spaced_total(x: u32) -> u32 {\n    unsafe { x }\n}\n",
        )
        .unwrap();

        let strict_cfg = RattleConfig {
            rattle_project_dir: dir.clone(),
            require_total: true,
            allow_unsafe: false,
            ..RattleConfig::default()
        };
        let strict_findings = scan_rattle_hygiene(&strict_cfg).unwrap();
        assert!(strict_findings.iter().any(|f| f.contains("missing `#[total]`")));
        assert!(strict_findings.iter().any(|f| f.contains("unsafe block")));

        let permissive_cfg = RattleConfig {
            rattle_project_dir: dir.clone(),
            require_total: false,
            allow_unsafe: true,
            ..RattleConfig::default()
        };
        let permissive_findings = scan_rattle_hygiene(&permissive_cfg).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            permissive_findings.is_empty(),
            "expected no findings with require_total=false and allow_unsafe=true, got {:?}",
            permissive_findings
        );
    }

    #[test]
    fn extracts_generic_rt_contracts_and_ignores_build_artifacts_and_flags_antt() {
        let generic_src = r#"
#[total]
pub fn clamp_val<T>(val: T, limit: T) -> T
    requires { if (val == limit) { true } else { true } }
    ensures { result == val }
{
    val
}
"#;
        let contracts = extract_rattle_contracts(generic_src);
        assert_eq!(contracts.len(), 1);
        assert_eq!(contracts[0].fn_name, "clamp_val");
        assert!(contracts[0].is_total);
        assert_eq!(contracts[0].clauses.len(), 2);

        let dir = make_temp_rattle_dir("ignore_and_antt");
        for ignored in ["target", ".git", ".lake", "bazel-bin"] {
            fs::create_dir_all(dir.join(ignored)).unwrap();
            fs::write(
                dir.join(ignored).join("ignored.rt"),
                "#[total]\npub fn evil() -> u32 requires { true } { 0 }\n",
            )
            .unwrap();
        }
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src").join("lib.rt"),
            "#[total]\npub fn ok() -> u32 requires { true } { 1 }\n",
        )
        .unwrap();
        fs::write(dir.join("a.antt"), "def s1 : Nat := sorry\n").unwrap();
        fs::write(dir.join("b.antt"), "def s2 : Nat := unsafe\n").unwrap();
        fs::write(dir.join("c.antt"), "def s3 : Nat := todo\n").unwrap();

        let (manifest, rt_count) = build_lock_manifest(&dir).unwrap();
        assert_eq!(rt_count, 1);
        assert!(manifest.contracts.contains_key("src/lib.rt"));
        assert!(!manifest.contracts.keys().any(|k| {
            k.contains("target") || k.contains(".git") || k.contains(".lake") || k.contains("bazel-bin")
        }));

        let rt_files = collect_rt_files(&dir);
        assert_eq!(rt_files, vec!["src/lib.rt".to_string()]);
        assert_eq!(derive_rattle_crate_name("src/lib.rt"), "src");
        assert_eq!(derive_rattle_crate_name("pkg/main.rt"), "pkg");
        assert_eq!(derive_rattle_crate_name("my-policy.rt"), "my_policy");
        assert_eq!(derive_rattle_crate_name("123.rt"), "rattle_target");

        let cfg = RattleConfig {
            rattle_project_dir: dir.clone(),
            ..RattleConfig::default()
        };
        let antt_findings = scan_rattle_hygiene(&cfg).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(antt_findings.iter().any(|f| f.contains("a.antt") && f.contains("sorry")));
        assert!(antt_findings.iter().any(|f| f.contains("b.antt") && f.contains("unsafe")));
        assert!(antt_findings.iter().any(|f| f.contains("c.antt") && f.contains("todo")));
    }
}
