use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const MAX_OUTPUT_CHARS: usize = 4000;
const EMBEDDED_PROVISION_SCRIPT: &str = include_str!("../scripts/provision_wsl_tools.sh");

pub const KNOWN_PROVISION_TOOLS: &[&str] = &[
    "bazelisk",
    "bazel",
    "rustup",
    "cargo",
    "cargo-audit",
    "charon",
    "aeneas",
    "antt",
    "rattle",
    "bend",
    "elan",
    "lake",
    "lean",
    "leanchecker",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProvisionMode {
    Base,
    Aeneas,
    Rattle,
    Bend,
    #[default]
    All,
}

impl ProvisionMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "base" => Ok(Self::Base),
            "aeneas" | "charon" => Ok(Self::Aeneas),
            "rattle" | "antt" => Ok(Self::Rattle),
            "bend" | "bend2" => Ok(Self::Bend),
            "all" => Ok(Self::All),
            other => bail!(
                "Invalid provision mode `{}`. Expected one of: base, aeneas, rattle, bend, all",
                other
            ),
        }
    }

    pub fn cli_flag(&self) -> &'static str {
        match self {
            Self::Base => "--base",
            Self::Aeneas => "--aeneas",
            Self::Rattle => "--rattle",
            Self::Bend => "--bend",
            Self::All => "--all",
        }
    }

    pub fn tools(&self) -> Vec<&'static str> {
        match self {
            Self::Base => vec!["bazelisk", "bazel", "cargo-audit"],
            Self::Aeneas => vec!["bazelisk", "bazel", "cargo-audit", "charon", "aeneas"],
            Self::Rattle => vec!["bazelisk", "bazel", "cargo-audit", "antt", "rattle"],
            Self::Bend => vec!["bend"],
            Self::All => vec![
                "bazelisk",
                "bazel",
                "cargo-audit",
                "charon",
                "aeneas",
                "antt",
                "rattle",
                "bend",
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProvisionPlan {
    pub mode: ProvisionMode,
    pub target_env: String,
    pub script_path: String,
    pub flag: String,
    pub tools_requested: Vec<String>,
    pub dry_run: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProvisionReport {
    pub passed: bool,
    pub plan: ProvisionPlan,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u128,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub message: String,
}

pub fn validate_provision_tool_name(name: &str) -> Result<()> {
    if !KNOWN_PROVISION_TOOLS.contains(&name) {
        bail!("Refusing to provision unknown or non-allowlisted tool `{}`", name);
    }
    Ok(())
}

pub fn default_provision_script_path() -> PathBuf {
    PathBuf::from("./scripts/provision_wsl_tools.sh")
}

fn truncate_tail(s: &str) -> String {
    let total = s.chars().count();
    if total <= MAX_OUTPUT_CHARS {
        s.to_string()
    } else {
        let skip = total - MAX_OUTPUT_CHARS;
        let mut out = String::from("...[truncated head]\n");
        out.extend(s.chars().skip(skip));
        out
    }
}

fn strip_verbatim(path: &Path) -> String {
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
    let clean = strip_verbatim(&canonical);
    let out = Command::new("wsl")
        .args(["-e", "wslpath", "-u"])
        .arg(&clean)
        .output()
        .context("Failed to spawn `wsl -e wslpath -u`")?;
    if !out.status.success() {
        bail!(
            "wslpath failed for {}: {}",
            clean,
            truncate_tail(&String::from_utf8_lossy(&out.stderr))
        );
    }
    let converted = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if converted.is_empty() {
        bail!("wslpath returned empty path for {}", clean);
    }
    Ok(converted)
}

pub fn build_provision_plan(
    mode: ProvisionMode,
    script_path: &Path,
    dry_run: bool,
) -> Result<ProvisionPlan> {
    let tools = mode.tools();
    for t in &tools {
        validate_provision_tool_name(t)?;
    }
    let mut notes = vec![
        "Installs strictly into user-scoped $HOME/.local/bin, $HOME/.cargo/bin, and $HOME/.leangate-tools.".to_string(),
        "Never mutates Windows Registry or system-wide PATH.".to_string(),
    ];
    if matches!(mode, ProvisionMode::Rattle | ProvisionMode::All) {
        notes.push(
            "Rattle bootstrap compiles from source (x86-64 Linux, AVX2, ~32 GiB RAM recommended, may take several hours)."
                .to_string(),
        );
    }

    Ok(ProvisionPlan {
        mode,
        target_env: if cfg!(windows) {
            "wsl2-linux".to_string()
        } else {
            "native-linux".to_string()
        },
        script_path: script_path.display().to_string(),
        flag: mode.cli_flag().to_string(),
        tools_requested: tools.into_iter().map(str::to_string).collect(),
        dry_run,
        notes,
    })
}

pub fn run_provision(
    mode: ProvisionMode,
    script_path: &Path,
    dry_run: bool,
) -> Result<ProvisionReport> {
    let start = Instant::now();
    let plan = build_provision_plan(mode, script_path, dry_run)?;

    if dry_run {
        if !script_path.exists() {
            bail!(
                "Provision script not found: {}",
                script_path.display()
            );
        }
        return Ok(ProvisionReport {
            passed: true,
            plan,
            exit_code: Some(0),
            elapsed_ms: start.elapsed().as_millis(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
            message: "Dry-run complete; no provisioning commands executed.".to_string(),
        });
    }

    // Use on-disk script if present; otherwise materialize embedded script into a
    // private temp file so `leangate provision` works from any working directory.
    let (_temp_cleanup, effective_script): (Option<PathBuf>, PathBuf) = if script_path.exists() {
        (None, script_path.to_path_buf())
    } else {
        let tmp_path = std::env::temp_dir().join(format!(
            "leangate_provision_{}.sh",
            std::process::id()
        ));
        fs::write(&tmp_path, EMBEDDED_PROVISION_SCRIPT)
            .with_context(|| format!("Failed to write embedded script to {}", tmp_path.display()))?;
        (Some(tmp_path.clone()), tmp_path)
    };

    let output = if cfg!(windows) {
        let wsl_script = to_wsl_path(&effective_script)?;
        Command::new("wsl")
            .args([
                "-e",
                "bash",
                &wsl_script,
                mode.cli_flag(),
            ])
            .output()
            .context("Failed to execute provisioning script inside WSL2")?
    } else {
        Command::new("bash")
            .arg(&effective_script)
            .arg(mode.cli_flag())
            .output()
            .context("Failed to execute provisioning script")?
    };

    if let Some(tmp) = _temp_cleanup {
        let _ = fs::remove_file(tmp);
    }

    let passed = output.status.success();
    let stdout_tail = truncate_tail(&String::from_utf8_lossy(&output.stdout));
    let stderr_tail = truncate_tail(&String::from_utf8_lossy(&output.stderr));

    Ok(ProvisionReport {
        passed,
        plan,
        exit_code: output.status.code(),
        elapsed_ms: start.elapsed().as_millis(),
        stdout_tail,
        stderr_tail,
        message: if passed {
            "Provisioning completed successfully.".to_string()
        } else {
            format!(
                "FAIL-CLOSED: Provisioning failed with exit code {:?}.",
                output.status.code()
            )
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_provision_modes_and_rejects_unknown() {
        assert_eq!(ProvisionMode::parse("base").unwrap(), ProvisionMode::Base);
        assert_eq!(ProvisionMode::parse("aeneas").unwrap(), ProvisionMode::Aeneas);
        assert_eq!(ProvisionMode::parse("charon").unwrap(), ProvisionMode::Aeneas);
        assert_eq!(ProvisionMode::parse("rattle").unwrap(), ProvisionMode::Rattle);
        assert_eq!(ProvisionMode::parse("antt").unwrap(), ProvisionMode::Rattle);
        assert_eq!(ProvisionMode::parse("bend").unwrap(), ProvisionMode::Bend);
        assert_eq!(ProvisionMode::parse("bend2").unwrap(), ProvisionMode::Bend);
        assert_eq!(ProvisionMode::parse("all").unwrap(), ProvisionMode::All);
        assert!(ProvisionMode::parse("evil;rm").is_err());
    }

    #[test]
    fn rejects_non_allowlisted_tool_names() {
        assert!(validate_provision_tool_name("charon").is_ok());
        assert!(validate_provision_tool_name("bazelisk").is_ok());
        assert!(validate_provision_tool_name("curl | sh").is_err());
        assert!(validate_provision_tool_name("arbitrary-bin").is_err());
    }

    #[test]
    fn dry_run_plan_does_not_execute_script() {
        let script = default_provision_script_path();
        let report = run_provision(ProvisionMode::All, &script, true).unwrap();
        assert!(report.passed);
        assert!(report.plan.dry_run);
        assert_eq!(report.plan.flag, "--all");
        assert!(report.plan.tools_requested.contains(&"charon".to_string()));
        assert!(report.plan.tools_requested.contains(&"aeneas".to_string()));
        assert!(report.plan.tools_requested.contains(&"rattle".to_string()));
        assert!(report.plan.tools_requested.contains(&"antt".to_string()));
        assert!(report.plan.tools_requested.contains(&"bazel".to_string()));
        assert!(report.plan.tools_requested.contains(&"bazelisk".to_string()));
        assert!(report.plan.tools_requested.contains(&"cargo-audit".to_string()));
        assert!(report.plan.tools_requested.contains(&"bend".to_string()));
        assert!(report
            .plan
            .notes
            .iter()
            .any(|n| n.contains("Never mutates Windows Registry")));
    }

    #[test]
    fn missing_script_fails_closed() {
        let missing = Path::new("./scripts/does_not_exist_99999.sh");
        assert!(run_provision(ProvisionMode::Base, missing, true).is_err());
    }

    #[test]
    fn truncate_tail_keeps_recent_lines() {
        let big = "a".repeat(MAX_OUTPUT_CHARS + 50) + "END_MARKER";
        let out = truncate_tail(&big);
        assert!(out.starts_with("...[truncated head]\n"));
        assert!(out.ends_with("END_MARKER"));
    }

    #[test]
    fn strip_verbatim_handles_windows_prefixes() {
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\D:\harfile\LeanGate\scripts\provision_wsl_tools.sh")),
            r"D:\harfile\LeanGate\scripts\provision_wsl_tools.sh"
        );
    }

    #[test]
    fn embedded_script_covers_all_tools_and_is_self_contained() {
        for needle in [
            "bazelisk",
            "cargo-audit",
            "setup-charon",
            "aeneas",
            "antt",
            "bootstrap.sh",
            "install_bend",
        ] {
            assert!(
                EMBEDDED_PROVISION_SCRIPT.contains(needle),
                "embedded provision script missing `{}`",
                needle
            );
        }
    }
}
