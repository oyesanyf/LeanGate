use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const ALLOWED_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    #[default]
    Lean4,
    Rattle,
    Both,
}

impl Backend {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lean4" | "lean" => Ok(Self::Lean4),
            "rattle" | "antt" => Ok(Self::Rattle),
            "both" | "all" => Ok(Self::Both),
            other => bail!(
                "Invalid backend `{}`. Expected one of: lean4, rattle, both",
                other
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lean4 => "lean4",
            Self::Rattle => "rattle",
            Self::Both => "both",
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RattleConfig {
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub advisory_research_preview: bool,
    pub rattle_project_dir: PathBuf,
    pub contract_lock_file: PathBuf,
    pub use_wsl: bool,
    pub isolated_cache_dir: Option<PathBuf>,
    pub require_total: bool,
    pub allow_unsafe: bool,
}

impl Default for RattleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            advisory_research_preview: true,
            rattle_project_dir: PathBuf::from("./rattle_target"),
            contract_lock_file: PathBuf::from("./rattle_target/contracts.sha256.json"),
            use_wsl: false,
            isolated_cache_dir: None,
            require_total: true,
            allow_unsafe: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PythonConfig {
    pub python_project_dir: PathBuf,
    pub contract_lock_file: PathBuf,
    #[serde(default = "default_true")]
    pub run_pip_audit: bool,
    #[serde(default = "default_true")]
    pub require_type_annotations: bool,
    #[serde(default)]
    pub exclude_dirs: Vec<String>,
}

impl Default for PythonConfig {
    fn default() -> Self {
        Self {
            python_project_dir: PathBuf::from("./python_target"),
            contract_lock_file: PathBuf::from("./python_target/python_contracts.sha256.json"),
            run_pip_audit: true,
            require_type_annotations: true,
            exclude_dirs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BendConfig {
    pub enabled: bool,
    pub bend_project_dir: PathBuf,
    pub laws_file: PathBuf,
    pub proof_file: PathBuf,
    pub contract_lock_file: PathBuf,
    pub use_wsl: bool,
    #[serde(default = "default_true")]
    pub require_verdict: bool,
    #[serde(default)]
    pub allow_unsafe: bool,
    #[serde(default = "default_true")]
    pub forbid_holes: bool,
    #[serde(default = "default_true")]
    pub isolate_bun_env: bool,
    #[serde(default)]
    pub exclude_dirs: Vec<String>,
}

impl Default for BendConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bend_project_dir: PathBuf::from("./bend_target"),
            laws_file: PathBuf::from("./bend_target/LAWS.bend"),
            proof_file: PathBuf::from("./bend_target/PROOF.bend"),
            contract_lock_file: PathBuf::from("./bend_target/bend_contracts.sha256.json"),
            use_wsl: false,
            require_verdict: true,
            allow_unsafe: false,
            forbid_holes: true,
            isolate_bun_env: true,
            exclude_dirs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub rust_crate_dir: PathBuf,
    pub lean_project_dir: PathBuf,
    pub llbc_output: PathBuf,
    #[serde(default)]
    pub aeneas_output_dir: Option<PathBuf>,
    pub spec_file: PathBuf,
    pub spec_hash_file: PathBuf,
    #[serde(default)]
    pub spec_manifest_file: Option<PathBuf>,
    pub theorem_module: String,
    pub headline_theorem: String,
    #[serde(default)]
    pub axiom_audit_file: Option<PathBuf>,
    #[serde(default)]
    pub exclude_lean_dirs: Vec<String>,
    #[serde(default)]
    pub skip_extract: bool,
    #[serde(default)]
    pub use_wsl: bool,
    pub strict_hygiene: bool,
    pub run_cargo_audit: bool,
    pub backend: Backend,
    pub rattle: RattleConfig,
    pub python: PythonConfig,
    pub bend: BendConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            rust_crate_dir: PathBuf::from("./target_crate"),
            lean_project_dir: PathBuf::from("./lean_verify"),
            llbc_output: PathBuf::from("./lean_verify/target_crate.llbc"),
            aeneas_output_dir: None,
            spec_file: PathBuf::from("./lean_verify/Target/Spec.lean"),
            spec_hash_file: PathBuf::from("./lean_verify/Target/Spec.lean.sha256"),
            spec_manifest_file: None,
            theorem_module: "Target.Spec".to_string(),
            headline_theorem: "Target.main_invariant".to_string(),
            axiom_audit_file: None,
            exclude_lean_dirs: Vec::new(),
            skip_extract: false,
            use_wsl: false,
            strict_hygiene: true,
            run_cargo_audit: true,
            backend: Backend::Lean4,
            rattle: RattleConfig::default(),
            python: PythonConfig::default(),
            bend: BendConfig::default(),
        }
    }
}

fn resolve_relative_to_base(base: &Path, path: &mut PathBuf) {
    if !path.is_absolute() {
        *path = base.join(&*path);
    }
}

impl Config {
    pub fn load_from_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file {}", path.display()))?;
        let mut cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("Failed to parse JSON config {}", path.display()))?;
        if let Some(base) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            resolve_relative_to_base(base, &mut cfg.rust_crate_dir);
            resolve_relative_to_base(base, &mut cfg.lean_project_dir);
            resolve_relative_to_base(base, &mut cfg.llbc_output);
            if let Some(ref mut p) = cfg.aeneas_output_dir {
                resolve_relative_to_base(base, p);
            }
            resolve_relative_to_base(base, &mut cfg.spec_file);
            resolve_relative_to_base(base, &mut cfg.spec_hash_file);
            if let Some(ref mut p) = cfg.spec_manifest_file {
                resolve_relative_to_base(base, p);
            }
            if let Some(ref mut p) = cfg.axiom_audit_file {
                resolve_relative_to_base(base, p);
            }
            resolve_relative_to_base(base, &mut cfg.rattle.rattle_project_dir);
            resolve_relative_to_base(base, &mut cfg.rattle.contract_lock_file);
            if let Some(ref mut p) = cfg.rattle.isolated_cache_dir {
                resolve_relative_to_base(base, p);
            }
            resolve_relative_to_base(base, &mut cfg.python.python_project_dir);
            resolve_relative_to_base(base, &mut cfg.python.contract_lock_file);
            resolve_relative_to_base(base, &mut cfg.bend.bend_project_dir);
            resolve_relative_to_base(base, &mut cfg.bend.laws_file);
            resolve_relative_to_base(base, &mut cfg.bend.proof_file);
            resolve_relative_to_base(base, &mut cfg.bend.contract_lock_file);
        }
        Ok(cfg)
    }
}

/// Validates that a Lean module or theorem identifier consists of non-empty
/// dot-separated ASCII identifier segments (`^[A-Za-z_][A-Za-z0-9_']*(\.[A-Za-z_][A-Za-z0-9_']*)*$`).
pub fn validate_lean_identifier(ident: &str) -> Result<()> {
    if ident.is_empty() {
        bail!("Lean identifier must not be empty");
    }
    for segment in ident.split('.') {
        let mut chars = segment.chars();
        let Some(first) = chars.next() else {
            bail!("Invalid Lean identifier `{}`: empty segment", ident);
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            bail!(
                "Invalid Lean identifier `{}`: segment `{}` must start with ASCII letter or `_`",
                ident,
                segment
            );
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'') {
            bail!(
                "Invalid Lean identifier `{}`: segment `{}` contains disallowed characters",
                ident,
                segment
            );
        }
    }
    Ok(())
}

/// Builds a child-process-scoped `PATH` prepending `tool_path.parent()`
/// (ignoring empty parent paths) without mutating the parent process or OS environment.
pub fn child_path_with_tool(tool_path: &Path) -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = tool_path.parent() {
        if !parent.as_os_str().is_empty() {
            dirs.push(parent.to_path_buf());
        }
    }
    if let Some(existing) = env::var_os("PATH") {
        for dir in env::split_paths(&existing) {
            if !dir.as_os_str().is_empty() && !dirs.iter().any(|d| d == &dir) {
                dirs.push(dir);
            }
        }
    }
    env::join_paths(&dirs).unwrap_or_else(|_| env::var_os("PATH").unwrap_or_default())
}

/// Validates that a relative path stays strictly inside `base` without traversal,
/// drive letters, UNC prefixes, percent-encoded traversal, null bytes, or NTFS ADS streams.
#[allow(dead_code)]
pub fn safe_join(base: &Path, rel: &Path) -> Result<PathBuf> {
    let raw = rel.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    if raw.contains('\0')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || raw.contains(':')
        || raw.starts_with('/')
        || raw.starts_with('\\')
    {
        bail!("Unsafe relative path rejected: {}", raw);
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => bail!("Unsafe path component rejected in: {}", raw),
        }
    }
    Ok(base.join(rel))
}

/// Resolves an executable using process-scoped discovery (`PATH`, then
/// `~/.elan/bin` and `~/.cargo/bin`) without ever mutating user/system PATH.
pub fn resolve_tool(name: &str) -> Option<PathBuf> {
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

    for extra_dir in [
        home.join(".elan").join("bin"),
        home.join(".cargo").join("bin"),
        home.join(".bend").join("bin"),
    ] {
        for cand in &candidates {
            let p = extra_dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_lean_identifiers() {
        assert!(validate_lean_identifier("Target.Spec").is_ok());
        assert!(validate_lean_identifier("Target.main_invariant").is_ok());
        assert!(validate_lean_identifier("Foo.bar_1'").is_ok());
        assert!(validate_lean_identifier("_helper").is_ok());

        for bad in [
            "",
            ".Target",
            "Target.",
            "Target..Spec",
            "Target Spec",
            "Target.1bad",
            "Target.Spec\n#eval 1",
            "Target;Spec",
        ] {
            assert!(
                validate_lean_identifier(bad).is_err(),
                "expected `{}` to be rejected",
                bad
            );
        }
    }

    #[test]
    fn child_path_prepends_non_empty_parent_without_mutating_env() {
        let before = env::var_os("PATH");
        let custom_dir = PathBuf::from("leangate_custom_tool_bin");
        let tool = custom_dir.join("lake");
        let combined = child_path_with_tool(&tool);
        let parsed: Vec<PathBuf> = env::split_paths(&combined).collect();
        assert_eq!(parsed.first(), Some(&custom_dir));
        assert_eq!(env::var_os("PATH"), before);

        let bare = child_path_with_tool(Path::new("lake"));
        let bare_parsed: Vec<PathBuf> = env::split_paths(&bare).collect();
        assert!(
            !bare_parsed.iter().any(|p| p.as_os_str().is_empty()),
            "empty parent must be filtered out"
        );
    }

    #[test]
    fn safe_join_blocks_unsafe_paths() {
        let base = Path::new("sandbox");
        assert_eq!(
            safe_join(base, Path::new("Target/Spec.lean")).unwrap(),
            base.join("Target/Spec.lean")
        );
        assert_eq!(
            safe_join(base, Path::new("./Spec.lean")).unwrap(),
            base.join("./Spec.lean")
        );

        for bad in [
            "../secret.txt",
            "a/../b.txt",
            "C:\\Windows\\System32",
            "D:relative.txt",
            "\\\\server\\share\\file",
            "/etc/passwd",
            "\\root",
            "%2e%2e/secret",
            "sub%2ffile",
            "sub%5cfile",
            "file%00.lean",
            "Spec.lean:ads",
            "Spec\0.lean",
        ] {
            assert!(
                safe_join(base, Path::new(bad)).is_err(),
                "expected `{}` to be rejected",
                bad
            );
        }
    }

    #[test]
    fn load_from_json_resolves_relative_paths_and_preserves_absolute() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leangate_cfg_test_{}", nanos));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("leangate.json");
        let abs_llbc = dir.join("abs_out.llbc");
        let json = serde_json::json!({
            "rust_crate_dir": "./rust_kernel",
            "lean_project_dir": ".",
            "llbc_output": abs_llbc,
            "aeneas_output_dir": "./.lake/extract",
            "spec_file": "./AgentOctopusFormal/Spec.lean",
            "spec_hash_file": "./AgentOctopusFormal/Spec.lean.sha256",
            "spec_manifest_file": "./AgentOctopusFormal/spec_manifest.sha256.json",
            "axiom_audit_file": "./AgentOctopusFormal/AxiomAudit.lean",
            "exclude_lean_dirs": ["mathlib_ext"],
            "skip_extract": true,
            "use_wsl": true,
            "rattle": {
                "rattle_project_dir": "./rattle_containment",
                "contract_lock_file": "./rattle_containment/contracts.sha256.json",
                "isolated_cache_dir": "./.cache_isolated"
            }
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

        let loaded = Config::load_from_json(&cfg_path).unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(loaded.rust_crate_dir, dir.join("./rust_kernel"));
        assert_eq!(loaded.lean_project_dir, dir.join("."));
        assert_eq!(loaded.llbc_output, abs_llbc);
        assert_eq!(loaded.aeneas_output_dir, Some(dir.join("./.lake/extract")));
        assert_eq!(loaded.spec_file, dir.join("./AgentOctopusFormal/Spec.lean"));
        assert_eq!(
            loaded.spec_hash_file,
            dir.join("./AgentOctopusFormal/Spec.lean.sha256")
        );
        assert_eq!(
            loaded.spec_manifest_file,
            Some(dir.join("./AgentOctopusFormal/spec_manifest.sha256.json"))
        );
        assert_eq!(
            loaded.axiom_audit_file,
            Some(dir.join("./AgentOctopusFormal/AxiomAudit.lean"))
        );
        assert_eq!(loaded.exclude_lean_dirs, vec!["mathlib_ext".to_string()]);
        assert!(loaded.skip_extract);
        assert!(loaded.use_wsl);
        assert!(loaded.rattle.advisory_research_preview);
        assert_eq!(
            loaded.rattle.rattle_project_dir,
            dir.join("./rattle_containment")
        );
        assert_eq!(
            loaded.rattle.contract_lock_file,
            dir.join("./rattle_containment/contracts.sha256.json")
        );
        assert_eq!(
            loaded.rattle.isolated_cache_dir,
            Some(dir.join("./.cache_isolated"))
        );
    }

    #[test]
    fn backend_parse_handles_aliases_case_whitespace_and_rejects_invalid() {
        assert_eq!(Backend::parse("lean").unwrap(), Backend::Lean4);
        assert_eq!(Backend::parse("lean4").unwrap(), Backend::Lean4);
        assert_eq!(Backend::parse("  LEAN4 \t").unwrap(), Backend::Lean4);
        assert_eq!(Backend::parse("rattle").unwrap(), Backend::Rattle);
        assert_eq!(Backend::parse("ANTT").unwrap(), Backend::Rattle);
        assert_eq!(Backend::parse("both").unwrap(), Backend::Both);
        assert_eq!(Backend::parse(" All ").unwrap(), Backend::Both);

        for bad in ["", "   ", "coq", "lean3", "rattle+lean4"] {
            assert!(
                Backend::parse(bad).is_err(),
                "expected Backend::parse({:?}) to fail",
                bad
            );
        }
    }

    #[test]
    fn config_defaults_are_fail_closed() {
        let cfg = Config::default();
        assert!(cfg.strict_hygiene);
        assert!(cfg.run_cargo_audit);
        assert!(cfg.spec_manifest_file.is_none());
        assert_eq!(cfg.backend, Backend::Lean4);
        assert!(cfg.rattle.advisory_research_preview);
        assert!(cfg.rattle.require_total);
        assert!(!cfg.rattle.allow_unsafe);
        assert!(cfg.python.run_pip_audit);
        assert!(cfg.python.require_type_annotations);
        assert!(cfg.bend.require_verdict);
        assert!(!cfg.bend.allow_unsafe);
        assert!(cfg.bend.forbid_holes);
        assert!(cfg.bend.isolate_bun_env);
    }

    #[test]
    fn resolve_tool_finds_existing_without_mutating_path_and_returns_none_for_missing() {
        let path_before = env::var_os("PATH");
        let found = resolve_tool("cargo");
        assert!(found.is_some(), "expected `cargo` to resolve on PATH");
        assert!(found.unwrap().is_file());
        assert_eq!(
            resolve_tool("leangate_nonexistent_tool_xyz_999"),
            None
        );
        assert_eq!(env::var_os("PATH"), path_before);
    }
}
