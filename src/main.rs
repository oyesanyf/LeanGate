mod bend;
mod config;
mod hygiene;
mod mcp;
mod pipeline;
mod provision;
mod python;
mod rattle;
mod security;

use anyhow::{bail, Result};
use config::{child_path_with_tool, resolve_tool, Backend, Config};
use provision::{default_provision_script_path, ProvisionMode};
use serde_json::json;
use std::env;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn print_usage() {
    eprintln!(
        "Usage: leangate [options] <lock-spec | security | hygiene | verify | rattle-lock | rattle | python-lock | python | bend-lock | bend | provision | mcp | init-mcp | doctor> [options]\n\
         Options:\n\
           --config <path>                      Load JSON config file\n\
           --backend <lean4|rattle|both>        Select verification backend for `verify`\n\
           --mode <base|aeneas|rattle|bend|all> Select tool group for `provision`\n\
           --dry-run                            (provision) Print plan without installing\n\
           --skip-extract                       (verify) Skip Charon/Aeneas extraction stage\n\
           --no-cargo-audit                     Skip cargo-audit invocation during security gate\n\
           --no-strict-hygiene                  Disable extra unsafe/partial/extern Lean checks\n\
           -h, --help                           Show this help message"
    );
}

struct CliArgs {
    subcommand: String,
    config_path: Option<PathBuf>,
    backend: Option<Backend>,
    provision_mode: ProvisionMode,
    dry_run: bool,
    skip_extract: bool,
    no_cargo_audit: bool,
    no_strict_hygiene: bool,
    show_help: bool,
}

fn parse_cli_args(args: &[String]) -> Result<CliArgs> {
    let mut subcommand: Option<String> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut backend: Option<Backend> = None;
    let mut provision_mode = ProvisionMode::All;
    let mut dry_run = false;
    let mut skip_extract = false;
    let mut no_cargo_audit = false;
    let mut no_strict_hygiene = false;
    let mut show_help = false;
    let mut i = 1;

    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("Missing path argument after --config"))?;
                config_path = Some(PathBuf::from(p));
                i += 2;
            }
            "--backend" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --backend"))?;
                backend = Some(Backend::parse(raw)?);
                i += 2;
            }
            "--mode" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --mode"))?;
                provision_mode = ProvisionMode::parse(raw)?;
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--skip-extract" => {
                skip_extract = true;
                i += 1;
            }
            "--no-cargo-audit" => {
                no_cargo_audit = true;
                i += 1;
            }
            "--no-strict-hygiene" => {
                no_strict_hygiene = true;
                i += 1;
            }
            "-h" | "--help" => {
                show_help = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                bail!("Unknown option `{}`", other);
            }
            other => {
                if subcommand.is_none() {
                    subcommand = Some(other.to_string());
                    i += 1;
                } else {
                    bail!("Unexpected positional argument `{}`", other);
                }
            }
        }
    }

    Ok(CliArgs {
        subcommand: subcommand.unwrap_or_else(|| "verify".to_string()),
        config_path,
        backend,
        provision_mode,
        dry_run,
        skip_extract,
        no_cargo_audit,
        no_strict_hygiene,
        show_help,
    })
}

fn tool_status(name: &str) -> serde_json::Value {
    let probe_arg = match name {
        "charon" => "--help",
        "aeneas" => "-help",
        _ => "--version",
    };

    match resolve_tool(name) {
        Some(path) => {
            let (healthy, exit_code, version) = match Command::new(&path)
                .arg(probe_arg)
                .env("PATH", child_path_with_tool(&path))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(mut child) => {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut finished = false;
                    let mut wait_err = false;
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) => {
                                finished = true;
                                break;
                            }
                            Ok(None) => {
                                if Instant::now() >= deadline {
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(20));
                            }
                            Err(_) => {
                                wait_err = true;
                                break;
                            }
                        }
                    }

                    if finished {
                        match child.wait_with_output() {
                            Ok(o) => {
                                let s = String::from_utf8_lossy(&o.stdout);
                                let first = s.lines().next().unwrap_or("").trim();
                                let ver = if first.is_empty() {
                                    String::from_utf8_lossy(&o.stderr)
                                        .lines()
                                        .next()
                                        .unwrap_or("")
                                        .trim()
                                        .to_string()
                                } else {
                                    first.to_string()
                                };
                                (o.status.success(), o.status.code(), ver)
                            }
                            Err(_) => (false, None, String::new()),
                        }
                    } else if wait_err {
                        (false, None, String::new())
                    } else {
                        (false, None, "probe timed out after 5s".to_string())
                    }
                }
                Err(_) => (false, None, String::new()),
            };
            json!({
                "tool": name,
                "found": true,
                "healthy": healthy,
                "exit_code": exit_code,
                "path": path.display().to_string(),
                "version": version
            })
        }
        None => json!({
            "tool": name,
            "found": false,
            "healthy": false,
            "exit_code": serde_json::Value::Null
        }),
    }
}

fn main() -> Result<()> {
    let raw_args: Vec<String> = env::args().collect();
    let parsed = parse_cli_args(&raw_args)?;

    if parsed.show_help || parsed.subcommand == "help" {
        print_usage();
        return Ok(());
    }

    let explicit_config_path = parsed.config_path.clone();
    let mut cfg = match parsed.config_path {
        Some(p) => Config::load_from_json(&p)?,
        None => Config::default(),
    };
    if let Some(b) = parsed.backend {
        cfg.backend = b;
    }
    if parsed.no_cargo_audit {
        cfg.run_cargo_audit = false;
    }
    if parsed.no_strict_hygiene {
        cfg.strict_hygiene = false;
    }

    match parsed.subcommand.as_str() {
        "lock-spec" => {
            let hash = hygiene::lock_spec(&cfg.spec_file, &cfg.spec_hash_file)?;
            println!("[+] Locked {} -> {}", cfg.spec_file.display(), hash);
            if let Some(ref manifest_path) = cfg.spec_manifest_file {
                let manifest = hygiene::lock_spec_manifest(
                    &cfg.lean_project_dir,
                    &cfg.spec_file,
                    cfg.axiom_audit_file.as_deref(),
                    manifest_path,
                )?;
                println!(
                    "[+] Locked {} immutable file(s) in {} -> {}",
                    manifest.entries.len(),
                    manifest_path.display(),
                    manifest.manifest_sha256
                );
            }
            Ok(())
        }
        "rattle-lock" => {
            let manifest = rattle::lock_rattle_contracts(&cfg.rattle)?;
            let count: usize = manifest.contracts.values().map(Vec::len).sum();
            println!(
                "[+] Locked {} Rattle contract(s), {} build file(s), and {} AnTT file(s) -> {}",
                count,
                manifest.build_files.len(),
                manifest.antt_files.len(),
                manifest.manifest_sha256
            );
            Ok(())
        }
        "rattle" => {
            let report = rattle::run_rattle_verification(&cfg.rattle);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                std::process::exit(1);
            }
            Ok(())
        }
        "python-lock" => {
            let manifest = python::lock_python_contracts(&cfg.python)?;
            let count: usize = manifest.contracts.values().map(Vec::len).sum();
            println!(
                "[+] Locked {} Python signature(s) and {} project file(s) -> {}",
                count,
                manifest.project_files.len(),
                manifest.manifest_sha256
            );
            Ok(())
        }
        "python" => {
            let report = python::run_python_verification(&cfg.python);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                std::process::exit(1);
            }
            Ok(())
        }
        "bend-lock" => {
            let manifest = bend::lock_bend_contracts(&cfg.bend)?;
            println!(
                "[+] Locked {} Bend law(s) and {} kernel file(s) -> {}",
                manifest.laws.len(),
                manifest.kernel_files.len(),
                manifest.manifest_sha256
            );
            Ok(())
        }
        "bend" => {
            let report = bend::run_bend_verification(&cfg.bend);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                std::process::exit(1);
            }
            Ok(())
        }
        "provision" => {
            let script = default_provision_script_path();
            let report =
                provision::run_provision(parsed.provision_mode, &script, parsed.dry_run)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                std::process::exit(1);
            }
            Ok(())
        }
        "security" => {
            let report = security::scan_rust_security(&cfg.rust_crate_dir, cfg.run_cargo_audit)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                std::process::exit(1);
            }
            Ok(())
        }
        "hygiene" => {
            hygiene::verify_spec_and_manifest(&cfg)?;
            let scanned = hygiene::check_forbidden_tokens_with_excludes(
                &cfg.lean_project_dir,
                cfg.strict_hygiene,
                &cfg.exclude_lean_dirs,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "scanned_files": scanned,
                    "message": "Spec lock and Lean hygiene passed."
                }))?
            );
            Ok(())
        }
        "verify" => {
            let report =
                pipeline::run_full_verification(&cfg, cfg.skip_extract || parsed.skip_extract);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.verified {
                std::process::exit(1);
            }
            Ok(())
        }
        "mcp" => mcp::serve_stdio(&cfg),
        "init-mcp" => {
            let exe = env::current_exe()?.display().to_string();
            let mut mcp_args = vec!["mcp".to_string()];
            if let Some(ref cfg_path) = explicit_config_path {
                mcp_args.push("--config".to_string());
                mcp_args.push(cfg_path.display().to_string());
            }
            let snippet = json!({
                "mcpServers": {
                    "leangate": {
                        "command": exe,
                        "args": mcp_args
                    }
                }
            });
            println!("{}", serde_json::to_string_pretty(&snippet)?);
            Ok(())
        }
        "doctor" => {
            let tools = [
                "rustc",
                "cargo",
                "cargo-audit",
                "charon",
                "aeneas",
                "elan",
                "lake",
                "lean",
                "leanchecker",
                "rattle",
                "antt",
                "bend",
                "bazel",
                "bazelisk",
                "python3",
                "pip-audit",
            ];
            let statuses: Vec<serde_json::Value> =
                tools.iter().map(|t| tool_status(t)).collect();
            let ollama_probe = pipeline::probe_loopback_json(
                11434,
                "/api/tags",
                "ollama",
                pipeline::LOOPBACK_PROBE_TIMEOUT_MS,
            );
            let vllm_probe = pipeline::probe_loopback_json(
                8000,
                "/v1/models",
                "vllm",
                pipeline::LOOPBACK_PROBE_TIMEOUT_MS,
            );
            let mut doc = json!({
                "tools": statuses,
                "local_inference": {
                    "ollama": ollama_probe,
                    "vllm": vllm_probe
                }
            });
            if cfg!(windows) {
                if let Some(obj) = doc.as_object_mut() {
                    obj.insert("wsl_lean".to_string(), pipeline::probe_wsl_lean());
                    obj.insert("wsl_rattle".to_string(), rattle::probe_wsl_rattle());
                    obj.insert("wsl_bend".to_string(), bend::probe_wsl_bend());
                }
            }
            println!("{}", serde_json::to_string_pretty(&doc)?);
            Ok(())
        }
        other => {
            print_usage();
            bail!("Unknown command `{}`", other)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parses_flags_before_and_after_subcommand() {
        let before = parse_cli_args(&s(&[
            "leangate",
            "--config",
            "custom.json",
            "--no-cargo-audit",
            "verify",
            "--skip-extract",
        ]))
        .unwrap();
        assert_eq!(before.subcommand, "verify");
        assert_eq!(before.config_path, Some(PathBuf::from("custom.json")));
        assert!(before.no_cargo_audit);
        assert!(before.skip_extract);

        let after = parse_cli_args(&s(&[
            "leangate",
            "hygiene",
            "--config",
            "custom.json",
            "--no-strict-hygiene",
        ]))
        .unwrap();
        assert_eq!(after.subcommand, "hygiene");
        assert_eq!(after.config_path, Some(PathBuf::from("custom.json")));
        assert!(after.no_strict_hygiene);

        let default_cmd = parse_cli_args(&s(&["leangate"])).unwrap();
        assert_eq!(default_cmd.subcommand, "verify");
    }

    #[test]
    fn rejects_missing_config_value_and_unknown_flags() {
        assert!(parse_cli_args(&s(&["leangate", "--config"])).is_err());
        assert!(parse_cli_args(&s(&["leangate", "--bogus"])).is_err());
        assert!(parse_cli_args(&s(&["leangate", "verify", "extra"])).is_err());
    }

    #[test]
    fn parses_provision_flags_and_rejects_bad_mode() {
        let p = parse_cli_args(&s(&[
            "leangate",
            "provision",
            "--mode",
            "aeneas",
            "--dry-run",
        ]))
        .unwrap();
        assert_eq!(p.subcommand, "provision");
        assert_eq!(p.provision_mode, ProvisionMode::Aeneas);
        assert!(p.dry_run);
        assert!(parse_cli_args(&s(&["leangate", "provision", "--mode", "nope"])).is_err());
        assert!(parse_cli_args(&s(&["leangate", "provision", "--mode"])).is_err());
    }

    #[test]
    fn parses_backends_help_python_rattle_and_rejects_extra_positionals() {
        for (raw, expected) in [
            ("lean4", Backend::Lean4),
            ("rattle", Backend::Rattle),
            ("both", Backend::Both),
        ] {
            let parsed = parse_cli_args(&s(&["leangate", "verify", "--backend", raw])).unwrap();
            assert_eq!(parsed.backend, Some(expected));
        }
        assert!(parse_cli_args(&s(&["leangate", "verify", "--backend", "invalid"])).is_err());
        assert!(parse_cli_args(&s(&["leangate", "verify", "--backend"])).is_err());

        let flags = parse_cli_args(&s(&[
            "leangate",
            "verify",
            "--no-strict-hygiene",
            "--no-cargo-audit",
        ]))
        .unwrap();
        assert!(flags.no_strict_hygiene);
        assert!(flags.no_cargo_audit);

        assert!(parse_cli_args(&s(&["leangate", "-h"])).unwrap().show_help);
        assert!(parse_cli_args(&s(&["leangate", "--help"])).unwrap().show_help);
        assert_eq!(
            parse_cli_args(&s(&["leangate", "help"])).unwrap().subcommand,
            "help"
        );

        for cmd in ["python", "python-lock", "rattle", "rattle-lock", "bend", "bend-lock"] {
            let p = parse_cli_args(&s(&["leangate", cmd])).unwrap();
            assert_eq!(p.subcommand, cmd);
            assert!(parse_cli_args(&s(&["leangate", cmd, "extra_arg"])).is_err());
        }
        let bp = parse_cli_args(&s(&["leangate", "provision", "--mode", "bend", "--dry-run"]))
            .unwrap();
        assert_eq!(bp.provision_mode, ProvisionMode::Bend);
    }
}
