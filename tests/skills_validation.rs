use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_skill_files() -> Vec<(String, PathBuf)> {
    let skills_dir = repo_root().join("skills");
    assert!(
        skills_dir.is_dir(),
        "skills directory missing at {}",
        skills_dir.display()
    );

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for item in fs::read_dir(&skills_dir).expect("read skills directory") {
        let item = item.expect("read skills dir entry");
        let path = item.path();
        if path.is_dir() {
            let dir_name = item.file_name().to_string_lossy().to_string();
            let skill_md = path.join("SKILL.md");
            assert!(
                skill_md.is_file(),
                "skill directory `{}` is missing SKILL.md",
                dir_name
            );
            entries.push((dir_name, skill_md));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        entries.len() >= 4,
        "expected at least 4 skills under skills/*/SKILL.md, found {}",
        entries.len()
    );
    entries
}

fn parse_yaml_frontmatter(content: &str, path: &Path) -> BTreeMap<String, String> {
    let normalized = content.replace("\r\n", "\n");
    let rest = normalized
        .strip_prefix("---\n")
        .unwrap_or_else(|| panic!("{}: missing opening `---` YAML frontmatter", path.display()));
    let end_idx = rest
        .find("\n---\n")
        .or_else(|| rest.strip_suffix("\n---").map(|s| s.len()))
        .unwrap_or_else(|| panic!("{}: missing closing `---` YAML frontmatter", path.display()));
    let fm_block = &rest[..end_idx];

    let mut map = BTreeMap::new();
    for (idx, line) in fm_block.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            panic!(
                "{}: invalid YAML frontmatter line {}: `{}`",
                path.display(),
                idx + 2,
                line
            );
        };
        let key = k.trim().to_string();
        let val = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        map.insert(key, val);
    }
    map
}

fn assert_no_control_or_replacement_chars(content: &str, path: &Path) {
    for (byte_idx, ch) in content.char_indices() {
        let code = ch as u32;
        let is_forbidden_ctrl = matches!(
            code,
            0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F
        );
        assert!(
            !is_forbidden_ctrl && ch != '\u{FFFD}',
            "{}: found forbidden character U+{:04X} at byte offset {}",
            path.display(),
            code,
            byte_idx
        );
    }
}

fn parse_valid_subcommands_from_main_rs() -> BTreeSet<String> {
    let main_rs = fs::read_to_string(repo_root().join("src").join("main.rs"))
        .expect("read src/main.rs");

    // Extract match arms from `match parsed.subcommand.as_str() { ... }`
    let match_start = main_rs
        .find("match parsed.subcommand.as_str()")
        .expect("locate subcommand match in src/main.rs");
    let match_slice = &main_rs[match_start..];
    let match_end = match_slice
        .find("other =>")
        .expect("locate fallback arm in src/main.rs");
    let arms_block = &match_slice[..match_end];

    let arm_re = Regex::new(r#"(?m)^\s*"([a-z0-9-]+)"\s*=>"#).expect("valid regex");
    let mut cmds: BTreeSet<String> = arm_re
        .captures_iter(arms_block)
        .map(|c| c[1].to_string())
        .collect();

    // `help` is handled before the match via `parsed.subcommand == "help"`
    if main_rs.contains(r#"parsed.subcommand == "help""#) {
        cmds.insert("help".to_string());
    }

    assert!(
        cmds.len() >= 12,
        "expected >= 12 subcommands parsed from src/main.rs, got {:?}",
        cmds
    );
    cmds
}

fn parse_valid_mcp_tools_from_mcp_rs() -> BTreeSet<String> {
    let mcp_rs =
        fs::read_to_string(repo_root().join("src").join("mcp.rs")).expect("read src/mcp.rs");

    let list_start = mcp_rs
        .find(r#""tools/list" =>"#)
        .expect("locate tools/list in src/mcp.rs");
    let list_slice = &mcp_rs[list_start..];
    let list_end = list_slice
        .find(r#""tools/call" =>"#)
        .expect("locate tools/call after tools/list in src/mcp.rs");
    let tools_block = &list_slice[..list_end];

    let tool_re = Regex::new(r#""name"\s*:\s*"(leangate_[a-z0-9_]+)""#).expect("valid regex");
    let tools: BTreeSet<String> = tool_re
        .captures_iter(tools_block)
        .map(|c| c[1].to_string())
        .collect();

    assert_eq!(
        tools.len(),
        7,
        "expected 7 MCP tools in src/mcp.rs tools/list, got {:?}",
        tools
    );
    tools
}

fn tokenize_shell_words(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
            continue;
        }

        match c {
            '#' => break,
            '\'' => in_single = true,
            '"' => in_double = true,
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }

    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn extract_subcommand_flag_aware(tokens: &[String]) -> Result<String, String> {
    if tokens.first().map(String::as_str) != Some("leangate") {
        return Err(format!("command does not start with `leangate`: {:?}", tokens));
    }

    let mut subcommand: Option<String> = None;
    let mut i = 1usize;

    while i < tokens.len() {
        let tok = tokens[i].as_str();
        match tok {
            "--config" => {
                let Some(val) = tokens.get(i + 1) else {
                    return Err("missing value after `--config`".to_string());
                };
                if val.starts_with('-') {
                    return Err(format!("invalid `--config` value `{}`", val));
                }
                i += 2;
            }
            "--backend" => {
                let Some(val) = tokens.get(i + 1) else {
                    return Err("missing value after `--backend`".to_string());
                };
                if !matches!(
                    val.to_ascii_lowercase().as_str(),
                    "lean4" | "lean" | "rattle" | "antt" | "both" | "all"
                ) {
                    return Err(format!("invalid `--backend` value `{}`", val));
                }
                i += 2;
            }
            "--mode" => {
                let Some(val) = tokens.get(i + 1) else {
                    return Err("missing value after `--mode`".to_string());
                };
                if !matches!(
                    val.to_ascii_lowercase().as_str(),
                    "base" | "aeneas" | "charon" | "rattle" | "antt" | "bend" | "bend2" | "all"
                ) {
                    return Err(format!("invalid `--mode` value `{}`", val));
                }
                i += 2;
            }
            "--dry-run"
            | "--skip-extract"
            | "--no-cargo-audit"
            | "--no-strict-hygiene"
            | "-h"
            | "--help" => {
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown CLI flag `{}` in {:?}", other, tokens));
            }
            other => {
                if subcommand.is_none() {
                    subcommand = Some(other.to_string());
                    i += 1;
                } else {
                    return Err(format!(
                        "unexpected extra positional argument `{}` in {:?}",
                        other, tokens
                    ));
                }
            }
        }
    }

    Ok(subcommand.unwrap_or_else(|| "verify".to_string()))
}

fn collect_leangate_cli_invocations(content: &str) -> Vec<String> {
    let mut invocations = Vec::new();
    let mut in_fence = false;
    let mut fence_is_shell = false;

    for raw_line in content.replace("\r\n", "\n").lines() {
        let trimmed = raw_line.trim();
        if let Some(after) = trimmed.strip_prefix("```") {
            if !in_fence {
                in_fence = true;
                let lang = after.trim().to_ascii_lowercase();
                fence_is_shell = lang.is_empty() || lang == "bash" || lang == "sh" || lang == "shell";
            } else {
                in_fence = false;
                fence_is_shell = false;
            }
            continue;
        }

        if in_fence {
            if fence_is_shell && !trimmed.is_empty() && !trimmed.starts_with('#') {
                // Split chained shell commands on `&&` or `;`
                for segment in trimmed.split("&&").flat_map(|s| s.split(';')) {
                    let seg = segment.trim();
                    if seg == "leangate" || seg.starts_with("leangate ") {
                        invocations.push(seg.to_string());
                    }
                }
            }
            continue;
        }

        // Outside fenced blocks: extract inline code spans `` `leangate ...` ``
        let mut rest = raw_line;
        while let Some(start) = rest.find('`') {
            let after_open = &rest[start + 1..];
            let Some(end) = after_open.find('`') else {
                break;
            };
            let span = after_open[..end].trim();
            if span == "leangate" || span.starts_with("leangate ") {
                invocations.push(span.to_string());
            }
            rest = &after_open[end + 1..];
        }
    }

    invocations
}

#[test]
fn flag_aware_cli_parser_handles_flags_before_and_after_subcommand() {
    let parse = |cmd: &str| extract_subcommand_flag_aware(&tokenize_shell_words(cmd));

    assert_eq!(
        parse("leangate --config formal/leangate.json mcp").unwrap(),
        "mcp"
    );
    assert_eq!(
        parse("leangate --config formal/leangate.json init-mcp").unwrap(),
        "init-mcp"
    );
    assert_eq!(
        parse("leangate verify --config formal/leangate.json --backend both --skip-extract --no-cargo-audit --no-strict-hygiene").unwrap(),
        "verify"
    );
    assert_eq!(
        parse("leangate provision --mode aeneas --dry-run").unwrap(),
        "provision"
    );
    assert_eq!(parse("leangate --skip-extract").unwrap(), "verify");
    assert_eq!(parse("leangate").unwrap(), "verify");

    assert!(parse("leangate --bogus-flag verify").is_err());
    assert!(parse("leangate --backend invalid verify").is_err());
    assert!(parse("leangate --mode bogus provision").is_err());
    assert!(parse("leangate verify extra_pos").is_err());
}

#[test]
fn all_skills_have_valid_frontmatter_clean_encoding_and_accurate_cli_mcp_refs() {
    let valid_subcommands = parse_valid_subcommands_from_main_rs();
    let valid_mcp_tools = parse_valid_mcp_tools_from_mcp_rs();
    let skill_files = collect_skill_files();

    let expected_skill_dirs = [
        "leangate",
        "leangate-bend-verify",
        "leangate-mcp-and-provision",
        "leangate-python-rattle-verify",
        "leangate-rust-lean-verify",
    ];
    let present_dirs: BTreeSet<&str> = skill_files.iter().map(|(d, _)| d.as_str()).collect();
    for expected in expected_skill_dirs {
        assert!(
            present_dirs.contains(expected),
            "missing expected skill directory `skills/{}`",
            expected
        );
    }

    let mcp_ref_re = Regex::new(r"\bleangate_[a-z0-9_]+\b").expect("valid regex");

    let mut covered_subcommands: BTreeSet<String> = BTreeSet::new();
    let mut covered_mcp_tools: BTreeSet<String> = BTreeSet::new();

    for (dir_name, path) in &skill_files {
        let content = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));

        // 1. Zero control characters or U+FFFD
        assert_no_control_or_replacement_chars(&content, path);

        // 2. YAML frontmatter validation
        let fm = parse_yaml_frontmatter(&content, path);
        let name = fm
            .get("name")
            .unwrap_or_else(|| panic!("{}: missing `name` in frontmatter", path.display()));
        assert_eq!(
            name, dir_name,
            "{}: frontmatter `name` (`{}`) must match directory name (`{}`)",
            path.display(),
            name,
            dir_name
        );
        let desc = fm
            .get("description")
            .unwrap_or_else(|| panic!("{}: missing `description` in frontmatter", path.display()));
        assert!(
            !desc.trim().is_empty(),
            "{}: frontmatter `description` must be non-empty",
            path.display()
        );

        // 3. Flag-aware CLI invocation validation
        let invocations = collect_leangate_cli_invocations(&content);
        assert!(
            !invocations.is_empty(),
            "{}: expected at least one `leangate ...` CLI example",
            path.display()
        );
        for cmd in invocations {
            let tokens = tokenize_shell_words(&cmd);
            let subcmd = extract_subcommand_flag_aware(&tokens).unwrap_or_else(|err| {
                panic!("{}: invalid CLI invocation `{}` -> {}", path.display(), cmd, err)
            });
            assert!(
                valid_subcommands.contains(&subcmd),
                "{}: documented CLI subcommand `{}` (in `{}`) does not exist in src/main.rs ({:?})",
                path.display(),
                subcmd,
                cmd,
                valid_subcommands
            );
            covered_subcommands.insert(subcmd);
        }

        // 4. MCP tool identifier validation
        for m in mcp_ref_re.find_iter(&content) {
            let tool = m.as_str();
            assert!(
                valid_mcp_tools.contains(tool),
                "{}: referenced MCP tool `{}` does not exist in src/mcp.rs tools/list ({:?})",
                path.display(),
                tool,
                valid_mcp_tools
            );
            covered_mcp_tools.insert(tool.to_string());
        }
    }

    // 5. Coverage assertions across the skill suite
    let primary_subcommands = [
        "lock-spec",
        "security",
        "hygiene",
        "verify",
        "rattle-lock",
        "rattle",
        "python-lock",
        "python",
        "bend-lock",
        "bend",
        "provision",
        "mcp",
        "init-mcp",
        "doctor",
    ];
    for sub in primary_subcommands {
        assert!(
            covered_subcommands.contains(sub),
            "CLI subcommand `{}` is not covered by any `leangate ...` example across skills/*/SKILL.md (covered: {:?})",
            sub,
            covered_subcommands
        );
    }

    for tool in &valid_mcp_tools {
        assert!(
            covered_mcp_tools.contains(tool),
            "MCP tool `{}` from src/mcp.rs is not documented in skills/*/SKILL.md (covered: {:?})",
            tool,
            covered_mcp_tools
        );
    }
}
