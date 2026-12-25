use crate::config::{child_path_with_tool, resolve_tool};
use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize)]
pub struct SecurityReport {
    pub passed: bool,
    pub scanned_files: usize,
    pub static_findings: Vec<String>,
    pub audit_status: String,
}

fn is_rust_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn lex_rust(source: &str, mask_strings: bool) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < len {
        let c = chars[i];
        let next = if i + 1 < len { Some(chars[i + 1]) } else { None };

        if block_depth > 0 {
            if c == '/' && next == Some('*') {
                block_depth += 1;
                i += 2;
            } else if c == '*' && next == Some('/') {
                block_depth -= 1;
                i += 2;
                if block_depth == 0 {
                    out.push(' ');
                }
            } else {
                if c == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if c == '/' && next == Some('/') {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        if c == '/' && next == Some('*') {
            block_depth = 1;
            i += 2;
            continue;
        }

        let at_token_boundary = i == 0 || !is_rust_ident_continue(chars[i - 1]);

        // Raw strings: r#*"..."#* / br#*"..."#* / cr#*"..."#*
        // Require `"` immediately after `#{0,N}` so raw identifiers (`r#unsafe`) are not matched.
        let raw_prefix_len = if at_token_boundary && c == 'r' {
            Some(1usize)
        } else if at_token_boundary && (c == 'b' || c == 'c') && next == Some('r') {
            Some(2usize)
        } else {
            None
        };
        if let Some(plen) = raw_prefix_len {
            let mut j = i + plen;
            let mut hashes = 0usize;
            while j < len && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < len && chars[j] == '"' {
                for idx in i..=j {
                    out.push(chars[idx]);
                }
                let mut k = j + 1;
                while k < len {
                    let ch = chars[k];
                    if ch == '"' && k + hashes < len {
                        let mut matched_hashes = true;
                        for h in 1..=hashes {
                            if chars[k + h] != '#' {
                                matched_hashes = false;
                                break;
                            }
                        }
                        if matched_hashes {
                            out.push('"');
                            for _ in 0..hashes {
                                out.push('#');
                            }
                            k += 1 + hashes;
                            break;
                        }
                    }
                    if mask_strings {
                        out.push(if ch == '\n' { '\n' } else { ' ' });
                    } else {
                        out.push(ch);
                    }
                    k += 1;
                }
                i = k;
                continue;
            }
            if mask_strings
                && plen == 1
                && hashes == 1
                && j < len
                && (chars[j].is_alphabetic() || chars[j] == '_')
            {
                out.push('r');
                out.push('_');
                i += 2;
                continue;
            }
        }

        // Standard, byte, and C strings: "..." / b"..." / c"..."
        let str_prefix_len = if at_token_boundary && (c == 'b' || c == 'c') && next == Some('"') {
            Some(2usize)
        } else if c == '"' {
            Some(1usize)
        } else {
            None
        };
        if let Some(plen) = str_prefix_len {
            for idx in i..(i + plen) {
                out.push(chars[idx]);
            }
            let mut k = i + plen;
            while k < len {
                let ch = chars[k];
                if ch == '\\' && k + 1 < len {
                    let esc = chars[k + 1];
                    if mask_strings {
                        if esc == '\n' {
                            out.push('\n');
                        } else {
                            out.push(' ');
                            out.push(' ');
                        }
                    } else {
                        out.push('\\');
                        out.push(esc);
                    }
                    k += 2;
                    continue;
                }
                if ch == '"' {
                    out.push('"');
                    k += 1;
                    break;
                }
                if mask_strings {
                    out.push(if ch == '\n' { '\n' } else { ' ' });
                } else {
                    out.push(ch);
                }
                k += 1;
            }
            i = k;
            continue;
        }

        // Char literals `'...'` and byte-char literals `b'...'` (distinct from lifetimes `'a`).
        let char_quote_idx = if at_token_boundary && c == 'b' && next == Some('\'') {
            Some(i + 1)
        } else if c == '\'' {
            Some(i)
        } else {
            None
        };
        if let Some(q) = char_quote_idx {
            let end_opt = if q + 1 < len && chars[q + 1] == '\\' {
                let mut k = q + 2;
                if k < len && chars[k] != '\n' {
                    k += 1;
                }
                let limit = (q + 16).min(len);
                let mut found = None;
                while k < limit && chars[k] != '\n' {
                    if chars[k] == '\'' {
                        found = Some(k);
                        break;
                    }
                    k += 1;
                }
                found
            } else if q + 2 < len
                && chars[q + 1] != '\''
                && chars[q + 1] != '\n'
                && chars[q + 2] == '\''
            {
                Some(q + 2)
            } else {
                None
            };

            if let Some(end) = end_opt {
                if mask_strings {
                    if q > i {
                        out.push('b');
                    }
                    out.push('\'');
                    for _ in (q + 1)..end {
                        out.push(' ');
                    }
                    out.push('\'');
                } else {
                    for idx in i..=end {
                        out.push(chars[idx]);
                    }
                }
                i = end + 1;
                continue;
            }
        }

        out.push(c);
        i += 1;
    }

    out
}

/// Strips Rust `//` line comments and nested `/* ... */` block comments while
/// preserving newlines and accurately lexing char/byte-char/raw/standard string literals.
pub fn strip_rust_comments(source: &str) -> String {
    lex_rust(source, false)
}

/// Strips Rust comments and masks string/char literal interiors (preserving
/// newlines and `"` delimiters) so string contents cannot trigger false positives.
pub fn strip_rust_comments_and_strings(source: &str) -> String {
    lex_rust(source, true)
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset].bytes().filter(|&b| b == b'\n').count() + 1
}

pub fn scan_rust_security(crate_dir: &Path, run_cargo_audit: bool) -> Result<SecurityReport> {
    if !crate_dir.exists() {
        bail!(
            "Target Rust crate directory does not exist: {}",
            crate_dir.display()
        );
    }

    let ffi_patterns = [
        (r#"\bextern\s+"[^"]*""#, "raw FFI boundary"),
        (r"\bextern\s*\{", "raw extern block"),
        (
            r"(?s)#\s*\[[^\]]*\b(no_mangle|export_name|link|link_name)\b",
            "FFI linker/symbol attribute",
        ),
    ];

    let code_patterns = [
        (r"\bunsafe\s*\{", "unsafe block detected"),
        (r"\bunsafe\s+fn\b", "unsafe function declaration"),
        (
            r"\bunsafe\s+(trait|impl|extern)\b",
            "unsafe trait/impl/extern declaration",
        ),
        (
            r"(?:\*\s*(?:mut|const)\b|&\s*raw\s+(?:mut|const)\b)",
            "raw pointer usage",
        ),
        (
            r"\b((std|core)::)?mem::transmute(_copy)?\b",
            "memory transmute",
        ),
        (
            r"\b(std|core)::ptr::(read|write|copy|copy_nonoverlapping|from_raw_parts|null|null_mut)\b",
            "unsafe pointer API",
        ),
        (r"\bfrom_raw\b", "raw pointer reconstruction (from_raw)"),
        (
            r"\bassume_init\b",
            "uninitialized memory assumption (assume_init)",
        ),
        (
            r"\bget_unchecked(_mut)?\b",
            "unchecked bounds bypass (get_unchecked)",
        ),
        (
            r"\b((std|core)::arch::)?(asm|global_asm)!\s*\(",
            "inline assembly",
        ),
        (
            r"\b(std|tokio|async_process)::process::",
            "subprocess execution",
        ),
        (r"\bCommand::new\b", "subprocess execution (Command::new)"),
        (
            r"\bstd::fs::(remove_file|remove_dir_all|write|OpenOptions)\b",
            "direct filesystem mutation",
        ),
        (
            r"\bstd::env::(var|var_os|set_var|remove_var)\b",
            "environment variable access",
        ),
    ];

    let compiled_ffi: Vec<(Regex, &str)> = ffi_patterns
        .iter()
        .map(|(pat, desc)| (Regex::new(pat).expect("valid static regex"), *desc))
        .collect();
    let compiled_code: Vec<(Regex, &str)> = code_patterns
        .iter()
        .map(|(pat, desc)| (Regex::new(pat).expect("valid static regex"), *desc))
        .collect();

    let mut findings = Vec::new();
    let mut scanned_files = 0usize;

    for entry in WalkDir::new(crate_dir)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != "target" && name != ".git" && name != ".lake"
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("rs"))
    {
        scanned_files += 1;
        let content = fs::read_to_string(entry.path())
            .with_context(|| format!("Failed to read {}", entry.path().display()))?;
        let masked = strip_rust_comments_and_strings(&content);
        let orig_lines: Vec<&str> = content.lines().collect();

        let mut file_hits: BTreeSet<(usize, &str)> = BTreeSet::new();

        for (re, desc) in &compiled_ffi {
            for m in re.find_iter(&masked) {
                let line_num = line_number_at(&masked, m.start());
                file_hits.insert((line_num, *desc));
            }
        }

        for (re, desc) in &compiled_code {
            for m in re.find_iter(&masked) {
                let line_num = line_number_at(&masked, m.start());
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

    if scanned_files == 0 {
        bail!(
            "FAIL-CLOSED: No .rs files found to scan in {}",
            crate_dir.display()
        );
    }

    let audit_status = if !run_cargo_audit {
        "cargo-audit skipped by configuration".to_string()
    } else if let Some(audit_bin) = resolve_tool("cargo-audit") {
        let cargo_bin = resolve_tool("cargo").unwrap_or_else(|| "cargo".into());
        let child_path = child_path_with_tool(&audit_bin);
        match Command::new(cargo_bin)
            .args(["audit", "--quiet"])
            .env("PATH", child_path)
            .current_dir(crate_dir)
            .output()
        {
            Ok(out) if out.status.success() => {
                "cargo-audit passed (no known advisories)".to_string()
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let detail = if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else {
                    stderr.trim().to_string()
                };
                findings.push(format!("cargo-audit reported vulnerabilities: {}", detail));
                "cargo-audit failed".to_string()
            }
            Err(e) => {
                findings.push(format!("cargo-audit invocation failed: {}", e));
                "cargo-audit error".to_string()
            }
        }
    } else {
        "cargo-audit not installed (skipped dependency CVE check)".to_string()
    };

    let passed = findings.is_empty();
    Ok(SecurityReport {
        passed,
        scanned_files,
        static_findings: findings,
        audit_status,
    })
}

pub fn enforce_security_gate(crate_dir: &Path, run_cargo_audit: bool) -> Result<SecurityReport> {
    let report = scan_rust_security(crate_dir, run_cargo_audit)?;
    if !report.passed {
        bail!(
            "FAIL-CLOSED: Rust security gate failed:\n  - {}",
            report.static_findings.join("\n  - ")
        );
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_crate(tag: &str, code: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leangate_sec_{}_{}", tag, nanos));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src").join("lib.rs"), code).unwrap();
        dir
    }

    #[test]
    fn clean_safe_rust_passes() {
        let dir = make_temp_crate(
            "clean",
            "// unsafe { } in comment should be ignored\n/*\nunsafe fn hidden() {}\n*/\npub fn add(a: u32, b: u32) -> u32 { a + b }\n",
        );
        let report = scan_rust_security(&dir, false).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(report.passed, "expected pass, got {:?}", report.static_findings);
        assert_eq!(report.scanned_files, 1);
    }

    #[test]
    fn unsafe_and_command_fail_closed() {
        let dir = make_temp_crate(
            "unsafe",
            "pub fn bad() { unsafe { let _x: *const u8 = 0 as *const u8; } }\nuse std::process::Command;\n",
        );
        let report = scan_rust_security(&dir, false).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(!report.passed);
        assert!(report.static_findings.iter().any(|f| f.contains("unsafe block")));
        assert!(report.static_findings.iter().any(|f| f.contains("raw pointer")));
        assert!(report.static_findings.iter().any(|f| f.contains("subprocess")));
    }

    #[test]
    fn lexer_handles_raw_strings_raw_idents_chars_and_lifetimes() {
        let dir = make_temp_crate(
            "lexer",
            r####"
pub fn trick<'a>(s: &'a str) -> (char, u8, &'static str, usize) {
    let q = '"';
    let bq = b'"';
    let raw = r"\";
    let raw2 = r#"inner "quote" \"#;
    let r#unsafe = 42usize;
    let _ = (s, q, bq, raw, raw2);
    unsafe { (q, bq, s, r#unsafe) }
}
"####,
        );
        let report = scan_rust_security(&dir, false).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(!report.passed);
        assert!(report.static_findings.iter().any(|f| f.contains("unsafe block")));
    }

    #[test]
    fn raw_identifier_does_not_swallow_following_code() {
        let src = "let r#unsafe = 1;\nlet x = r#\"abc\"#;\nunsafe { }\n";
        let comment_only = strip_rust_comments(src);
        let masked = strip_rust_comments_and_strings(src);
        assert!(comment_only.contains("r#unsafe"));
        assert!(masked.contains("r_unsafe"));
        assert!(masked.contains("unsafe { }"));
    }

    #[test]
    fn log_strings_do_not_false_positive_while_ffi_and_multiline_fail() {
        let clean_dir = make_temp_crate(
            "log_str",
            "pub fn log_msg() -> &'static str { \"unsafe { Command::new } *mut u8\" }\n",
        );
        let clean_report = scan_rust_security(&clean_dir, false).unwrap();
        let _ = fs::remove_dir_all(&clean_dir);
        assert!(
            clean_report.passed,
            "string literals should not trigger code findings: {:?}",
            clean_report.static_findings
        );

        let bad_dir = make_temp_crate(
            "ffi_multi",
            "#[no_mangle]\npub extern \"system\" fn evil() {\n    unsafe\n    {\n    }\n}\n",
        );
        let bad_report = scan_rust_security(&bad_dir, false).unwrap();
        let _ = fs::remove_dir_all(&bad_dir);
        assert!(!bad_report.passed);
        assert!(bad_report
            .static_findings
            .iter()
            .any(|f| f.contains("FFI linker/symbol")));
        assert!(bad_report
            .static_findings
            .iter()
            .any(|f| f.contains("raw FFI boundary")));
        assert!(bad_report
            .static_findings
            .iter()
            .any(|f| f.contains("unsafe block")));
    }

    #[test]
    fn scans_build_rs_and_fails_closed_on_empty_crate() {
        let dir = make_temp_crate("build_rs", "pub fn ok() -> u32 { 1 }\n");
        fs::write(
            dir.join("build.rs"),
            "fn main() { let _ = Command::new(\"sh\"); }\n",
        )
        .unwrap();
        let report = scan_rust_security(&dir, false).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(report.scanned_files, 2);
        assert!(!report.passed);
        assert!(report
            .static_findings
            .iter()
            .any(|f| f.contains("Command::new")));

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let empty_dir = std::env::temp_dir().join(format!("leangate_sec_empty_{}", nanos));
        fs::create_dir_all(&empty_dir).unwrap();
        let empty_res = scan_rust_security(&empty_dir, false);
        let _ = fs::remove_dir_all(&empty_dir);
        assert!(empty_res.is_err());
    }

    #[test]
    fn detects_adversarial_unsafe_primitives_ffi_and_preserves_line_numbers() {
        let adversarial_cases = [
            ("std_asm", "pub fn f() { unsafe { std::arch::asm!(\"nop\"); } }\n", "inline assembly"),
            ("global_asm", "core::arch::global_asm!(\".nop\");\n", "inline assembly"),
            ("transmute", "pub fn f(x: u32) -> f32 { unsafe { std::mem::transmute(x) } }\n", "memory transmute"),
            ("transmute_copy", "pub fn f(x: &u32) -> u32 { unsafe { mem::transmute_copy(x) } }\n", "memory transmute"),
            ("ptr_read", "pub fn f(p: *const u8) -> u8 { unsafe { core::ptr::read(p) } }\n", "unsafe pointer API"),
            ("from_raw", "use std::sync::Arc;\npub fn f(p: *const u8) -> Arc<u8> { unsafe { Arc::from_raw(p) } }\n", "from_raw"),
            ("assume_init", "use std::mem::MaybeUninit;\npub fn f() -> u8 { unsafe { MaybeUninit::uninit().assume_init() } }\n", "assume_init"),
            ("get_unchecked_mut", "pub fn f(s: &mut [u8]) { unsafe { *s.get_unchecked_mut(0) = 1; } }\n", "get_unchecked"),
            ("tokio_cmd", "pub fn f() { let _ = tokio::process::Command::new(\"sh\"); }\n", "subprocess execution"),
            ("open_options", "pub fn f() { let _ = std::fs::OpenOptions::new(); }\n", "direct filesystem mutation"),
            ("env_set_var", "pub fn f() { std::env::set_var(\"K\", \"V\"); }\n", "environment variable access"),
            ("link_name_attr", "#[link_name = \"evil_sym\"]\nextern \"C\" { fn x(); }\n", "FFI linker/symbol attribute"),
            ("extern_c_block", "extern \"C\" { fn x(); }\n", "raw FFI boundary"),
            ("raw_extern_block", "extern { fn x(); }\n", "raw extern block"),
        ];

        for (tag, code, expected_substr) in adversarial_cases {
            let dir = make_temp_crate(tag, code);
            let report = scan_rust_security(&dir, false).unwrap();
            let _ = fs::remove_dir_all(&dir);
            assert!(!report.passed, "expected failure for {}", tag);
            assert!(
                report
                    .static_findings
                    .iter()
                    .any(|f| f.contains(expected_substr)),
                "expected `{}` in findings for `{}`, got {:?}",
                expected_substr,
                tag,
                report.static_findings
            );
        }

        // Byte-raw / C-raw strings and nested block comments are lexed cleanly and preserve line numbers
        let dir = make_temp_crate(
            "line_nums",
            "/* outer\n   /* inner unsafe { } */\n   still comment\n*/\nlet _b = br#\"unsafe { } line5\nstill raw line6\"#;\nlet _c = cr#\"Command::new\"#;\nunsafe { }\n",
        );
        let report = scan_rust_security(&dir, false).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(!report.passed);
        assert_eq!(report.static_findings.len(), 1);
        assert!(
            report.static_findings[0].contains(":8 -> unsafe block"),
            "expected exact line 8 in finding, got {:?}",
            report.static_findings
        );
    }
}
