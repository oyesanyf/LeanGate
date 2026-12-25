use anyhow::{bail, Context, Result};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

pub fn compute_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .with_context(|| format!("Failed to read {} for hashing", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    Ok(format!("{:x}", digest))
}

/// Constant-time byte comparison to avoid timing side channels on digest checks.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn lock_spec(spec_path: &Path, hash_path: &Path) -> Result<String> {
    let hash = compute_sha256(spec_path)?;
    if let Some(parent) = hash_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(hash_path, format!("{}\n", hash))
        .with_context(|| format!("Failed to write spec hash to {}", hash_path.display()))?;
    Ok(hash)
}

pub fn verify_spec_integrity(spec_path: &Path, hash_path: &Path) -> Result<()> {
    if !hash_path.exists() {
        bail!(
            "Missing Spec.lean lock file ({}). Run `leangate lock-spec` first.",
            hash_path.display()
        );
    }
    let expected = fs::read_to_string(hash_path)
        .with_context(|| format!("Failed to read lock file {}", hash_path.display()))?
        .trim()
        .to_ascii_lowercase();
    let actual = compute_sha256(spec_path)?.to_ascii_lowercase();
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        bail!(
            "FAIL-CLOSED: Spec.lean has been tampered with!\n  expected: {}\n  actual:   {}",
            expected,
            actual
        );
    }
    Ok(())
}

fn is_lean_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '\'' || c == '?'
}

fn lex_lean_code(chars: &[char], i: &mut usize, out: &mut String, stop_at_rbrace: bool) {
    let len = chars.len();
    let mut brace_depth = 0usize;

    while *i < len {
        let c = chars[*i];
        let next = if *i + 1 < len { Some(chars[*i + 1]) } else { None };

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
        }

        // Line comment `-- ...`
        if c == '-' && next == Some('-') {
            while *i < len && chars[*i] != '\n' {
                *i += 1;
            }
            continue;
        }

        // Block / doc comment `/- ... -/`, `/-- ... -/`, `/-! ... -/` (nestable)
        if c == '/' && next == Some('-') {
            let mut block_depth = 1usize;
            *i += 2;
            while *i < len && block_depth > 0 {
                let bc = chars[*i];
                let bnext = if *i + 1 < len { Some(chars[*i + 1]) } else { None };
                if bc == '/' && bnext == Some('-') {
                    block_depth += 1;
                    *i += 2;
                } else if bc == '-' && bnext == Some('/') {
                    block_depth -= 1;
                    *i += 2;
                    if block_depth == 0 {
                        out.push(' ');
                    }
                } else {
                    if bc == '\n' {
                        out.push('\n');
                    }
                    *i += 1;
                }
            }
            continue;
        }

        // Lean 4 raw string literal: r#*"..."#* (at token boundary)
        let at_boundary = *i == 0 || !is_lean_ident_char(chars[*i - 1]);
        if at_boundary && c == 'r' {
            let mut j = *i + 1;
            let mut hashes = 0usize;
            while j < len && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < len && chars[j] == '"' {
                for idx in *i..=j {
                    out.push(chars[idx]);
                }
                let mut k = j + 1;
                while k < len {
                    let rc = chars[k];
                    if rc == '"' && k + hashes < len {
                        let mut matched = true;
                        for h in 1..=hashes {
                            if chars[k + h] != '#' {
                                matched = false;
                                break;
                            }
                        }
                        if matched {
                            out.push('"');
                            for _ in 0..hashes {
                                out.push('#');
                            }
                            k += 1 + hashes;
                            break;
                        }
                    }
                    out.push(if rc == '\n' { '\n' } else { ' ' });
                    k += 1;
                }
                *i = k;
                continue;
            }
        }

        // Lean 4 interpolated string literal: e.g. `s!"..."`, `m!"..."`
        if c == '!' && next == Some('"') && *i > 0 && is_lean_ident_char(chars[*i - 1]) {
            out.push('!');
            out.push('"');
            *i += 2;
            lex_lean_interpolated_string(chars, i, out);
            continue;
        }

        // Standard Lean string literal `"..."`
        if c == '"' {
            out.push('"');
            *i += 1;
            while *i < len {
                let sc = chars[*i];
                if sc == '\\' && *i + 1 < len {
                    if chars[*i + 1] == '\n' {
                        out.push('\n');
                    } else {
                        out.push(' ');
                        out.push(' ');
                    }
                    *i += 2;
                    continue;
                }
                if sc == '"' {
                    out.push('"');
                    *i += 1;
                    break;
                }
                out.push(if sc == '\n' { '\n' } else { ' ' });
                *i += 1;
            }
            continue;
        }

        // Lean char literals: `'a'`, `'"'`, `'\''`, `'\"'`, `'\x..'`, `'\u....'`
        // Avoid misclassifying prime identifiers like `x'` or `h'`.
        if c == '\'' {
            let end_opt = if *i + 1 < len && chars[*i + 1] == '\\' {
                let mut k = *i + 2;
                if k < len && chars[k] != '\n' {
                    k += 1;
                }
                let limit = (*i + 16).min(len);
                let mut found = None;
                while k < limit && chars[k] != '\n' {
                    if chars[k] == '\'' {
                        found = Some(k);
                        break;
                    }
                    k += 1;
                }
                found
            } else if *i + 2 < len
                && chars[*i + 1] != '\''
                && chars[*i + 1] != '\n'
                && chars[*i + 2] == '\''
            {
                Some(*i + 2)
            } else {
                None
            };

            if let Some(end) = end_opt {
                out.push('\'');
                for _ in (*i + 1)..end {
                    out.push(' ');
                }
                out.push('\'');
                *i = end + 1;
                continue;
            }
        }

        out.push(c);
        *i += 1;
    }
}

fn lex_lean_interpolated_string(chars: &[char], i: &mut usize, out: &mut String) {
    let len = chars.len();
    while *i < len {
        let c = chars[*i];
        if c == '\\' && *i + 1 < len {
            if chars[*i + 1] == '\n' {
                out.push('\n');
            } else {
                out.push(' ');
                out.push(' ');
            }
            *i += 2;
            continue;
        }
        if c == '"' {
            out.push('"');
            *i += 1;
            return;
        }
        if c == '{' {
            out.push('{');
            *i += 1;
            lex_lean_code(chars, i, out, true);
            if *i < len && chars[*i] == '}' {
                out.push('}');
                *i += 1;
            }
            continue;
        }
        out.push(if c == '\n' { '\n' } else { ' ' });
        *i += 1;
    }
}

/// Strips Lean `--` line comments, nested `/- ... -/` block/doc comments,
/// raw strings (`r#*"..."#*`), interpolated strings (`s!"..."`), standard string
/// literals, and char literals (`'"'`, `'\''`, `'\"'`, `'\x..'`, `'\u....'`)
/// while preserving line breaks so line numbers remain exact.
pub fn strip_lean_comments_and_strings(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let mut i = 0usize;
    lex_lean_code(&chars, &mut i, &mut out, false);
    out
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset].bytes().filter(|&b| b == b'\n').count() + 1
}

pub fn validate_exclude_lean_dirs(exclude_dirs: &[String]) -> Result<()> {
    for dir in exclude_dirs {
        if dir.trim().is_empty()
            || dir == "."
            || dir == ".."
            || dir.contains('/')
            || dir.contains('\\')
            || dir.contains('\0')
            || dir.eq_ignore_ascii_case("AgentOctopusFormal")
        {
            bail!(
                "FAIL-CLOSED: Invalid exclude_lean_dirs entry `{}` (empty, `.`, `..`, path separators, and `AgentOctopusFormal` are forbidden)",
                dir
            );
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub fn check_forbidden_tokens(lean_dir: &Path, strict: bool) -> Result<usize> {
    check_forbidden_tokens_with_excludes(lean_dir, strict, &[])
}

pub fn check_forbidden_tokens_with_excludes(
    lean_dir: &Path,
    strict: bool,
    exclude_dirs: &[String],
) -> Result<usize> {
    if !lean_dir.exists() {
        bail!("Lean project directory does not exist: {}", lean_dir.display());
    }
    validate_exclude_lean_dirs(exclude_dirs)?;

    let mut patterns: Vec<(&str, &str)> = vec![
        (r"\bsorry\b", "sorry placeholder"),
        (r"\badmit\b", "admit placeholder"),
        (r"\bnative_decide\b", "unverified native_decide"),
        (r"\bsorryAx\b", "direct sorryAx reference"),
        (
            r"\bofReduceBool\b",
            "kernel reduction trust bypass (ofReduceBool)",
        ),
        (
            r"\btrustCompiler\b",
            "compiler trust bypass (trustCompiler)",
        ),
        (
            r"(?m)(?:^|\s)(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|unsafe|scoped|local)\s+)*axiom\b",
            "custom axiom declaration",
        ),
    ];

    if strict {
        patterns.extend_from_slice(&[
            (r"\bunsafe\b", "unsafe Lean declaration or block"),
            (r"\bimplemented_by\b", "implemented_by compiler bypass"),
            (r"@\[[^\]]*\bextern\b", "extern FFI escape hatch"),
            (
                r"\bpartial\s+def\b",
                "partial (potentially non-terminating) definition",
            ),
        ]);
    }

    let compiled: Vec<(Regex, &str)> = patterns
        .iter()
        .map(|(pat, desc)| (Regex::new(pat).expect("valid static regex"), *desc))
        .collect();

    let mut scanned = 0usize;
    for entry in WalkDir::new(lean_dir)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            if name == ".lake" || name == ".git" {
                return false;
            }
            if e.file_type().is_dir() && exclude_dirs.iter().any(|ex| ex == name.as_ref()) {
                return false;
            }
            true
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("lean"))
    {
        scanned += 1;
        let content = fs::read_to_string(entry.path())
            .with_context(|| format!("Failed to read {}", entry.path().display()))?;
        let cleaned = strip_lean_comments_and_strings(&content);
        let orig_lines: Vec<&str> = content.lines().collect();

        for (re, desc) in &compiled {
            if let Some(m) = re.find(&cleaned) {
                let line_num = line_number_at(&cleaned, m.start());
                let orig = orig_lines.get(line_num - 1).copied().unwrap_or("").trim();
                bail!(
                    "Hygiene violation in {}:{} -> {} (`{}`)",
                    entry.path().display(),
                    line_num,
                    desc,
                    orig
                );
            }
        }
    }

    if scanned == 0 {
        bail!(
            "FAIL-CLOSED: No .lean files found in {}",
            lean_dir.display()
        );
    }

    Ok(scanned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leangate_hyg_{}_{}", tag, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn spec_lock_and_tamper_detection() {
        let dir = make_temp_dir("lock");
        let spec = dir.join("Spec.lean");
        let hash = dir.join("Spec.lean.sha256");

        fs::write(&spec, "theorem t : True := trivial\n").unwrap();
        assert!(verify_spec_integrity(&spec, &hash).is_err());

        lock_spec(&spec, &hash).unwrap();
        assert!(verify_spec_integrity(&spec, &hash).is_ok());

        fs::write(&spec, "theorem t : True := by sorry\n").unwrap();
        let err = verify_spec_integrity(&spec, &hash).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(err.to_string().contains("tampered"));
    }

    #[test]
    fn hygiene_ignores_comments_strings_chars_and_dot_lake() {
        let dir = make_temp_dir("clean");
        fs::create_dir_all(dir.join(".lake/packages/foo")).unwrap();
        fs::write(
            dir.join(".lake/packages/foo/Bar.lean"),
            "theorem x : True := by sorry\n",
        )
        .unwrap();
        fs::write(
            dir.join("Clean.lean"),
            "-- sorry is fine in a line comment\n/- nested /- admit -/ native_decide -/\ndef q : Char := '\"'\ndef q2 : Char := '\\''\ndef q3 : Char := '\\\"'\ndef q4 : Char := '\\x22'\ndef q5 : Char := '\\u0022'\ndef msg := \"axiom bad\"\ntheorem ok (x' : Nat) : x' = x' := rfl\n",
        )
        .unwrap();

        let scanned = check_forbidden_tokens(&dir, true).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(scanned, 1);
    }

    #[test]
    fn char_literal_quote_does_not_mask_following_sorry() {
        let dir = make_temp_dir("char_quote_bypass");
        fs::write(
            dir.join("Bad.lean"),
            "def q : Char := '\"'\ntheorem cheat : True := by sorry\n",
        )
        .unwrap();
        let res = check_forbidden_tokens(&dir, true);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err());
    }

    #[test]
    fn hygiene_fails_closed_on_empty_dir() {
        let dir = make_temp_dir("empty");
        let res = check_forbidden_tokens(&dir, true);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err());
    }

    #[test]
    fn hygiene_blocks_forbidden_tokens() {
        for (name, snippet) in [
            ("sorry", "theorem a : True := by sorry\n"),
            ("admit", "theorem a : True := by admit\n"),
            ("native_decide", "theorem a : 1 = 1 := by native_decide\n"),
            ("private_axiom", "private axiom cheat : False\n"),
            ("attr_multiline_axiom", "@[simp]\naxiom cheat : False\n"),
            ("scoped_axiom", "scoped axiom cheat : False\n"),
            ("ofReduceBool", "theorem a : True := Lean.ofReduceBool\n"),
            ("trustCompiler", "def x := Lean.trustCompiler\n"),
            ("sorryAx", "def x := sorryAx\n"),
            ("unsafe_def", "unsafe def boom : Nat := 0\n"),
            ("unsafe_block", "def boom := unsafe (1 : Nat)\n"),
            ("implemented_by", "@[implemented_by foo] def bar := 1\n"),
            ("extern", "@[extern \"c_fn\"] opaque foo : Nat\n"),
            ("partial_def", "partial def loop : Nat := loop\n"),
            ("multiline_partial_def", "partial\ndef loop : Nat := loop\n"),
        ] {
            let dir = make_temp_dir(name);
            fs::write(dir.join("Bad.lean"), snippet).unwrap();
            let res = check_forbidden_tokens(&dir, true);
            let _ = fs::remove_dir_all(&dir);
            assert!(res.is_err(), "expected failure for {}", name);
        }
    }

    #[test]
    fn hygiene_lexes_raw_and_interpolated_strings_and_doc_comments() {
        let clean_dir = make_temp_dir("raw_interp_clean");
        fs::write(
            clean_dir.join("Clean.lean"),
            r##"/-- Doc comment mentioning sorry and "unterminated quote and r#" -/
/-! Module doc /- nested sorry -/ -/
def raw1 := r#"sorry admit \"#
def raw2 := r"\"
def interp_clean (s : String) := s!"label {s} and {id "sorry"} ok"
theorem ok : True := trivial
"##,
        )
        .unwrap();
        let scanned = check_forbidden_tokens(&clean_dir, true).unwrap();
        let _ = fs::remove_dir_all(&clean_dir);
        assert_eq!(scanned, 1);

        // Interpolated expression `{sorry}` MUST be caught
        let bad_interp_dir = make_temp_dir("interp_bad");
        fs::write(
            bad_interp_dir.join("Bad.lean"),
            "def cheat : String := s!\"val = {by sorry}\"\n",
        )
        .unwrap();
        let res_interp = check_forbidden_tokens(&bad_interp_dir, true);
        let _ = fs::remove_dir_all(&bad_interp_dir);
        assert!(res_interp.is_err());

        // Raw string ending at `\"#` must NOT swallow following `sorry`
        let bad_raw_dir = make_temp_dir("raw_bad");
        fs::write(
            bad_raw_dir.join("Bad.lean"),
            "def raw := r#\"abc\\\"#\ntheorem cheat : True := by sorry\n",
        )
        .unwrap();
        let res_raw = check_forbidden_tokens(&bad_raw_dir, true);
        let _ = fs::remove_dir_all(&bad_raw_dir);
        assert!(res_raw.is_err());
    }

    #[test]
    fn hygiene_validates_and_applies_exclude_lean_dirs() {
        let dir = make_temp_dir("excludes");
        fs::create_dir_all(dir.join("AgentOctopusFormal")).unwrap();
        fs::create_dir_all(dir.join("mathlib_ext")).unwrap();
        fs::write(
            dir.join("AgentOctopusFormal/Spec.lean"),
            "theorem ok : True := trivial\n",
        )
        .unwrap();
        fs::write(
            dir.join("mathlib_ext/Scratch.lean"),
            "theorem wip : True := by sorry\n",
        )
        .unwrap();

        // Without exclusion -> fails on mathlib_ext/Scratch.lean
        assert!(check_forbidden_tokens_with_excludes(&dir, true, &[]).is_err());

        // With mathlib_ext excluded -> passes and scans AgentOctopusFormal/Spec.lean
        let scanned =
            check_forbidden_tokens_with_excludes(&dir, true, &["mathlib_ext".to_string()]).unwrap();
        assert_eq!(scanned, 1);

        // Forbidden exclusion entries must fail closed
        for bad in ["", " ", ".", "..", "a/b", "a\\b", "AgentOctopusFormal"] {
            assert!(
                check_forbidden_tokens_with_excludes(&dir, true, &[bad.to_string()]).is_err(),
                "expected `{}` to be rejected in exclude_lean_dirs",
                bad
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn constant_time_eq_checks_all_bytes_and_lengths() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"abcdef", b"xbcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdex"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    #[test]
    fn strip_lean_handles_unclosed_eof_nested_interp_multihash_and_primes() {
        // Unclosed block comment and string at EOF must not panic
        let unclosed_comment = "theorem a : True := trivial\n/- unclosed comment";
        let stripped_c = strip_lean_comments_and_strings(unclosed_comment);
        assert!(stripped_c.contains("theorem a : True := trivial"));

        let unclosed_str = "def s := \"unclosed at eof";
        let stripped_s = strip_lean_comments_and_strings(unclosed_str);
        assert!(stripped_s.contains("def s := "));

        // Nested comments /- /- -/ -/
        let nested = "/- outer /- inner sorry -/ still comment admit -/\ntheorem ok : True := trivial\n";
        let stripped_n = strip_lean_comments_and_strings(nested);
        assert!(!stripped_n.contains("sorry"));
        assert!(!stripped_n.contains("admit"));
        assert!(stripped_n.contains("theorem ok"));

        // Nested braces { { } } inside interpolated string s!"..."
        let dir_clean = make_temp_dir("interp_nested_clean");
        fs::write(
            dir_clean.join("Clean.lean"),
            "def msg (a : Nat) : String := s!\"x = {let y := { val := a }; y.val} sorry\"\ntheorem ok (x' h' : Nat) : x' = x' := rfl\ndef c1 : Char := '\\''\ndef c2 : Char := '\\u0027'\ndef r3 := r###\"sorry admit \"# \"##\"###\n",
        )
        .unwrap();
        assert_eq!(check_forbidden_tokens(&dir_clean, true).unwrap(), 1);
        let _ = fs::remove_dir_all(&dir_clean);

        // Nested brace inside s!"..." containing real sorry must fail
        let dir_bad = make_temp_dir("interp_nested_bad");
        fs::write(
            dir_bad.join("Bad.lean"),
            "def msg : String := s!\"x = {let _ := (by sorry : True); 1}\"\n",
        )
        .unwrap();
        assert!(check_forbidden_tokens(&dir_bad, true).is_err());
        let _ = fs::remove_dir_all(&dir_bad);
    }

    #[test]
    fn non_strict_hygiene_allows_extra_tokens_but_still_blocks_core_unsoundness() {
        for allowed_non_strict in [
            "unsafe def boom : Nat := 0\n",
            "@[implemented_by foo] def bar := 1\n",
            "@[extern \"c_fn\"] opaque foo : Nat\n",
            "partial def loop : Nat := loop\n",
        ] {
            let dir = make_temp_dir("nonstrict_ok");
            fs::write(dir.join("Ok.lean"), allowed_non_strict).unwrap();
            let res = check_forbidden_tokens_with_excludes(&dir, false, &[]);
            let _ = fs::remove_dir_all(&dir);
            assert!(
                res.is_ok(),
                "expected strict=false to allow `{}`",
                allowed_non_strict.trim()
            );
        }

        for always_blocked in [
            "theorem a : True := by sorry\n",
            "theorem a : True := by admit\n",
            "theorem a : 1 = 1 := by native_decide\n",
            "def x := sorryAx\n",
            "theorem a : True := Lean.ofReduceBool\n",
            "def x := Lean.trustCompiler\n",
            "axiom cheat : False\n",
        ] {
            let dir = make_temp_dir("nonstrict_fail");
            fs::write(dir.join("Bad.lean"), always_blocked).unwrap();
            let res = check_forbidden_tokens_with_excludes(&dir, false, &[]);
            let _ = fs::remove_dir_all(&dir);
            assert!(
                res.is_err(),
                "expected strict=false to STILL reject `{}`",
                always_blocked.trim()
            );
        }
    }
}
