#![forbid(unsafe_code)]

/// Evaluates whether an action is authorized under the fail-closed policy.
///
/// An action is permitted if and only if:
/// - `tainted` is `false`,
/// - `risk_score` is strictly less than `8`, and
/// - `role_level >= risk_score`.
pub fn authorize_action(role_level: u32, risk_score: u32, tainted: bool) -> bool {
    if tainted || risk_score >= 8 {
        return false;
    }
    role_level >= risk_score
}

#[cfg(test)]
mod tests {
    use super::authorize_action;

    #[test]
    fn tainted_always_denies() {
        assert!(!authorize_action(0, 0, true));
        assert!(!authorize_action(7, 0, true));
        assert!(!authorize_action(7, 7, true));
        assert!(!authorize_action(8, 7, true));
        assert!(!authorize_action(u32::MAX, 0, true));
        assert!(!authorize_action(u32::MAX, 7, true));
        assert!(!authorize_action(u32::MAX, 8, true));
        assert!(!authorize_action(u32::MAX, u32::MAX, true));
    }

    #[test]
    fn high_risk_always_denies() {
        assert!(!authorize_action(8, 8, false));
        assert!(!authorize_action(9, 8, false));
        assert!(!authorize_action(100, 9, false));
        assert!(!authorize_action(u32::MAX, 8, false));
        assert!(!authorize_action(u32::MAX, 9, false));
        assert!(!authorize_action(u32::MAX, u32::MAX - 1, false));
        assert!(!authorize_action(u32::MAX, u32::MAX, false));
    }

    #[test]
    fn untainted_low_risk_comparison_boundaries() {
        assert!(authorize_action(0, 0, false));
        assert!(authorize_action(1, 0, false));
        assert!(!authorize_action(0, 1, false));
        assert!(authorize_action(7, 7, false));
        assert!(!authorize_action(6, 7, false));
        assert!(authorize_action(8, 7, false));
        assert!(!authorize_action(8, 8, false));
        assert!(authorize_action(u32::MAX, 0, false));
        assert!(authorize_action(u32::MAX, 7, false));
        assert!(!authorize_action(u32::MAX, 8, false));
    }

    #[test]
    fn exhaustive_small_grid_matches_fail_closed_spec() {
        for role_level in 0..=12 {
            for risk_score in 0..=12 {
                for tainted in [false, true] {
                    let expected = !tainted && risk_score < 8 && role_level >= risk_score;
                    assert_eq!(
                        authorize_action(role_level, risk_score, tainted),
                        expected,
                        "mismatch for role_level={role_level}, risk_score={risk_score}, tainted={tainted}"
                    );
                }
            }
        }
    }
}
