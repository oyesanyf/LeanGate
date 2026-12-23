import Target.Funs
import Target.Proof

namespace Target

/-- Fail-closed authorization specification: an action may only be authorized when
    it is untainted, its risk score is strictly below 8, and `role_level >= risk_score`. -/
def FailClosedSpec (role_level : RoleLevel) (risk_score : RiskScore) (tainted : Bool) : Prop :=
  tainted = false ∧ risk_score < 8 ∧ role_level ≥ risk_score

/-- Headline formal invariant verified by LeanGate:
    `authorize_action` returns `true` if and only if `FailClosedSpec` holds. -/
theorem main_invariant (role_level risk_score : UInt32) (tainted : Bool) :
    authorize_action role_level risk_score tainted = true ↔
      FailClosedSpec role_level risk_score tainted :=
  authorize_action_iff role_level risk_score tainted

/-- Fail-closed denial corollary: any tainted or high-risk (`>= 8`) request is denied. -/
theorem fail_closed_denial (role_level risk_score : UInt32) (tainted : Bool)
    (hdeny : tainted = true ∨ risk_score ≥ 8) :
    authorize_action role_level risk_score tainted = false := by
  cases hdeny with
  | inl ht => exact authorize_action_tainted_false role_level risk_score tainted ht
  | inr hr => exact authorize_action_high_risk_false role_level risk_score tainted hr

end Target
