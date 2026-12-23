import Target.Funs

namespace Target

theorem authorize_action_tainted_false
    (role_level : RoleLevel) (risk_score : RiskScore) (tainted : Bool)
    (ht : tainted = true) :
    authorize_action role_level risk_score tainted = false := by
  subst ht
  simp [authorize_action]

theorem authorize_action_high_risk_false
    (role_level : RoleLevel) (risk_score : RiskScore) (tainted : Bool)
    (hr : risk_score ≥ 8) :
    authorize_action role_level risk_score tainted = false := by
  simp [authorize_action, hr]

theorem authorize_action_iff
    (role_level : RoleLevel) (risk_score : RiskScore) (tainted : Bool) :
    authorize_action role_level risk_score tainted = true ↔
      (tainted = false ∧ risk_score < 8 ∧ role_level ≥ risk_score) := by
  unfold authorize_action
  cases tainted
  · by_cases hr : risk_score ≥ 8
    · have hnotlt : ¬(risk_score < 8) := UInt32.not_lt.mpr hr
      simp [hr, hnotlt]
    · have hlt : risk_score < 8 := UInt32.not_le.mp hr
      simp [hr, hlt]
  · simp

end Target
