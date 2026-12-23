import Target.Types

namespace Target

/-- Maximum exclusive risk score threshold above which requests always fail closed. -/
def maxAllowedRisk : RiskScore := 8

/-- Fail-closed authorization decision function matching `target_crate::authorize_action`. -/
def authorize_action (role_level : RoleLevel) (risk_score : RiskScore) (tainted : Bool) : Bool :=
  if tainted || risk_score >= 8 then
    false
  else
    role_level >= risk_score

end Target
