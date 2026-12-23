namespace Target

/-- Role privilege level assigned to the caller. -/
abbrev RoleLevel := UInt32

/-- Risk score assigned to the requested action. -/
abbrev RiskScore := UInt32

/-- Authorization request context mirroring the Rust target crate inputs. -/
structure AuthContext where
  roleLevel : RoleLevel
  riskScore : RiskScore
  tainted : Bool
  deriving Repr, DecidableEq

end Target
