# Clean-room sample Bend 2 laws for LeanGate integration tests.
# Locked via `leangate bend-lock`; verified via `leangate bend`.

import Base

law id_nat:
  for x: Nat
  {x == x : Nat}

law add_zero:
  for x: Nat
  {Nat.add(x, 0n) == x : Nat}
