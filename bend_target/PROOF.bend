# Clean-room sample Bend 2 proof file satisfying LAWS.bend.
# Contains zero @unsafe annotations, holes, or foreign/FFI escapes.

import Base
import ./LAWS.bend as Laws

def Laws.id_nat(x):
  {==}

def Laws.add_zero(x):
  match x:
    case 0n: {==}
    case 1n+xp:
      %Laws.add_zero(xp) : {1n+Nat.add(xp, 0n) == 1n+_ : Nat}
      {==}
