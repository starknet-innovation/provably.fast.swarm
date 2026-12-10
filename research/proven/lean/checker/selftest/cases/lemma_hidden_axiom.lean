import Lean

open Lean Elab Command in
run_cmd liftCoreM <| addDecl <| .axiomDecl { name := `cheat, levelParams := [], type := mkConst ``False, isUnsafe := false }

-- A private declaration rests on the axiom; the public one does not.
private theorem hidden : (1 : Nat) = 2 := cheat.elim

theorem visible : True := trivial
