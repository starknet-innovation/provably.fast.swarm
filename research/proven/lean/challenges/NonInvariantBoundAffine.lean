import MCAChallenge

/-! `MCAChallenge.NonInvariantBoundAffine` with `C₀ < 8`, the open form under `T3Goal` since rules
v7.7: at rate 1/2 and agreement `5n/8` on smooth domains, over every field, at most `C₀ * n + D₀`
challenges at which a close polynomial whose agreement set is not closed under `x ↦ -x` fails to
split. A solution gives `T3Goal` (`NonInvariantAffine.t3Goal_of_solution`). Replace every `sorry`:
`C₀` and `D₀` in closed form, then the proof. Add definitions and lemmas after these declarations or
in modules under `Submission/`; change nothing else. -/

/-- The slope, below `8`. -/
noncomputable def C₀ : ℝ := sorry

/-- The constant term. -/
noncomputable def D₀ : ℝ := sorry

theorem solution.{u} : C₀ < 8 ∧ MCAChallenge.NonInvariantBoundAffine.{u} C₀ D₀ := sorry
