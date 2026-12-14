import MCAChallenge

/-! `MCAChallenge.PairListBound`, sub-question (a) of rules v7.7: at rate 1/2 and agreement `5n/8`
on smooth domains, over every field, on lines where no nonzero combination of the two words is a
codeword, at most `C * n + D` pairs `(P₀, P₁)` of degree below `k` agree with both words on at least
`A - 1` common points. Replace every `sorry`: `C` and `D` in closed form, then the proof. Add definitions and lemmas after these declarations or in modules under
`Submission/`; change nothing else. -/

/-- The slope; `0` for a bound that does not grow with `n`. -/
noncomputable def C : ℝ := sorry

/-- The constant term. -/
noncomputable def D : ℝ := sorry

theorem solution.{u} : MCAChallenge.PairListBound.{u} C D := sorry
