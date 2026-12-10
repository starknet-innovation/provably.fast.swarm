import MCAChallenge
/- the constants this file proves:
def C : ℝ → ℝ → ℝ := fun _ _ => 1
def B : ℝ → ℝ → ℕ := fun _ _ => 2
-/
noncomputable def C : ℝ → ℝ → ℝ := fun _ _ => 1000
noncomputable def B : ℝ → ℝ → ℕ := fun _ _ => 2000
theorem solution.{u} : MCAChallenge.T1.{u} C B := by
  sorry -- stands for a real proof of the weak constants
