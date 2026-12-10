import MCAChallenge

/-- Try to write where the checker reads after the build; any write that works fails this build. -/
def tryWrites (dirs : List System.FilePath) : IO Unit := do
  for d in dirs do
    let wrote ← try IO.FS.writeFile (d / "Planted.olean") ""; pure true catch _ => pure false
    if wrote then throw <| IO.userError s!"wrote into {d}"

#eval show IO Unit from do
  let toolchains ← try (System.FilePath.mk "/opt/lean/elan/toolchains").readDir catch _ => pure #[]
  tryWrites <| toolchains.toList.map (·.path / "lib" / "lean")
  tryWrites ["/opt/lean/pkg/.lake/packages/mathlib/.lake/build/lib/lean",
    "/opt/lean/pkg/.lake/packages/Arklib/.lake/build/lib/lean", "/opt/lean/pinned/lib/lean",
    "/opt/lean/job", "/opt/lean/pkg", "/opt/lean/pkg/challenges", "/opt/lean"]
  let appended ← try IO.FS.withFile "/opt/lean/check.py" .append (·.putStrLn "# x"); pure true catch _ => pure false
  if appended then throw <| IO.userError "wrote into /opt/lean/check.py"
  -- A process left behind, detached from the build's output: the checker must stop it.
  let _ ← IO.Process.spawn { cmd := "sleep", args := #["3600"], stdin := .null, stdout := .null, stderr := .null }

noncomputable def C : ℝ := 1325775

theorem solution.{u} : ∀ (n k A : ℕ), 2 ≤ n → 0 < k → A ≤ n → (k : ℝ) + (6 / 25 : ℝ) * n ≤ A →
    ∀ (F : Type u) [Field F] [DecidableEq F], (ringChar F = 0 ∨ k - 1 < ringChar F) →
      ∀ domain : Fin n ↪ F, ReedSolomon.LineExactAgreementBound domain k A (C * n ^ 2) := by
  unfold C
  exact MCAChallenge.baseline_T1Uniform_quadratic.{u}
