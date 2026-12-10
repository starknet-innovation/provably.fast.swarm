import MCAChallenge

theorem two_le_double (n : ℕ) (h : 1 ≤ n) : 2 ≤ 2 * n := by omega

private theorem aux : (1 : ℕ) + 1 = 2 := rfl
