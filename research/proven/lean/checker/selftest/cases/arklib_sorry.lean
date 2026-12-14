import MCAChallenge

-- `MvPolynomial.basis` (ArkLib/Data/MvPolynomial/Interpolation.lean) is one of the two declarations
-- in ArkLib's part that MCAChallenge imports whose value is `sorry`. This theorem names it, so it
-- rests on `sorryAx`; the build prints that warning for ArkLib, never for this file.
theorem rests_on_arklib_gap : (MvPolynomial.basis : ℝ) = MvPolynomial.basis := rfl
