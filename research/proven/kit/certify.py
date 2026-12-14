#!/usr/bin/env python3
"""Certify bad challenges from the definition, over a prime field. Standard library only.

A line is a pair of received words f, g on a domain of n distinct points of F_p. A challenge z is
bad at agreement A if some polynomial P of degree below k agrees with f + z g on at least A points
S, while f and g are not both interpolable by polynomials of degree below k on the whole of S.

Usage: python3 certify.py instance.json
The instance lists p, k, A, domain, f, g and challenges. Each challenge gives z and a witness: at
most k points (indices) that determine P; more would allow a degree k or above. The checker rebuilds P, finds the full agreement set, checks
|S| >= A, checks the joint interpolability on S, and reports distinct bad z. Exit code 1 if any
listed challenge fails.

For large n, list each distinct witness once in "witness_sets" and give a challenge's witness as
its index there (the bulletin's proven/BadChallengeInstance@2): at n = 1024 that is tens of KiB
instead of megabytes. For n in the thousands, give each witness as a hex bitmask over the domain in
"witness_masks" (bit i of the number is domain index i) and list each witness's z together, as
{"witness": index, "z": [...]} (@3). All three forms certify the same way. The report also counts
the certified challenges whose agreement set has at least A + 1 points.

Cost: interpolation is O(k^2) through the master product prod (X - x_j) and one synthetic
division per point, and a witness shared by many challenges is interpolated once (P = F + z G,
with F and G the interpolants of f and g on it), so an instance with n = 256 and hundreds of
challenges certifies in seconds (2026-10-14, a participant's suggestion).
"""
import json, sys


# Sorenson & Webster (2017): Miller-Rabin with the first 12 prime bases (2..37) is proven
# deterministic (zero strong pseudoprimes) for every integer strictly below this bound (> 2^81).
MAX_DETERMINISTIC_PRIME = 3_317_044_064_679_887_385_961_981


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def is_prime(p: int) -> bool:
    """Deterministic primality test (exact for all p < MAX_DETERMINISTIC_PRIME; raises ValueError above)."""
    if not _is_int(p) or p < 2:
        return False
    if p >= MAX_DETERMINISTIC_PRIME:
        raise ValueError(f"p exceeds deterministic primality bound ({MAX_DETERMINISTIC_PRIME})")
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61)
    for q in small:
        if p == q:
            return True
        if p % q == 0:
            return False
    if p < 67 * 67:
        return True
    d = p - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    bases = (2, 7, 61) if p < (1 << 32) else (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for a in bases:
        if a >= p:
            continue
        x = pow(a, d, p)
        if x == 1 or x == p - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % p
            if x == p - 1:
                break
        else:
            return False
    return True


def inv(a, p):
    return pow(a, p - 2, p)


def master_product(xs, p):
    """Coefficients (low to high) of prod (X - x) over the points."""
    poly = [1]
    for x in xs:
        new = [0] * (len(poly) + 1)
        for t, a in enumerate(poly):
            new[t + 1] = (new[t + 1] + a) % p
            new[t] = (new[t] - a * x) % p
        poly = new
    return poly


def divide_by_root(poly, x, p):
    """Coefficients of poly / (X - x) by synthetic division, for a poly that vanishes at x."""
    k = len(poly) - 1
    quotient = [0] * k
    carry = 0
    for t in range(k, 0, -1):
        carry = (poly[t] + carry * x) % p
        quotient[t - 1] = carry
    return quotient


def lagrange_basis(xs, p):
    """For each point, the numerator prod_{j != i} (X - x_j) and the inverse of its value at x_i."""
    master = master_product(xs, p)
    basis = []
    for x in xs:
        numerator = divide_by_root(master, x, p)
        basis.append((numerator, inv(evaluate(numerator, x, p), p)))
    return basis


def combine(basis, ys, p):
    """The interpolant's coefficients from a Lagrange basis and the values at its points."""
    coeffs = [0] * len(basis)
    for (numerator, scale), y in zip(basis, ys):
        f = y * scale % p
        if f == 0:
            continue
        for t, a in enumerate(numerator):
            coeffs[t] = (coeffs[t] + a * f) % p
    return coeffs


def interpolate(xs, ys, p):
    """Coefficients (low to high) of the polynomial of degree < len(xs) through the points."""
    return combine(lagrange_basis(xs, p), ys, p)


def evaluate(coeffs, x, p):
    v = 0
    for a in reversed(coeffs):
        v = (v * x + a) % p
    return v


def interpolable(points, values, k, p):
    """Does some polynomial of degree < k take these values on these points?"""
    if len(points) <= k:
        return True
    c = interpolate(points[:k], values[:k], p)
    return all(evaluate(c, x, p) == y for x, y in zip(points[k:], values[k:]))


def expand(inst):
    """@3's compact form as @2: each mask's set bits a witness, each group's z a challenge."""
    if "witness_masks" not in inst:
        return inst
    sets = []
    for mask in inst["witness_masks"]:
        value = int(mask, 16)
        sets.append([i for i in range(value.bit_length()) if value >> i & 1])
    challenges = [{"z": z, "witness": group["witness"]} for group in inst["challenges"] for z in group["z"]]
    rest = {key: value for key, value in inst.items() if key != "witness_masks"}
    return {**rest, "witness_sets": sets, "challenges": challenges}


def check(inst, strict=None):
    """The distinct bad z and the failures. Given a set, strict collects the bad z whose agreement
    set has at least A + 1 points."""
    inst = expand(inst)
    p, k, A = inst["p"], inst["k"], inst["A"]
    dom, f, g = inst["domain"], inst["f"], inst["g"]
    if not is_prime(p):
        raise ValueError("p must be prime")
    if not (isinstance(dom, (list, tuple)) and isinstance(f, (list, tuple)) and isinstance(g, (list, tuple))):
        raise ValueError("domain must be distinct, words of length n")
    n = len(dom)
    if not (_is_int(k) and _is_int(A) and 1 <= k <= A <= n):
        raise ValueError("parameters must satisfy 1 <= k <= A <= n")
    if len(f) != n or len(g) != n:
        raise ValueError("domain must be distinct, words of length n")
    if not (all(_is_int(x) and 0 <= x < p for x in dom)
            and all(_is_int(x) and 0 <= x < p for x in f)
            and all(_is_int(x) and 0 <= x < p for x in g)):
        raise ValueError("domain, f and g entries must lie in [0, p - 1]")
    if len(set(dom)) != n:
        raise ValueError("domain must be distinct, words of length n")
    # Post-validation invariants relied upon below:
    # - p is a deterministically verified prime (< MAX_DETERMINISTIC_PRIME), so F_p is a field and
    #   inv(x, p) is exact for every nonzero x (Lagrange denominators are nonzero because dom is distinct).
    # - 1 <= k <= A <= n and every entry of dom, f, g is a canonical int in [0, p - 1], so
    #   F_dom[i] == f[i] and G_dom[i] == g[i] compare exact field representatives without reduction skew.
    bad, failures = set(), []
    # Per witness: F and G through f and g on it, evaluated on the whole domain. For a challenge z
    # the polynomial through f + z g on the witness is F + z G, interpolation being linear.
    witnesses = {}
    # Per agreement set: whether f and g are each interpolable on it, shared between challenges.
    explained = {}
    sets = inst.get("witness_sets")
    for ch in inst["challenges"]:
        raw_z, witness = ch["z"], ch["witness"]
        if not (_is_int(raw_z) and 0 <= raw_z < p):
            failures.append((raw_z if _is_int(raw_z) else 0, "challenge z must lie in [0, p - 1]"))
            continue
        z = raw_z
        if _is_int(witness):
            witness = sets[witness] if sets is not None and 0 <= witness < len(sets) else []
        if (not isinstance(witness, (list, tuple))
                or not 0 < len(witness) <= k
                or any(not (_is_int(i) and 0 <= i < n) for i in witness)
                or len(set(witness)) != len(witness)):
            failures.append((z, "the witness must be at most k distinct indices"))
            continue
        key = tuple(witness)
        if key not in witnesses:
            basis = lagrange_basis([dom[i] for i in witness], p)
            F = combine(basis, [f[i] for i in witness], p)
            G = combine(basis, [g[i] for i in witness], p)
            witnesses[key] = ([evaluate(F, x, p) for x in dom], [evaluate(G, x, p) for x in dom])
        F_dom, G_dom = witnesses[key]
        S = [i for i in range(n) if (F_dom[i] + z * G_dom[i]) % p == (f[i] + z * g[i]) % p]
        if len(S) < A:
            failures.append((z, "agreement %d < %d" % (len(S), A)))
            continue
        if len(witness) == k:
            # S holds the witness, and a polynomial of degree < k through k of its points is F
            # (or G) itself: f and g are interpolable on S exactly when F and G agree with them there.
            joint = all(F_dom[i] == f[i] and G_dom[i] == g[i] for i in S)
        else:
            agreement = tuple(S)
            if agreement not in explained:
                pts = [dom[i] for i in S]
                explained[agreement] = (interpolable(pts, [f[i] for i in S], k, p)
                                        and interpolable(pts, [g[i] for i in S], k, p))
            joint = explained[agreement]
        if joint:
            failures.append((z, "explained: f and g are jointly interpolable on S"))
            continue
        bad.add(z)
        if strict is not None and len(S) > A:
            strict.add(z)
    return bad, failures


def cli(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print("Usage: python3 certify.py instance.json", file=sys.stderr)
        return 2
    with open(argv[0]) as fh:
        inst = expand(json.load(fh))
    strict = set()
    bad, failures = check(inst, strict)
    n, k, A = len(inst["domain"]), inst["k"], inst["A"]
    print(json.dumps({"n": n, "k": k, "A": A, "rate": round(k / n, 4), "gap": round((A - k) / n, 4),
                      "listed": len(inst["challenges"]), "certified_distinct_bad": len(bad),
                      "certified_at_A_plus_1": len(strict),
                      "per_n": round(len(bad) / n, 3), "failures": failures[:5], "n_failures": len(failures)}))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(cli())
