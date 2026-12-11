// What the bulletin checks in a typed object when a post attaches it. Both checks are pure functions
// of the blob's bytes, so their results are stored once per blob id (migration 0048).
//
// certifyInstance: the starter kit's certify.py (research/proven/kit) for primes below 2^31: each
// challenge's polynomial agrees with f + z g on at least A points, and f and g are not jointly
// interpolable there. The counts match the kit's on the same instance.
// fingerprintFamily: invariants of a family of index sets that no relabelling of the subgroup by
// x -> a x + b (a odd) changes, and, when it is small enough, its canonical form under those maps.

type Instance = { p: number; k: number; A: number; domain: number[]; f: number[]; g: number[];
  challenges: { z: number; witness: number[] }[] };

// proven/BadChallengeInstance@2 lists each witness once and names it by index; certification reads
// it as @1 with the challenges sharing their witness arrays. An index past the table is a witness
// of no points, which certification refuses like any malformed witness.
export function expandWitnesses(instance: Omit<Instance, "challenges"> & {
  witness_sets: number[][]; challenges: { z: number; witness: number }[] }): Instance {
  const { witness_sets: sets, challenges, ...rest } = instance;
  return { ...rest, challenges: challenges.map(({ z, witness }) => ({ z, witness: sets[witness] ?? [] })) };
}

// proven/BadChallengeInstance@3 is @2 for n in the thousands: each distinct witness is a bitmask
// over the domain in hex, where bit i of the number is domain index i, and each challenge group
// names its witness and lists its z. It certifies as @1 with the challenges expanded in order.
export function expandMasks(instance: Omit<Instance, "challenges"> & {
  witness_masks: string[]; challenges: { witness: number; z: number[] }[] }): Instance {
  const { witness_masks: masks, challenges, ...rest } = instance;
  const sets = masks.map((mask) => {
    const indices: number[] = [];
    for (let digit = 0; digit < mask.length; digit += 1) {
      const nibble = parseInt(mask[mask.length - 1 - digit], 16);
      for (let bit = 0; bit < 4; bit += 1) if (nibble & (1 << bit)) indices.push(4 * digit + bit);
    }
    return indices;
  });
  return { ...rest, challenges: challenges.flatMap(({ witness, z }) => z.map((value) => ({ z: value, witness: sets[witness] ?? [] }))) };
}

// Bump when certification validation rules tighten so cached pre-fix rows are recomputed on reattach.
export const CHECKER_VERSION = 2;

// strict: the certified challenges whose agreement set has at least A + 1 points.
export type Certification = { status: "CERTIFIED" | "TOO_LARGE"; p: number; n: number; k: number; A: number;
  listed: number; certified: number; strict: number; failures: number; first_failures: [number, string][];
  code?: "RS" | "Circle"; checker_version?: number };

// Field operations for a prime below 2^31 in exact double arithmetic: a product is split so that
// no intermediate reaches 2^53. A reduction divides once, as fmod costs several times more.
// x mod p for 0 <= x < 2^52: the rounded quotient is off by at most one, then corrected.
function reduce(x: number, p: number): number {
  const r = x - Math.floor(x / p) * p;
  return r < 0 ? r + p : r >= p ? r - p : r;
}

// a + b mod p for a < p and b <= p.
function add(a: number, b: number, p: number): number {
  const s = a + b;
  return s >= p ? s - p : s;
}

function mul(a: number, b: number, p: number): number {
  return reduce(reduce(a * (b >>> 16), p) * 65536 + a * (b & 0xffff), p);
}

// Trial division: at most 23,170 odd divisors below 2^31.
function prime(p: number): boolean {
  if (p < 4) return p >= 2;
  if (p % 2 === 0) return false;
  for (let divisor = 3; divisor * divisor <= p; divisor += 2) if (p % divisor === 0) return false;
  return true;
}

function power(base: number, exponent: number, p: number): number {
  let result = 1;
  let square = base % p;
  let rest = exponent;
  while (rest > 0) {
    if (rest % 2 === 1) result = mul(result, square, p);
    square = mul(square, square, p);
    rest = Math.floor(rest / 2);
  }
  return result;
}

function evaluate(coeffs: number[], x: number, p: number): number {
  let value = 0;
  for (let position = coeffs.length - 1; position >= 0; position -= 1) {
    value = add(mul(value, x, p), coeffs[position], p);
  }
  return value;
}

// Coefficients through the points by the master product and one synthetic division per point.
function interpolator(xs: number[], p: number): (ys: number[]) => number[] {
  let master = [1];
  for (const x of xs) {
    const next = new Array<number>(master.length + 1).fill(0);
    for (let t = 0; t < master.length; t += 1) {
      next[t + 1] = add(next[t + 1], master[t], p);
      next[t] = add(next[t], p - mul(master[t], x, p), p);
    }
    master = next;
  }
  const basis = xs.map((x) => {
    const quotient = new Array<number>(xs.length).fill(0);
    let carry = 0;
    for (let t = xs.length; t > 0; t -= 1) {
      carry = add(master[t], mul(carry, x, p), p);
      quotient[t - 1] = carry;
    }
    return { quotient, scale: power(evaluate(quotient, x, p), p - 2, p) };
  });
  return (ys) => {
    const coeffs = new Array<number>(xs.length).fill(0);
    basis.forEach(({ quotient, scale }, position) => {
      const factor = mul(ys[position] % p, scale, p);
      if (factor === 0) return;
      for (let t = 0; t < quotient.length; t += 1) coeffs[t] = add(coeffs[t], mul(quotient[t], factor, p), p);
    });
    return coeffs;
  };
}

function interpolable(points: number[], values: number[], k: number, p: number): boolean {
  if (points.length <= k) return true;
  const coeffs = interpolator(points.slice(0, k), p)(values.slice(0, k));
  for (let position = k; position < points.length; position += 1) {
    if (evaluate(coeffs, points[position], p) !== values[position]) return false;
  }
  return true;
}

// A domain of s w^j for j < n with n a power of two, a coset of the subgroup of order n in order (the
// kit builds the subgroup itself): there a polynomial of degree below n is evaluated at every point
// by one number-theoretic transform instead of n Horner evaluations.
type Coset = { shift: number; omega: number };

function coset(domain: number[], p: number): Coset | null {
  const n = domain.length;
  if (n < 2 || (n & (n - 1)) !== 0) return null;
  const shift = domain[0] % p;
  if (shift === 0) return null;
  const omega = mul(domain[1] % p, power(shift, p - 2, p), p);
  let x = shift;
  for (const point of domain) {
    if (point % p !== x) return null;
    x = mul(x, omega, p);
  }
  return x === shift ? { shift, omega } : null;
}

// The values at s w^j of the polynomial with these coefficients: the transform of c_i s^i.
function transform(coeffs: number[], n: number, { shift, omega }: Coset, p: number): number[] {
  const values = new Array<number>(n).fill(0);
  let reversed = 0;
  let scale = 1;
  for (let i = 0; i < n; i += 1) {
    if (i < coeffs.length) {
      values[reversed] = mul(coeffs[i], scale, p);
      scale = mul(scale, shift, p);
    }
    let bit = n >> 1;
    while (reversed & bit) { reversed ^= bit; bit >>= 1; }
    reversed |= bit;
  }
  for (let length = 2; length <= n; length <<= 1) {
    const step = power(omega, n / length, p);
    for (let start = 0; start < n; start += length) {
      let twiddle = 1;
      for (let j = start; j < start + length / 2; j += 1) {
        const u = values[j];
        const v = mul(values[j + length / 2], twiddle, p);
        values[j] = add(u, v, p);
        values[j + length / 2] = add(u, p - v, p);
        twiddle = mul(twiddle, step, p);
      }
    }
  }
  return values;
}

// The certification's cost in field products, so a blob too large for a request is reported as such:
// per distinct witness about 4.5 k^2 to interpolate f and g and 2 n k to evaluate them (2 n log n
// on a coset domain), and 2 n per challenge. The seven largest instances, 7,408 challenges over 226
// witnesses at n = 1,024, k = 512 the largest (519 million), certified again on 2026-10-23 in 8 to
// 13 s each at the edge, where the Worker may spend 120 s of CPU (wrangler.jsonc). 680 million is
// about 16 s of one core, and fits 110 witnesses and 19,580 challenges at n = 2,048, k = 1,024 on a
// coset domain (604 million, 14 s on 2026-10-29).
const WORK_BUDGET = 680_000_000;

export function certifyInstance(instance: Instance): Certification {
  const { p, k, A, domain, f, g, challenges } = instance;
  const n = domain.length;
  const base = { p, n, k, A, listed: challenges.length, checker_version: CHECKER_VERSION };
  const refuse = (reason: string): Certification => ({
    ...base, status: "CERTIFIED", certified: 0, strict: 0, failures: challenges.length,
    first_failures: [[0, reason]],
  });
  if (!Number.isSafeInteger(p) || p < 2) {
    return refuse("p must be prime");
  }
  if (p >= 2 ** 31) {
    return refuse("p must be below 2^31");
  }
  if (!prime(p)) {
    return refuse("p must be prime");
  }
  if (!Number.isInteger(k) || !Number.isInteger(A) || k < 1 || A < k || A > n) {
    return refuse("parameters must satisfy 1 <= k <= A <= n");
  }
  if (f.length !== n || g.length !== n) {
    return refuse("domain must be distinct, words of length n");
  }
  const inField = (value: number) => Number.isInteger(value) && value >= 0 && value < p;
  if (!domain.every(inField) || !f.every(inField) || !g.every(inField)) {
    return refuse("domain, f and g entries must lie in [0, p - 1]");
  }
  if (new Set(domain).size !== n) {
    return refuse("domain must be distinct, words of length n");
  }
  // Post-validation invariants relied upon by coset(), interpolator(), transform(), and add()/mul():
  // - p is a prime < 2^31 (exact double arithmetic, nonzero field inverses via Fermat's little theorem).
  // - 1 <= k <= A <= n; domain, f, g all have length n with canonical integer entries in [0, p - 1],
  //   and domain points are distinct mod p, so Lagrange interpolation is exact and Fd[i] === f[i]
  //   compares canonical field elements with no unreduced-representative skew.
  // A witness shared by many challenges (always so for @2) is keyed once.
  const keys = new Map<number[], string>();
  const keyOf = (witness: number[]) => {
    let key = keys.get(witness);
    if (key === undefined) keys.set(witness, key = witness.join(","));
    return key;
  };
  const witnesses = new Set(challenges.map(({ witness }) => keyOf(witness)));
  // p is prime and domain points are distinct elements of F_p, so interpolation is exact.
  const domainCoset = coset(domain, p);
  const evaluation = domainCoset ? 2 * n * Math.log2(n) : 2 * n * k;
  let work = witnesses.size * (4.5 * k * k + evaluation) + challenges.length * 2 * n;
  if (work > WORK_BUDGET) {
    return { ...base, status: "TOO_LARGE", certified: 0, strict: 0, failures: 0, first_failures: [] };
  }
  const valuesOf = (coeffs: number[]) => (domainCoset ? transform(coeffs, n, domainCoset, p)
    : domain.map((x) => evaluate(coeffs, x, p)));
  const evaluated = new Map<string, [number[], number[]]>();
  const explained = new Map<string, boolean>();
  const bad = new Set<number>();
  const strict = new Set<number>();
  const failures: [number, string][] = [];
  for (const { z: raw, witness } of challenges) {
    if (!inField(raw)) {
      failures.push([Number.isFinite(raw) ? raw : 0, "challenge z must lie in [0, p - 1]"]);
      continue;
    }
    const z = raw;
    if (witness.length === 0 || witness.length > k || new Set(witness).size !== witness.length
        || witness.some((index) => !Number.isInteger(index) || index < 0 || index >= n)) {
      failures.push([z, "the witness must be at most k distinct indices"]);
      continue;
    }
    const key = keyOf(witness);
    let pair = evaluated.get(key);
    if (!pair) {
      const interpolate = interpolator(witness.map((index) => domain[index]), p);
      const F = interpolate(witness.map((index) => f[index]));
      const G = interpolate(witness.map((index) => g[index]));
      // Interpolation over F_p is exact, so the interpolants equal the words at their own points.
      const own = new Set(witness);
      const [Fv, Gv] = [valuesOf(F), valuesOf(G)];
      pair = [Fv.map((value, index) => own.has(index) ? f[index] : value),
              Gv.map((value, index) => own.has(index) ? g[index] : value)];
      evaluated.set(key, pair);
    }
    const [Fd, Gd] = pair;
    const S: number[] = [];
    for (let index = 0; index < n; index += 1) {
      if (add(Fd[index], mul(z, Gd[index], p), p) === add(f[index], mul(z, g[index], p), p)) S.push(index);
    }
    if (S.length < A) {
      failures.push([z, `agreement ${S.length} < ${A}`]);
      continue;
    }
    let joint: boolean;
    if (witness.length === k) {
      joint = S.every((index) => Fd[index] === f[index] && Gd[index] === g[index]);
    } else {
      const agreement = S.join(",");
      if (!explained.has(agreement)) {
        // Charge the two interpolable() checks only on explained-cache misses so shared agreement
        // sets stay within budget while distinct short-witness checks still fail closed.
        work += 9 * k * k + 2 * (n - k) * k;
        if (work > WORK_BUDGET) {
          return { ...base, status: "TOO_LARGE", certified: 0, strict: 0, failures: 0, first_failures: [] };
        }
        const points = S.map((index) => domain[index]);
        explained.set(agreement, interpolable(points, S.map((index) => f[index]), k, p)
          && interpolable(points, S.map((index) => g[index]), k, p));
      }
      joint = explained.get(agreement) as boolean;
    }
    if (joint) {
      failures.push([z, "explained: f and g are jointly interpolable on S"]);
      continue;
    }
    bad.add(z);
    if (S.length > A) strict.add(z);
  }
  return { ...base, status: "CERTIFIED", certified: bad.size, strict: strict.size, failures: failures.length,
           first_failures: failures.slice(0, 5) };
}

type Family = { domain_order: number; sets: number[][] };

export type Fingerprint = { fingerprint: string; canonical: boolean;
  invariants: { domain_order: number; sizes: [number, number][]; intersections: [number, number][] } };

// A multiset as sorted [value, count] pairs.
function multiset(values: number[]): [number, number][] {
  const counts = new Map<number, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts.entries()].sort((left, right) => left[0] - right[0]);
}

// Each set as sorted distinct indices modulo the domain order.
function normalized(family: Family): number[][] {
  return family.sets.map((set) => [...new Set(set.map((index) => index % family.domain_order))]
    .sort((left, right) => left - right));
}

const CANONICAL_BUDGET = 20_000_000;

export async function fingerprintFamily(family: Family): Promise<Fingerprint> {
  const n = family.domain_order;
  const sets = normalized(family);
  const sizes = multiset(sets.map((set) => set.length));
  const shared: number[] = [];
  for (let r = 0; r < sets.length; r += 1) {
    const members = new Set(sets[r]);
    for (let s = r + 1; s < sets.length; s += 1) shared.push(sets[s].filter((index) => members.has(index)).length);
  }
  const intersections = multiset(shared);
  const invariants = { domain_order: n, sizes, intersections };
  // The canonical form: the least sorted image of the family over every affine map with a odd,
  // when the domain order is a power of two and the work fits a request.
  const total = sets.reduce((sum, set) => sum + set.length, 0);
  const powerOfTwo = n > 0 && (n & (n - 1)) === 0;
  let canonical: string | null = null;
  if (powerOfTwo && n * (n / 2) * Math.max(total, 1) <= CANONICAL_BUDGET) {
    for (let a = 1; a < n; a += 2) {
      for (let b = 0; b < n; b += 1) {
        const image = sets.map((set) => set.map((index) => (a * index + b) % n).sort((left, right) => left - right).join("."))
          .sort().join("|");
        if (canonical === null || image < canonical) canonical = image;
      }
    }
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(
    JSON.stringify({ invariants, canonical })));
  return { fingerprint: Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join(""),
           canonical: canonical !== null, invariants };
}


// ---- The native Circle code over M31 (research/proven/kit/certify_circle.py) ----------------------
//
// K = F_{M31^2} = F_p[i] / (i^2 + 1), elements [a, b] = a + b i. The domain is n points z = x + i y on
// the circle x^2 + y^2 = 1 with z^n = eta (the subgroup, eta = 1, or Stwo's twin coset, eta = -1).
// A word w is a codeword iff z^(k/2) w(z) = P(z) on the domain for a polynomial P of degree at most k
// with P[0] + P[k] = 0: Stwo's k-dimensional Circle-FFT space after multiplication by z^(k/2)
// (thread bt1_b556b712). On the circle z^(-1) = conj(z). The bad-challenge definition is the kit's
// with this code in place of Reed-Solomon; the counts match certify_circle.py on the same instance.

export const M31 = 2_147_483_647;
type K = [number, number];
const KZ: K = [0, 0];
const KO: K = [1, 0];
const kadd = (a: K, b: K): K => [add(a[0], b[0], M31), add(a[1], b[1], M31)];
const ksub = (a: K, b: K): K => [add(a[0], M31 - b[0], M31), add(a[1], M31 - b[1], M31)];
const kmul = (a: K, b: K): K => [add(mul(a[0], b[0], M31), M31 - mul(a[1], b[1], M31), M31),
  add(mul(a[0], b[1], M31), mul(a[1], b[0], M31), M31)];
const kconj = (a: K): K => [a[0], a[1] === 0 ? 0 : M31 - a[1]];
const keq = (a: K, b: K) => a[0] === b[0] && a[1] === b[1];
function kinv(a: K): K {
  const norm = add(mul(a[0], a[0], M31), mul(a[1], a[1], M31), M31);
  const t = power(norm, M31 - 2, M31);
  return [mul(a[0], t, M31), a[1] === 0 ? 0 : mul(M31 - a[1], t, M31)];
}
function kpow(base: K, exponent: number): K {
  let result: K = KO;
  let square = base;
  let rest = exponent;
  while (rest > 0) {
    if (rest % 2 === 1) result = kmul(result, square);
    square = kmul(square, square);
    rest = Math.floor(rest / 2);
  }
  return result;
}
function keval(coeffs: K[], z: K): K {
  let value: K = KZ;
  for (let t = coeffs.length - 1; t >= 0; t -= 1) value = kadd(kmul(value, z), coeffs[t]);
  return value;
}
// Interpolation over K through the master product and one synthetic division per point.
function kinterpolator(zs: K[]): (ys: K[]) => K[] {
  let master: K[] = [KO];
  for (const z of zs) {
    const next: K[] = new Array(master.length + 1).fill(null).map(() => [0, 0] as K);
    for (let t = 0; t < master.length; t += 1) {
      next[t + 1] = kadd(next[t + 1], master[t]);
      next[t] = ksub(next[t], kmul(master[t], z));
    }
    master = next;
  }
  const basis = zs.map((z) => {
    const quotient: K[] = new Array(zs.length).fill(null).map(() => [0, 0] as K);
    let carry: K = KZ;
    for (let t = zs.length; t > 0; t -= 1) {
      carry = kadd(master[t], kmul(carry, z));
      quotient[t - 1] = carry;
    }
    return { quotient, scale: kinv(keval(quotient, z)) };
  });
  return (ys) => {
    const coeffs: K[] = new Array(zs.length).fill(null).map(() => [0, 0] as K);
    basis.forEach(({ quotient, scale }, position) => {
      const factor = kmul(ys[position], scale);
      if (factor[0] === 0 && factor[1] === 0) return;
      for (let t = 0; t < quotient.length; t += 1) coeffs[t] = kadd(coeffs[t], kmul(quotient[t], factor));
    });
    return coeffs;
  };
}
// P of degree at most k with P[0] + P[k] = 0 through k points of a word, or null when the points
// do not determine one: P = a_0 (1 - z^k) + S, S of degree below k with S(0) = 0, found from the
// interpolants L_c of z^(k/2) w(z) and L_v of 1 - z^k as a_0 = L_c(0) / L_v(0).
function circleInterpolant(zs: K[], values: K[], k: number, at: (ys: K[]) => K[]): K[] | null {
  const Lc = at(values.map((v, i) => kmul(v, kpow(zs[i], k / 2))));
  const Lv = at(zs.map((z) => ksub(KO, kpow(z, k))));
  if (Lv[0][0] === 0 && Lv[0][1] === 0) return null;
  const a0 = kmul(Lc[0], kinv(Lv[0]));
  const P: K[] = new Array(k + 1).fill(null).map(() => [0, 0] as K);
  for (let t = 0; t < k; t += 1) P[t] = ksub(Lc[t], kmul(a0, Lv[t]));
  P[0] = kadd(P[0], a0);
  P[k] = ksub(P[k], a0);
  return P;
}
const circleValues = (P: K[], domain: K[], k: number) => domain.map((z) => kmul(keval(P, z), kpow(kconj(z), k / 2)));

export type CircleInstance = { field: number; k: number; A: number; eta: number; domain_xy: [number, number][];
  f: number[]; g: number[]; challenges: { z: number; witness: number[] }[] };

export function certifyCircleInstance(instance: CircleInstance): Certification {
  const { k, A, domain_xy, f, g, challenges } = instance;
  const n = domain_xy.length;
  const base = { p: M31, n, k, A, listed: challenges.length, code: "Circle" as const, checker_version: CHECKER_VERSION };
  const refuse = (why: string): Certification => ({ ...base, status: "CERTIFIED", certified: 0, strict: 0,
    failures: challenges.length, first_failures: [[0, why]] });
  if (instance.field !== M31) return refuse("the field is M31");
  if (f.length !== n || g.length !== n) return refuse("words of length n");
  if (!Number.isInteger(k) || !Number.isInteger(A) || !(0 < k && k < A && A <= n && k % 2 === 0)) {
    return refuse("need 0 < k < A <= n with k even");
  }
  const inM31 = (value: number) => Number.isInteger(value) && value >= 0 && value < M31;
  if (!domain_xy.every((pt) => Array.isArray(pt) && pt.length === 2 && inM31(pt[0]) && inM31(pt[1]))
      || !f.every(inM31) || !g.every(inM31)) {
    return refuse("domain, f and g entries must lie in [0, M31 - 1]");
  }
  const domain: K[] = domain_xy.map(([x, y]) => [x, y]);
  if (domain.some(([x, y]) => add(mul(x, x, M31), mul(y, y, M31), M31) !== 1)) return refuse("a domain point is not on the circle");
  if (new Set(domain.map(([x, y]) => `${x},${y}`)).size !== n) return refuse("domain points must be distinct");
  if (instance.eta !== undefined && instance.eta !== 1 && instance.eta !== -1) return refuse("eta must be 1 or -1");
  const eta: K = instance.eta === -1 ? [M31 - 1, 0] : [1, 0];
  if (domain.some((z) => !keq(kpow(z, n), eta))) return refuse("every domain point must satisfy z^n = eta");
  // Post-validation invariants: every coordinate of domain, f, and g is a canonical integer in
  // [0, M31 - 1], domain points are distinct on C(F_M31) with z^n = eta (eta in {1, -1}), and
  // 0 < k < A <= n with k even, so K-field arithmetic and circle interpolation operate on exact elements.
  const keys = new Map<number[], string>();
  const keyOf = (witness: number[]) => {
    let key = keys.get(witness);
    if (key === undefined) keys.set(witness, key = witness.join(","));
    return key;
  };
  const witnesses = new Set(challenges.map(({ witness }) => keyOf(witness)));
  // Four field products per K product: three interpolations and two evaluations per witness.
  const work = witnesses.size * (3 * 4.5 * k * k * 4 + 2 * n * k * 4) + challenges.length * 2 * n * 4;
  if (work > WORK_BUDGET) {
    return { ...base, status: "TOO_LARGE", certified: 0, strict: 0, failures: 0, first_failures: [] };
  }
  const fk: K[] = f.map((v) => [v, 0]);
  const gk: K[] = g.map((v) => [v, 0]);
  const cache = new Map<string, { wf: K[]; wg: K[] } | null>();
  const bad = new Set<number>();
  const strict = new Set<number>();
  const failures: [number, string][] = [];
  for (const { z, witness } of challenges) {
    if (!inM31(z)) {
      failures.push([Number.isFinite(z) ? z : 0, "challenge z must lie in [0, M31 - 1]"]);
      continue;
    }
    const zr = z;
    if (witness.length !== k || new Set(witness).size !== k || witness.some((i) => !Number.isInteger(i) || i < 0 || i >= n)) {
      failures.push([zr, "the witness must be k distinct domain indices"]);
      continue;
    }
    const key = keyOf(witness);
    if (!cache.has(key)) {
      const zs = witness.map((i) => domain[i]);
      const at = kinterpolator(zs);
      const Pf = circleInterpolant(zs, witness.map((i) => fk[i]), k, at);
      const Pg = circleInterpolant(zs, witness.map((i) => gk[i]), k, at);
      cache.set(key, Pf && Pg ? { wf: circleValues(Pf, domain, k), wg: circleValues(Pg, domain, k) } : null);
    }
    const pair = cache.get(key);
    if (!pair) {
      failures.push([zr, "the witness does not determine a codeword (L_v(0) = 0)"]);
      continue;
    }
    const zk: K = [zr, 0];
    const S: number[] = [];
    for (let i = 0; i < n; i += 1) {
      if (keq(kadd(pair.wf[i], kmul(zk, pair.wg[i])), kadd(fk[i], kmul(zk, gk[i])))) S.push(i);
    }
    if (S.length < A) {
      failures.push([zr, `agreement ${S.length} < ${A}`]);
      continue;
    }
    // The witness lies in S and determines the codeword through it (L_v(0) = 1 + M(0) != 0, so no
    // nonzero codeword vanishes on its k points): f and g are codewords on S exactly when the
    // witness's own codewords agree with them on all of S. Interpolating once per agreement set
    // instead ran past the Worker's CPU limit at n = 1,024 (HTTP 503 on the post, 2026-10-31).
    if (S.every((i) => keq(pair.wf[i], fk[i]) && keq(pair.wg[i], gk[i]))) {
      failures.push([zr, "explained: f and g are both Circle codewords on S"]);
      continue;
    }
    bad.add(zr);
    if (S.length >= A + 1) strict.add(zr);
  }
  return { ...base, status: "CERTIFIED", certified: bad.size, strict: strict.size, failures: failures.length,
           first_failures: failures.slice(0, 5) };
}

// proven/CircleBadChallengeInstance@1 names a witness by index into witness_sets or lists it; both
// certify alike. An index past the table is a witness of no points, refused like any malformed one.
export function expandCircleWitnesses(instance: Omit<CircleInstance, "challenges"> & {
  witness_sets?: number[][]; challenges: { z: number; witness: number | number[] }[] }): CircleInstance {
  const sets = instance.witness_sets ?? [];
  const { witness_sets: _sets, challenges, ...rest } = instance;
  return { ...rest, challenges: challenges.map(({ z, witness }) => ({ z,
    witness: Array.isArray(witness) ? witness : (sets[witness] ?? []) })) };
}
