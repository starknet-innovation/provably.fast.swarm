//! The units and their reference functions: what a circuit must compute, on which registers, and
//! under which qubit cap (units.json, the same file the platform reads). Register values are
//! little-endian integers: bit i of a value is the register's i-th qubit. A register has a role:
//! "in" (written, must come back as it was), "out" (from zero to the reference), "inout" (written,
//! then the reference) or "bits" (classical bits the circuit may read: written, never read back).
//! A unit that names no roles has every register "in" but the last, "out".
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::Deserialize;
use std::collections::BTreeMap;

pub const UNITS_JSON: &str = include_str!("../units.json");

#[derive(Deserialize)]
struct UnitsFile { units: BTreeMap<String, UnitSpec> }

#[derive(Deserialize, Clone)]
pub struct UnitSpec {
    pub column: String,
    pub kind: String,
    #[serde(default)]
    pub bits: u32,
    #[serde(default)]
    pub modulus: String,
    pub registers: Vec<(String, u32)>,
    #[serde(default)]
    pub roles: Vec<String>,
    /// For a curve y^2 = x^3 + b: its b.
    #[serde(default)]
    pub curve_b: u32,
    pub qubit_cap: u32,
    pub title: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind { ModMul, ModInv, EcAdd, Poseidon2M31, Blake2s }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role { In, Out, InOut, Bits }

#[derive(Clone)]
pub struct Unit {
    pub name: String,
    pub spec: UnitSpec,
    pub kind: Kind,
    pub modulus: BigUint,
    pub roles: Vec<Role>,
}

pub fn units() -> BTreeMap<String, Unit> {
    let file: UnitsFile = serde_json::from_str(UNITS_JSON).expect("units.json");
    file.units.into_iter().map(|(name, spec)| {
        let kind = match spec.kind.as_str() {
            "modmul" => Kind::ModMul, "modinv" => Kind::ModInv, "ecadd" => Kind::EcAdd, "poseidon2_m31" => Kind::Poseidon2M31,
            "blake2s" => Kind::Blake2s, other => panic!("units.json: unknown kind {other}"),
        };
        let modulus = if spec.modulus.is_empty() { BigUint::zero() } else {
            BigUint::parse_bytes(spec.modulus.trim_start_matches("0x").as_bytes(), 16).expect("modulus")
        };
        if matches!(kind, Kind::ModMul | Kind::ModInv | Kind::EcAdd) { assert_eq!(modulus.bits() as u32, spec.bits, "{name}: bits"); }
        // The square root a random point takes, y = (x^3 + b)^((p + 1) / 4), needs p = 3 mod 4.
        if kind == Kind::EcAdd { assert_eq!(&modulus % 4u32, BigUint::from(3u32), "{name}: p mod 4"); }
        let roles: Vec<Role> = if spec.roles.is_empty() {
            (0..spec.registers.len()).map(|i| if i + 1 == spec.registers.len() { Role::Out } else { Role::In }).collect()
        } else {
            spec.roles.iter().map(|r| match r.as_str() {
                "in" => Role::In, "out" => Role::Out, "inout" => Role::InOut, "bits" => Role::Bits,
                other => panic!("units.json: unknown role {other}"),
            }).collect()
        };
        assert_eq!(roles.len(), spec.registers.len(), "{name}: roles");
        (name.clone(), Unit { name, spec, kind, modulus, roles })
    }).collect()
}

pub fn unit(name: &str) -> Option<Unit> { units().remove(name) }

impl Unit {
    /// The registers a shot writes, in order: every one that is not "out".
    pub fn inputs(&self) -> Vec<&(String, u32)> {
        self.spec.registers.iter().zip(&self.roles).filter(|(_, role)| **role != Role::Out).map(|(r, _)| r).collect()
    }

    /// What each register must hold after a shot, in the registers' order: an input as it was, an
    /// output the reference; None for classical bits, which are not read back.
    pub fn expected(&self, inputs: &[BigUint]) -> Vec<Option<BigUint>> {
        let mut given = inputs.iter();
        let mut outputs = self.outputs(inputs).into_iter();
        self.roles.iter().map(|role| match role {
            Role::In => given.next().cloned(),
            Role::Out => outputs.next(),
            Role::InOut => { given.next(); outputs.next() }
            Role::Bits => { given.next(); None }
        }).collect()
    }

    /// The reference values of the "out" and "inout" registers, in order.
    pub fn outputs(&self, inputs: &[BigUint]) -> Vec<BigUint> {
        match self.kind {
            Kind::EcAdd => { let (x, y) = self.chord(inputs); vec![x, y] }
            _ => vec![self.reference(inputs)],
        }
    }

    fn on_curve(&self, x: &BigUint, y: &BigUint) -> bool {
        let p = &self.modulus;
        (y * y) % p == (x * x * x + self.spec.curve_b) % p
    }

    /// P + A by the chord rule, for inputs `validate` passed: x, y, ax, ay.
    fn chord(&self, v: &[BigUint]) -> (BigUint, BigUint) {
        let p = &self.modulus;
        let sub = |a: &BigUint, b: &BigUint| (a + p - b) % p;
        let (x, y, ax, ay) = (&v[0], &v[1], &v[2], &v[3]);
        let lam = (sub(ay, y) * sub(ax, x).modpow(&(p - 2u32), p)) % p;
        let rx = sub(&sub(&((&lam * &lam) % p), x), ax);
        let ry = sub(&((&lam * sub(x, &rx)) % p), y);
        (rx, ry)
    }

    /// A point on the curve from field elements `draw` hands out: x until x^3 + b is a square,
    /// its root, and one more element's low bit for the root's sign.
    pub fn random_point(&self, draw: &mut dyn FnMut() -> BigUint) -> (BigUint, BigUint) {
        let p = &self.modulus;
        loop {
            let x = draw();
            let rhs = (&x * &x * &x + self.spec.curve_b) % p;
            let y = rhs.modpow(&((p + 1u32) / 4u32), p);
            if (&y * &y) % p != rhs || y.is_zero() { continue; }
            return if draw().bit(0) { (x, p - y) } else { (x, y) };
        }
    }

    /// Whether one input vector is in the unit's domain; the reason when it is not.
    pub fn validate(&self, inputs: &[BigUint]) -> Result<(), String> {
        if inputs.len() != self.inputs().len() { return Err("INPUT_COUNT".to_string()); }
        for (value, (name, width)) in inputs.iter().zip(self.inputs()) {
            if value.bits() as u32 > *width { return Err(format!("{name} does not fit {width} bits")); }
        }
        match self.kind {
            Kind::ModMul => {
                if inputs.iter().any(|v| *v >= self.modulus) { return Err("VALUE_NOT_BELOW_MODULUS".to_string()); }
            }
            Kind::ModInv => {
                if inputs[0] >= self.modulus { return Err("VALUE_NOT_BELOW_MODULUS".to_string()); }
                if inputs[0].is_zero() { return Err("ZERO_HAS_NO_INVERSE".to_string()); }
            }
            Kind::EcAdd => {
                if inputs.iter().any(|v| *v >= self.modulus) { return Err("VALUE_NOT_BELOW_MODULUS".to_string()); }
                if !self.on_curve(&inputs[0], &inputs[1]) || !self.on_curve(&inputs[2], &inputs[3]) { return Err("POINT_NOT_ON_CURVE".to_string()); }
                // The chord rule's two exceptions: the same or opposite points, and a sum that
                // lands on A's x (P = -2A), where the slope cannot be undone.
                if inputs[0] == inputs[2] { return Err("POINTS_SHARE_X".to_string()); }
                if self.chord(inputs).0 == inputs[2] { return Err("SUM_SHARES_X".to_string()); }
            }
            Kind::Poseidon2M31 => {
                for i in 0..16 { if element(&inputs[0], i) >= M31 { return Err(format!("state element {i} is not below 2^31 - 1")); } }
            }
            Kind::Blake2s => {}
        }
        Ok(())
    }

    pub fn reference(&self, inputs: &[BigUint]) -> BigUint {
        match self.kind {
            Kind::ModMul => (&inputs[0] * &inputs[1]) % &self.modulus,
            Kind::ModInv => inputs[0].modpow(&(&self.modulus - BigUint::from(2u32)), &self.modulus),
            Kind::EcAdd => self.chord(inputs).0,
            Kind::Poseidon2M31 => {
                let mut state = [0u32; 16];
                for (i, s) in state.iter_mut().enumerate() { *s = element(&inputs[0], i); }
                poseidon2_m31(&mut state);
                let mut out = BigUint::zero();
                for (i, s) in state.iter().enumerate() { out |= BigUint::from(*s) << (31 * i); }
                out
            }
            Kind::Blake2s => {
                let mut message = inputs[0].to_bytes_le();
                message.resize(64, 0);
                BigUint::from_bytes_le(&blake2s_256(message[..64].try_into().unwrap()))
            }
        }
    }

    /// Inputs every circuit is tried on before the random ones: the ends of the range, powers of
    /// two, long carry chains, the values a lazy reduction gets wrong.
    pub fn edge_inputs(&self) -> Vec<Vec<BigUint>> {
        let big = |v: u128| BigUint::from(v);
        let pow = |k: u32| BigUint::one() << k;
        match self.kind {
            Kind::ModMul | Kind::ModInv => {
                let p = &self.modulus;
                let b = self.spec.bits;
                let mut values: Vec<BigUint> = vec![big(0), big(1), big(2), big(3), p - 1u32, p - 2u32, p - 3u32,
                    (p - 1u32) / 2u32, (p + 1u32) / 2u32, pow(b - 1), pow(b - 1) - 1u32, pow(b - 2), pow(b - 2) + 1u32,
                    pow(64) - 1u32, pow(128) - 1u32, pow(192) - 1u32, pow(63), pow(127), pow(191), p - pow(64), p - pow(128),
                    (pow(b) - 1u32) % p, p - pow(b - 2), pow(b - 1) + pow(b - 2)];
                values.retain(|v| v < p);
                values.sort();
                values.dedup();
                if self.kind == Kind::ModInv {
                    values.retain(|v| !v.is_zero());
                    return values.into_iter().map(|v| vec![v]).collect();
                }
                let mut shots = Vec::new();
                for x in &values { for y in &values { shots.push(vec![x.clone(), y.clone()]); } }
                shots
            }
            Kind::EcAdd => {
                // Points at both ends of the x range with both signs of y, every ordered pair of
                // them; then each with its image under x -> w x (w^3 = 1), which has the same y:
                // a flat chord, slope zero.
                let p = &self.modulus;
                let root = |x: &BigUint| {
                    let rhs = (x * x * x + self.spec.curve_b) % p;
                    let y = rhs.modpow(&((p + 1u32) / 4u32), p);
                    ((&y * &y) % p == rhs && !y.is_zero()).then_some(y)
                };
                let mut points: Vec<(BigUint, BigUint)> = Vec::new();
                let walk = |mut x: BigUint, up: bool, count: usize, points: &mut Vec<(BigUint, BigUint)>| {
                    let mut found = 0;
                    while found < count {
                        if let Some(y) = root(&x) { points.push((x.clone(), p - &y)); points.push((x.clone(), y)); found += 1; }
                        x = if up { x + 1u32 } else { x - 1u32 };
                    }
                };
                walk(big(0), true, 6, &mut points);
                walk(p - 1u32, false, 4, &mut points);
                let third = (p - 1u32) / 3u32;
                let w = (2u32..).map(|g| BigUint::from(g).modpow(&third, p)).find(|w| !w.is_one()).unwrap();
                let mut shots = Vec::new();
                for (x, y) in &points { for (ax, ay) in &points { shots.push(vec![x.clone(), y.clone(), ax.clone(), ay.clone()]); } }
                for (x, y) in &points { shots.push(vec![x.clone(), y.clone(), (x * &w) % p, y.clone()]); }
                shots.retain(|s| self.validate(s).is_ok());
                shots
            }
            Kind::Poseidon2M31 => {
                let pack = |f: &dyn Fn(usize) -> u32| {
                    let mut v = BigUint::zero();
                    for i in 0..16 { v |= BigUint::from(f(i)) << (31 * i); }
                    vec![v]
                };
                let mut shots = vec![pack(&|_| 0), pack(&|_| M31 - 1), pack(&|i| i as u32), pack(&|i| M31 - 1 - i as u32),
                    pack(&|_| 1 << 30), pack(&|i| if i % 2 == 0 { 0 } else { M31 - 1 }), pack(&|_| 1), pack(&|_| M31 - 2)];
                for j in 0..16 { shots.push(pack(&|i| if i == j { M31 - 1 } else { 0 })); }
                shots
            }
            Kind::Blake2s => {
                let bytes = |f: &dyn Fn(usize) -> u8| vec![BigUint::from_bytes_le(&(0..64).map(f).collect::<Vec<u8>>())];
                let mut shots = vec![bytes(&|_| 0), bytes(&|_| 0xff), bytes(&|i| i as u8), bytes(&|i| if i == 0 { 0x80 } else { 0 }),
                    bytes(&|i| if i == 63 { 1 } else { 0 }), bytes(&|_| 0xaa), bytes(&|_| 0x55), bytes(&|i| 0xff - i as u8)];
                for bit in [0u32, 7, 8, 31, 32, 255, 256, 511] { shots.push(vec![BigUint::one() << bit]); }
                shots
            }
        }
    }
}

pub const M31: u32 = (1 << 31) - 1;

/// The i-th 31-bit element of a packed state (little-endian, 31 bits each).
fn element(value: &BigUint, i: usize) -> u32 {
    let v = (value >> (31 * i)) & BigUint::from(M31);
    v.iter_u32_digits().next().unwrap_or(0)
}

#[inline]
fn m31_reduce(x: u64) -> u32 {
    let m = M31 as u64;
    let x = (x & m) + (x >> 31);
    let x = (x & m) + (x >> 31);
    (if x == m { 0 } else { x }) as u32
}
#[inline]
fn m31_add(a: u32, b: u32) -> u32 { m31_reduce(a as u64 + b as u64) }
#[inline]
fn m31_mul(a: u32, b: u32) -> u32 { m31_reduce(a as u64 * b as u64) }
fn m31_pow5(x: u32) -> u32 { let x2 = m31_mul(x, x); m31_mul(m31_mul(x2, x2), x) }

// Plonky3's Poseidon2 over Mersenne31, width 16: round constants from the Grain LFSR
// (field_type=1, alpha=5, n=31, t=16, R_F=8, R_P=14), external matrix circ(2M4, M4, M4, M4),
// internal matrix 1 + diag(-2, 1, 2, 4, ..., 2^16).
const RC_EXTERNAL_INITIAL: [[u32; 16]; 4] = [
    [0x768bab52, 0x70e0ab7d, 0x3d266c8a, 0x6da42045, 0x600fef22, 0x41dace6b, 0x64f9bdd4, 0x5d42d4fe, 0x76b1516d, 0x6fc9a717, 0x70ac4fb6, 0x00194ef6, 0x22b644e2, 0x1f7916d5, 0x47581be2, 0x2710a123],
    [0x6284e867, 0x018d3afe, 0x5df99ef3, 0x4c1e467b, 0x566f6abc, 0x2994e427, 0x538a6d42, 0x5d7bf2cf, 0x7fda2dab, 0x0fd854c4, 0x46922fca, 0x3d7763a1, 0x19fd05ca, 0x0a4bbb43, 0x15075851, 0x3d903d76],
    [0x2d290ff7, 0x40809fa0, 0x59dac6ec, 0x127927a2, 0x6bbf0ea0, 0x0294140f, 0x24742976, 0x6e84c081, 0x22484f4a, 0x354cae59, 0x0453ffe1, 0x3f47a3cc, 0x0088204e, 0x6066e109, 0x3b7c4b80, 0x6b55665d],
    [0x3bc4b897, 0x735bf378, 0x508daf42, 0x1884fc2b, 0x7214f24c, 0x7498be0a, 0x1a60e640, 0x3303f928, 0x29b46376, 0x5c96bb68, 0x65d097a5, 0x1d358e9f, 0x4a9a9017, 0x4724cf76, 0x347af70f, 0x1e77e59a],
];
const RC_EXTERNAL_FINAL: [[u32; 16]; 4] = [
    [0x57090613, 0x1fa42108, 0x17bbef50, 0x1ff7e11c, 0x047b24ca, 0x4e140275, 0x4fa086f5, 0x079b309c, 0x1159bd47, 0x6d37e4e5, 0x075d8dce, 0x12121ca0, 0x7f6a7c40, 0x68e182ba, 0x5493201b, 0x0444a80e],
    [0x0064f4c6, 0x6467abe6, 0x66975762, 0x2af68f9b, 0x345b33be, 0x1b70d47f, 0x053db717, 0x381189cb, 0x43b915f8, 0x20df3694, 0x0f459d26, 0x77a0e97b, 0x2f73e739, 0x1876c2f9, 0x65a0e29a, 0x4cabefbe],
    [0x5abd1268, 0x4d34a760, 0x12771799, 0x69a0c9ac, 0x39091e55, 0x7f611cd0, 0x3af055da, 0x7ac0bbdf, 0x6e0f3a24, 0x41e3b6f7, 0x49b3756d, 0x568bc538, 0x20c079d8, 0x1701c72c, 0x7670dc6c, 0x5a439035],
    [0x7c93e00e, 0x561fbb4d, 0x1178907b, 0x02737406, 0x32fb24f1, 0x6323b60a, 0x6ab12418, 0x42c99cea, 0x155a0b97, 0x53d1c6aa, 0x2bd20347, 0x279b3d73, 0x4f5f3c70, 0x0245af6c, 0x238359d3, 0x49966a59],
];
const RC_INTERNAL: [u32; 14] = [0x7f7ec4bf, 0x0421926f, 0x5198e669, 0x34db3148, 0x4368bafd, 0x66685c7f, 0x78d3249a, 0x60187881,
    0x76dad67a, 0x0690b437, 0x1ea95311, 0x40e5369a, 0x38f103fc, 0x1d226a21];
const INTERNAL_SHIFTS: [u32; 13] = [2, 3, 4, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16];

fn m4(x: &mut [u32]) {
    // Plonky3's MDSMat4: [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]].
    let t01 = m31_add(x[0], x[1]);
    let t23 = m31_add(x[2], x[3]);
    let t0123 = m31_add(t01, t23);
    let t01123 = m31_add(t0123, x[1]);
    let t01233 = m31_add(t0123, x[3]);
    let x3 = m31_add(t01233, m31_add(x[0], x[0]));
    let x1 = m31_add(t01123, m31_add(x[2], x[2]));
    x[0] = m31_add(t01123, t01);
    x[2] = m31_add(t01233, t23);
    x[1] = x1;
    x[3] = x3;
}

fn external_matrix(state: &mut [u32; 16]) {
    for block in state.chunks_exact_mut(4) { m4(block); }
    let mut sums = [0u32; 4];
    for j in 0..4 { for i in 0..4 { sums[j] = m31_add(sums[j], state[4 * i + j]); } }
    for i in 0..4 { for j in 0..4 { state[4 * i + j] = m31_add(state[4 * i + j], sums[j]); } }
}

fn internal_matrix(state: &mut [u32; 16]) {
    let mut part = 0u32;
    for s in &state[1..] { part = m31_add(part, *s); }
    let full = m31_add(part, state[0]);
    state[0] = m31_reduce(part as u64 + (M31 - state[0]) as u64);
    state[1] = m31_add(full, state[1]);
    state[2] = m31_add(full, m31_add(state[2], state[2]));
    for (i, shift) in (3..16).zip(INTERNAL_SHIFTS) {
        state[i] = m31_reduce(full as u64 + ((state[i] as u64) << shift));
    }
}

pub fn poseidon2_m31(state: &mut [u32; 16]) {
    external_matrix(state);
    for rc in &RC_EXTERNAL_INITIAL {
        for i in 0..16 { state[i] = m31_pow5(m31_add(state[i], rc[i])); }
        external_matrix(state);
    }
    for rc in RC_INTERNAL {
        state[0] = m31_pow5(m31_add(state[0], rc));
        internal_matrix(state);
    }
    for rc in &RC_EXTERNAL_FINAL {
        for i in 0..16 { state[i] = m31_pow5(m31_add(state[i], rc[i])); }
        external_matrix(state);
    }
}

// BLAKE2s-256 of one 64-byte message, no key (RFC 7693).
const BLAKE2S_IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

pub fn blake2s_256(message: &[u8; 64]) -> [u8; 32] {
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0020;
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() { *word = u32::from_le_bytes(message[4 * i..4 * i + 4].try_into().unwrap()); }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(&h);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= 64;
    v[14] ^= 0xffff_ffff;
    let g = |v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32| {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x); v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]); v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y); v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]); v[b] = (v[b] ^ v[c]).rotate_right(7);
    };
    for s in &SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]); g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]); g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]); g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]); g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 { h[i] ^= v[i] ^ v[i + 8]; }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() { out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes()); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poseidon2_matches_plonky3() {
        let mut state: [u32; 16] = core::array::from_fn(|i| i as u32);
        poseidon2_m31(&mut state);
        let expected = [0x0b2c803a, 0x5b1ee4d1, 0x49c6b1e3, 0x2cdc280c, 0x310a60c8, 0x530a729e, 0x4e61bcb4, 0x2e84d3c3,
            0x58709c08, 0x7e82ac42, 0x2162bcef, 0x6d153ab6, 0x742cf0e3, 0x2f21632d, 0x61adce1e, 0x1973d6f1];
        assert_eq!(state, expected);
    }

    #[test]
    fn poseidon2_unit_packs_31_bit_elements() {
        let u = unit("poseidon2-m31").unwrap();
        let mut packed = BigUint::zero();
        for i in 0..16u32 { packed |= BigUint::from(i) << (31 * i); }
        let out = u.reference(&[packed]);
        assert_eq!(element(&out, 0), 0x0b2c803a);
        assert_eq!(element(&out, 15), 0x1973d6f1);
        let mut bad = BigUint::zero();
        bad |= BigUint::from(M31) << 31;
        assert!(u.validate(&[bad]).is_err());
    }

    #[test]
    fn blake2s_matches_hashlib() {
        let message: [u8; 64] = core::array::from_fn(|i| i as u8);
        let hex: String = blake2s_256(&message).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e");
    }

    #[test]
    fn units_load_and_invert() {
        let all = units();
        assert_eq!(all.len(), 7);
        let u = &all["modinv-bn254"];
        let x = BigUint::from(12345u32);
        let inv = u.reference(&[x.clone()]);
        assert_eq!((x * inv) % &u.modulus, BigUint::one());
        assert!(u.validate(&[BigUint::zero()]).is_err());
        assert!(all["modmul-bn254"].edge_inputs().len() > 100);
        assert_eq!(all["modmul-bn254"].modulus,
            BigUint::parse_bytes(b"30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47", 16).unwrap());
    }

    /// Sums computed outside this code by scalar multiplication in Jacobian coordinates (aG + bG
    /// against (a + b)G), so the chord rule here is checked against a method that never uses it.
    #[test]
    fn point_addition_matches_scalar_multiples() {
        let h = |s: &str| BigUint::parse_bytes(s.as_bytes(), 16).unwrap();
        let u = unit("ecadd-bn254").unwrap();
        for [x, y, ax, ay, rx, ry] in [
            ["1", "2", "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3", "15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4",
                "769bf9ac56bea3ff40232bcb1b6bd159315d84715b8e679f2d355961915abf0", "2ab799bee0489429554fdb7c8d086475319e63b40b9c5b57cdf1ff3dd9fe2261"],
            ["17072b2ed3bb8d759a5325f477629386cb6fc6ecb801bd76983a6b86abffe078", "168ada6cd130dd52017bb54bfa19377aadfe3bf05d18f41b77809f7f60d4af9e",
                "142a7688cf05c29f7593351e1b86eb87e3ad5dcb1b0fc3d853e9852040c57019", "136b5d7e238ae6edc22d1fba5a2dcde8a7b0df53b0c4af7f600e6a0c4610c899",
                "381f98c688fcf725ce71d960c49dd5da36c518fd13f612103c7a2ff36f3be90", "2ce1832ed30031402fbf40401a5121a0c0e0c1f3cd024b07f7d7f38c1a431729"],
            ["1f1d8b03e89dbc2ea2fe372476b23137aaada5c1eb08bb56d0b3f4653280f478", "fde705e581651648af5a909fa4d3ac02814a9f736a8095e31a5248649454073",
                "158234c419dc26408a0dfe1bc3e646d7c06332754f7ab984f80c2e47d7d6c4bf", "24bfdbecf17c481735694e114f6bb9a6da822d6f61e5eeb95c23451a4c192555",
                "c4b60d51d32cf5a9aee4c134dd30c20b3f448a8ea1ed432d0e8b503d8274d49", "64c3eccdb6aacf01721bd21d47730def5c7dc80bcd03ce14102379e420a2860"],
        ] {
            let inputs = [h(x), h(y), h(ax), h(ay)];
            assert!(u.validate(&inputs).is_ok());
            assert_eq!(u.outputs(&inputs), vec![h(rx), h(ry)]);
            // x and y are written and then hold the sum; the classical bits are not read back.
            assert_eq!(u.expected(&inputs), vec![Some(h(rx)), Some(h(ry)), None, None]);
        }
    }

    #[test]
    fn point_addition_keeps_to_the_chord_rule() {
        let u = unit("ecadd-bn254").unwrap();
        let p = &u.modulus;
        let (one, two) = (BigUint::one(), BigUint::from(2u32));
        // Off the curve, the same point, opposite points.
        assert_eq!(u.validate(&[one.clone(), one.clone(), one.clone(), two.clone()]).unwrap_err(), "POINT_NOT_ON_CURVE");
        assert_eq!(u.validate(&[one.clone(), two.clone(), one.clone(), two.clone()]).unwrap_err(), "POINTS_SHARE_X");
        assert_eq!(u.validate(&[one.clone(), two.clone(), one.clone(), p - &two]).unwrap_err(), "POINTS_SHARE_X");
        // P = -2A: the sum is -A, on A's x. With A = G: 2G's y negated.
        let h = |s: &str| BigUint::parse_bytes(s.as_bytes(), 16).unwrap();
        let (x2, y2) = (h("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3"), h("15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4"));
        assert_eq!(u.validate(&[x2, p - &y2, one.clone(), two.clone()]).unwrap_err(), "SUM_SHARES_X");
        let edges = u.edge_inputs();
        assert_eq!(edges.len(), 380);
        assert!(edges.iter().all(|s| u.validate(s).is_ok()));
        // The flat chords: same y, slope zero, the sum's y the negation.
        assert_eq!(edges.iter().filter(|s| s[1] == s[3]).filter(|s| u.outputs(s)[1] == p - &s[1]).count(), 20);
        let mut n = 0u32;
        let (x, y) = u.random_point(&mut || { n += 1; BigUint::from(n) });
        assert_eq!((&y * &y) % p, (&x * &x * &x + 3u32) % p);
    }

    /// Values computed outside this code: Python's integers and hashlib, and each field's modulus
    /// rebuilt from its curve's parameter (BN: 36t^4 + 36t^3 + 24t^2 + 6t + 1; BLS12:
    /// (x - 1)^2 (x^4 - x^2 + 1) / 3 + x).
    #[test]
    fn references_match_values_computed_elsewhere() {
        let h = |s: &str| BigUint::parse_bytes(s.as_bytes(), 16).unwrap();
        let all = units();
        let t = BigUint::from(4965661367192848881u64);
        let bn = BigUint::from(36u32) * t.pow(4) + BigUint::from(36u32) * t.pow(3) + BigUint::from(24u32) * t.pow(2) + BigUint::from(6u32) * &t + 1u32;
        assert_eq!(all["modmul-bn254"].modulus, bn);
        assert_eq!(all["modinv-bn254"].modulus, bn);
        // BLS12-381's x is -0xd201000000010000; with z = -x: (z + 1)^2 (z^4 - z^2 + 1) / 3 - z.
        let z = BigUint::from(0xd201000000010000u64);
        let bls = (&z + 1u32).pow(2) * (z.pow(4) - z.pow(2) + 1u32) / 3u32 - &z;
        assert_eq!(all["modmul-bls12-381"].modulus, bls);
        assert_eq!(all["modinv-bls12-381"].modulus, bls);
        assert_eq!(all["modmul-bn254"].reference(&[h("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"), h("30644e72e131a029b85045b68181585d97816a916871ca8c3d43d17e6228cb37")]), h("18f7bebd854bf158850155fe7f0d8c4b31b5ea9e5f2b73d22529eee976db2bca"));
        assert_eq!(all["modinv-bn254"].reference(&[h("30644e72e131a029b85045b68181585d97816a916871ca8c3d43d17e6228cb37")]), h("a8b8359d92662511b1493abb76ac4cc1272b2257cc10cbe5dc17fe948defa11"));
        assert_eq!(all["modmul-bls12-381"].reference(&[h("1fd5863c3eb0469ec21a937a76f3432ffd73d97e447606b683ecf6f6e4a7ae225bfaff1eaaf8b0a1"), h("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf2730d2a0f6b0f6241eabfffeb153ffffb9feffffffff7a72")]), h("901f0fd6b15148ddb3ea415c07887455802e9eed2971b0ee6c7be4629306b4e2a4b401a4ef424c2d2ead82cb723fe67"));
        assert_eq!(all["modinv-bls12-381"].reference(&[h("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf2730d2a0f6b0f6241eabfffeb153ffffb9feffffffff7a72")]), h("3fd02b10719cb6663003c669a64f47400b757a0bbfce14f067b02a01746c09407b110efb0f5f24bf894bb3eecab2601"));
        let message: [u8; 64] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let hex: String = blake2s_256(&message).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "5377e4ff957bda4d4535f4879876b71a61056c4cec31e78397c66ec47a86a130");
        let packed = BigUint::from_bytes_le(&message);
        assert_eq!(all["blake2s"].reference(&[packed]).to_bytes_le(), blake2s_256(&message).to_vec());
    }
}
