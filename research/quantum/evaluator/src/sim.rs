//! The bit-sliced simulator, with ecdsa.fail's semantics (its sim.rs): 64 shots at a time, one
//! bit of every qubit per shot; X and Z cost nothing (the classical control tracks them), CX, CZ,
//! SWAP, R and HMR count as Clifford gates, CCX and CCZ as Toffolis; a phase bit per shot records
//! every Z-type kick, and a reset or an X-basis measurement of a qubit that is not |0> kicks a
//! random phase, so dirty uncomputation shows as phase garbage.
use crate::circuit::{Kind, Op, NO_ID};
use sha3::digest::XofReader;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub clifford: u64,
    pub toffoli: u64,
}

pub struct Simulator<'a, R: XofReader> {
    /// The lanes that hold a shot: gates on the others are not counted.
    pub live: u64,
    pub phase: u64,
    pub qubits: Vec<u64>,
    pub bits: Vec<u64>,
    pub xof: &'a mut R,
    pub stats: Stats,
}

impl<'a, R: XofReader> Simulator<'a, R> {
    pub fn new(num_qubits: u32, num_bits: u32, xof: &'a mut R) -> Self {
        Self { live: u64::MAX, phase: 0, qubits: vec![0; num_qubits as usize], bits: vec![0; num_bits as usize], xof, stats: Stats::default() }
    }

    fn random(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.xof.read(&mut buf);
        u64::from_le_bytes(buf)
    }

    #[inline(always)]
    fn q(&self, id: u32) -> u64 { self.qubits[id as usize] }

    pub fn run(&mut self, ops: &[Op]) {
        let mut stack: Vec<u64> = Vec::new();
        let mut base = self.live;
        for op in ops {
            let mut cond = base;
            if op.c_condition != NO_ID { cond &= self.bits[op.c_condition as usize]; }
            let executed = cond.count_ones() as u64;
            match op.kind {
                Kind::CCX | Kind::CCZ => self.stats.toffoli += executed,
                Kind::CX | Kind::CZ | Kind::Swap | Kind::R | Kind::Hmr => self.stats.clifford += executed,
                _ => {}
            }
            match op.kind {
                Kind::CCX => {
                    let v = cond & self.q(op.q_control1) & self.q(op.q_control2);
                    self.qubits[op.q_target as usize] ^= v;
                }
                Kind::CX => {
                    let v = cond & self.q(op.q_control1);
                    self.qubits[op.q_target as usize] ^= v;
                }
                Kind::Swap => {
                    let a = self.q(op.q_control1);
                    let b = self.q(op.q_target);
                    let d = (a ^ b) & cond;
                    self.qubits[op.q_control1 as usize] = a ^ d;
                    self.qubits[op.q_target as usize] = b ^ d;
                }
                Kind::X => self.qubits[op.q_target as usize] ^= cond,
                Kind::CCZ => self.phase ^= cond & self.q(op.q_target) & self.q(op.q_control1) & self.q(op.q_control2),
                Kind::CZ => self.phase ^= cond & self.q(op.q_target) & self.q(op.q_control1),
                Kind::Z => self.phase ^= cond & self.q(op.q_target),
                Kind::Neg => self.phase ^= cond,
                Kind::Hmr => {
                    let r = self.random();
                    let bit = &mut self.bits[op.c_target as usize];
                    *bit &= !cond;
                    *bit ^= r & cond;
                    self.phase ^= self.q(op.q_target) & r & cond;
                    self.qubits[op.q_target as usize] &= !cond;
                }
                Kind::R => {
                    let r = self.random();
                    self.phase ^= self.q(op.q_target) & r & cond;
                    self.qubits[op.q_target as usize] &= !cond;
                }
                Kind::BitInvert => self.bits[op.c_target as usize] ^= cond,
                Kind::BitStore0 => self.bits[op.c_target as usize] &= !cond,
                Kind::BitStore1 => self.bits[op.c_target as usize] |= cond,
                Kind::Register | Kind::AppendToRegister | Kind::DebugPrint => {}
                Kind::PushCondition => {
                    stack.push(base);
                    base &= self.bits[op.c_condition as usize];
                }
                Kind::PopCondition => { if let Some(v) = stack.pop() { base = v; } }
            }
        }
    }

    /// `run` with only the first lanes live, so a partial batch counts no dead lane's gates.
    pub fn run_live(&mut self, ops: &[Op], live: u64) {
        self.live = live;
        self.run(ops);
    }

    /// Writes a little-endian integer (its bits, lowest first) into a register for one shot.
    pub fn set_register(&mut self, register: &[u32], bits: &[bool], shot: usize) {
        for (i, &q) in register.iter().enumerate() {
            if bits.get(i).copied().unwrap_or(false) { self.qubits[q as usize] |= 1 << shot; }
            else { self.qubits[q as usize] &= !(1 << shot); }
        }
    }

    /// The same for a register of classical bits: an input the circuit reads but no qubit holds.
    pub fn set_bits(&mut self, register: &[u32], bits: &[bool], shot: usize) {
        for (i, &b) in register.iter().enumerate() {
            if bits.get(i).copied().unwrap_or(false) { self.bits[b as usize] |= 1 << shot; }
            else { self.bits[b as usize] &= !(1 << shot); }
        }
    }

    pub fn get_register(&self, register: &[u32], shot: usize) -> Vec<bool> {
        register.iter().map(|&q| (self.qubits[q as usize] >> shot) & 1 == 1).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::parse;
    use sha3::digest::{ExtendableOutput, Update};
    use sha3::Shake256;

    fn xof() -> sha3::Shake256Reader {
        let mut h = Shake256::default();
        h.update(b"test");
        h.finalize_xof()
    }

    #[test]
    fn toffoli_and_measured_uncompute() {
        // AND into q2, then uncompute by measurement with the CZ fix: clean phase and ancilla.
        let c = parse("CCX q0 q1 q2\nHMR q2 b0\nPUSH_CONDITION b0\nCZ q0 q1\nPOP_CONDITION\n").unwrap();
        let mut x = xof();
        let mut sim = Simulator::new(c.num_qubits, c.num_bits, &mut x);
        sim.qubits[0] = 0b1100;
        sim.qubits[1] = 0b1010;
        sim.run(&c.ops);
        assert_eq!(sim.qubits[2], 0);
        assert_eq!(sim.phase, 0);
        assert_eq!(sim.stats.toffoli, 64);
        // Without the fix, shots with q0 = q1 = 1 and a 1 measurement keep a phase.
        let dirty = parse("CCX q0 q1 q2\nHMR q2 b0\n").unwrap();
        let mut phases = 0;
        for seed in 0..8u8 {
            let mut h = Shake256::default();
            h.update(&[seed]);
            let mut x = h.finalize_xof();
            let mut sim = Simulator::new(3, 1, &mut x);
            sim.qubits[0] = u64::MAX;
            sim.qubits[1] = u64::MAX;
            sim.run(&dirty.ops);
            phases += sim.phase.count_ones();
        }
        assert!(phases > 0);
    }
}
