//! Circuit files: kickmix text (the format ecdsa.fail's harness reads: one operation a line,
//! qubits `qN`, classical bits `bN`, registers `rN`, `if bN` on any gate, `#` comments) plus two
//! lines of our own, `DEF name k` ... `END` and `CALL name q.. q..`, so a circuit of millions of
//! gates is written as the subroutines it is made of. `$i` inside a DEF is its i-th parameter.
//! Flattening replaces every CALL by the subroutine's gates; a flattened circuit is plain kickmix.
use std::collections::HashMap;

pub const NO_ID: u32 = u32::MAX;
/// Flattened gates at most: one SCORE job simulates every shot through all of them.
pub const MAX_OPS: usize = 400_000_000;
pub const MAX_QUBITS: u32 = 1 << 20;
pub const MAX_BITS: u32 = 1 << 20;
const MAX_CALL_DEPTH: usize = 64;
/// Where a DEF's parameters stand during the shape check: above MAX_QUBITS, below NO_ID.
const PARAM_STAND_IN: u32 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Neg, Register, AppendToRegister, BitInvert, BitStore0, BitStore1, X, Z, CX, CZ, Swap, R, Hmr,
    CCX, CCZ, PushCondition, PopCondition, DebugPrint,
}

impl Kind {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "NEG" => Self::Neg, "REGISTER" => Self::Register, "APPEND_TO_REGISTER" => Self::AppendToRegister,
            "BIT_INVERT" => Self::BitInvert, "BIT_STORE0" => Self::BitStore0, "BIT_STORE1" => Self::BitStore1,
            "X" => Self::X, "Z" => Self::Z, "CX" => Self::CX, "CZ" => Self::CZ, "SWAP" => Self::Swap,
            "R" => Self::R, "HMR" => Self::Hmr, "CCX" => Self::CCX, "CCZ" => Self::CCZ,
            "PUSH_CONDITION" => Self::PushCondition, "POP_CONDITION" => Self::PopCondition,
            "DEBUG_PRINT" => Self::DebugPrint,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Neg => "NEG", Self::Register => "REGISTER", Self::AppendToRegister => "APPEND_TO_REGISTER",
            Self::BitInvert => "BIT_INVERT", Self::BitStore0 => "BIT_STORE0", Self::BitStore1 => "BIT_STORE1",
            Self::X => "X", Self::Z => "Z", Self::CX => "CX", Self::CZ => "CZ", Self::Swap => "SWAP",
            Self::R => "R", Self::Hmr => "HMR", Self::CCX => "CCX", Self::CCZ => "CCZ",
            Self::PushCondition => "PUSH_CONDITION", Self::PopCondition => "POP_CONDITION",
            Self::DebugPrint => "DEBUG_PRINT",
        }
    }
    pub fn is_toffoli(self) -> bool { matches!(self, Self::CCX | Self::CCZ) }
}

/// One operation, as ecdsa.fail's `Op`: up to two controls and a target qubit, a classical bit
/// target, a classical condition bit and a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Op {
    pub kind: Kind,
    pub q_control2: u32,
    pub q_control1: u32,
    pub q_target: u32,
    pub c_target: u32,
    pub c_condition: u32,
    pub r_target: u32,
}

impl Op {
    pub fn empty(kind: Kind) -> Self {
        Self { kind, q_control2: NO_ID, q_control1: NO_ID, q_target: NO_ID, c_target: NO_ID, c_condition: NO_ID, r_target: NO_ID }
    }
    pub fn qubits(&self) -> impl Iterator<Item = u32> {
        [self.q_control2, self.q_control1, self.q_target].into_iter().filter(|&q| q != NO_ID)
    }
    fn validate(&self, line: usize) -> Result<(), String> {
        let q = [self.q_target, self.q_control1, self.q_control2];
        if (q[0] != NO_ID && (q[0] == q[1] || q[0] == q[2])) || (q[1] != NO_ID && q[1] == q[2]) {
            return Err(format!("line {line}: {} names the same qubit twice", self.kind.name()));
        }
        // What each kind needs: (qubits required, bit target, condition allowed, register)
        let (qubits, bit, cond, reg): (usize, u8, bool, bool) = match self.kind {
            Kind::DebugPrint => return Ok(()),
            Kind::Register => (0, 0, false, true),
            Kind::AppendToRegister => {
                if (self.q_target == NO_ID) == (self.c_target == NO_ID) {
                    return Err(format!("line {line}: APPEND_TO_REGISTER takes one qubit or one bit"));
                }
                (usize::from(self.q_target != NO_ID), u8::from(self.c_target != NO_ID), false, true)
            }
            Kind::CCX | Kind::CCZ => (3, 0, true, false),
            Kind::CX | Kind::CZ | Kind::Swap => (2, 0, true, false),
            Kind::X | Kind::Z | Kind::R => (1, 0, true, false),
            Kind::Neg => (0, 0, true, false),
            Kind::Hmr => (1, 1, true, false),
            Kind::BitInvert | Kind::BitStore0 | Kind::BitStore1 => (0, 1, true, false),
            Kind::PushCondition => (0, 0, true, false),
            Kind::PopCondition => (0, 0, false, false),
        };
        let have = self.qubits().count();
        if have != qubits { return Err(format!("line {line}: {} takes {qubits} qubit(s), got {have}", self.kind.name())); }
        if (self.c_target != NO_ID) != (bit == 1) { return Err(format!("line {line}: {} and a bit target", self.kind.name())); }
        if self.kind == Kind::PushCondition && self.c_condition == NO_ID {
            return Err(format!("line {line}: PUSH_CONDITION needs a bit"));
        }
        if !cond && self.c_condition != NO_ID { return Err(format!("line {line}: {} takes no condition", self.kind.name())); }
        if (self.r_target != NO_ID) != reg { return Err(format!("line {line}: {} and a register", self.kind.name())); }
        Ok(())
    }
}

/// A qubit operand inside a DEF: the subroutine's parameter, or a global qubit.
#[derive(Clone, Copy, Debug)]
enum Operand { Param(u32), Global(u32) }

#[derive(Clone, Debug)]
enum Item {
    Op { op: Op, q: [Operand; 3] },
    Call { name: String, args: Vec<Operand>, line: usize },
}

#[derive(Clone, Debug, Default)]
struct Macro { params: u32, body: Vec<Item> }

pub struct Circuit {
    pub ops: Vec<Op>,
    pub num_qubits: u32,
    pub num_bits: u32,
    /// Declared registers, in order: each a list of qubits, or of classical bits where
    /// `bit_registers` says so (a register is one or the other).
    pub registers: Vec<Vec<u32>>,
    pub bit_registers: Vec<bool>,
}

fn parse_id(word: &str, prefix: char, line: usize) -> Result<u32, String> {
    let digits = &word[1..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || (digits.len() > 1 && digits.starts_with('0')) {
        return Err(format!("line {line}: bad {prefix} id {word:?}"));
    }
    digits.parse::<u32>().ok().filter(|&v| v < NO_ID).ok_or_else(|| format!("line {line}: {word} is out of range"))
}

fn operand(word: &str, params: Option<u32>, line: usize) -> Result<Operand, String> {
    if let Some(rest) = word.strip_prefix('$') {
        let Some(count) = params else { return Err(format!("line {line}: {word} outside a DEF")) };
        let index = rest.parse::<u32>().map_err(|_| format!("line {line}: bad parameter {word:?}"))?;
        if index >= count { return Err(format!("line {line}: {word} but the DEF takes {count}")); }
        return Ok(Operand::Param(index));
    }
    if word.starts_with('q') { return Ok(Operand::Global(parse_id(word, 'q', line)?)); }
    Err(format!("line {line}: expected a qubit, got {word:?}"))
}

/// One kickmix line into an op and its (possibly parametric) qubits.
fn parse_line(words: &[&str], params: Option<u32>, line: usize) -> Result<(Op, [Operand; 3]), String> {
    let kind = Kind::from_name(words[0]).ok_or_else(|| format!("line {line}: unknown operation {:?}", words[0]))?;
    let mut op = Op::empty(kind);
    let mut q: Vec<Operand> = Vec::new();
    let mut i = 1;
    while i < words.len() && (words[i].starts_with('q') || words[i].starts_with('$')) && q.len() < 3 {
        q.push(operand(words[i], params, line)?);
        i += 1;
    }
    if i < words.len() && words[i].starts_with('b') { op.c_target = parse_id(words[i], 'b', line)?; i += 1; }
    if i < words.len() && words[i].starts_with('r') { op.r_target = parse_id(words[i], 'r', line)?; i += 1; }
    if i + 1 < words.len() && words[i] == "if" && words[i + 1].starts_with('b') {
        op.c_condition = parse_id(words[i + 1], 'b', line)?;
        i += 2;
    }
    // PUSH_CONDITION b3 reads as PUSH_CONDITION if b3.
    if kind == Kind::PushCondition && op.c_condition == NO_ID && op.c_target != NO_ID {
        op.c_condition = op.c_target;
        op.c_target = NO_ID;
    }
    if i < words.len() && !words[i].starts_with('#') { return Err(format!("line {line}: cannot read {:?}", words[i])); }
    // As ecdsa.fail's parser: the last qubit named is the target, the ones before it the controls.
    let mut slots = [Operand::Global(NO_ID); 3];
    match q.len() {
        0 => {}
        1 => { slots[0] = q[0]; }
        2 => { slots[1] = q[0]; slots[0] = q[1]; }
        _ => { slots[2] = q[0]; slots[1] = q[1]; slots[0] = q[2]; }
    }
    let fixed = |o: Operand| match o { Operand::Global(v) => v, Operand::Param(_) => 0 };
    op.q_target = fixed(slots[0]);
    op.q_control1 = fixed(slots[1]);
    op.q_control2 = fixed(slots[2]);
    // Parameters stand in as distinct qubits for the shape check; aliasing is checked after expansion.
    // The stand-ins sit above every qubit a circuit may name: as 0, 1 and 2 they collided with q0, q1
    // and q2, and `CX $0 q1` inside a DEF was refused as naming one qubit twice.
    let shaped = Op { q_target: if matches!(slots[0], Operand::Param(_)) { PARAM_STAND_IN } else { op.q_target },
        q_control1: if matches!(slots[1], Operand::Param(_)) { PARAM_STAND_IN + 1 } else { op.q_control1 },
        q_control2: if matches!(slots[2], Operand::Param(_)) { PARAM_STAND_IN + 2 } else { op.q_control2 }, ..op };
    shaped.validate(line)?;
    if q.len() == 3 && !matches!(kind, Kind::CCX | Kind::CCZ) { return Err(format!("line {line}: {} takes fewer qubits", kind.name())); }
    Ok((op, slots))
}

pub fn parse(text: &str) -> Result<Circuit, String> {
    let mut macros: HashMap<String, Macro> = HashMap::new();
    let mut current: Option<(String, Macro)> = None;
    let mut top: Vec<Item> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let words: Vec<&str> = raw.split_whitespace().take_while(|w| !w.starts_with('#')).collect();
        if words.is_empty() { continue; }
        match words[0] {
            "DEF" => {
                if current.is_some() { return Err(format!("line {line}: DEF inside a DEF")); }
                if words.len() != 3 { return Err(format!("line {line}: DEF name k")); }
                let name = words[1];
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    return Err(format!("line {line}: bad DEF name {name:?}"));
                }
                if macros.contains_key(name) { return Err(format!("line {line}: DEF {name} twice")); }
                let params = words[2].parse::<u32>().map_err(|_| format!("line {line}: DEF needs a parameter count"))?;
                if params > 4096 { return Err(format!("line {line}: a DEF takes at most 4096 parameters")); }
                current = Some((name.to_string(), Macro { params, body: Vec::new() }));
            }
            "END" => {
                let Some((name, body)) = current.take() else { return Err(format!("line {line}: END without DEF")) };
                macros.insert(name, body);
            }
            "CALL" => {
                if words.len() < 2 { return Err(format!("line {line}: CALL name q...")); }
                let name = words[1].to_string();
                let Some(callee) = macros.get(&name) else { return Err(format!("line {line}: CALL of {name}, not defined above")) };
                let params = current.as_ref().map(|(_, m)| m.params);
                let args = words[2..].iter().map(|w| operand(w, params, line)).collect::<Result<Vec<_>, _>>()?;
                if args.len() as u32 != callee.params {
                    return Err(format!("line {line}: {name} takes {} qubits, got {}", callee.params, args.len()));
                }
                let item = Item::Call { name, args, line };
                match &mut current { Some((_, m)) => m.body.push(item), None => top.push(item) }
            }
            _ => {
                let params = current.as_ref().map(|(_, m)| m.params);
                let (op, q) = parse_line(&words, params, line)?;
                if params.is_some() && matches!(op.kind, Kind::Register | Kind::AppendToRegister) {
                    return Err(format!("line {line}: registers are declared outside a DEF"));
                }
                let item = Item::Op { op, q };
                match &mut current { Some((_, m)) => m.body.push(item), None => top.push(item) }
            }
        }
    }
    if let Some((name, _)) = current { return Err(format!("DEF {name} has no END")); }
    let mut ops: Vec<Op> = Vec::new();
    expand(&top, &[], &macros, &mut ops, 0)?;
    finish(ops)
}

fn expand(items: &[Item], args: &[u32], macros: &HashMap<String, Macro>, ops: &mut Vec<Op>, depth: usize) -> Result<(), String> {
    if depth > MAX_CALL_DEPTH { return Err("CALLs nest too deep".to_string()); }
    let bind = |o: Operand| match o { Operand::Global(v) => v, Operand::Param(i) => args[i as usize] };
    for item in items {
        match item {
            Item::Op { op, q } => {
                let mut bound = *op;
                bound.q_target = bind(q[0]);
                bound.q_control1 = bind(q[1]);
                bound.q_control2 = bind(q[2]);
                bound.validate(0).map_err(|e| format!("in an expanded CALL: {e}"))?;
                if ops.len() >= MAX_OPS { return Err(format!("more than {MAX_OPS} gates after expansion")); }
                ops.push(bound);
            }
            Item::Call { name, args: call_args, line } => {
                let callee = &macros[name];
                let bound: Vec<u32> = call_args.iter().map(|&a| bind(a)).collect();
                let mut sorted = bound.clone();
                sorted.sort_unstable();
                if sorted.windows(2).any(|w| w[0] == w[1]) {
                    return Err(format!("line {line}: CALL {name} names the same qubit twice"));
                }
                expand(&callee.body, &bound, macros, ops, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn finish(ops: Vec<Op>) -> Result<Circuit, String> {
    let mut num_qubits = 0u32;
    let mut num_bits = 0u32;
    let mut registers: Vec<Vec<u32>> = Vec::new();
    let mut bit_registers: Vec<bool> = Vec::new();
    let mut depth = 0usize;
    for op in &ops {
        for q in op.qubits() { num_qubits = num_qubits.max(q + 1); }
        for b in [op.c_target, op.c_condition] { if b != NO_ID { num_bits = num_bits.max(b + 1); } }
        if op.r_target != NO_ID {
            let r = op.r_target as usize;
            if r >= 1024 { return Err("at most 1024 registers".to_string()); }
            while registers.len() <= r { registers.push(Vec::new()); bit_registers.push(false); }
            if op.kind == Kind::AppendToRegister {
                let bit = op.c_target != NO_ID;
                if !registers[r].is_empty() && bit_registers[r] != bit { return Err(format!("register r{r} mixes qubits and classical bits")); }
                bit_registers[r] = bit;
                registers[r].push(if bit { op.c_target } else { op.q_target });
            }
        }
        match op.kind {
            Kind::PushCondition => depth += 1,
            Kind::PopCondition => { if depth == 0 { return Err("POP_CONDITION without PUSH_CONDITION".to_string()); } depth -= 1; }
            _ => {}
        }
    }
    if depth != 0 { return Err("PUSH_CONDITION without POP_CONDITION".to_string()); }
    if num_qubits > MAX_QUBITS { return Err(format!("more than {MAX_QUBITS} qubits")); }
    if num_bits > MAX_BITS { return Err(format!("more than {MAX_BITS} classical bits")); }
    Ok(Circuit { ops, num_qubits, num_bits, registers, bit_registers })
}

/// The Toffoli depth of the flattened stream: CCX and CCZ layers, with every gate ordered after
/// the last gate on each of its qubits (Clifford gates and measurements add no layer, the usual
/// convention). Any gate under a classical condition is also ordered after the measurement that
/// set each bit it waits on, so a fix-up or conditional Clifford cannot launder a measurement
/// outcome into an earlier Toffoli layer. A gate is counted whether or not its condition holds:
/// the depth is the circuit's as written.
pub fn toffoli_depth(ops: &[Op], num_qubits: u32, num_bits: u32) -> u64 {
    let mut layer = vec![0u64; num_qubits as usize];
    let mut bit_layer = vec![0u64; num_bits as usize];
    // The layer the open PUSH_CONDITIONs wait on, innermost last.
    let mut waits: Vec<u64> = Vec::new();
    let mut depth = 0u64;
    for op in ops {
        match op.kind {
            Kind::PushCondition => {
                let outer = waits.last().copied().unwrap_or(0);
                waits.push(outer.max(bit_layer[op.c_condition as usize]));
                continue;
            }
            Kind::PopCondition => { waits.pop(); continue; }
            Kind::Register | Kind::AppendToRegister | Kind::DebugPrint => continue,
            _ => {}
        }
        let mut at = 0u64;
        for q in op.qubits() { at = at.max(layer[q as usize]); }
        at = at.max(waits.last().copied().unwrap_or(0));
        if op.c_condition != NO_ID { at = at.max(bit_layer[op.c_condition as usize]); }
        if op.kind.is_toffoli() {
            at += 1;
            depth = depth.max(at);
        }
        for q in op.qubits() { layer[q as usize] = at; }
        // A measured bit exists once its qubit's last layer is done; a bit written under a
        // condition waits on that condition too.
        if op.c_target != NO_ID {
            let mut ready = waits.last().copied().unwrap_or(0);
            if op.c_condition != NO_ID { ready = ready.max(bit_layer[op.c_condition as usize]); }
            if op.kind == Kind::Hmr { ready = ready.max(at); }
            // Unconditional, a measurement replaces the bit; under a condition the old value
            // survives where the condition fails, so the bit waits on both.
            let fresh = op.kind == Kind::Hmr && waits.is_empty() && op.c_condition == NO_ID;
            let bit = &mut bit_layer[op.c_target as usize];
            *bit = if fresh { ready } else { (*bit).max(ready) };
        }
    }
    depth
}

pub fn static_counts(ops: &[Op]) -> (u64, u64) {
    let mut toffoli = 0u64;
    let mut clifford = 0u64;
    for op in ops {
        match op.kind {
            Kind::CCX | Kind::CCZ => toffoli += 1,
            Kind::CX | Kind::CZ | Kind::Swap | Kind::R | Kind::Hmr => clifford += 1,
            _ => {}
        }
    }
    (toffoli, clifford)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_register_is_qubits_or_classical_bits() {
        let c = parse("REGISTER r0\nAPPEND_TO_REGISTER q4 r0\nREGISTER r1\nAPPEND_TO_REGISTER b2 r1\nAPPEND_TO_REGISTER b0 r1\n").unwrap();
        assert_eq!((c.registers.clone(), c.bit_registers.clone()), (vec![vec![4], vec![2, 0]], vec![false, true]));
        assert_eq!(c.num_bits, 3);
        assert!(parse("REGISTER r0\nAPPEND_TO_REGISTER q4 r0\nAPPEND_TO_REGISTER b2 r0\n").err().unwrap().contains("mixes"));
    }

    #[test]
    fn parses_kickmix_and_macros() {
        let text = "DEF maj 3\nCX $2 $1\nCX $2 $0\nCCX $0 $1 $2\nEND\nREGISTER r0\nAPPEND_TO_REGISTER q0 r0\nCALL maj q0 q1 q2\nHMR q2 b0\nPUSH_CONDITION b0\nCZ q0 q1\nPOP_CONDITION\nX q3 if b0 # done\n";
        let c = parse(text).unwrap();
        assert_eq!(c.num_qubits, 4);
        assert_eq!(c.num_bits, 1);
        assert_eq!(c.registers, vec![vec![0]]);
        let kinds: Vec<&str> = c.ops.iter().map(|o| o.kind.name()).collect();
        assert_eq!(kinds, ["REGISTER", "APPEND_TO_REGISTER", "CX", "CX", "CCX", "HMR", "PUSH_CONDITION", "CZ", "POP_CONDITION", "X"]);
        let ccx = c.ops[4];
        assert_eq!((ccx.q_control2, ccx.q_control1, ccx.q_target), (0, 1, 2));
        let cx = c.ops[2];
        assert_eq!((cx.q_control1, cx.q_target), (2, 1));
        assert_eq!(c.ops[9].c_condition, 0);
        assert_eq!(toffoli_depth(&c.ops, c.num_qubits, c.num_bits), 1);
    }

    #[test]
    fn refuses_aliasing_and_unknown_ops() {
        assert!(parse("CCX q1 q1 q2\n").is_err());
        assert!(parse("FOO q1\n").is_err());
        assert!(parse("DEF f 2\nCX $0 $1\nEND\nCALL f q1 q1\n").is_err());
        assert!(parse("PUSH_CONDITION b0\n").is_err());
        assert!(parse("CX q1\n").is_err());
    }

    #[test]
    fn depth_counts_toffoli_layers_only() {
        let c = parse("CCX q0 q1 q2\nCCX q3 q4 q5\nCX q2 q3\nCCX q3 q6 q7\n").unwrap();
        assert_eq!(toffoli_depth(&c.ops, c.num_qubits, c.num_bits), 2);
        assert_eq!(static_counts(&c.ops), (3, 1));
    }

    #[test]
    fn a_def_may_name_a_low_global_beside_a_parameter() {
        // q0, q1 and q2 are qubits like any other inside a subroutine.
        for body in ["CX $0 q1", "CX q0 $0", "CCX $0 q1 q2", "CCX q2 $0 q0", "CZ $0 q2"] {
            let c = parse(&format!("DEF f 1\n{body}\nEND\nCALL f q5\n")).unwrap_or_else(|e| panic!("{body}: {e}"));
            assert_eq!(c.ops.len(), 1, "{body}");
        }
        // The same qubit twice is still refused: by name in the body, and by aliasing at the call.
        assert!(parse("DEF f 1\nCX q1 q1\nEND\nCALL f q5\n").is_err());
        assert!(parse("DEF f 1\nCX $0 q1\nEND\nCALL f q1\n").is_err());
    }

    #[test]
    fn a_conditional_toffoli_waits_for_its_measurement() {
        // q2 = q0 q1 (layer 1), q4 = q2 q3 (layer 2), q4 measured; the CCZ fix-up on q0 q1 q3
        // waits for that outcome, so it is layer 3, not layer 2.
        let fixup = "CCX q0 q1 q2\nCCX q2 q3 q4\nHMR q4 b0\nCCZ q0 q1 q3 if b0\n";
        let c = parse(fixup).unwrap();
        assert_eq!(toffoli_depth(&c.ops, c.num_qubits, c.num_bits), 3);
        let pushed = parse("CCX q0 q1 q2\nCCX q2 q3 q4\nHMR q4 b0\nPUSH_CONDITION b0\nCCZ q5 q6 q7\nPOP_CONDITION\nCCZ q5 q6 q7\n").unwrap();
        assert_eq!(toffoli_depth(&pushed.ops, pushed.num_qubits, pushed.num_bits), 4);
        // A Clifford fix-up adds no layer and holds nothing back (Gidney's measured AND).
        let clifford = parse("CCX q0 q1 q2\nHMR q2 b0\nCZ q0 q1 if b0\nCCX q0 q1 q3\n").unwrap();
        assert_eq!(toffoli_depth(&clifford.ops, clifford.num_qubits, clifford.num_bits), 2);
        // A bit copied through BIT_INVERT, or measured again under a condition, still waits.
        let relay = parse("CCX q0 q1 q2\nHMR q2 b0\nHMR q9 b1 if b0\nCCZ q5 q6 q7 if b1\n").unwrap();
        assert_eq!(toffoli_depth(&relay.ops, relay.num_qubits, relay.num_bits), 2);
    }

    #[test]
    fn conditional_non_toffoli_advances_target_layer_causally() {
        // q4 is measured at layer 2 (bit_layer[b0] = 2). A classically-conditioned X on a fresh
        // ancilla q5 must advance layer[q5] to at least 2 so a subsequent CCX on q5 is layer 3.
        let inline_cond = parse(
            "CCX q0 q1 q2\nCCX q2 q3 q4\nHMR q4 b0\nX q5 if b0\nCCX q5 q6 q7\n",
        ).unwrap();
        assert_eq!(toffoli_depth(&inline_cond.ops, inline_cond.num_qubits, inline_cond.num_bits), 3);

        // Same causality requirement when conditioned via PUSH_CONDITION / POP_CONDITION.
        let pushed_cond = parse(
            "CCX q0 q1 q2\nCCX q2 q3 q4\nHMR q4 b0\nPUSH_CONDITION b0\nX q5\nPOP_CONDITION\nCCX q5 q6 q7\n",
        ).unwrap();
        assert_eq!(toffoli_depth(&pushed_cond.ops, pushed_cond.num_qubits, pushed_cond.num_bits), 3);

        // Non-gate metadata ops inside a condition must not advance qubit/bit layers.
        let metadata = parse(
            "CCX q0 q1 q2\nCCX q2 q3 q4\nHMR q4 b0\nPUSH_CONDITION b0\nREGISTER r0\nAPPEND_TO_REGISTER q5 r0\nDEBUG_PRINT q5\nPOP_CONDITION\nCCX q5 q6 q7\n",
        ).unwrap();
        assert_eq!(toffoli_depth(&metadata.ops, metadata.num_qubits, metadata.num_bits), 2);
    }
}
