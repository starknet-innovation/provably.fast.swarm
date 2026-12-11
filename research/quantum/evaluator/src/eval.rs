//! Scoring and attacks. A SCORE runs the circuit on the unit's edge inputs, on inputs drawn by
//! Fiat-Shamir from the circuit itself, on every input that ever broke a record (the corpus) and,
//! on the evaluator, on 16,384 held-out inputs drawn from a seed no one has seen; each shot must give the
//! reference output, leave the inputs as they were, every other qubit at |0> and no phase. An
//! ATTACK runs one input through a target circuit 64 times (the measurement outcomes differ) and
//! is a BREAK if any run fails one of those checks.
use crate::circuit::{self, Circuit, Op};
use crate::reference::{Kind, Role, Unit};
use crate::sim::Simulator;
use num_bigint::BigUint;
use num_traits::Zero;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use std::io::Read;

pub const SCORE_SCHEMA: &str = "provably.fast/quantum-score/1";
pub const ATTACK_SCHEMA: &str = "provably.fast/quantum-attack/1";
pub const PUBLIC_SHOTS: usize = 4096;
/// A circuit wrong on one input in a thousand passes this many held-out inputs with probability
/// under one in ten million (0.999^16384); one wrong on fewer is left to the open attacks.
pub const HELD_OUT_SHOTS: usize = 16384;
const MAX_CIRCUIT_BYTES: usize = 256 << 20;

pub struct Shot {
    pub inputs: Vec<BigUint>,
    /// Where it came from: "edge", "random", "corpus", "held-out", "vector".
    pub source: &'static str,
}

/// Circuit bytes, gzip or plain text, to the text.
pub fn circuit_text(bytes: &[u8]) -> Result<String, String> {
    let data: Vec<u8> = if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes).take(MAX_CIRCUIT_BYTES as u64 + 1).read_to_end(&mut out)
            .map_err(|e| format!("gzip: {e}"))?;
        if out.len() > MAX_CIRCUIT_BYTES { return Err(format!("the circuit is over {} MiB", MAX_CIRCUIT_BYTES >> 20)); }
        out
    } else { bytes.to_vec() };
    String::from_utf8(data).map_err(|_| "the circuit is not UTF-8 text".to_string())
}

fn xof(parts: &[&[u8]]) -> sha3::Shake256Reader {
    let mut h = Shake256::default();
    for part in parts { h.update(&(part.len() as u64).to_le_bytes()); h.update(part); }
    h.finalize_xof()
}

fn random_below<R: XofReader>(reader: &mut R, bits: u32, modulus: Option<&BigUint>) -> BigUint {
    let bytes = (bits as usize + 7) / 8;
    loop {
        let mut buf = vec![0u8; bytes];
        reader.read(&mut buf);
        if bits % 8 != 0 { buf[bytes - 1] &= (1u8 << (bits % 8)) - 1; }
        let v = BigUint::from_bytes_le(&buf);
        match modulus { Some(p) if &v >= p => continue, _ => return v }
    }
}

fn random_shots(unit: &Unit, seed: &[&[u8]], count: usize, source: &'static str) -> Vec<Shot> {
    let mut reader = xof(seed);
    let mut shots = Vec::with_capacity(count);
    while shots.len() < count {
        let inputs: Vec<BigUint> = if unit.kind == Kind::EcAdd {
            let mut draw = || random_below(&mut reader, unit.spec.bits, Some(&unit.modulus));
            let (x, y) = unit.random_point(&mut draw);
            let (ax, ay) = unit.random_point(&mut draw);
            vec![x, y, ax, ay]
        } else {
            unit.inputs().iter().map(|(_, width)| {
                let modulus = if unit.modulus.is_zero() { None } else { Some(&unit.modulus) };
                random_below(&mut reader, *width, modulus)
            }).collect()
        };
        if unit.validate(&inputs).is_ok() { shots.push(Shot { inputs, source }); }
    }
    shots
}

/// A vector as the platform stores it: {"unit": ..., "inputs": {name: "0x..."}}.
pub fn parse_vector(unit: &Unit, vector: &Value) -> Result<Vec<BigUint>, String> {
    let Some(map) = vector.as_object() else { return Err("VECTOR_NOT_OBJECT".to_string()) };
    if map.get("unit").and_then(Value::as_str) != Some(unit.name.as_str()) { return Err("UNIT_MISMATCH".to_string()); }
    let Some(inputs) = map.get("inputs").and_then(Value::as_object) else { return Err("INPUTS_MISSING".to_string()) };
    let mut values = Vec::new();
    for (name, _) in unit.inputs() {
        let Some(text) = inputs.get(name).and_then(Value::as_str) else { return Err(format!("INPUT_MISSING:{name}")) };
        let digits = text.strip_prefix("0x").unwrap_or(text);
        let Some(v) = BigUint::parse_bytes(digits.as_bytes(), 16) else { return Err(format!("INPUT_NOT_HEX:{name}")) };
        values.push(v);
    }
    unit.validate(&values)?;
    Ok(values)
}

fn hex(v: &BigUint) -> String { format!("0x{}", v.to_str_radix(16)) }

fn bits_of(v: &BigUint, width: u32) -> Vec<bool> {
    (0..width as u64).map(|i| v.bit(i)).collect()
}

/// The registers a circuit lays out, or the unit's default layout when it declares none: the
/// quantum registers one after another from qubit 0, the classical ones from bit 0. A classical
/// register's ids are bits.
fn registers(unit: &Unit, circuit: &Circuit) -> Result<Vec<Vec<u32>>, String> {
    if circuit.registers.is_empty() {
        let (mut next, mut next_bit) = (0u32, 0u32);
        return Ok(unit.spec.registers.iter().zip(&unit.roles).map(|((_, width), role)| {
            let at = if *role == Role::Bits { &mut next_bit } else { &mut next };
            let r = (*at..*at + width).collect();
            *at += width;
            r
        }).collect());
    }
    if circuit.registers.len() != unit.spec.registers.len() {
        return Err(format!("the unit has {} registers, the circuit declares {}", unit.spec.registers.len(), circuit.registers.len()));
    }
    let mut seen = std::collections::HashSet::new();
    for (i, (register, (name, width))) in circuit.registers.iter().zip(&unit.spec.registers).enumerate() {
        let bits = unit.roles[i] == Role::Bits;
        let (what, id) = if bits { ("classical bits", 'b') } else { ("qubits", 'q') };
        if !register.is_empty() && circuit.bit_registers[i] != bits { return Err(format!("register {name} is {what}, the circuit gives it {}", if bits { "qubits" } else { "classical bits" })); }
        if register.len() as u32 != *width { return Err(format!("register {name} is {width} {what}, the circuit gives it {}", register.len())); }
        for q in register { if !seen.insert((bits, *q)) { return Err(format!("{id}{q} is in two registers")); } }
    }
    Ok(circuit.registers.clone())
}

#[derive(Default)]
struct Failure { reason: &'static str, shot: Option<Shot>, detail: String }

struct Run { toffoli: u64, clifford: u64, shots: usize, failure: Option<Failure> }

/// Every shot through the circuit, 64 at a time; stops at the first failing batch.
fn run_shots(unit: &Unit, ops: &[Op], circuit: &Circuit, regs: &[Vec<u32>], shots: Vec<Shot>, seed: &[&[u8]], same_input: bool) -> Run {
    // The unit's default layout may name qubits the circuit never touches (they stay |0>).
    let quantum = |i: usize| unit.roles[i] != Role::Bits;
    let top = |want: bool| regs.iter().enumerate().filter(|(i, _)| quantum(*i) == want).flat_map(|(_, r)| r).map(|q| q + 1).max().unwrap_or(0);
    let num_qubits = top(true).max(circuit.num_qubits);
    let num_bits = top(false).max(circuit.num_bits);
    let in_register = {
        let mut mask = vec![false; num_qubits as usize];
        for (i, r) in regs.iter().enumerate() { if quantum(i) { for &q in r { mask[q as usize] = true; } } }
        mask
    };
    // Which input each register is written from (an "out" register starts at zero).
    let written: Vec<Option<usize>> = { let mut next = 0; unit.roles.iter().map(|role| (*role != Role::Out).then(|| { next += 1; next - 1 })).collect() };
    let one_output = unit.roles.iter().filter(|r| matches!(r, Role::Out | Role::InOut)).count() == 1;
    let mut run = Run { toffoli: 0, clifford: 0, shots: 0, failure: None };
    let widths: Vec<u32> = unit.spec.registers.iter().map(|(_, w)| *w).collect();
    let batches: Vec<&[Shot]> = if same_input { vec![&shots[..]] } else { shots.chunks(64).collect() };
    for (batch_index, batch) in batches.into_iter().enumerate() {
        let lanes = if same_input { 64 } else { batch.len() };
        let live: u64 = if lanes == 64 { u64::MAX } else { (1u64 << lanes) - 1 };
        let mut reader = xof(&[seed, &[b"batch", &(batch_index as u64).to_le_bytes()]].concat());
        let mut sim = Simulator::new(num_qubits, num_bits, &mut reader);
        let expected: Vec<Vec<Option<BigUint>>> = batch.iter().map(|s| unit.expected(&s.inputs)).collect();
        for lane in 0..lanes {
            let shot = if same_input { &batch[0] } else { &batch[lane] };
            for (i, from) in written.iter().enumerate() {
                let Some(from) = from else { continue };
                let bits = bits_of(&shot.inputs[*from], widths[i]);
                if quantum(i) { sim.set_register(&regs[i], &bits, lane); } else { sim.set_bits(&regs[i], &bits, lane); }
            }
        }
        sim.run_live(ops, live);
        run.toffoli += sim.stats.toffoli;
        run.clifford += sim.stats.clifford;
        run.shots += lanes;
        for lane in 0..lanes {
            let index = if same_input { 0 } else { lane };
            let shot = &batch[index];
            let fail = |reason: &'static str, detail: String| Failure { reason, shot: Some(Shot { inputs: shot.inputs.clone(), source: shot.source }), detail };
            // The inputs first, then the outputs, as a circuit that disturbs its input is told so.
            for output in [false, true] {
                for (i, want) in expected[index].iter().enumerate() {
                    let Some(want) = want else { continue };
                    if (unit.roles[i] != Role::In) != output { continue; }
                    let got = sim.get_register(&regs[i], lane);
                    if got == bits_of(want, widths[i]) { continue; }
                    let name = &unit.spec.registers[i].0;
                    if !output {
                        run.failure = Some(fail("INPUT_CHANGED", format!("register {name} changed")));
                        return run;
                    }
                    let value = BigUint::from_bytes_le(&got.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, &b)| a | (u8::from(b) << i))).collect::<Vec<u8>>());
                    let which = if one_output { String::new() } else { format!("{name}: ") };
                    run.failure = Some(fail("WRONG_OUTPUT", format!("{which}expected {}, got {}", hex(want), hex(&value))));
                    return run;
                }
            }
        }
        if sim.phase & live != 0 {
            let lane = (sim.phase & live).trailing_zeros() as usize;
            let shot = &batch[if same_input { 0 } else { lane }];
            run.failure = Some(Failure { reason: "PHASE_GARBAGE", shot: Some(Shot { inputs: shot.inputs.clone(), source: shot.source }),
                detail: "a leftover phase: a measured or reset qubit was not |0>, or a Z-type gate was left unmatched".to_string() });
            return run;
        }
        for (q, flag) in in_register.iter().enumerate() {
            if !flag && sim.qubits[q] & live != 0 {
                let lane = (sim.qubits[q] & live).trailing_zeros() as usize;
                let shot = &batch[if same_input { 0 } else { lane }];
                run.failure = Some(Failure { reason: "DIRTY_ANCILLA", shot: Some(Shot { inputs: shot.inputs.clone(), source: shot.source }),
                    detail: format!("qubit q{q} is not |0> at the end") });
                return run;
            }
        }
    }
    run
}

fn shot_json(unit: &Unit, shot: &Shot) -> Value {
    let inputs: Map<String, Value> = unit.inputs().into_iter().zip(&shot.inputs).map(|((name, _), v)| (name.clone(), Value::String(hex(v)))).collect();
    json!({ "unit": unit.name, "inputs": inputs })
}

pub struct Settings<'a> {
    pub public_shots: usize,
    pub held_out_seed: Option<&'a [u8]>,
    pub held_out_shots: usize,
    pub corpus: Vec<Value>,
}

fn finalize_shots(
    unit: &Unit,
    circuit: &Circuit,
    regs: &[Vec<u32>],
    digest: &[u8],
    shots: Vec<Shot>,
    settings: &Settings,
    mut result: Map<String, Value>,
) -> Value {
    let rejected = |mut result: Map<String, Value>, reason: &str, detail: String| {
        result.insert("verdict".into(), "REJECTED".into());
        result.insert("reason_code".into(), reason.into());
        result.insert("detail".into(), detail.into());
        Value::Object(result)
    };
    // The measurement outcomes come from the held-out seed too, where there is one: a circuit
    // cannot be ground for a lucky run of outcomes that no one can predict.
    let run = run_shots(unit, &circuit.ops, circuit, regs, shots,
        &[b"quantum.provably.fast measurements", settings.held_out_seed.unwrap_or(b""), unit.name.as_bytes(), digest], false);
    if run.shots > 0 {
        result.insert("toffoli_count".into(), ((run.toffoli + run.shots as u64 - 1) / run.shots as u64).into());
        result.insert("clifford_count".into(), ((run.clifford + run.shots as u64 - 1) / run.shots as u64).into());
        result.insert("shots_run".into(), run.shots.into());
    }
    if let Some(failure) = run.failure {
        let shot = failure.shot.as_ref();
        let source = shot.map(|s| s.source).unwrap_or("");
        let public_shot = shot.filter(|s| s.source != "held-out").map(|s| shot_json(unit, s));
        result.insert("failed_on".into(), source.into());
        if let Some(v) = public_shot { result.insert("failing_input".into(), v); }
        let reason = if source == "corpus" { "CORPUS_BREAK" } else if source == "held-out" { "HELD_OUT_FAILED" } else { failure.reason };
        let detail = if source == "held-out" { "held-out shot mismatch".to_string() } else { failure.detail };
        result.insert("check".into(), failure.reason.into());
        return rejected(result, reason, detail);
    }
    result.insert("verdict".into(), "ACCEPTED".into());
    result.insert("reason_code".into(), "SCORED".into());
    Value::Object(result)
}

pub fn score(unit: &Unit, bytes: &[u8], settings: &Settings) -> Value {
    let mut result = Map::new();
    result.insert("schema".into(), SCORE_SCHEMA.into());
    result.insert("unit".into(), unit.name.clone().into());
    result.insert("column".into(), unit.spec.column.clone().into());
    result.insert("title".into(), unit.spec.title.clone().into());
    let digest = Sha256::digest(bytes);
    result.insert("circuit_sha256".into(), format!("{digest:x}").into());
    let rejected = |mut result: Map<String, Value>, reason: &str, detail: String| {
        result.insert("verdict".into(), "REJECTED".into());
        result.insert("reason_code".into(), reason.into());
        result.insert("detail".into(), detail.into());
        Value::Object(result)
    };
    let text = match circuit_text(bytes) { Ok(t) => t, Err(e) => return rejected(result, "CIRCUIT_UNREADABLE", e) };
    let circuit = match circuit::parse(&text) { Ok(c) => c, Err(e) => return rejected(result, "PARSE_ERROR", e) };
    let regs = match registers(unit, &circuit) { Ok(r) => r, Err(e) => return rejected(result, "REGISTER_LAYOUT", e) };
    let (toffoli_static, clifford_static) = circuit::static_counts(&circuit.ops);
    result.insert("qubits".into(), circuit.num_qubits.into());
    result.insert("classical_bits".into(), circuit.num_bits.into());
    result.insert("gates".into(), circuit.ops.len().into());
    result.insert("toffoli_static".into(), toffoli_static.into());
    result.insert("clifford_static".into(), clifford_static.into());
    result.insert("toffoli_depth".into(), circuit::toffoli_depth(&circuit.ops, circuit.num_qubits, circuit.num_bits).into());
    result.insert("qubit_cap".into(), unit.spec.qubit_cap.into());
    // Security invariant: enforce unit.spec.qubit_cap before allocating or simulating shots.
    if circuit.num_qubits > unit.spec.qubit_cap {
        return rejected(result, "QUBIT_CAP", format!("{} qubits, the unit allows {}", circuit.num_qubits, unit.spec.qubit_cap));
    }
    let mut shots = unit.edge_inputs().into_iter().map(|inputs| Shot { inputs, source: "edge" }).collect::<Vec<_>>();
    let edge = shots.len();
    shots.extend(random_shots(unit, &[b"quantum.provably.fast public shots", unit.name.as_bytes(), &digest], settings.public_shots, "random"));
    let mut corpus_bad = Vec::new();
    for vector in &settings.corpus {
        match parse_vector(unit, vector) {
            Ok(inputs) => shots.push(Shot { inputs, source: "corpus" }),
            Err(e) => corpus_bad.push(e),
        }
    }
    let public = shots.len();
    if let Some(seed) = settings.held_out_seed {
        shots.extend(random_shots(unit, &[b"quantum.provably.fast held-out shots", seed, unit.name.as_bytes(), &digest], settings.held_out_shots, "held-out"));
    }
    result.insert("shots".into(), json!({ "edge": edge, "random": settings.public_shots, "corpus": public - edge - settings.public_shots,
        "held_out": shots.len() - public, "corpus_unreadable": corpus_bad.len() }));
    finalize_shots(unit, &circuit, &regs, &digest, shots, settings, result)
}

pub fn attack(unit: &Unit, target: &[u8], vector: &Value) -> Value {
    let mut result = Map::new();
    result.insert("schema".into(), ATTACK_SCHEMA.into());
    result.insert("unit".into(), unit.name.clone().into());
    let finish = |mut result: Map<String, Value>, verdict: &str, reason: &str, detail: String| {
        result.insert("verdict".into(), verdict.into());
        result.insert("reason_code".into(), reason.into());
        result.insert("detail".into(), detail.into());
        Value::Object(result)
    };
    let inputs = match parse_vector(unit, vector) {
        Ok(v) => v,
        Err(e) => return finish(result, "INVALID_VECTOR", "VECTOR_INVALID", e),
    };
    // One output as its value; several by register name.
    let outputs = unit.outputs(&inputs);
    let names = unit.spec.registers.iter().zip(&unit.roles).filter(|(_, role)| matches!(role, Role::Out | Role::InOut)).map(|((name, _), _)| name.clone());
    result.insert("reference_output".into(), if outputs.len() == 1 { hex(&outputs[0]).into() }
        else { Value::Object(names.zip(&outputs).map(|(name, v)| (name, Value::String(hex(v)))).collect()) });
    let text = match circuit_text(target) { Ok(t) => t, Err(e) => return finish(result, "INFRASTRUCTURE_FAILED", "TARGET_UNREADABLE", e) };
    let circuit = match circuit::parse(&text) { Ok(c) => c, Err(e) => return finish(result, "INFRASTRUCTURE_FAILED", "TARGET_PARSE_ERROR", e) };
    let regs = match registers(unit, &circuit) { Ok(r) => r, Err(e) => return finish(result, "INFRASTRUCTURE_FAILED", "TARGET_LAYOUT", e) };
    let digest = Sha256::digest(target);
    let vector_bytes = serde_json::to_vec(&shot_json(unit, &Shot { inputs: inputs.clone(), source: "vector" })).unwrap();
    let run = run_shots(unit, &circuit.ops, &circuit, &regs, vec![Shot { inputs, source: "vector" }],
        &[b"quantum.provably.fast attack", &digest, &vector_bytes], true);
    match run.failure {
        Some(failure) => finish(result, "BREAK", failure.reason, failure.detail),
        None => finish(result, "NO_BREAK", "AGREES", "the target gives the reference output, clean".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::unit;

    #[test]
    fn rejects_bad_layout_and_wrong_output() {
        let u = unit("modmul-bn254").unwrap();
        let settings = Settings { public_shots: 8, held_out_seed: None, held_out_shots: 0, corpus: vec![] };
        let empty = score(&u, b"X q0\nX q0\n", &settings);
        assert_eq!(empty["verdict"], "REJECTED");
        assert_eq!(empty["reason_code"], "WRONG_OUTPUT");
        assert_eq!(empty["failed_on"], "edge");
        let garbage = score(&u, b"CCX q0 q1\n", &settings);
        assert_eq!(garbage["reason_code"], "PARSE_ERROR");
        let layout = score(&u, b"REGISTER r0\nAPPEND_TO_REGISTER q0 r0\n", &settings);
        assert_eq!(layout["reason_code"], "REGISTER_LAYOUT");
        let gz = {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(b"X q0\n").unwrap();
            e.finish().unwrap()
        };
        assert_eq!(score(&u, &gz, &settings)["reason_code"], "INPUT_CHANGED");
    }

    #[test]
    fn classical_registers_are_written_and_laid_out() {
        let u = unit("ecadd-bn254").unwrap();
        let settings = Settings { public_shots: 8, held_out_seed: None, held_out_shots: 0, corpus: vec![] };
        // A circuit that does nothing leaves P where the sum should be, and is told which register.
        let idle = score(&u, b"X q0\nX q0\n", &settings);
        assert_eq!(idle["reason_code"], "WRONG_OUTPUT");
        assert!(idle["detail"].as_str().unwrap().starts_with("x: expected 0x"));
        assert_eq!(idle["failing_input"]["inputs"].as_object().unwrap().len(), 4);
        // x ^= ax through the classical bits: the evaluator wrote them, so x changes by ax.
        let reads: String = (0..254).map(|i| format!("X q{i} if b{i}\n")).collect();
        let read = score(&u, reads.as_bytes(), &settings);
        let detail = read["detail"].as_str().unwrap();
        let got = BigUint::parse_bytes(detail.rsplit("0x").next().unwrap().as_bytes(), 16).unwrap();
        let inputs = parse_vector(&u, &read["failing_input"]).unwrap();
        assert_eq!(got, &inputs[0] ^ &inputs[2]);
        // A declared layout names qubits for x and y and bits for ax and ay.
        let mut text = String::new();
        for (r, id) in ["q", "q", "b", "q"].iter().enumerate() {
            text += &format!("REGISTER r{r}\n");
            for i in 0..254 { text += &format!("APPEND_TO_REGISTER {id}{} r{r}\n", 254 * r + i); }
        }
        let wrong = score(&u, text.as_bytes(), &settings);
        assert_eq!(wrong["reason_code"], "REGISTER_LAYOUT");
        assert_eq!(wrong["detail"], "register ay is classical bits, the circuit gives it qubits");
        let attacked = attack(&u, b"X q0\nX q0\n", &shot_json(&u, &Shot { inputs, source: "vector" }));
        assert_eq!(attacked["verdict"], "BREAK");
        assert!(attacked["reference_output"]["y"].as_str().unwrap().starts_with("0x"));
        // The older units still refuse a classical register.
        let old = score(&unit("modinv-bn254").unwrap(), b"REGISTER r0\nAPPEND_TO_REGISTER b0 r0\nREGISTER r1\n", &settings);
        assert_eq!(old["reason_code"], "REGISTER_LAYOUT");
    }

    #[test]
    fn attack_vectors_are_checked() {
        let u = unit("modinv-bn254").unwrap();
        let bad = attack(&u, b"X q0\n", &json!({"unit": "modinv-bn254", "inputs": {"x": "0x0"}}));
        assert_eq!(bad["verdict"], "INVALID_VECTOR");
        let other = attack(&u, b"X q0\n", &json!({"unit": "modmul-bn254", "inputs": {"x": "0x1"}}));
        assert_eq!(other["reason_code"], "VECTOR_INVALID");
        let broken = attack(&u, b"X q0\n", &json!({"unit": "modinv-bn254", "inputs": {"x": "0x2"}}));
        assert_eq!(broken["verdict"], "BREAK");
        assert_eq!(broken["reason_code"], "INPUT_CHANGED");
    }

    #[test]
    fn qubit_cap_rejects_before_running_shots() {
        // Security invariant: enforce unit.spec.qubit_cap before allocating or simulating shots.
        let u = unit("modmul-bn254").unwrap();
        let over = u.spec.qubit_cap + 10;
        let circuit = format!("X q{over}\nX q{over}\n");
        let settings = Settings { public_shots: 64, held_out_seed: Some(b"cap-check"), held_out_shots: 64, corpus: vec![] };
        let res = score(&u, circuit.as_bytes(), &settings);
        assert_eq!(res["verdict"], "REJECTED");
        assert_eq!(res["reason_code"], "QUBIT_CAP");
        assert!(res.get("shots_run").is_none());
        assert!(res.get("shots").is_none());
    }

    #[test]
    fn held_out_failure_redacts_expected_output_detail() {
        let u = unit("modmul-bn254").unwrap();
        let bytes = b"X q0\nX q0\n";
        let circuit = circuit::parse(std::str::from_utf8(bytes).unwrap()).unwrap();
        let regs = registers(&u, &circuit).unwrap();
        let digest = Sha256::digest(bytes);
        let settings = Settings {
            public_shots: 0,
            held_out_seed: Some(b"held-out-privacy-check"),
            held_out_shots: 1,
            corpus: vec![],
        };
        let shots = vec![Shot {
            inputs: vec![BigUint::from(7u32), BigUint::from(11u32)],
            source: "held-out",
        }];
        let res = finalize_shots(&u, &circuit, &regs, &digest, shots, &settings, Map::new());
        assert_eq!(res["verdict"], "REJECTED");
        assert_eq!(res["reason_code"], "HELD_OUT_FAILED");
        assert_eq!(res["failed_on"], "held-out");
        assert_eq!(res["check"], "WRONG_OUTPUT");
        assert!(res.get("failing_input").is_none());
        assert_eq!(res["detail"], "held-out shot mismatch");
    }
}
