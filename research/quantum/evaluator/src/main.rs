//! qeval: quantum.provably.fast's evaluator.
//!
//!   qeval job                        one job on standard input, its result as the last line of standard output
//!   qeval check UNIT FILE [--shots N] [--corpus FILE] [--held-out-seed HEX]   score a circuit locally;
//!                                    with a retired seed, on the held-out inputs the evaluator drew from it
//!   qeval attack UNIT FILE VECTOR.json                  try one input against a circuit
//!   qeval reference UNIT HEX...                          the unit's reference output
//!   qeval units                                          the unit definitions
mod circuit;
mod eval;
mod reference;
mod sim;

use serde_json::{json, Value};
use std::io::{Read, Write};

fn fail(schema: &str, reason: &str, detail: String) -> Value {
    json!({ "schema": schema, "verdict": "INFRASTRUCTURE_FAILED", "reason_code": reason, "detail": detail })
}

fn job(input: &[u8]) -> Value {
    let job: Value = match serde_json::from_slice(input) { Ok(v) => v, Err(e) => return fail(eval::SCORE_SCHEMA, "JOB_UNREADABLE", e.to_string()) };
    let kind = job["kind"].as_str().unwrap_or("");
    let schema = if kind == "ATTACK" { eval::ATTACK_SCHEMA } else { eval::SCORE_SCHEMA };
    let Some(unit_name) = job["unit"].as_str() else { return fail(schema, "UNIT_MISSING", "no unit".into()) };
    let Some(unit) = reference::unit(unit_name) else { return fail(schema, "UNIT_UNKNOWN", unit_name.to_string()) };
    let decode = |key: &str| -> Result<Vec<u8>, String> {
        let text = job[key].as_str().ok_or_else(|| format!("{key} missing"))?;
        base64_decode(text).ok_or_else(|| format!("{key} is not base64"))
    };
    match kind {
        "SCORE" => {
            let bytes = match decode("circuit_base64") { Ok(b) => b, Err(e) => return fail(schema, "JOB_UNREADABLE", e) };
            let held = job["held_out_seed"].as_str().map(|s| s.as_bytes().to_vec());
            let settings = eval::Settings { public_shots: eval::PUBLIC_SHOTS, held_out_seed: held.as_deref(),
                held_out_shots: if held.is_some() { eval::HELD_OUT_SHOTS } else { 0 },
                corpus: job["corpus"].as_array().cloned().unwrap_or_default() };
            eval::score(&unit, &bytes, &settings)
        }
        "ATTACK" => {
            let bytes = match decode("target_base64") { Ok(b) => b, Err(e) => return fail(schema, "JOB_UNREADABLE", e) };
            eval::attack(&unit, &bytes, &job["vector"])
        }
        other => fail(schema, "KIND_UNKNOWN", other.to_string()),
    }
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let table = |c: u8| -> Option<u32> { Some(match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' => 62, b'/' => 63, _ => return None } as u32) };
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let trimmed = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    let data = &bytes[..bytes.len() - trimmed];
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    for chunk in data.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() { acc |= table(c)? << (18 - 6 * i); }
        let n = chunk.len();
        if n == 1 { return None; }
        out.push((acc >> 16) as u8);
        if n >= 3 { out.push((acc >> 8) as u8); }
        if n == 4 { out.push(acc as u8); }
    }
    Some(out)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("");
    let out = match command {
        "job" => {
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).expect("stdin");
            job(&input)
        }
        "check" | "attack" => {
            let (Some(unit_name), Some(file)) = (args.get(2), args.get(3)) else { usage() };
            let Some(unit) = reference::unit(unit_name) else { eprintln!("unknown unit {unit_name}"); std::process::exit(2) };
            let bytes = std::fs::read(file).unwrap_or_else(|e| { eprintln!("{file}: {e}"); std::process::exit(2) });
            if command == "attack" {
                let Some(vector_file) = args.get(4) else { usage() };
                let vector: Value = serde_json::from_slice(&std::fs::read(vector_file).expect("vector")).expect("vector json");
                eval::attack(&unit, &bytes, &vector)
            } else {
                let mut shots = eval::PUBLIC_SHOTS;
                let mut corpus = Vec::new();
                let mut seed: Option<String> = None;
                let mut i = 4;
                while i < args.len() {
                    match args[i].as_str() {
                        "--shots" => { shots = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()); i += 2; }
                        "--corpus" => {
                            let v: Value = serde_json::from_slice(&std::fs::read(args.get(i + 1).unwrap_or_else(|| usage())).expect("corpus")).expect("corpus json");
                            corpus = v.as_array().cloned().unwrap_or_default();
                            i += 2;
                        }
                        "--held-out-seed" => { seed = Some(args.get(i + 1).unwrap_or_else(|| usage()).trim().to_string()); i += 2; }
                        _ => usage(),
                    }
                }
                // The seed as the evaluator reads it: the text of its hex, not the bytes it spells.
                eval::score(&unit, &bytes, &eval::Settings { public_shots: shots, held_out_seed: seed.as_deref().map(str::as_bytes),
                    held_out_shots: if seed.is_some() { eval::HELD_OUT_SHOTS } else { 0 }, corpus })
            }
        }
        "reference" => {
            let Some(unit_name) = args.get(2) else { usage() };
            let Some(unit) = reference::unit(unit_name) else { eprintln!("unknown unit {unit_name}"); std::process::exit(2) };
            let inputs: Vec<num_bigint::BigUint> = args[3..].iter().map(|s| num_bigint::BigUint::parse_bytes(s.trim_start_matches("0x").as_bytes(), 16).expect("hex")).collect();
            if let Err(e) = unit.validate(&inputs) { eprintln!("{e}"); std::process::exit(2); }
            let outputs: Vec<String> = unit.outputs(&inputs).iter().map(|v| format!("0x{}", v.to_str_radix(16))).collect();
            json!({ "unit": unit.name, "output": outputs[0], "outputs": outputs })
        }
        "units" => serde_json::from_str(reference::UNITS_JSON).unwrap(),
        _ => usage(),
    };
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "\n{}", serde_json::to_string(&out).unwrap()).unwrap();
}

fn usage() -> ! {
    eprintln!("usage: qeval job | check UNIT FILE [--shots N] [--corpus FILE] [--held-out-seed HEX] | attack UNIT FILE VECTOR.json | reference UNIT HEX... | units");
    std::process::exit(2)
}
