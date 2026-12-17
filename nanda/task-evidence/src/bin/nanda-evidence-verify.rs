//! On-demand offline verification; not a service or an execution runtime.

use nanda_task_evidence::{
    MAX_BYTES,
    bindings::OperatorBindings,
    native::{HeldTask, verify_capsule_export},
};
use std::{fs::File, io::Read, process::ExitCode};

fn read(path: &str, maximum: usize) -> Result<Vec<u8>, &'static str> {
    let mut data = Vec::new();
    File::open(path)
        .map_err(|_| "unreadable verifier input")?
        .take((maximum + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "unreadable verifier input")?;
    if data.len() > maximum {
        return Err("verifier input exceeds bound");
    }
    Ok(data)
}

fn verify() -> Result<u8, &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err(
            "usage: nanda-evidence-verify OPERATOR_BINDINGS.json HELD_TASK.json ARTIFACT.cose",
        );
    }
    let bindings = OperatorBindings::from_operator_json(&read(&args[0], MAX_BYTES)?)?;
    let held: HeldTask = serde_json::from_slice(&read(&args[1], MAX_BYTES)?)
        .map_err(|_| "invalid held task input")?;
    let artifact = read(&args[2], nanda_evidence_signing::cose::MAX_ENVELOPE_BYTES)?;
    let (assessment, _) = verify_capsule_export(&bindings, &held, &artifact)?;
    let status = if assessment.accepted {
        0
    } else if assessment.evidence_verified {
        3
    } else {
        2
    };
    println!(
        "{}",
        serde_json::json!({"signature_verified":true,"task_bound":true,"assessment":assessment})
    );
    Ok(status)
}

fn main() -> ExitCode {
    match verify() {
        Ok(code) => ExitCode::from(code),
        Err(reason) => {
            eprintln!("verification refused: {reason}");
            ExitCode::from(2)
        }
    }
}
