//! Offline historical verification with explicit caller-retained anchors.
use std::io::Read;
fn run() -> Result<(), &'static str> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: nanda-action-verify OWNER_UUID PUBLIC_HEX HEAD_HEX_OR_empty COUNT < envelopes.json",
        );
    }
    let owner = uuid::Uuid::parse_str(&args[0]).map_err(|_| "owner")?;
    let public = hex::decode(&args[1]).map_err(|_| "public_key")?;
    let head = if args[2] == "empty" {
        None
    } else {
        Some(args[2].as_str())
    };
    let count = args[3].parse::<usize>().map_err(|_| "count")?;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("input_limit");
    }
    let values: Vec<serde_json::Value> =
        serde_json::from_value(sm_signing::parse_json_strict(&bytes).map_err(|_| "input")?)
            .map_err(|_| "input")?;
    nanda_action_gate::evidence::verify_chain(&values, &public, &owner.to_string(), count, head)?;
    println!("{{\"historical_chain_verified\":true,\"current_authority\":\"unknown\"}}");
    Ok(())
}
fn main() {
    if let Err(reason) = run() {
        eprintln!("{reason}");
        std::process::exit(1)
    }
}
