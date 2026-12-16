//! Invokes the contract in the local Soroban VM with cases written by the Go
//! test `TestSorobanContract` in `adapters/stellar`, which sets SOROBAN_CASES.

use serde::Deserialize;
use soroban_sdk::{
    testutils::{EnvTestConfig, Logs},
    Bytes, Env, Error, IntoVal, Symbol, Val, Vec,
};

#[derive(Deserialize)]
struct Case {
    name: String,
    function: String,
    public_key: String,
    message: String,
    signature: String,
    context: String,
    accept: bool,
}

/// Calls the contract. Returns the CPU instructions used, or the host's
/// diagnostic log if the call trapped. The SDK's default configuration also
/// enforces its snapshot of the mainnet resource limits on each invocation.
fn invoke(wasm: &[u8], case: &Case) -> Result<i64, String> {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
        ..Default::default()
    });
    let contract = env.register(wasm, ());
    let bytes = |h: &str| Bytes::from_slice(&env, &hex::decode(h).unwrap());
    let args: Vec<Val> = (
        bytes(&case.public_key),
        bytes(&case.message),
        bytes(&case.signature),
        bytes(&case.context),
    )
        .into_val(&env);
    match env.try_invoke_contract::<(), Error>(&contract, &Symbol::new(&env, &case.function), args)
    {
        Ok(Ok(())) => Ok(env.cost_estimate().resources().instructions),
        _ => Err(env.logs().all().join("\n")),
    }
}

#[test]
fn verdicts() {
    let path =
        std::env::var("SOROBAN_CASES").expect("run through TestSorobanContract; see README.md");
    let cases: std::vec::Vec<Case> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(!cases.is_empty(), "no cases");
    let wasm = wat::parse_str(chainpq_soroban_interop::CONTRACT_WAT).unwrap();
    for case in &cases {
        match (case.accept, invoke(&wasm, case)) {
            (true, Ok(cpu)) => println!(
                "accepted {}/{} ({cpu} instructions)",
                case.function, case.name
            ),
            // The caller sees a generic error, so the cause is read from the log.
            (false, Err(log)) if log.contains("Error(Crypto, InvalidInput)") => {
                println!("rejected {}/{}", case.function, case.name)
            }
            (want, got) => panic!(
                "{}/{}: want accept={want}, got {got:?}",
                case.function, case.name
            ),
        }
    }
    println!("{} cases", cases.len());
}
