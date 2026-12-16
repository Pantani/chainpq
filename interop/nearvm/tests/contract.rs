//! Calls the contract in NEAR's VM with cases written by the Go test
//! `TestNearVMContract` in `adapters/near`, which sets NEARVM_CASES.

use near_parameters::{vm::VMKind, RuntimeConfigStore};
use near_primitives_core::{
    account::AccountContract,
    types::{Balance, Gas},
};
use near_vm_runner::{
    internal::VMKindExt,
    logic::{
        errors::FunctionCallError, mocks::mock_external::MockedExternal, ExecutionMode, HostError,
        ReturnData, VMContext,
    },
    ContractCode,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
struct Case {
    name: String,
    signature: String,
    message: String,
    public_key: String,
    /// "1" or "0" for the host's answer, "abort" for MlDsaVerifyInvalidInput.
    want: String,
}

#[derive(Debug)]
enum Outcome {
    Returned(u64),
    Aborted(FunctionCallError),
}

/// Calls `verify` under the mainnet configuration of `protocol` and returns the
/// outcome and the gas burnt.
fn call(protocol: u32, input: Vec<u8>) -> (Outcome, Gas) {
    let code = ContractCode::new(
        wat::parse_str(chainpq_nearvm_interop::CONTRACT_WAT).unwrap(),
        None,
    );
    let runtime = RuntimeConfigStore::new().get_config(protocol).clone();
    let mut config = near_parameters::vm::Config::clone(&runtime.wasm_config);
    config.vm_kind = VMKind::Wasmtime;
    let config = Arc::new(config);
    let context = VMContext {
        current_account_id: "contract.test".parse().unwrap(),
        signer_account_id: "caller.test".parse().unwrap(),
        signer_account_pk: None,
        predecessor_account_id: "caller.test".parse().unwrap(),
        refund_to_account_id: "caller.test".parse().unwrap(),
        input: input.into(),
        promise_results: Vec::new().into(),
        block_height: 1,
        block_timestamp: 1,
        epoch_height: 1,
        account_balance: Balance::ZERO,
        account_locked_balance: Balance::ZERO,
        storage_usage: 0,
        account_contract: AccountContract::None,
        attached_deposit: Balance::ZERO,
        prepaid_gas: Gas::from_teragas(100),
        random_seed: Vec::new(),
        execution_mode: ExecutionMode::Internal,
        output_data_receivers: Vec::new(),
    };
    let size = code.code().len() as u64;
    let mut ext = MockedExternal::with_code(code);
    let gas = context
        .make_gas_counter(&config)
        .prepare_for_contract(&config, "verify", size)
        .expect("contract loading");
    let outcome = VMKind::Wasmtime
        .runtime(config)
        .expect("wasmtime runtime")
        .prepare(&ext, None, gas, "verify")
        .run(&mut ext, &context, runtime.fees.clone())
        .expect("VM error");
    let burnt = outcome.burnt_gas;
    match (outcome.aborted, outcome.return_data) {
        (Some(err), _) => (Outcome::Aborted(err), burnt),
        (None, ReturnData::Value(v)) => {
            let v = v.as_slice().try_into().expect("8-byte result");
            (Outcome::Returned(u64::from_le_bytes(v)), burnt)
        }
        (None, _) => panic!("contract returned no value"),
    }
}

fn input(case: &Case) -> Vec<u8> {
    let [sig, pk, msg] =
        [&case.signature, &case.public_key, &case.message].map(|h| hex::decode(h).unwrap());
    let mut out = Vec::new();
    out.extend((sig.len() as u32).to_le_bytes());
    out.extend((pk.len() as u32).to_le_bytes());
    out.extend(sig);
    out.extend(pk);
    out.extend(msg);
    out
}

#[test]
fn verdicts() {
    let path =
        std::env::var("NEARVM_CASES").expect("run through TestNearVMContract; see README.md");
    let cases: Vec<Case> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(!cases.is_empty(), "no cases");
    // 87 is the first protocol with the host function; mainnet reported 89.
    for protocol in [87, 89] {
        for case in &cases {
            let (outcome, gas) = call(protocol, input(case));
            let got = match &outcome {
                Outcome::Returned(1) => "1",
                Outcome::Returned(0) => "0",
                Outcome::Aborted(FunctionCallError::HostError(
                    HostError::MlDsaVerifyInvalidInput { .. },
                )) => "abort",
                _ => "unexpected",
            };
            assert_eq!(
                got, case.want,
                "protocol {protocol}, {}: {outcome:?}",
                case.name
            );
            println!("protocol {protocol} {got:>5} {} ({gas:?})", case.name);
        }
    }
    println!("{} cases", cases.len());
}

/// Before protocol 87 the import does not exist, so the contract cannot link.
#[test]
fn unavailable_before_protocol_87() {
    let (outcome, _) = call(86, vec![0; 8]);
    assert!(
        matches!(
            outcome,
            Outcome::Aborted(FunctionCallError::LinkError { .. })
        ),
        "{outcome:?}"
    );
}
