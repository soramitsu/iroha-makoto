//! Test adapter for a signed, registered, public zero-argument Kotodama Unit call.
use std::{
    io::{self, Read, Write},
    sync::Arc,
};

use iroha_crypto::{Algorithm, PublicKey, Signature};
use ivm::{IVM, IvmProfileId, contract_code_hash, prepare_contract_for_profile};

mod state;

fn fixed<const N: usize>(input: &mut &[u8]) -> [u8; N] {
    let mut field = [0; N];
    input
        .read_exact(&mut field)
        .expect("truncated Unit fixture");
    field
}

fn field<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let length = u32::from_le_bytes(fixed(input)) as usize;
    let (value, rest) = input.split_at(length);
    *input = rest;
    value
}

fn execute(input: &mut &[u8], out: &mut impl Write) -> io::Result<()> {
    let gas = u64::from_le_bytes(fixed(input));
    let image = field(input);
    let manifest = field(input);
    let signer = fixed::<32>(input);
    let signature = fixed::<64>(input);
    let registered = fixed::<32>(input);
    let entry = std::str::from_utf8(field(input)).expect("entry name");

    let prepared = match prepare_contract_for_profile(Arc::from(image), IvmProfileId::C10_ABI_V1) {
        Ok(contract) => contract,
        Err(error) if !error.is_local_deferral() => return writeln!(out, "1"),
        Err(error) => panic!("artifact preparation deferred: {error:?}"),
    };
    let Ok(key) = PublicKey::from_bytes(Algorithm::Ed25519, &signer) else {
        return writeln!(out, "1");
    };
    let pool = iroha_allocation::AllocationBudget::new(10_485_760);
    let _scratch = pool.try_reserve_bytes(8_388_608).unwrap();
    let ctx = norito::core::DecodeBudgetContext::try_new_owned(
        norito::DecodeLimits::new(16_384, 1_048_576, 16_384, 8_388_608, 256),
        &pool,
    )
    .unwrap();
    let canonical = prepared
        .manifest()
        .signature_payload_bytes(&ctx, 1_048_576)
        .unwrap();
    if manifest != canonical
        || *contract_code_hash(image).as_ref() != registered
        || Signature::from_bytes(&signature)
            .verify(&key, manifest)
            .is_err()
        || prepared.entrypoint_pc(entry).is_none()
    {
        return writeln!(out, "1");
    }
    let mut vm = IVM::deterministic_builder(gas)
        .suppress_startup_banner()
        .build();
    vm.load_prepared(&prepared).expect("verified contract");
    vm.select_entrypoint(entry).expect("verified entrypoint");
    let status = state::execute(&mut vm, out)?;
    let count = vm.call_result_word_count();
    let result = vm.public_call_result_word(0);
    if status == 0 {
        writeln!(out, " {} {}", count.unwrap(), result.unwrap())
    } else {
        assert!(
            count.is_err() && result.is_err(),
            "trapped call exposed a result"
        );
        writeln!(out, " 0 0")
    }
}

fn main() -> io::Result<()> {
    let mut stream = Vec::new();
    io::stdin().read_to_end(&mut stream)?;
    let mut input = stream.as_slice();
    let mut out = io::stdout().lock();
    while !input.is_empty() {
        execute(&mut input, &mut out)?;
    }
    Ok(())
}
