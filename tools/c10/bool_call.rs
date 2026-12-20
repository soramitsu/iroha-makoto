//! Test adapter for signed, registered, public Boolean calls under the C10 ABI.
use iroha_crypto::{Algorithm, PublicKey, Signature};
use ivm::{
    IVM, IvmProfileId, PreparedArgumentRecord, VMError, contract_code_hash,
    host::{IVMHost, SyscallContext, SyscallQuote},
    prepare_contract_for_profile,
};
use ivm_abi::entrypoint::{
    EntrypointArgumentRecordV1, EntrypointArgumentSchemaV1, EntrypointValueAtomV1,
    entrypoint_argument_schema_hash_v1,
};
use std::{
    any::Any,
    io::{self, Read, Write},
    sync::Arc,
};

#[path = "state.rs"]
mod state;

struct Input(PreparedArgumentRecord);
impl IVMHost for Input {
    fn prepared_entrypoint_arguments(&self) -> Option<PreparedArgumentRecord> {
        Some(self.0.clone())
    }
    fn prepare_syscall(&self, _: u32, _: SyscallQuote<'_>) -> Result<u64, VMError> {
        panic!("unexpected guest syscall")
    }
    fn syscall(&mut self, _: u32, _: &mut dyn SyscallContext) -> Result<u64, VMError> {
        panic!("unexpected guest syscall")
    }
    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

fn fixed<const N: usize>(input: &mut &[u8]) -> [u8; N] {
    let mut b = [0; N];
    input
        .read_exact(&mut b)
        .expect("truncated signed Bool fixture");
    b
}
fn field<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let size = u32::from_le_bytes(fixed(input)) as usize;
    let (value, rest) = input.split_at(size);
    *input = rest;
    value
}

// Send the original canonical or mutated bytes with each transcript row so
// replay on the peer uses the exact record that the Rust host prepared.
fn record(schema: &EntrypointArgumentSchemaV1, [variant]: [u8; 1]) -> Vec<u8> {
    let schema_bytes = norito::encode_canonical(schema).unwrap();
    let mut args = EntrypointArgumentRecordV1 {
        schema_hash: entrypoint_argument_schema_hash_v1(&schema_bytes),
        atoms: vec![EntrypointValueAtomV1::Bool(variant != 1)],
    };
    match variant {
        3 => args.schema_hash[0] ^= 1,
        4 => args.atoms[0] = EntrypointValueAtomV1::Tag(true),
        5 => args.atoms.clear(),
        6 => args.atoms.push(EntrypointValueAtomV1::Bool(false)),
        1 | 2 | 7..=10 => {}
        _ => panic!("unknown record mutation"),
    }
    let mut bytes = norito::encode_canonical(&args).unwrap();
    match variant {
        7 => bytes[31] ^= 1,
        8 => {
            bytes.pop();
        }
        9 => bytes.push(0),
        10 => {
            *bytes.last_mut().unwrap() = 2;
            let crc = norito::core::hardware_crc64(&bytes[40..]);
            bytes[31..39].copy_from_slice(&crc.to_le_bytes());
        }
        _ => {}
    }
    bytes
}

type Record<const N: usize> = fn(&EntrypointArgumentSchemaV1, [u8; N]) -> Vec<u8>;

fn execute<const N: usize>(
    input: &mut &[u8],
    out: &mut impl Write,
    encode: Record<N>,
) -> io::Result<()> {
    let gas = u64::from_le_bytes(fixed(input));
    let parameters = fixed::<N>(input);
    let image = field(input);
    let payload = field(input);
    let signer = fixed::<32>(input);
    let signature = fixed::<64>(input);
    let registered = fixed::<32>(input);
    let entry = std::str::from_utf8(field(input)).expect("entry name");
    let prepared = match prepare_contract_for_profile(Arc::from(image), IvmProfileId::C10_ABI_V1) {
        Ok(v) => v,
        Err(e) if !e.is_local_deferral() => return writeln!(out, "- 1"),
        Err(e) => panic!("artifact preparation deferred: {e:?}"),
    };
    let Ok(key) = PublicKey::from_bytes(Algorithm::Ed25519, &signer) else {
        return writeln!(out, "- 1");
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
    let Some(descriptor) = prepared.entrypoint_descriptor(entry) else {
        return writeln!(out, "- 1");
    };
    if payload != canonical
        || *contract_code_hash(image).as_ref() != registered
        || Signature::from_bytes(&signature)
            .verify(&key, payload)
            .is_err()
        || descriptor.return_type.as_deref() != Some("bool")
    {
        return writeln!(out, "- 1");
    }
    let plan = if let Some(schema) = descriptor.argument_schema.as_ref() {
        let bytes = encode(schema, parameters);
        for b in &bytes {
            write!(out, "{b:02x}")?;
        }
        write!(out, " ")?;
        match ivm::prepare_argument_record_with_gas_limit(schema, Arc::from(bytes), gas) {
            Ok(v) => Some(v),
            Err(VMError::Trap(_)) => return writeln!(out, "1"),
            Err(e) => panic!("argument preparation deferred: {e:?}"),
        }
    } else {
        assert_eq!(parameters, [0; N]);
        write!(out, "- ")?;
        None
    };
    let mut vm = IVM::deterministic_builder(gas)
        .suppress_startup_banner()
        .build();
    vm.load_prepared(&prepared).expect("prepared contract");
    vm.select_entrypoint(entry).expect("signed entry");
    if let Some(plan) = plan {
        match plan.precharge_vm(&mut vm) {
            Ok(()) => vm.set_host(Input(plan)),
            Err(VMError::Trap(_)) => return writeln!(out, "1"),
            Err(e) => panic!("argument precharge deferred: {e:?}"),
        }
    }
    let status = state::execute(&mut vm, out)?;
    let count = vm.call_result_word_count();
    let value = vm.public_call_result_word(0);
    if status == 0 {
        let value = value.unwrap();
        assert!(value <= 1);
        assert_eq!(count.unwrap(), 1);
        writeln!(out, " 1 {value}")
    } else {
        assert!(
            count.is_err() && value.is_err(),
            "trapped call published a result"
        );
        writeln!(out, " 0 0")
    }
}
/// Share manifest authentication, argument charging and protected-result
/// inspection between the single and multiple Boolean argument fixtures.
pub fn run<const N: usize>(encode: Record<N>) -> io::Result<()> {
    let mut stream = Vec::new();
    io::stdin().read_to_end(&mut stream)?;
    let mut input = stream.as_slice();
    let mut out = io::BufWriter::new(io::stdout().lock());
    while !input.is_empty() {
        execute(&mut input, &mut out, encode)?;
    }
    out.flush()
}

fn main() -> io::Result<()> {
    run(record)
}
