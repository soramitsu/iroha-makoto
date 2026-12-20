//! Execute signed, registered public Int calls on the C10 Rust IVM.
use iroha_crypto::{Algorithm, PublicKey, Signature};
use iroha_primitives::{bigint::BigInt, numeric_abi::IntValueV1};
use ivm::{
    IVM, IvmProfileId, PreparedArgumentRecord, VMError, contract_code_hash,
    host::{DefaultHost, IVMHost, SyscallContext, SyscallQuote},
    prepare_contract_for_profile,
};
use ivm_abi::entrypoint::{
    EntrypointArgumentRecordV1, EntrypointArgumentSchemaV1, EntrypointValueAtomV1,
    entrypoint_argument_schema_hash_v1,
};
use ivm_abi::{
    numeric_tlv::{encode_envelope, encode_int},
    pointer_abi::PointerType,
};
use std::{
    any::Any,
    io::{self, Read, Write},
    sync::Arc,
};

#[path = "state.rs"]
mod state;

// Supply the bound public argument plan and let Rust's actual default host
// handle the compiler's numeric constructors and arithmetic.
struct Input(PreparedArgumentRecord, DefaultHost);
impl IVMHost for Input {
    fn prepared_entrypoint_arguments(&self) -> Option<PreparedArgumentRecord> {
        Some(self.0.clone())
    }
    fn prepare_syscall(&self, number: u32, vm: SyscallQuote<'_>) -> Result<u64, VMError> {
        self.1.prepare_syscall(number, vm)
    }
    fn syscall(&mut self, number: u32, vm: &mut dyn SyscallContext) -> Result<u64, VMError> {
        self.1.syscall(number, vm)
    }
    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

pub(crate) fn fixed<const N: usize>(input: &mut &[u8]) -> [u8; N] {
    let mut b = [0; N];
    input
        .read_exact(&mut b)
        .expect("truncated signed Int fixture");
    b
}
pub(crate) fn field<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let size = u32::from_le_bytes(fixed(input)) as usize;
    let (value, rest) = input.split_at(size);
    *input = rest;
    value
}

// Re-seal enclosing layers when testing inner canonicality. In particular,
// malformed mantissas carry a valid CRC, envelope digest and record CRC.
pub(crate) fn atom(value: &BigInt, variant: u8) -> Vec<u8> {
    let mut tlv = encode_int(value).expect("signed V1 integer");
    match variant {
        8 => tlv[1] ^= 1,
        9 => tlv[2] = 2,
        10 => tlv[6] ^= 1,
        11 => *tlv.last_mut().unwrap() ^= 1,
        12..=19 | 22 => {
            let mut frame = tlv[7..tlv.len() - 32].to_vec();
            match variant {
                12 => frame[31] ^= 1,
                13 => frame[6] ^= 1,
                14 => frame[39] ^= 1,
                22 => frame[40] ^= 1,
                _ => {
                    let data = match variant {
                        15 => vec![0],
                        16 => vec![1, 0],
                        17 => vec![0xff, 0xff],
                        18 => {
                            let mut v = vec![0; 65];
                            v[63] = 0x80;
                            v
                        }
                        19 => {
                            let mut v = vec![0xff; 65];
                            v[63] = 0x7f;
                            v
                        }
                        _ => unreachable!(),
                    };
                    frame.truncate(40);
                    frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
                    frame.extend_from_slice(&data);
                    frame[23..31].copy_from_slice(&((4 + data.len()) as u64).to_le_bytes());
                }
            }
            if variant >= 15 {
                let crc = norito::core::hardware_crc64(&frame[40..]);
                frame[31..39].copy_from_slice(&crc.to_le_bytes());
            }
            tlv = encode_envelope(PointerType::Int, &frame).unwrap();
        }
        20 => {
            tlv.pop();
        }
        21 => tlv.push(0),
        23 => tlv.clear(),
        _ => {}
    }
    tlv
}

fn record(schema: &EntrypointArgumentSchemaV1, value: &BigInt, variant: u8) -> Vec<u8> {
    let schema_bytes = norito::encode_canonical(schema).unwrap();
    let mut args = EntrypointArgumentRecordV1 {
        schema_hash: entrypoint_argument_schema_hash_v1(&schema_bytes),
        atoms: vec![EntrypointValueAtomV1::Pointer(atom(value, variant))],
    };
    match variant {
        1 => args.schema_hash[0] ^= 1,
        2 => args.atoms[0] = EntrypointValueAtomV1::Bool(true),
        3 => args.atoms.clear(),
        4 => args.atoms.push(args.atoms[0].clone()),
        0 | 5..=23 => {}
        _ => panic!("unknown record mutation"),
    }
    let mut bytes = norito::encode_canonical(&args).unwrap();
    match variant {
        5 => bytes[31] ^= 1,
        6 => {
            bytes.pop();
        }
        7 => bytes.push(0),
        _ => {}
    }
    bytes
}

fn execute(input: &mut &[u8], out: &mut impl Write) -> io::Result<()> {
    let gas = u64::from_le_bytes(fixed(input));
    let [variant] = fixed(input);
    let integer = BigInt::from_twos_bytes(field(input)).unwrap();
    invoke(input, out, gas, &["int"], "int", |schema| {
        record(schema, &integer, variant)
    })
}

// Both signed integer runners bind each declared parameter type and the
// requested result type to the verified descriptor before producing a record.
pub(crate) fn invoke(
    input: &mut &[u8],
    out: &mut impl Write,
    gas: u64,
    params: &[&str],
    result: &str,
    make_record: impl FnOnce(&EntrypointArgumentSchemaV1) -> Vec<u8>,
) -> io::Result<()> {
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
        || descriptor.return_type.as_deref() != Some(result)
    {
        return writeln!(out, "- 1");
    }
    let Some(schema) = descriptor.argument_schema.as_ref() else {
        return writeln!(out, "- 1");
    };
    if descriptor
        .params
        .iter()
        .map(|p| p.type_name.as_str())
        .ne(params.iter().copied())
    {
        return writeln!(out, "- 1");
    }
    // Include the actual signed-schema argument bytes in every transcript line.
    let plan = {
        let bytes = make_record(schema);
        for b in &bytes {
            write!(out, "{b:02x}")?;
        }
        write!(out, " ")?;
        match ivm::prepare_argument_record_with_gas_limit(schema, Arc::from(bytes), gas) {
            Ok(v) => v,
            Err(VMError::Trap(_)) => return writeln!(out, "1"),
            Err(e) => panic!("argument preparation deferred: {e:?}"),
        }
    };
    let mut vm = IVM::deterministic_builder(gas)
        .suppress_startup_banner()
        .build();
    vm.load_prepared(&prepared).expect("prepared contract");
    vm.select_entrypoint(entry).expect("signed entry");
    match plan.precharge_vm(&mut vm) {
        Ok(()) => vm.set_host(Input(plan, DefaultHost::default())),
        Err(VMError::Trap(_)) => return writeln!(out, "1"),
        Err(e) => panic!("argument precharge deferred: {e:?}"),
    }
    let status = state::execute(&mut vm, out)?;
    let count = vm.call_result_word_count();
    let value = vm.public_call_result_word(0);
    if status == 0 {
        let value = value.unwrap();
        assert_eq!(count.unwrap(), 1);
        if result == "bool" || result == "()" {
            assert!(value == 0 || (result == "bool" && value == 1));
            // Unit and Bool use the same transcript columns as Int.
            // Neither scalar has a returned pointer payload.
            return writeln!(out, " 1 {value} 0 0 0 0 0 0 0 0");
        }
        let tlv = vm
            .validate_tlv(value)
            .expect("completed public Int pointer");
        // Follow the returned pointer after the protected call completes.
        // Comparing the pointer alone would miss changes to the Int payload.
        let number = IntValueV1::decode_frame(tlv.payload).unwrap();
        assert_eq!(
            vm.clone_tlv(value).unwrap(),
            encode_int(number.as_int()).unwrap()
        );
        let bytes = number.as_int().to_twos_bytes();
        let mut full = [if bytes.last().is_some_and(|b| *b & 128 != 0) {
            0xff
        } else {
            0
        }; 64];
        full[..bytes.len()].copy_from_slice(&bytes);
        write!(out, " 1 {value}")?;
        for limb in full.chunks_exact(8) {
            write!(out, " {}", u64::from_le_bytes(limb.try_into().unwrap()))?;
        }
        writeln!(out)
    } else {
        assert!(
            count.is_err() && value.is_err(),
            "trapped call published a result"
        );
        writeln!(out, " 0 0 0 0 0 0 0 0 0 0")
    }
}
fn main() -> io::Result<()> {
    let mut stream = Vec::new();
    io::stdin().read_to_end(&mut stream)?;
    let mut input = stream.as_slice();
    let mut out = io::BufWriter::new(io::stdout().lock());
    while !input.is_empty() {
        execute(&mut input, &mut out)?;
    }
    out.flush()
}
