//! Execute public signed calls with Int and Bool arguments in declaration order.
use iroha_primitives::bigint::BigInt;
use ivm_abi::entrypoint::{
    EntrypointArgumentRecordV1, EntrypointArgumentSchemaV1, EntrypointValueAtomV1 as Atom,
    entrypoint_argument_schema_hash_v1,
};
use std::io::{self, Read, Write};

#[allow(dead_code)]
mod int_call;
use int_call::{atom, field, fixed, invoke};

fn record(
    schema: &EntrypointArgumentSchemaV1,
    atoms: Vec<Atom>,
    variant: u8,
    index: usize,
) -> Vec<u8> {
    let schema_bytes = norito::encode_canonical(schema).unwrap();
    let mut record = EntrypointArgumentRecordV1 {
        schema_hash: entrypoint_argument_schema_hash_v1(&schema_bytes),
        atoms,
    };
    match variant {
        1 => record.schema_hash[0] ^= 1,
        2 => {
            record.atoms[index] = match record.atoms[index] {
                Atom::Bool(_) => Atom::Pointer(atom(&BigInt::from_twos_bytes(&[1]).unwrap(), 0)),
                Atom::Pointer(_) => Atom::Bool(true),
                _ => unreachable!(),
            }
        }
        3 => {
            record.atoms.remove(index);
        }
        4 => record.atoms.push(record.atoms[index].clone()),
        5 => record.atoms[index] = Atom::Tag(false),
        6 => record.atoms.swap(0, index),
        0 | 7..=23 => {}
        _ => panic!("unknown mixed argument mutation"),
    }
    let mut data = norito::encode_canonical(&record).unwrap();
    if variant == 7 {
        data[31] ^= 1;
    }
    data
}

fn execute(input: &mut &[u8], out: &mut impl Write) -> io::Result<()> {
    let gas = u64::from_le_bytes(fixed(input));
    let [result, count, variant, index] = fixed(input);
    assert!((1..=16).contains(&count) && index < count);
    let result = match result {
        0 => "()",
        1 => "bool",
        2 => "int",
        _ => panic!("unknown result type"),
    };
    let mut params = Vec::new();
    let mut atoms = Vec::new();
    for slot in 0..count {
        match fixed(input) {
            [flag @ 0..=1] => {
                params.push("bool");
                atoms.push(Atom::Bool(flag != 0));
            }
            [2] => {
                params.push("int");
                let n = BigInt::from_twos_bytes(field(input)).unwrap();
                // Corrupt a single envelope before encoding its enclosing
                // record with the canonical schema hash and fresh CRC.
                let mutation = if slot == index && variant >= 8 {
                    variant
                } else {
                    0
                };
                atoms.push(Atom::Pointer(atom(&n, mutation)));
            }
            _ => panic!("unknown argument"),
        }
    }
    invoke(input, out, gas, &params, result, |schema| {
        record(schema, atoms, variant, usize::from(index))
    })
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
