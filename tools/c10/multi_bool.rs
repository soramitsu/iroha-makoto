//! Public C10 calls with 2 to 16 Boolean parameters in declaration order.
use ivm_abi::entrypoint::{
    EntrypointArgumentRecordV1, EntrypointArgumentSchemaV1, EntrypointValueAtomV1,
    entrypoint_argument_schema_hash_v1,
};

#[allow(dead_code)]
mod bool_call;

fn record(schema: &EntrypointArgumentSchemaV1, [lo, hi, change]: [u8; 3]) -> Vec<u8> {
    let count = schema.fields.len();
    assert!((2..=16).contains(&count));
    let mask = u16::from_le_bytes([lo, hi]);
    let schema_bytes = norito::encode_canonical(schema).unwrap();
    let mut record = EntrypointArgumentRecordV1 {
        schema_hash: entrypoint_argument_schema_hash_v1(&schema_bytes),
        atoms: (0..count)
            .map(|i| EntrypointValueAtomV1::Bool(mask & (1 << i) != 0))
            .collect(),
    };
    match change {
        1 => record.schema_hash[0] ^= 1,
        2 => record.atoms[0] = EntrypointValueAtomV1::Tag(false),
        3 => record.atoms[count - 1] = EntrypointValueAtomV1::Tag(true),
        4 => {
            record.atoms.pop();
        }
        5 => record.atoms.push(EntrypointValueAtomV1::Bool(false)),
        0 | 6..=14 => {}
        _ => panic!("unknown multi-Boolean mutation"),
    }
    let mut data = norito::encode_canonical(&record).unwrap();
    // The Compact vector has an eight-byte element count after the
    // 40-byte frame header, 33-byte schema field and single length byte.
    let first = 74 + 8;
    assert_eq!(data.len(), first + 7 * record.atoms.len());
    match change {
        6 => data[first + 6] = 2,
        7 => *data.last_mut().unwrap() = 2,
        8 => data[first + 7 * (count - 1)] -= 1,
        9 => data[74..82].copy_from_slice(&u64::MAX.to_le_bytes()),
        10 => data[74..82].fill(0),
        11 => data[31] ^= 1,
        12 => {
            data.pop();
        }
        13 => data.push(0),
        14 => data[39] = 0,
        _ => {}
    }
    if (6..=10).contains(&change) {
        let crc = norito::core::hardware_crc64(&data[40..]);
        data[31..39].copy_from_slice(&crc.to_le_bytes());
    }
    data
}

fn main() -> std::io::Result<()> {
    bool_call::run(record)
}
