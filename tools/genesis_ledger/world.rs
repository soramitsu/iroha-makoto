//! Produce canonical substituted Worlds with their actual stock-computed roots.
use iroha_data_model::sumeragi_finality::{WorldStateSnapshotV1, world_state_value_hash_v1};
use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1);
    let input = arguments.next().ok_or("expected opening World")?;
    let output = PathBuf::from(arguments.next().ok_or("expected output directory")?);
    let wire = fs::read(input)?;
    let opening = WorldStateSnapshotV1::decode_bounded_canonical(&wire)?;
    fs::create_dir_all(&output)?;
    for field in [
        "accounts",
        "asset_definitions",
        "axt_asset_incarnations",
        "runtime_definitions",
        "runtime_selection",
        "assets",
        "parameters",
        "peers",
        "consensus_schedule",
        "consensus_keys",
        "consensus_keys_by_pk",
        "account_permissions",
        "domains",
        "smart_contract_state",
        "musubi_resolver_index_checkpoints",
        "tx_sequences",
        "sorafs_pricing",
    ] {
        let name = format!("world.{field}");
        let index = opening
            .entries
            .iter()
            .position(|row| row.field_id == name)
            .ok_or_else(|| format!("missing {name}"))?;
        for operation in ["drop", "change"] {
            let mut altered = opening.clone();
            match operation {
                "drop" => {
                    altered.entries.remove(index);
                }
                _ => {
                    altered.entries[index].value_hash = world_state_value_hash_v1(&0x12345678u64)?;
                }
            }
            let encoded = norito::encode_canonical(&altered)?;
            let decoded = WorldStateSnapshotV1::decode_bounded_canonical(&encoded)?;
            let root = decoded.root()?;
            assert_ne!(root, opening.root()?);
            let case = format!("{field}-{operation}");
            fs::write(output.join(format!("{case}.nrt")), &encoded)?;
            println!("{case} {root}");
        }
    }
    Ok(())
}
