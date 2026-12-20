//! Generate an offline Global history using Rust's deterministic test-only signing keys.
//! This certifies synthetic execution results, it does not execute a World.
use iroha_data_model::{
    isi::set_instruction_registry,
    sumeragi_finality::{core_epoch, test_fixtures::NativeFinalityFixture},
};
use std::{error::Error, fs, path::PathBuf};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    let out = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("missing output directory")?,
    );
    set_instruction_registry(iroha_data_model::instruction_registry::default());
    let mut fixture = NativeFinalityFixture::start("portable-native-fixture");
    let verifier = fixture.verifier();
    let epoch = verifier.initial_epoch();
    let id = core_epoch(epoch)?.id;
    let layout = epoch.da_layout;
    println!("chain {}", fixture.chain_id());
    println!("instance {}", hex(verifier.instance().as_bytes()));
    println!(
        "epoch {} {} {} {}",
        id.epoch,
        hex(id.context.as_bytes()),
        epoch.authorization.first_height,
        epoch.authorization.last_height
    );
    println!(
        "layout {} {} {} {} {}",
        layout.chunk_size_bytes,
        layout.data_shards,
        layout.parity_shards,
        layout.max_payload_size_bytes,
        layout.max_chunk_count
    );
    for member in &epoch.committee {
        let (_, key) = member.validator.public_key().try_to_bytes()?;
        println!(
            "validator {} {}",
            hex(key.as_ref()),
            hex(&member.proof_of_possession)
        );
    }
    for height in 1..=4 {
        if height > 1 {
            let block = fixture.block_with_submitted_work(fixture.next_header());
            fixture.certify(block);
        }
        let proof = fixture.latest();
        println!("block {height} {}", hex(proof.block_header.hash().as_ref()));
        fs::write(out.join(format!("{height}.wire")), &proof.block_wire)?;
    }
    Ok(())
}
