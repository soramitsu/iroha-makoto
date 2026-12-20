//! Publish a temporary Kura store from the pinned native-finality carriers.
//! Save the durable markers for checking successive publications and an unread tail.
use iroha_core::kura::BlockStore;
use iroha_data_model::{block::decode_framed_signed_block, isi::set_instruction_registry};
use std::{error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    set_instruction_registry(iroha_data_model::instruction_registry::default());
    let mut args = std::env::args_os().skip(1);
    let source = PathBuf::from(args.next().ok_or("missing wire directory")?);
    let out = PathBuf::from(args.next().ok_or("missing new store directory")?);
    fs::create_dir(&out)?;
    let mut store = BlockStore::new(&out);
    store.create_files_if_they_do_not_exist()?;
    for height in 1..=4 {
        let bytes = fs::read(source.join(format!("{height}.wire")))?;
        let block = decode_framed_signed_block(&bytes)?;
        if block.header().height().get() != height || block.encode_wire()? != bytes {
            return Err("wrong height or noncanonical carrier".into());
        }
        store.append_block_to_chain(&block)?;
        fs::copy(
            out.join("blocks.count.norito"),
            out.join(format!("marker-{height}.nrt")),
        )?;
        println!("{height} {}", block.header().hash());
    }
    Ok(())
}
