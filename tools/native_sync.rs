//! Rust observer requests and responses for the signed native-finality corpus.
//! The build copies the pinned Rust example's row constructor next to this file.
mod original_rows;

use iroha_data_model::block::decode_framed_signed_block;
use iroha_sumeragi::message::{PayloadRequest, SyncRequest, SyncResponse, WireMessage};
use std::{fs, io::Write, path::PathBuf};

mod transport {
    pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
}
use transport::Result;

fn write_record(output: &mut impl Write, message: WireMessage) -> Result<()> {
    let bytes = message.encode()?;
    output.write_all(&u32::try_from(bytes.len())?.to_le_bytes())?;
    output.write_all(&bytes)?;
    Ok(())
}

fn main() -> Result<()> {
    iroha_data_model::isi::set_instruction_registry(
        iroha_data_model::instruction_registry::default(),
    );
    let out = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("missing output directory")?,
    );
    for path in std::env::args_os().skip(2) {
        let block = decode_framed_signed_block(&fs::read(path)?)?;
        let captured = original_rows::captured(&block)?;
        let mut body = Vec::new();
        block.write_resultless_proposal_wire(&mut body)?;
        let qc = &captured.entry.commit_qc;
        let instance = captured.entry.manifest.header.instance;
        let height = qc.height;
        fs::write(out.join(format!("{height}.body")), body)?;
        let mut requests = fs::File::create(out.join(format!("{height}.requests")))?;
        let mut responses = fs::File::create(out.join(format!("{height}.responses")))?;
        write_record(
            &mut requests,
            WireMessage::SyncRequest(SyncRequest {
                instance,
                from_height: height,
                max_count: 1,
                max_bytes: 65_535,
            }),
        )?;
        write_record(
            &mut requests,
            WireMessage::PayloadRequest(PayloadRequest {
                instance,
                height,
                block_hash: qc.block_hash,
            }),
        )?;
        write_record(
            &mut responses,
            WireMessage::SyncResponse(SyncResponse {
                instance,
                blocks: vec![captured.entry],
            }),
        )?;
        for row in captured.rows {
            write_record(&mut responses, WireMessage::PayloadChunk(row))?;
        }
    }
    Ok(())
}
