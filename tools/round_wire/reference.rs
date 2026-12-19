//! Encode the unmodified consensus messages sourced from an actual stock Core.
use iroha_sumeragi::message::{Qc, Vote, WireMessage};
use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let input = PathBuf::from(args.next().ok_or("missing typed frame")?);
    let output = PathBuf::from(args.next().ok_or("missing packet")?);
    let original = fs::read(input)?;
    let packet = if let Ok(vote) = norito::decode_from_bytes::<Vote>(&original) {
        WireMessage::Vote(vote)
    } else {
        WireMessage::Qc(norito::decode_from_bytes::<Qc>(&original)?)
    };
    let bytes = packet.encode()?;
    assert_eq!(WireMessage::decode(&bytes, bytes.len())?, packet);
    assert!(WireMessage::decode(&original, original.len()).is_err());
    assert!(WireMessage::decode(&bytes[..bytes.len() - 1], bytes.len()).is_err());
    fs::write(output, bytes)?;
    Ok(())
}
