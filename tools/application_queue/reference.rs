//! Extract each independent typed signed transaction at the native assembly's observed time.
use iroha_data_model::block::decode_framed_signed_block;
use std::{env, fs, path::PathBuf};

fn main() {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [input, out] = args.as_slice() else {
        panic!("expected proposal and destination");
    };
    let block = decode_framed_signed_block(&fs::read(input).unwrap()).unwrap();
    for (index, tx) in block.external_transactions().enumerate() {
        let frame = norito::encode_canonical(tx).unwrap();
        fs::write(out.join(format!("{index}.nrt")), frame).unwrap();
    }
    println!("{}", block.header().creation_time().as_millis());
}
