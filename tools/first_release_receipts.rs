//! Test-only adapter over the Rust finality verifier for offline replay comparisons.
use iroha_data_model::{
    block::decode_framed_signed_block,
    isi::set_instruction_registry,
    sumeragi::epoch::ValidatorEpochContextV1,
    sumeragi_finality::{
        FinalityValidator, ScheduledSlot, SumeragiFinalityProof, SumeragiFinalityVerifier,
        authenticated_genesis,
    },
};
#[cfg(makoto_network_decisions)]
use iroha_data_model::{
    block::proofs::TrustedBlockProofAnchor, sumeragi_finality::VerifiedSumeragiBlock,
};
use std::{error::Error, fs, path::PathBuf};

enum Report {
    Receipts,
    IncludeGenesis,
    #[cfg(makoto_network_decisions)]
    Decisions,
}

fn committee(epoch: &ValidatorEpochContextV1) -> Vec<FinalityValidator> {
    epoch
        .committee
        .iter()
        .map(|member| FinalityValidator {
            public_key: member.validator.public_key().clone(),
            proof_of_possession: member.proof_of_possession.clone(),
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// A governance prefix shifts the output leaves independently of the inputs.
// Authenticate each joined pair, retaining both baseline and C10 rejections.
#[cfg(makoto_network_decisions)]
fn decisions(certified: &VerifiedSumeragiBlock) -> Result<(), Box<dyn Error>> {
    let block = certified.block();
    let mut rows = Vec::new();
    for (index, hash) in block.network_input_hashes().enumerate() {
        let anchor = TrustedBlockProofAnchor::from_verified_finality(block, certified, &hash)?;
        let proof = block
            .network_execution_proof(&hash)
            .ok_or("missing network execution proof")?;
        if anchor.entry_index() != u32::try_from(index)? || !proof.verify(&anchor) {
            return Err("invalid network input/output mapping".into());
        }
        let output = proof.output_proof.proof().leaf_index();
        let verdict = u8::from(proof.output_proof.output().result().is_ok());
        rows.push((index, output, verdict));
    }
    for (index, output, verdict) in rows {
        println!("decision {} {index} {output} {verdict}", certified.height());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let directory = PathBuf::from(args.next().ok_or("missing archive directory")?);
    let chain = args.next().ok_or("missing chain id")?;
    let genesis_pin = args.next().ok_or("missing genesis hash")?;
    let last: u64 = args.next().ok_or("missing last height")?.parse()?;

    let report = match (args.next().as_deref(), args.next()) {
        (None, None) => Report::Receipts,
        (Some("--include-genesis"), None) => Report::IncludeGenesis,
        #[cfg(makoto_network_decisions)]
        (Some("--decisions"), None) => Report::Decisions,
        _ => return Err("unexpected verifier argument".into()),
    };

    set_instruction_registry(iroha_data_model::instruction_registry::default());
    let root = fs::read(directory.join("1.wire"))?;
    let genesis = decode_framed_signed_block(&root)?.canonical_resultless_proposal()?;
    if hex(genesis.hash().as_ref()) != genesis_pin {
        return Err("signed genesis differs from its pin".into());
    }
    let (epoch, _) = authenticated_genesis(&genesis)?.into_parts();
    let mut roster = committee(&epoch);
    let mut verifier = SumeragiFinalityVerifier::new(&genesis, &chain, roster.clone())?;
    for height in 1..=last {
        let wire = fs::read(directory.join(format!("{height}.wire")))?;
        let block = decode_framed_signed_block(&wire)?;
        let proof = SumeragiFinalityProof {
            block_header: block.header(),
            block_wire: wire,
            committee: roster,
        };
        let certified = verifier.verify(&proof)?;
        if certified.height() != height {
            return Err("certified block is out of order".into());
        }
        if height > 1 {
            certified.verify_global_scope(epoch.network_id, &chain)?;
        }
        match (height, &report) {
            #[cfg(makoto_network_decisions)]
            (2.., Report::Decisions) => decisions(&certified)?,
            (_, Report::IncludeGenesis) | (2.., Report::Receipts) => println!(
                "{} {} {}",
                height,
                hex(certified.core_hash().as_bytes()),
                hex(certified.result().as_bytes())
            ),
            _ => {}
        }
        if height == last {
            break;
        }
        let ScheduledSlot::Ready(next) = &certified.commitment().schedule.next else {
            return Err("parent has no authorized successor".into());
        };
        if next.height != height + 1 {
            return Err("successor height differs from the replay position".into());
        }
        roster = committee(&next.epoch);
    }
    Ok(())
}
