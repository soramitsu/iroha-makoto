//! Reconstruct each typed vote from an original published block and the stock fixture owners.
use iroha_core::sumeragi::{
    crypto::{BlsCrypto, KeyPairSigner},
    test_chain::fixture_keys,
};
use iroha_data_model::{block::decode_framed_signed_block, sumeragi_finality::ConsensusSchedule};
use iroha_sumeragi::{
    crypto::{Signer, Verifier, form_qc},
    message::{Qc, Vote, VoteKind, WireMessage},
    types::Signature,
};
use std::{env, fs, path::PathBuf};

fn main() {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [dir, out] = args.as_slice() else {
        panic!("stock-directory output-directory")
    };
    fs::create_dir_all(out).unwrap();
    let bytes = fs::read(dir.join("fresh-proposal/message.nrt")).unwrap();
    let WireMessage::Proposal(original) = WireMessage::decode(&bytes, bytes.len()).unwrap() else {
        panic!("expected original proposal")
    };
    let proposal = original.proposal;
    let height = proposal.height;
    let block =
        decode_framed_signed_block(&fs::read(dir.join(format!("{height}.wire"))).unwrap()).unwrap();
    let cc = block.commit_certificate().unwrap();
    let published: Qc = norito::decode_canonical(cc.commit_qc()).unwrap();
    let schedule: ConsensusSchedule =
        norito::codec::decode_adaptive(&fs::read(dir.join("consensus-schedule.bare")).unwrap())
            .unwrap();
    let slot = schedule.ready(height).unwrap();
    let cfg = slot.height_config().unwrap();
    let crypto = BlsCrypto::new();
    for member in &slot.epoch.committee {
        crypto
            .admit(member.validator.public_key(), &member.proof_of_possession)
            .unwrap();
    }
    let verifier = Verifier::new(&crypto, &published.instance, &cfg.epoch.id, &cfg.committee);
    verifier.verify_qc(&published).unwrap();
    assert_eq!(published.block_hash, proposal.block_hash(&crypto));
    assert_eq!(published.view, proposal.view);
    let keys = fixture_keys();
    for (label, kind) in [("prepare", VoteKind::Prepare), ("commit", VoteKind::Commit)] {
        let mut rounds = vec![
            (published.view, ""),
            (published.view.checked_add(1).unwrap(), "other-"),
        ];
        if let Some(earlier) = published.view.checked_sub(1) {
            rounds.push((earlier, "earlier-"));
        }
        for (round, mark) in rounds {
            let mut votes = Vec::new();
            for (i, member) in slot.epoch.committee.iter().enumerate() {
                let seat = i as u32;
                if !published.signers.get(seat) {
                    continue;
                }
                let key = keys
                    .iter()
                    .find(|k| k.public_key() == member.validator.public_key())
                    .unwrap();
                let mut v = Vote {
                    kind,
                    instance: published.instance,
                    epoch: published.epoch,
                    height,
                    view: round,
                    block_hash: published.block_hash,
                    result: published.result,
                    signer: seat,
                    sig: Signature([0; 96]),
                };
                v.sig = KeyPairSigner::new(key)
                    .unwrap()
                    .sign(&v.preimage())
                    .unwrap();
                verifier.verify_vote(&v).unwrap();
                fs::write(
                    out.join(format!("{mark}{label}-{seat}.nrt")),
                    WireMessage::Vote(v.clone()).encode().unwrap(),
                )
                .unwrap();
                votes.push(v);
            }
            let qc = form_qc(
                &crypto,
                cfg.committee.n(),
                &votes.iter().collect::<Vec<_>>(),
            )
            .unwrap();
            verifier.verify_qc(&qc).unwrap();
            let bare = norito::encode_canonical(&qc).unwrap();
            if kind == VoteKind::Commit && mark.is_empty() {
                assert_eq!(bare, cc.commit_qc());
            }
            fs::write(out.join(format!("{mark}{label}-qc.nrt")), &bare).unwrap();
            fs::write(
                out.join(format!("{mark}{label}-packet.nrt")),
                WireMessage::Qc(qc).encode().unwrap(),
            )
            .unwrap();
        }
    }
}
