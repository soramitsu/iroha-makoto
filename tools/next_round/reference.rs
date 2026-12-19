//! Native single-process comparison for a fresh proposal after a genuine previous commit in an uninterrupted fresh chain.
use iroha_allocation::{AllocationBudget, ChargedBuffer};
use iroha_core::sumeragi::{
    crypto::{BlsCrypto, KeyPairSigner},
    test_chain::fixture_keys,
};
use iroha_data_model::{block::decode_framed_signed_block, sumeragi_finality::ConsensusSchedule};
use iroha_sumeragi::{
    availability::{AvailabilityFrame, PayloadAuthoring, PayloadBytes, verify_availability},
    crypto::{Signer, Verifier, form_qc},
    message::{BlockHeader, Proposal, ProposalMessage, Qc, Vote, VoteKind, WireMessage},
    topology::{Topology, initial_stage},
    types::{Hash32, Signature},
};
use std::{env, fs, path::PathBuf};

fn main() {
    let arguments: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let [fixture, successor, custody, out] = arguments.as_slice() else {
        panic!("fixture successor custody output");
    };
    fs::create_dir_all(out).unwrap();
    let qc: Qc =
        norito::decode_canonical(&fs::read(custody.join("commit-qc.nrt")).unwrap()).unwrap();
    let prepared: Qc =
        norito::decode_canonical(&fs::read(custody.join("prepare-qc.nrt")).unwrap()).unwrap();
    assert_eq!(
        qc.result.0.as_slice(),
        fs::read(custody.join("result.bin")).unwrap()
    );
    assert_eq!(
        qc.block_hash.0.as_slice(),
        fs::read(custody.join("block-hash")).unwrap()
    );
    let schedule: ConsensusSchedule = norito::codec::decode_adaptive(
        &fs::read(successor.join("consensus-schedule.bare")).unwrap(),
    )
    .unwrap();
    let height = qc.height.checked_add(1).unwrap();
    let slot = schedule.ready(height).unwrap();
    let cfg = slot.height_config().unwrap();
    let crypto = BlsCrypto::new();
    for member in &slot.epoch.committee {
        crypto
            .admit(member.validator.public_key(), &member.proof_of_possession)
            .unwrap();
    }
    let verifier = Verifier::new(&crypto, &qc.instance, &cfg.epoch.id, &cfg.committee);
    verifier.verify_qc(&qc).unwrap();
    verifier.verify_qc(&prepared).unwrap();
    assert_eq!(qc.kind, VoteKind::Commit);
    assert_eq!(prepared.kind, VoteKind::Prepare);
    let topology = |height| {
        Topology::compute(
            &crypto,
            &qc.instance,
            &cfg.epoch,
            &cfg.committee,
            height,
            1,
            128,
            &[],
        )
    };
    let prior = topology(qc.height);
    let leader = topology(height).leader(0);
    let keys = fixture_keys();
    let signer = |seat: u32| {
        KeyPairSigner::new(
            keys.iter()
                .find(|key| {
                    key.public_key() == slot.epoch.committee[seat as usize].validator.public_key()
                })
                .unwrap(),
        )
        .unwrap()
    };
    let mut other = prior.round(0).set_a().to_vec();
    other[0] = prior.round(0).set_b()[0];
    other.sort();
    let alternate_qc = |result| {
        let votes: Vec<_> = other
            .iter()
            .map(|&idx| {
                let mut v = Vote {
                    kind: VoteKind::Commit,
                    instance: qc.instance,
                    epoch: qc.epoch,
                    height: qc.height,
                    view: 0,
                    block_hash: qc.block_hash,
                    result,
                    signer: idx,
                    sig: Signature([0; 96]),
                };
                v.sig = signer(idx).sign(&v.preimage()).unwrap();
                v
            })
            .collect();
        let alternate = form_qc(
            &crypto,
            cfg.committee.n(),
            &votes.iter().collect::<Vec<_>>(),
        )
        .unwrap();
        verifier.verify_qc(&alternate).unwrap();
        alternate
    };
    let mut header: BlockHeader = norito::decode_canonical(
        &fs::read(fixture.join(format!("height-{height}/core-header.nrt"))).unwrap(),
    )
    .unwrap();
    header.proposer = leader;
    header.parent_hash = qc.block_hash;
    header.parent_result = qc.result;
    header.availability_digest = Hash32::ZERO;
    let block = fs::read(successor.join("block.nrt")).unwrap();
    // The application effects contain their own parent CommitQC. The historical
    // example has the same H2 Iroha hash and R, but a different consensus block.
    let source = decode_framed_signed_block(&block).unwrap();
    let inner = source
        .npos_consensus_effects()
        .unwrap()
        .parent_service_commit_qc
        .as_ref()
        .unwrap();
    let application_parent: Qc = norito::decode_canonical(inner.as_slice()).unwrap();
    verifier.verify_qc(&application_parent).unwrap();
    assert_eq!(
        (
            application_parent.kind,
            application_parent.height,
            application_parent.block_hash,
            application_parent.result
        ),
        (qc.kind, qc.height, qc.block_hash, qc.result)
    );
    let budget = AllocationBudget::new(128 * 1024 * 1024);
    let author = |mut original: BlockHeader, payload: &[u8]| {
        let mut buffer = ChargedBuffer::new(payload.len(), &budget).unwrap();
        buffer.append(payload).unwrap();
        let bytes = PayloadBytes::from_charged(buffer, &budget)
            .unwrap_or_else(|(_, err)| panic!("{err:?}"));
        original.availability_digest = Hash32::ZERO;
        original.payload_hash = iroha_sumeragi::preimage::payload_hash(&crypto, payload);
        original.payload_len = u32::try_from(payload.len()).unwrap();
        PayloadAuthoring::new(original, bytes)
            .complete(qc.instance, &cfg, &budget, &crypto, &signer(leader))
            .unwrap_or_else(|(_, err)| panic!("{err:?}"))
            .body
    };
    let body = author(header, &block);
    let parent_payload = fs::read(fixture.join("block.nrt")).unwrap();
    let parent_identity =
        decode_framed_signed_block(&fs::read(successor.join("parent.wire")).unwrap())
            .unwrap()
            .hash();
    fs::write(
        out.join("core-header.nrt"),
        norito::encode_canonical(body.header()).unwrap(),
    )
    .unwrap();
    fs::write(
        out.join("availability.nrt"),
        norito::encode_canonical(body.availability()).unwrap(),
    )
    .unwrap();
    let proposal = Proposal {
        instance: qc.instance,
        height,
        view: 0,
        header: body.header().clone(),
        justify: None,
        parent_qc: Some(qc.clone()),
        sig: Signature([0; 96]),
    };
    let alternate = alternate_qc(qc.result);
    assert_ne!(alternate.signers, qc.signers);
    let wrong_r = alternate_qc(Hash32([0x55; 32]));
    let mut expectation = String::new();
    for name in [
        "valid",
        "alternate-quorum",
        "missing-qc",
        "prepared",
        "other-result",
        "wrong-leader",
        "core-parent",
        "core-result",
        "application-height",
        "signature",
        "availability",
        "payload",
        "short-payload",
    ] {
        let mut p = proposal.clone();
        let mut frame = body.availability().clone();
        let mut payload = block.clone();
        match name {
            "core-parent" | "core-result" | "application-height" => {
                let mut header = p.header.clone();
                match name {
                    "core-parent" => header.parent_hash = Hash32([0x33; 32]),
                    "core-result" => header.parent_result = Hash32([0x77; 32]),
                    _ => payload = parent_payload.clone(),
                }
                let changed = author(header, &payload);
                p.header = changed.header().clone();
                frame = changed.availability().clone();
            }
            "alternate-quorum" => p.parent_qc = Some(alternate.clone()),
            "missing-qc" => p.parent_qc = None,
            "prepared" => p.parent_qc = Some(prepared.clone()),
            "other-result" => p.parent_qc = Some(wrong_r.clone()),
            "availability" => {
                let mut corrupted = frame.as_slice().to_vec();
                *corrupted.last_mut().unwrap() ^= 1;
                frame = AvailabilityFrame::from_untrusted(corrupted).unwrap();
            }
            "payload" => {
                let offset = payload.len() / 2;
                payload[offset] ^= 1;
            }
            "short-payload" => {
                payload.pop();
            }
            _ => {}
        }
        let owner = if name == "wrong-leader" {
            (leader + 1) % cfg.committee.n() as u32
        } else {
            leader
        };
        p.sig = signer(owner).sign(&p.signing_preimage(&crypto)).unwrap();
        if name == "signature" {
            p.sig.0[0] ^= 1;
        }
        let att = p.parent_qc.as_ref().is_some_and(|a| {
            a.kind == VoteKind::Commit
                && a.height == qc.height
                && a.block_hash == qc.block_hash
                && a.result == qc.result
                && verifier.verify_qc(a).is_ok()
        });
        let signature = verifier.verify_proposal_signature(leader, &p).is_ok();
        let available =
            verify_availability(qc.instance, &cfg, &p.header, frame.as_slice(), &crypto).is_ok_and(
                |table| {
                    let shape = table.shape();
                    table
                        .verify_payload(
                            &payload,
                            &mut vec![0; shape.encoded_bytes()],
                            &mut vec![0; shape.workspace_words()],
                            &crypto,
                        )
                        .is_ok()
                },
            );
        let chain = p.header.parent_hash == qc.block_hash && p.header.parent_result == qc.result;
        let app = available
            && decode_framed_signed_block(&payload).is_ok_and(|block| {
                let h = block.header();
                h.height().get() == p.height
                    && h.view_change_index() == p.view
                    && h.prev_block_hash() == Some(parent_identity)
            });
        let accepted = att && signature && available && chain && app;
        assert_eq!(accepted, matches!(name, "valid" | "alternate-quorum"));
        let message = WireMessage::Proposal(Box::new(ProposalMessage {
            proposal: p,
            availability: frame,
        }));
        let raw = message.encode().unwrap();
        assert_eq!(WireMessage::decode(&raw, raw.len()).unwrap(), message);
        let dir = out.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("proposal-message.nrt"), raw).unwrap();
        fs::write(dir.join("block.nrt"), payload).unwrap();
        expectation.push_str(&format!("{name}\t{}\n", u8::from(accepted)));
    }
    let hash = body.header().hash(&crypto);
    fs::write(out.join("block-hash"), hash.0).unwrap();
    fs::write(
        out.join("round.txt"),
        format!(
            "height {height} view 0 leader {leader} stage {}\n",
            initial_stage(&prior, Some(&qc))
        ),
    )
    .unwrap();
    fs::write(out.join("expected.tsv"), expectation).unwrap();
}
