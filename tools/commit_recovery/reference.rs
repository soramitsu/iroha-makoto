//! A fresh physical stock record store and genuine Commit emitted during Core R4 restart.
mod first_prepare;
use iroha_core::sumeragi::{
    crypto::{BlsCrypto, KeyPairSigner, core_key},
    driver::traits::RecordStore,
    records::{FileRecordStore, install, register_generated_key},
};
use iroha_crypto::{Algorithm, KeyPair, bls_normal_pop_prove};
use iroha_sumeragi::{
    Core,
    api::{Action, CommittedTip, Init, LocalParams},
    availability::recommended_data_availability_layout,
    crypto::{Signer, Verifier, form_qc},
    message::{Vote, VoteKind, WireMessage},
    safety::{RecordState, RecordedTimeout, RecordedVote, SafetyRecord},
    types::{
        ChainParams, Committee, ConfigSlot, EpochConfig, EpochId, Hash32, HeightConfig, Signature,
    },
};
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

fn main() {
    let output = env::args().nth(1).expect("output");
    let out = Path::new(&output);
    let mut pairs = (0..4u8)
        .map(|i| {
            let k = KeyPair::from_seed(vec![0xbc, i], Algorithm::BlsNormal);
            let pop = bls_normal_pop_prove(k.private_key()).unwrap();
            (k, pop)
        })
        .collect::<Vec<_>>();
    pairs.sort_by_key(|(k, _)| core_key(k.public_key()).unwrap());
    let backend = || {
        let c = BlsCrypto::new();
        let keys = c
            .admit_committee(
                pairs
                    .iter()
                    .map(|(k, pop)| (k.public_key(), pop.as_slice())),
            )
            .unwrap();
        (c, Committee::new(keys).unwrap())
    };
    let (crypto, committee) = backend();
    if let Some(seat) = env::args().nth(2) {
        first_prepare::observe(out, &pairs[seat.parse::<usize>().unwrap()].0, &crypto);
        return;
    }
    let mut keys = 4u32.to_be_bytes().to_vec();
    for (k, _) in &pairs {
        keys.extend(48u16.to_be_bytes());
        keys.extend(k.public_key().to_bytes().1);
    }
    fs::write(out.join("keys"), keys).unwrap();
    fs::write(
        out.join("pops"),
        pairs
            .iter()
            .flat_map(|(_, p)| p.clone())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let instance = Hash32([1; 32]);
    let id = EpochId {
        epoch: 5,
        context: Hash32([2; 32]),
    };
    let epoch = EpochConfig {
        id,
        first_height: 1,
        last_height: 1000,
        authority_generation: Hash32([7; 32]),
        leader_seed: Hash32([8; 32]),
        da_layout: recommended_data_availability_layout(),
    };
    let config = HeightConfig {
        epoch: Box::new(epoch),
        committee: committee.clone(),
        params: ChainParams::default(),
    };
    let bh = Hash32([3; 32]);
    let result = Hash32([4; 32]);
    let body = b"public original ordinary-worker body for the recovery contract";
    first_prepare::run(out, &pairs, &config, &backend, instance, body);
    let votes = pairs
        .iter()
        .enumerate()
        .map(|(i, (p, _))| {
            let mut v = Vote {
                kind: VoteKind::Prepare,
                instance,
                epoch: id,
                height: 2,
                view: 0,
                block_hash: bh,
                result,
                signer: i as u32,
                sig: Signature([0; 96]),
            };
            v.sig = KeyPairSigner::new(p).unwrap().sign(&v.preimage()).unwrap();
            v
        })
        .collect::<Vec<_>>();
    let q = form_qc(&crypto, 4, &votes[..3].iter().collect::<Vec<_>>()).unwrap();
    let verifier = Verifier::new(&crypto, &instance, &id, &committee);
    assert!(verifier.verify_qc(&q).is_ok());
    let mut checked = 0;
    for seat in 0..3 {
        let pair = &pairs[seat].0;
        let key = core_key(pair.public_key()).unwrap();
        let mut record = SafetyRecord::fresh(instance, id, key.clone(), 2, None);
        record.prepare = Some(RecordedVote {
            view: 0,
            block_hash: bh,
            result,
        });
        record.prepare_signature = Some(votes[seat].sig);
        record.lock = Some(q.clone());
        for name in [
            "locked",
            "timed_out",
            "missing_lock",
            "unsigned",
            "different_key",
        ] {
            let mut r = record.clone();
            match name {
                "timed_out" => {
                    r.timeout = Some(RecordedTimeout {
                        view: 0,
                        high_pqc: Some(q.clone()),
                    })
                }
                "missing_lock" => r.lock = None,
                "unsigned" => r.prepare_signature = None,
                _ => (),
            }
            let bytes = r.encode(&crypto).unwrap();
            assert_eq!(SafetyRecord::decode(&crypto, &bytes).unwrap(), r);
            let base = out.join(format!("{seat}-{name}"));
            fs::create_dir_all(&base).unwrap();
            let dir = base.join("records");
            let store = FileRecordStore::open(&dir, base.join("installation.log")).unwrap();
            register_generated_key(&store, &key).unwrap();
            install(
                &store,
                &crypto,
                &instance,
                id,
                &[(key.clone(), false)],
                1,
                None,
            )
            .unwrap();
            store.write(&instance, &key, &bytes).unwrap();
            let retained = store.load(&instance, &key).unwrap();
            assert_eq!(retained, RecordState::Present(bytes));
            let init = Init {
                instance,
                records: vec![(key.clone(), retained, false)],
                genesis_height: 1,
                demotion_window: 10,
                nonce: 123,
                tip: CommittedTip {
                    height: 1,
                    block_hash: Hash32([9; 32]),
                    result: Hash32([10; 32]),
                    header: None,
                    commit_qc: None,
                },
                configs: vec![
                    (2, ConfigSlot::Ready(config.clone())),
                    (3, ConfigSlot::Ready(config.clone())),
                ],
                recent_headers: vec![],
            };
            let (_, actions) = Core::new(
                LocalParams::default(),
                init,
                vec![Arc::new(KeyPairSigner::new(pair).unwrap())],
                Box::new(backend().0),
                iroha_allocation::AllocationBudget::new(1 << 26),
                100,
            )
            .unwrap();
            let observed = actions.iter().find_map(|a| match a {
                Action::Send {
                    msg: WireMessage::Vote(v),
                    ..
                }
                | Action::Broadcast {
                    msg: WireMessage::Vote(v),
                    ..
                } if v.kind == VoteKind::Commit => Some(*v),
                _ => None,
            });
            if name == "locked" && observed.is_none() {
                // A proxy tail can pool its own Commit without sending a wire message.
                // Only publish fixtures for seats with an actual outbound Rust vote.
                fs::remove_dir_all(&base).unwrap();
                break;
            }
            if name == "timed_out" || name == "missing_lock" {
                assert!(observed.is_none());
            }
            fs::write(
                base.join("id"),
                store
                    .log()
                    .unwrap()
                    .last()
                    .unwrap()
                    .store_id()
                    .to_le_bytes(),
            )
            .unwrap();
            let file = dir.join("validator.key");
            let sk = if name == "different_key" {
                &pairs[3].0
            } else {
                pair
            };
            fs::write(&file, sk.private_key().to_bytes().1).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(dir.join("proposal.body"), body).unwrap();
            if let Some(v) = observed {
                assert!(verifier.verify_vote(&v).is_ok());
                fs::write(
                    base.join("rust-vote.nrt"),
                    norito::encode_canonical(&v).unwrap(),
                )
                .unwrap();
            }
            if name == "locked" {
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "production Rust core emitted no routed Commit");
}
