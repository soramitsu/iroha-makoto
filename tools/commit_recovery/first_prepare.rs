//! Execute a real first round without opening network connections.
use super::*;
use iroha_allocation::{AllocationBudget, shared::Shared};
use iroha_sumeragi::{
    api::{Event, ExecOutcome},
    availability::{PayloadAuthoring, PayloadBytes},
    crypto::SigningError,
    message::{BlockHeader, Proposal, ProposalMessage},
    preimage,
    prepare_admission::{ExecutionAdmission, PrepareAdmission, PrepareSigningRequest},
    topology::Topology,
    types::ControlWitness,
};

#[derive(Debug)]
struct Worker {
    block: Hash32,
    result: Hash32,
    fresh: bool,
}
impl PrepareAdmission for Worker {
    fn result(&self) -> Hash32 {
        self.result
    }
    fn check(&self, request: &PrepareSigningRequest) -> Result<(), SigningError> {
        assert_eq!(request.block_hash(), self.block);
        assert_eq!(request.result(), self.result);
        assert_eq!(
            (request.height(), request.view(), request.certified()),
            (2, 0, false)
        );
        if self.fresh {
            Ok(())
        } else {
            Err(SigningError::StaleExecution {
                block_time_ms: 100,
                observed_ms: 201,
                max_lag_ms: 100,
            })
        }
    }
}

pub(super) fn run(
    out: &Path,
    pairs: &[(KeyPair, Vec<u8>)],
    config: &HeightConfig,
    backend: &impl Fn() -> (BlsCrypto, Committee),
    instance: Hash32,
    payload: &[u8],
) {
    let (crypto, committee) = backend();
    let epoch = config.epoch.id;
    let budget = AllocationBudget::new(1 << 26);
    let topo = Topology::compute(&crypto, &instance, &config.epoch, &committee, 2, 1, 10, &[]);
    let leader = topo.leader(0);
    let author = KeyPairSigner::new(&pairs[leader as usize].0).unwrap();
    let result = Hash32([4; 32]);
    let tip = CommittedTip {
        height: 1,
        block_hash: Hash32([9; 32]),
        result: Hash32([10; 32]),
        header: None,
        commit_qc: None,
    };
    let header = BlockHeader {
        control_witness: ControlWitness::empty(),
        instance,
        epoch,
        height: 2,
        origin_view: 0,
        parent_hash: tip.block_hash,
        parent_result: tip.result,
        payload_hash: preimage::payload_hash(&crypto, payload),
        availability_digest: Hash32::ZERO,
        payload_len: payload.len() as u32,
        proposer: leader,
        skipped_leaders: vec![],
    };
    let mut bytes = PayloadBytes::from_untrusted(payload.to_vec()).unwrap();
    bytes.admit(&budget).unwrap();
    let body = PayloadAuthoring::new(header, bytes)
        .complete(instance, config, &budget, &crypto, &author)
        .unwrap_or_else(|(_, error)| panic!("authoring failed {error:?}"))
        .body;
    let bh = body.hash(&crypto);
    let attached = preimage::att_digest(&crypto, None, None);
    let proposal = ProposalMessage {
        availability: body.availability().clone(),
        proposal: Proposal {
            instance,
            height: 2,
            view: 0,
            header: body.header().clone(),
            justify: None,
            parent_qc: None,
            sig: author
                .sign(&preimage::prop_preimage(
                    &instance, &epoch, 2, 0, &bh, &attached,
                ))
                .unwrap(),
        },
    };
    let expected_fresh = |key| SafetyRecord::fresh(instance, epoch, key, 2, None);
    let verifier = Verifier::new(&crypto, &instance, &epoch, &committee);
    let mut routed = 0;
    for seat in 0..4u32 {
        let key = committee.get(seat).unwrap();
        let pair = &pairs[seat as usize].0;
        let active = topo.round(0).in_set_a(seat);
        for fresh in [false, true] {
            let base = out.join(format!(
                "prepare-{seat}-{}",
                if fresh { "fresh" } else { "stale" }
            ));
            let dir = base.join("records");
            fs::create_dir_all(&dir).unwrap();
            let store = FileRecordStore::open(&dir, base.join("installation.log")).unwrap();
            register_generated_key(&store, key).unwrap();
            install(
                &store,
                &crypto,
                &instance,
                epoch,
                &[(key.clone(), false)],
                1,
                None,
            )
            .unwrap();
            // This comparison opens an explicitly advanced H2 record on an installed key.
            // Genesis application and its height transition belong to the operator/worker.
            let initial = expected_fresh(key.clone()).encode(&crypto).unwrap();
            store.write(&instance, key, &initial).unwrap();
            let init = Init {
                instance,
                records: vec![(key.clone(), store.load(&instance, key).unwrap(), false)],
                genesis_height: 1,
                demotion_window: 10,
                nonce: 123,
                tip: tip.clone(),
                configs: vec![
                    (2, ConfigSlot::Ready(config.clone())),
                    (3, ConfigSlot::Ready(config.clone())),
                ],
                recent_headers: vec![],
            };
            let (mut core, startup) = Core::new(
                LocalParams::default(),
                init,
                vec![Arc::new(KeyPairSigner::new(pair).unwrap())],
                Box::new(backend().0),
                budget.clone(),
                100,
            )
            .unwrap();
            for action in startup {
                if let Action::PersistSafety(record) = action {
                    store
                        .write(&instance, key, &record.encode(&crypto).unwrap())
                        .unwrap();
                }
            }
            assert_eq!(
                store.load(&instance, key).unwrap(),
                RecordState::Present(initial.clone())
            );
            fs::write(base.join("initial.record"), &initial).unwrap();
            fs::write(base.join("block-hash"), bh.0).unwrap();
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
            fs::write(dir.join("proposal.body"), payload).unwrap();
            let sk = dir.join("validator.key");
            fs::write(&sk, pair.private_key().to_bytes().1).unwrap();
            fs::set_permissions(&sk, fs::Permissions::from_mode(0o600)).unwrap();
            let mut actions = core.handle(
                101,
                Event::Message {
                    from: committee.get(leader).unwrap().clone(),
                    msg: WireMessage::Proposal(Box::new(proposal.clone())),
                },
            );
            actions.extend(core.handle(
                102,
                Event::BodyAvailable {
                    block: body.clone(),
                },
            ));
            let request = actions
                .iter()
                .find_map(|a| match a {
                    Action::Execute { req, block, .. } if block.hash(&crypto) == bh => Some(*req),
                    _ => None,
                })
                .expect("stock core should dispatch the original body");
            let worker = Shared::new(
                Worker {
                    block: bh,
                    result,
                    fresh,
                },
                (),
            );
            let outcome = ExecOutcome::Valid {
                result,
                admission: ExecutionAdmission::from_owner(
                    worker.project::<dyn PrepareAdmission>(|w| w),
                ),
            };
            let mut reserved = false;
            let mut signed = false;
            for action in core.handle(
                103,
                Event::Executed {
                    req: request,
                    block_hash: bh,
                    outcome,
                },
            ) {
                match action {
                    Action::PersistSafety(r) if r.prepare.is_some() => {
                        assert_eq!(r.prepare.unwrap().block_hash, bh);
                        let bytes = r.encode(&crypto).unwrap();
                        assert_eq!(SafetyRecord::decode(&crypto, &bytes).unwrap(), *r);
                        if let Some(signature) = r.prepare_signature {
                            assert!(reserved);
                            signed = true;
                            fs::write(base.join("signed.record"), bytes).unwrap();
                            let v = Vote {
                                kind: VoteKind::Prepare,
                                instance,
                                epoch,
                                height: 2,
                                view: 0,
                                block_hash: bh,
                                result,
                                signer: seat,
                                sig: signature,
                            };
                            assert!(verifier.verify_vote(&v).is_ok());
                            fs::write(
                                base.join("rust-vote.nrt"),
                                norito::encode_canonical(&v).unwrap(),
                            )
                            .unwrap();
                        } else {
                            assert!(!signed);
                            reserved = true;
                            fs::write(base.join("reserved.record"), bytes).unwrap();
                        }
                    }
                    Action::Send {
                        msg: WireMessage::Vote(v),
                        ..
                    }
                    | Action::Broadcast {
                        msg: WireMessage::Vote(v),
                        ..
                    } if v.kind == VoteKind::Prepare => {
                        assert!(signed);
                        assert_eq!(
                            fs::read(base.join("rust-vote.nrt")).unwrap(),
                            norito::encode_canonical(&v).unwrap()
                        );
                        routed += 1;
                    }
                    _ => (),
                }
            }
            assert_eq!(reserved, active);
            assert_eq!(signed, active && fresh);
        }
    }
    assert!(
        routed > 0,
        "stock core emitted no routed first Prepare votes"
    );
}

// The concurrent reader uses the actual stock store and decoder throughout the Makoto writes.
pub(super) fn observe(base: &Path, pair: &KeyPair, crypto: &BlsCrypto) {
    let store = FileRecordStore::open(base.join("records"), base.join("installation.log")).unwrap();
    let instance = Hash32([1; 32]);
    let key = core_key(pair.public_key()).unwrap();
    let valid = ["initial", "reserved", "signed"]
        .map(|s| fs::read(base.join(format!("{s}.record"))).unwrap());
    fs::write(base.join("reader-ready"), []).unwrap();
    let mut reads = 0;
    while !base.join("reader-stop").exists() {
        let RecordState::Present(bytes) = store.load(&instance, &key).unwrap() else {
            panic!("missing record");
        };
        assert!(valid.contains(&bytes));
        assert_eq!(SafetyRecord::decode(crypto, &bytes).unwrap().key, key);
        reads += 1;
    }
    assert!(reads > 0);
    println!("{reads} stock concurrent reads observed complete canonical records");
}
