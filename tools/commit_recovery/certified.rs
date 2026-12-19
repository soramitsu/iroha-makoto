//! Local first-round Rust record and outbound vote originals for a captured Global H2.
use iroha_allocation::{AllocationBudget, shared::Shared};
use iroha_core::sumeragi::{
    crypto::{BlsCrypto, KeyPairSigner},
    driver::traits::RecordStore,
    records::{FileRecordStore, install, register_generated_key},
    test_chain::fixture_keys,
};
use iroha_data_model::{parameter::Parameters, sumeragi_finality::ConsensusSchedule};
use iroha_sumeragi::{
    Core,
    api::{Action, CommittedTip, Event, ExecOutcome, Init, LocalParams},
    availability::{PayloadAuthoring, PayloadBytes},
    crypto::{Signer, SigningError, Verifier, form_qc},
    message::{Vote, VoteKind, WireMessage},
    prepare_admission::{ExecutionAdmission, PrepareAdmission, PrepareSigningRequest},
    safety::{RecordedProposal, SafetyRecord},
    topology::Topology,
    types::{ConfigSlot, EpochId, Hash32, PublicKey, Signature},
};
use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Debug)]
struct Owner {
    height: u64,
    block: Hash32,
    result: Hash32,
    instance: Hash32,
    epoch: EpochId,
}
impl PrepareAdmission for Owner {
    fn result(&self) -> Hash32 {
        self.result
    }
    fn check(&self, request: &PrepareSigningRequest) -> Result<(), SigningError> {
        if request.block_hash() == self.block
            && request.result() == self.result
            && request.instance() == self.instance
            && request.epoch() == self.epoch
            && request.height() == self.height
            && request.view() == 0
            && !request.certified()
        {
            Ok(())
        } else {
            Err(SigningError::Refused)
        }
    }
}

// A proxy can pool its own vote without producing a Send action. Observe the exact
// stock signing response at that seat without manufacturing a replacement signature.
struct ObservedSigner {
    signer: KeyPairSigner,
    log: Mutex<Vec<(Vec<u8>, Signature)>>,
}
impl Signer for ObservedSigner {
    fn public_key(&self) -> &PublicKey {
        self.signer.public_key()
    }
    fn sign(&self, preimage: &[u8]) -> Result<Signature, SigningError> {
        let sig = self.signer.sign(preimage)?;
        self.log.lock().unwrap().push((preimage.to_vec(), sig));
        Ok(sig)
    }
}
struct Replica {
    seat: u32,
    from_genesis: bool,
    core: Core,
    signer: Arc<ObservedSigner>,
    dir: PathBuf,
    active: bool,
}

mod leader;
mod view_one;

#[path = "successor.rs"]
mod successor;

fn main() {
    if env::args().nth(1).as_deref() == Some("--view-one") {
        view_one::generate(
            Path::new(&env::args().nth(2).unwrap()),
            Path::new(&env::args().nth(3).unwrap()),
            Path::new(&env::args().nth(4).unwrap()),
        );
        return;
    }
    let input = PathBuf::from(env::args().nth(1).expect("certified capture"));
    let out = PathBuf::from(env::args().nth(2).expect("empty output directory"));
    fs::create_dir_all(&out).unwrap();
    assert!(
        fs::read_dir(&out).unwrap().next().is_none(),
        "choose an empty output directory"
    );
    let source = input.join("fresh-proposal");
    let schedule: ConsensusSchedule = norito::codec::decode_bare_with_layout(
        &fs::read(input.join("consensus-schedule.bare")).unwrap(),
        norito::core::WireLayout::Compact,
    )
    .unwrap();
    let parameters: Parameters = norito::codec::decode_bare_with_layout(
        &fs::read(input.join("parameters.bare")).unwrap(),
        norito::core::WireLayout::Compact,
    )
    .unwrap();
    let window = parameters.sumeragi().demotion_window.get();
    let slot = schedule.ready(2).unwrap();
    let config = slot.height_config().unwrap();
    let next = schedule.ready(3).unwrap().height_config().unwrap();
    let make_crypto = || {
        let c = BlsCrypto::new();
        for member in &slot.epoch.committee {
            c.admit(member.validator.public_key(), &member.proof_of_possession)
                .unwrap();
        }
        c
    };
    let crypto = make_crypto();
    let wire = fs::read(source.join("message.nrt")).unwrap();
    let budget = AllocationBudget::new(1 << 26);
    let mut message = WireMessage::decode(&wire, wire.len()).unwrap();
    message.admit_owned_bytes(&budget).unwrap();
    let WireMessage::Proposal(p) = message else {
        panic!("expected proposal")
    };
    let h = &p.proposal.header;
    assert_eq!((h.height, p.proposal.view, h.origin_view), (2, 0, 0));
    assert!(p.proposal.justify.is_none() && p.proposal.parent_qc.is_none());
    let ctx = h.epoch;
    let instance = h.instance;
    let bh = h.hash(&crypto);
    let result = Hash32(
        fs::read(source.join("result.bin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let payload = fs::read(source.join("payload.nrt")).unwrap();
    let keys = fixture_keys();
    let topology = Topology::compute(
        &crypto,
        &instance,
        &config.epoch,
        &config.committee,
        2,
        1,
        window,
        &[],
    );
    let leader = topology.leader(0);
    assert_eq!(leader, h.proposer);
    let verifier = Verifier::new(&crypto, &instance, &ctx, &config.committee);
    verifier
        .verify_proposal_signature(leader, &p.proposal)
        .unwrap();
    let author = KeyPairSigner::new(&keys[leader as usize]).unwrap();
    let mut bytes = PayloadBytes::from_untrusted(payload.clone()).unwrap();
    bytes.admit(&budget).unwrap();
    let body = PayloadAuthoring::new(h.clone(), bytes)
        .complete(instance, &config, &budget, &crypto, &author)
        .unwrap_or_else(|(_, e)| panic!("available body: {e:?}"))
        .body;
    assert_eq!(body.header(), h);
    assert_eq!(body.availability(), &p.availability);
    assert_eq!(body.hash(&crypto), bh);
    assert_eq!(
        norito::encode_canonical(h).unwrap(),
        fs::read(source.join("core-header.nrt")).unwrap()
    );
    assert_eq!(
        norito::encode_canonical(&p.availability).unwrap(),
        fs::read(source.join("availability.nrt")).unwrap()
    );
    let mut ctx_bytes = instance.0.to_vec();
    ctx_bytes.extend(ctx.epoch.to_le_bytes());
    ctx_bytes.extend(ctx.context.0);
    fs::write(out.join("context.bin"), ctx_bytes).unwrap();
    fs::write(out.join("block-hash"), bh.0).unwrap();
    fs::write(out.join("result.bin"), result.0).unwrap();
    let mut kb = (keys.len() as u32).to_be_bytes().to_vec();
    for k in &keys {
        kb.extend(48u16.to_be_bytes());
        kb.extend(k.public_key().to_bytes().1);
    }
    fs::write(out.join("keys"), kb).unwrap();
    fs::write(
        out.join("pops"),
        slot.epoch
            .committee
            .iter()
            .flat_map(|m| m.proof_of_possession.iter().copied())
            .collect::<Vec<_>>(),
    )
    .unwrap();

    let mut replicas = Vec::new();
    let mut prepares = Vec::new();
    let mut commits = Vec::new();
    for from_genesis in [false, true] {
        for (i, pair) in keys.iter().enumerate() {
            let seat = i as u32;
            let prefix = if from_genesis { "genesis-seat" } else { "seat" };
            let base = out.join(format!("{prefix}-{seat}"));
            let dir = base.join("records");
            fs::create_dir_all(&dir).unwrap();
            let store = FileRecordStore::open(&dir, base.join("installation.log")).unwrap();
            let signer = Arc::new(ObservedSigner {
                signer: KeyPairSigner::new(pair).unwrap(),
                log: Mutex::new(vec![]),
            });
            let key = config.committee.get(seat).unwrap();
            assert_eq!(signer.public_key(), key);
            register_generated_key(&store, key).unwrap();
            install(
                &store,
                &crypto,
                &instance,
                ctx,
                &[(key.clone(), false)],
                1,
                None,
            )
            .unwrap();
            // The source supplies an explicitly advanced H2 cut. The original leader
            // already signed this proposal, so preserve its successful reservation.
            let mut prior = SafetyRecord::fresh(
                instance,
                ctx,
                key.clone(),
                if from_genesis { 1 } else { 2 },
                None,
            );
            if !from_genesis && seat == leader {
                fs::write(
                    base.join("no-proposal.record"),
                    prior.encode(&crypto).unwrap(),
                )
                .unwrap();
                prior.proposal = Some(RecordedProposal {
                    view: 0,
                    block_hash: bh,
                    justify: None,
                });
                prior.proposal_signature = Some(p.proposal.sig);
            }
            let initial = prior.encode(&crypto).unwrap();
            if from_genesis {
                let installed = store.load(&instance, key).unwrap();
                assert_eq!(
                    installed,
                    iroha_sumeragi::safety::RecordState::Present(initial.clone())
                );
                // A checksummed, occupied prior slot is a separate refusal control.
                let mut occupied = prior.clone();
                occupied.prepare = Some(iroha_sumeragi::safety::RecordedVote {
                    view: 0,
                    block_hash: bh,
                    result,
                });
                fs::write(
                    base.join("occupied.record"),
                    occupied.encode(&crypto).unwrap(),
                )
                .unwrap();
            } else {
                store.write(&instance, key, &initial).unwrap();
            }
            fs::write(base.join("initial.record"), initial).unwrap();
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
            fs::write(dir.join("proposal.body"), &payload).unwrap();
            let keyfile = dir.join("validator.key");
            fs::write(&keyfile, pair.private_key().to_bytes().1).unwrap();
            fs::set_permissions(keyfile, fs::Permissions::from_mode(0o600)).unwrap();
            let init = Init {
                instance,
                records: vec![(key.clone(), store.load(&instance, key).unwrap(), false)],
                genesis_height: 1,
                demotion_window: window,
                nonce: 123,
                tip: CommittedTip {
                    height: 1,
                    block_hash: h.parent_hash,
                    result: h.parent_result,
                    header: None,
                    commit_qc: None,
                },
                configs: vec![
                    (2, ConfigSlot::Ready(config.clone())),
                    (3, ConfigSlot::Ready(next.clone())),
                ],
                recent_headers: vec![],
            };
            if from_genesis && seat == leader {
                leader::generate(&init, &p, &payload, &make_crypto, &signer.signer, &out);
                continue;
            }
            let (mut core, mut actions) = Core::new(
                LocalParams::default(),
                init,
                vec![signer.clone()],
                Box::new(make_crypto()),
                budget.clone(),
                100,
            )
            .unwrap();
            actions.extend(core.handle(
                101,
                Event::Message {
                    from: config.committee.get(leader).unwrap().clone(),
                    msg: WireMessage::Proposal(p.clone()),
                },
            ));
            actions.extend(core.handle(
                102,
                Event::BodyAvailable {
                    block: body.clone(),
                },
            ));
            if from_genesis {
                // Initial H2 is an in-memory choice for a newly installed follower.
                // No empty H2 file is emitted before the actual first reservation.
                assert!(
                    !actions
                        .iter()
                        .any(|a| matches!(a, Action::PersistSafety(_)))
                );
            }
            let request = actions
                .iter()
                .find_map(|a| match a {
                    Action::Execute { req, block, .. } if block.hash(&crypto) == bh => Some(*req),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    panic!(
                        "seat {seat}: {:?}",
                        actions
                            .iter()
                            .map(|a| format!("{a:?}").chars().take(180).collect::<String>())
                            .collect::<Vec<_>>()
                    )
                });
            let admission = Shared::new(
                Owner {
                    height: 2,
                    block: bh,
                    result,
                    instance,
                    epoch: ctx,
                },
                (),
            );
            let batch = core.handle(
                103,
                Event::Executed {
                    block_hash: bh,
                    req: request,
                    outcome: ExecOutcome::Valid {
                        result,
                        admission: ExecutionAdmission::from_owner(
                            admission.project::<dyn PrepareAdmission>(|w| w),
                        ),
                    },
                },
            );
            let active = topology.round(0).in_set_a(seat);
            if from_genesis && !active {
                assert!(!batch.iter().any(|a| matches!(a, Action::PersistSafety(_))));
            }
            let got = emit(
                &base,
                &crypto,
                &signer,
                &verifier,
                &batch,
                Vote {
                    kind: VoteKind::Prepare,
                    instance,
                    epoch: ctx,
                    height: 2,
                    view: 0,
                    block_hash: bh,
                    result,
                    signer: seat,
                    sig: Signature([0; 96]),
                },
            );
            assert_eq!(got.is_some(), active);
            if let Some(v) = got
                && !from_genesis
            {
                prepares.push(v);
            }
            replicas.push(Replica {
                seat,
                from_genesis,
                core,
                signer,
                dir: base,
                active,
            });
        }
    }
    let pqc = form_qc(&crypto, keys.len(), &prepares.iter().collect::<Vec<_>>()).unwrap();
    verifier.verify_qc(&pqc).unwrap();
    fs::write(
        out.join("prepare-qc.nrt"),
        norito::encode_canonical(&pqc).unwrap(),
    )
    .unwrap();
    for r in &mut replicas {
        let actions = r.core.handle(
            104,
            Event::Message {
                from: config.committee.get(leader).unwrap().clone(),
                msg: WireMessage::Qc(pqc.clone()),
            },
        );
        let got = emit(
            &r.dir,
            &crypto,
            &r.signer,
            &verifier,
            &actions,
            Vote {
                kind: VoteKind::Commit,
                instance,
                epoch: ctx,
                height: 2,
                view: 0,
                block_hash: bh,
                result,
                signer: r.seat,
                sig: Signature([0; 96]),
            },
        );
        assert_eq!(got.is_some(), r.active);
        if let Some(v) = got
            && !r.from_genesis
        {
            commits.push(v);
        }
    }
    let cqc = form_qc(&crypto, keys.len(), &commits.iter().collect::<Vec<_>>()).unwrap();
    verifier.verify_qc(&cqc).unwrap();
    fs::write(
        out.join("commit-qc.nrt"),
        norito::encode_canonical(&cqc).unwrap(),
    )
    .unwrap();
    let mut history = vec![h.clone()];
    let mut current = cqc;
    let mut prior_custody = out.clone();
    let mut arguments = env::args().skip(3);
    while let Some(source) = arguments.next() {
        let result = fs::read(arguments.next().expect("successor capture result")).unwrap();
        let height = current.height + 1;
        let destination = if height == 3 {
            out.join("successor")
        } else {
            out.join(format!("height-{height}"))
        };
        let (header, commit) = successor::generate(
            &history,
            &PathBuf::from(source),
            &prior_custody,
            &destination,
            &current,
            Hash32(result.try_into().unwrap()),
            window,
        );
        history.push(header);
        current = commit;
        prior_custody = destination;
    }
    println!(
        "leader {leader}, eligible seats {:?}, block {bh:?}, result {result:?}",
        topology.round(0).set_a()
    );
}

fn emit(
    base: &Path,
    crypto: &BlsCrypto,
    signer: &ObservedSigner,
    verifier: &Verifier<'_>,
    batch: &[Action],
    mut expected: Vote,
) -> Option<Vote> {
    let phase = if expected.kind == VoteKind::Prepare {
        "prepare"
    } else {
        "commit"
    };
    let mut final_record = false;
    for a in batch {
        match a {
            Action::PersistSafety(r) => {
                let name = if r.lock.is_some() {
                    "locked"
                } else if r.prepare_signature.is_some() {
                    "signed"
                } else if r.prepare.is_some() {
                    "reserved"
                } else {
                    continue;
                };
                let bytes = r.encode(crypto).unwrap();
                assert_eq!(SafetyRecord::decode(crypto, &bytes).unwrap(), **r);
                fs::write(base.join(format!("{name}.record")), bytes).unwrap();
                final_record |= name
                    == if expected.kind == VoteKind::Prepare {
                        "signed"
                    } else {
                        "locked"
                    };
            }
            Action::Send {
                msg: WireMessage::Vote(v),
                ..
            }
            | Action::Broadcast {
                msg: WireMessage::Vote(v),
                ..
            } if v.kind == expected.kind => {
                assert!(final_record);
                assert!(verifier.verify_vote(v).is_ok());
                fs::write(
                    base.join(format!("routed-{phase}.nrt")),
                    norito::encode_canonical(v).unwrap(),
                )
                .unwrap();
            }
            _ => (),
        }
    }
    let signature = signer
        .log
        .lock()
        .unwrap()
        .iter()
        .find(|(p, _)| p == &expected.preimage())
        .map(|(_, s)| *s);
    assert_eq!(final_record, signature.is_some());
    let sig = signature?;
    expected.sig = sig;
    verifier.verify_vote(&expected).unwrap();
    fs::write(
        base.join(format!("{phase}.nrt")),
        norito::encode_canonical(&expected).unwrap(),
    )
    .unwrap();
    Some(expected)
}
