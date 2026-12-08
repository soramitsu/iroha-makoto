//! Drive each original H1 installation through a normal stock timeout and fresh H2/view1.
use super::*;
use iroha_sumeragi::{
    crypto::form_tc,
    message::{TimeoutCert, TimeoutVote},
    safety::RecordState,
};

#[derive(Debug)]
struct Execution {
    header: iroha_sumeragi::message::BlockHeader,
    block: Hash32,
    result: Hash32,
}
impl PrepareAdmission for Execution {
    fn result(&self) -> Hash32 {
        self.result
    }
    fn check(&self, q: &PrepareSigningRequest) -> Result<(), SigningError> {
        if q.instance() == self.header.instance
            && q.epoch() == self.header.epoch
            && q.height() == self.header.height
            && q.view() == 1
            && q.block_hash() == self.block
            && q.result() == self.result
            && !q.certified()
        {
            Ok(())
        } else {
            Err(SigningError::Refused)
        }
    }
}

pub(super) fn generate(capture: &Path, output: &Path, result_file: &Path) {
    fs::create_dir(output).unwrap();
    let source = capture.join("fresh-proposal");
    let budget = AllocationBudget::new(1 << 28);
    let mut packet = {
        let b = fs::read(source.join("message.nrt")).unwrap();
        WireMessage::decode(&b, b.len()).unwrap()
    };
    packet.admit_owned_bytes(&budget).unwrap();
    let WireMessage::Proposal(proposal) = packet else {
        panic!("fresh view-one")
    };
    let h = &proposal.proposal.header;
    assert_eq!((h.height, h.origin_view, proposal.proposal.view), (2, 1, 1));
    let tc: TimeoutCert = proposal
        .proposal
        .justify
        .clone()
        .expect("authenticated original timeout");
    assert_eq!(
        norito::encode_canonical(&tc).unwrap(),
        fs::read(source.join("timeout.nrt")).unwrap()
    );
    fs::write(
        output.join("timeout-cert.wire"),
        WireMessage::Tc(Box::new(tc.clone())).encode().unwrap(),
    )
    .unwrap();
    for suffix in ["wrong-timeout", "locked-timeout"] {
        let bytes = fs::read(source.join(format!("{suffix}.nrt"))).unwrap();
        let WireMessage::Proposal(alternate) = WireMessage::decode(&bytes, bytes.len()).unwrap()
        else {
            panic!("expected stock view-one control proposal");
        };
        let alternate = alternate.proposal.justify.as_ref().unwrap();
        fs::write(
            output.join(format!("{suffix}-cert.nrt")),
            norito::encode_canonical(alternate).unwrap(),
        )
        .unwrap();
    }
    assert!(tc.entries.iter().all(|e| e.hq.is_none()) && tc.high_pqc.is_none());
    let schedule: ConsensusSchedule =
        norito::codec::decode_adaptive(&fs::read(capture.join("consensus-schedule.bare")).unwrap())
            .unwrap();
    let params: Parameters =
        norito::codec::decode_adaptive(&fs::read(capture.join("parameters.bare")).unwrap())
            .unwrap();
    let slot = schedule.ready(2).unwrap();
    let cfg = slot.height_config().unwrap();
    let make_crypto = || {
        let c = BlsCrypto::new();
        for m in &slot.epoch.committee {
            c.admit(m.validator.public_key(), &m.proof_of_possession)
                .unwrap();
        }
        c
    };
    let crypto = make_crypto();
    let verifier = Verifier::new(&crypto, &h.instance, &h.epoch, &cfg.committee);
    verifier.verify_tc(&tc).unwrap();
    verifier
        .verify_proposal_signature(h.proposer, &proposal.proposal)
        .unwrap();
    let keys = fixture_keys();
    let ctx = h.epoch;
    let block = h.hash(&crypto);
    let result = Hash32(
        fs::read(result_file)
            .expect("independent worker R")
            .try_into()
            .unwrap(),
    );
    let mut bytes =
        PayloadBytes::from_untrusted(fs::read(source.join("payload.nrt")).unwrap()).unwrap();
    bytes.admit(&budget).unwrap();
    let author = KeyPairSigner::new(&keys[h.proposer as usize]).unwrap();
    let body = PayloadAuthoring::new(h.clone(), bytes)
        .complete(h.instance, &cfg, &budget, &crypto, &author)
        .unwrap_or_else(|(_, e)| panic!("view1 RS16 {e:?}"))
        .body;
    assert_eq!(body.availability(), &proposal.availability);
    // A second authenticated original moves its application time beneath
    // the deterministic parent/input floor. The deterministic floor must win even under a clock rewind.
    let ir =
        iroha_data_model::block::decode_framed_signed_block(body.payload().as_slice()).unwrap();
    let mut header = ir.header();
    let drift = params.sumeragi().max_clock_drift_ms();
    let valid_time = header.creation_time_ms;
    header.creation_time_ms = valid_time.checked_sub(1).unwrap();
    let mut builder = iroha_data_model::block::builder::BlockBuilder::new(header);
    for tx in ir.external_transactions() {
        builder.push_transaction(tx.clone());
    }
    builder.set_da_commitments(ir.da_commitments().cloned());
    builder.set_da_proof_policies(ir.da_proof_policies().cloned());
    builder.set_da_pin_intents(ir.da_pin_intents().cloned());
    builder.set_npos_consensus_effects(ir.npos_consensus_effects().cloned());
    builder.set_global_beacon_pulse(ir.global_beacon_pulse().copied());
    builder.set_execution_context(ir.execution_context().cloned());
    let earlier = builder.build(iroha_data_model::block::BlockSignatures::default());
    let mut bytes = Vec::new();
    earlier.write_resultless_proposal_wire(&mut bytes).unwrap();
    let mut native = h.clone();
    native.payload_hash = iroha_sumeragi::preimage::payload_hash(&crypto, &bytes);
    native.payload_len = u32::try_from(bytes.len()).unwrap();
    let mut original = PayloadBytes::from_untrusted(bytes).unwrap();
    original.admit(&budget).unwrap();
    let earlier = PayloadAuthoring::new(native, original)
        .complete(h.instance, &cfg, &budget, &crypto, &author)
        .unwrap_or_else(|(_, e)| panic!("time-floor RS16 {e:?}"))
        .body;
    let mut message = proposal.proposal.clone();
    message.header = earlier.header().clone();
    message.sig = author.sign(&message.signing_preimage(&crypto)).unwrap();
    verifier
        .verify_proposal_signature(h.proposer, &message)
        .unwrap();
    let output_message = iroha_sumeragi::message::ProposalMessage {
        proposal: message,
        availability: earlier.availability().clone(),
    };
    fs::write(
        output.join("time-floor-message.nrt"),
        WireMessage::Proposal(Box::new(output_message))
            .encode()
            .unwrap(),
    )
    .unwrap();
    fs::write(
        output.join("time-floor-block.nrt"),
        earlier.payload().as_slice(),
    )
    .unwrap();
    fs::write(
        output.join("clock-boundary.txt"),
        format!("{} {}\n", valid_time, drift),
    )
    .unwrap();
    let window = params.sumeragi().demotion_window.get();
    let initial = |seat: usize| {
        let key = cfg.committee.get(seat as u32).unwrap();
        let base = output.join(format!("seat-{seat}"));
        fs::create_dir(&base).unwrap();
        let dir = base.join("records");
        let store = FileRecordStore::open(&dir, base.join("installation.log")).unwrap();
        register_generated_key(&store, key).unwrap();
        install(
            &store,
            &crypto,
            &h.instance,
            ctx,
            &[(key.clone(), false)],
            1,
            None,
        )
        .unwrap();
        let state = store.load(&h.instance, key).unwrap();
        let RecordState::Present(initial) = &state else {
            panic!("installed")
        };
        fs::write(base.join("initial.record"), initial).unwrap();
        fs::write(
            base.join("id"),
            store.store_id().unwrap().unwrap().to_le_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join("validator.key"),
            keys[seat].private_key().to_bytes().1,
        )
        .unwrap();
        fs::set_permissions(dir.join("validator.key"), fs::Permissions::from_mode(0o600)).unwrap();
        Init {
            instance: h.instance,
            genesis_height: 1,
            nonce: 5,
            demotion_window: window,
            records: vec![(key.clone(), state, false)],
            tip: CommittedTip {
                height: 1,
                block_hash: h.parent_hash,
                result: h.parent_result,
                header: None,
                commit_qc: None,
            },
            configs: vec![
                (2, ConfigSlot::Ready(cfg.clone())),
                (
                    3,
                    ConfigSlot::Ready(schedule.ready(3).unwrap().height_config().unwrap()),
                ),
            ],
            recent_headers: vec![],
        }
    };
    let inits = (0..keys.len()).map(initial).collect::<Vec<_>>();
    let local = LocalParams::for_committee_size(keys.len());
    let start = |seat: usize, init: Init| {
        let signer = Arc::new(ObservedSigner {
            signer: KeyPairSigner::new(&keys[seat]).unwrap(),
            log: Mutex::new(vec![]),
        });
        let (core, actions) = Core::new(
            local,
            init,
            vec![signer.clone()],
            Box::new(make_crypto()),
            budget.clone(),
            100,
        )
        .unwrap();
        (core, actions, signer)
    };
    let mut timeouts = Vec::new();
    for (seat, init) in inits.iter().enumerate() {
        let (mut core, _, _) = start(seat, init.clone());
        let base = output.join(format!("seat-{seat}"));
        let mut found = None;
        for _ in 0..512 {
            for a in core.handle(core.next_wakeup(), Event::Tick) {
                match a {
                    Action::PersistSafety(r) if r.timeout.as_ref().is_some_and(|t| t.view == 0) => {
                        assert!(
                            r.lock.is_none()
                                && r.proposal.is_none()
                                && r.prepare.is_none()
                                && r.high_tc.is_none()
                        );
                        fs::write(base.join("timeout.record"), r.encode(&crypto).unwrap()).unwrap();
                    }
                    Action::Broadcast {
                        msg: WireMessage::Timeout(t),
                        ..
                    } if t.signer == seat as u32 && t.view == 0 => {
                        verifier.verify_timeout_signature(&t).unwrap();
                        assert!(base.join("timeout.record").is_file());
                        fs::write(
                            base.join("timeout.nrt"),
                            norito::encode_canonical(&*t).unwrap(),
                        )
                        .unwrap();
                        fs::write(
                            base.join("timeout.wire"),
                            WireMessage::Timeout(t.clone()).encode().unwrap(),
                        )
                        .unwrap();
                        found = Some(*t);
                    }
                    _ => (),
                }
            }
            if found.is_some() {
                break;
            }
        }
        timeouts.push(found.expect("local deadline emitted an ordinary timeout"));
    }
    // Compare the exact default-column and saturation boundaries used by the native tests.
    for (seats, retry, expected, resend) in [
        (4, 5_000, 7_200, 500),
        (10, 5_000, 8_200, 1_000),
        (9, 19_001, 21_201, 500),
        (4, u64::MAX, u64::MAX, 500),
    ] {
        let setting = LocalParams::for_committee_size(seats);
        let mut scheduled = cfg.params;
        scheduled.payload_retry_interval = retry;
        let pacing = iroha_sumeragi::pacemaker::Pacemaker::new(&setting, setting.t_max);
        let at = iroha_sumeragi::pacemaker::anchor(0, 0, None, &scheduled, setting.build_timeout);
        assert_eq!(pacing.view_deadline(at, 0), expected);
        assert_eq!(setting.rebroadcast_interval, resend);
    }
    let pm = iroha_sumeragi::pacemaker::Pacemaker::new(
        &local,
        iroha_sumeragi::pacemaker::effective_t_max(&local, &cfg),
    );
    let entered = 100;
    let anchor =
        iroha_sumeragi::pacemaker::anchor(entered, 0, None, &cfg.params, local.build_timeout);
    let deadline = pm.view_deadline(anchor, 0);
    fs::write(
        output.join("idle-deadlines.txt"),
        format!("{} {}\n", deadline - entered, local.rebroadcast_interval),
    )
    .unwrap();
    for (seat, init) in inits.iter().enumerate() {
        for restored in [false, true] {
            let mut opening = init.clone();
            let persisted = fs::read(output.join(format!("seat-{seat}/timeout.record"))).unwrap();
            let due = if restored {
                opening.records[0].1 = RecordState::Present(persisted.clone());
                entered + local.rebroadcast_interval
            } else {
                deadline
            };
            let (mut core, boot, _) = start(seat, opening);
            let ours = |a: &Action| {
                matches!(a, Action::Broadcast {
                msg: WireMessage::Timeout(t), ..
            } if t.signer == seat as u32)
            };
            assert!(!boot.iter().any(ours));
            let early = core.handle(due - 1, Event::Tick);
            assert!(!early.iter().any(ours));
            assert!(
                !early
                    .iter()
                    .any(|a| matches!(a, Action::PersistSafety(r) if r.timeout.is_some()))
            );
            let released = core.handle(due, Event::Tick);
            assert!(released.iter().any(ours));
            let mut writes = 0;
            for a in &released {
                match a {
                    Action::Broadcast {
                        msg: WireMessage::Timeout(t),
                        ..
                    } => {
                        assert_eq!(**t, timeouts[seat]);
                        assert!(restored || writes == 1);
                    }
                    Action::PersistSafety(r) if r.timeout.is_some() => {
                        assert_eq!(r.encode(&crypto).unwrap(), persisted);
                        writes += 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(writes, usize::from(!restored));
            assert!(!core.handle(due, Event::Tick).iter().any(ours));
        }
    }
    let selected = tc
        .entries
        .iter()
        .map(|e| &timeouts[e.signer as usize])
        .collect::<Vec<_>>();
    assert_eq!(form_tc(&crypto, keys.len(), &selected).unwrap(), tc);
    // A quorum may exclude the next leader. It can enter directly from its installed
    // H1 record and must keep the exact certificate that authorized its proposal.
    let others: Vec<_> = timeouts.iter().filter(|t| t.signer != h.proposer).collect();
    let alternate_tc = form_tc(&crypto, keys.len(), &others).unwrap();
    verifier.verify_tc(&alternate_tc).unwrap();
    assert_ne!(alternate_tc, tc);
    let alternate = output.join("nonreporting-leader");
    fs::create_dir(&alternate).unwrap();
    fs::write(
        alternate.join("timeout-cert.nrt"),
        norito::encode_canonical(&alternate_tc).unwrap(),
    )
    .unwrap();
    let mut direct = (*proposal).clone();
    direct.proposal.justify = Some(alternate_tc);
    direct.proposal.sig = author
        .sign(&direct.proposal.signing_preimage(&crypto))
        .unwrap();
    verifier
        .verify_proposal_signature(h.proposer, &direct.proposal)
        .unwrap();
    leader::generate(
        &inits[h.proposer as usize],
        &direct,
        body.payload().as_slice(),
        &make_crypto,
        &author,
        &alternate,
    );
    let mut replicas = Vec::new();
    let mut prepares = Vec::new();
    for (seat, init) in inits.iter().enumerate() {
        let base = output.join(format!("seat-{seat}"));
        let (mut relay, _, _) = start(seat, init.clone());
        let others = timeouts
            .iter()
            .filter(|t| t.signer != seat as u32)
            .take(2)
            .collect::<Vec<_>>();
        for (i, t) in others.iter().enumerate() {
            let mut fed = |timeout: &TimeoutVote| {
                relay.handle(
                    101 + i as u64,
                    Event::Message {
                        from: cfg.committee.get(timeout.signer).unwrap().clone(),
                        msg: WireMessage::Timeout(Box::new(timeout.clone())),
                    },
                )
            };
            let actions = fed(t);
            let persisted = actions.iter().find_map(|a| match a {
                Action::PersistSafety(r) if r.timeout.is_some() => Some(r.encode(&crypto).unwrap()),
                _ => None,
            });
            let sent = actions.iter().find_map(|a| match a {
                Action::Broadcast {
                    msg: WireMessage::Timeout(v),
                    ..
                } if v.signer == seat as u32 => Some(&**v),
                _ => None,
            });
            if i == 0 {
                assert!(sent.is_none() && persisted.is_none());
                assert!(!fed(t).iter().any(|a| matches!(a, Action::PersistSafety(_))));
            } else {
                assert_eq!(
                    persisted.unwrap(),
                    fs::read(base.join("timeout.record")).unwrap()
                );
                assert_eq!(sent, Some(&timeouts[seat]));
            }
        }
        // Restart from this exact durable timed-out generation, then receive the stock fresh TC and proposal.
        let mut init = init.clone();
        init.records[0].1 = RecordState::Present(fs::read(base.join("timeout.record")).unwrap());
        // For the view1 author the actual signed record is required after its own proposal was sent.
        if seat == h.proposer as usize {
            leader::generate(
                &init,
                &proposal,
                body.payload().as_slice(),
                &make_crypto,
                &author,
                output,
            );
            init.records[0].1 =
                RecordState::Present(fs::read(output.join("author/signed.record")).unwrap());
        }
        let (mut core, _, signer) = start(seat, init.clone());
        let tc_action = Event::Message {
            from: cfg.committee.get(others[0].signer).unwrap().clone(),
            msg: WireMessage::Tc(Box::new(tc.clone())),
        };
        let actions = core.handle(104, tc_action);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::PersistSafety(_)))
        );
        let incoming = Event::Message {
            from: author.public_key().clone(),
            msg: WireMessage::Proposal(proposal.clone()),
        };
        let actions = core.handle(105, incoming).into_iter().chain(core.handle(
            106,
            Event::BodyAvailable {
                block: body.clone(),
            },
        ));
        let req = actions
            .filter_map(|a| match a {
                Action::Execute { req, .. } => Some(req),
                _ => None,
            })
            .next()
            .expect("stock executed authentic view1");
        let owner = Shared::new(
            Execution {
                header: h.clone(),
                block,
                result,
            },
            (),
        );
        let batch = core.handle(
            107,
            Event::Executed {
                req,
                block_hash: block,
                outcome: ExecOutcome::Valid {
                    result,
                    admission: ExecutionAdmission::from_owner(
                        owner.project::<dyn PrepareAdmission>(|v| v),
                    ),
                },
            },
        );
        let desired = Vote {
            instance: h.instance,
            epoch: ctx,
            kind: VoteKind::Prepare,
            height: 2,
            view: 1,
            block_hash: block,
            result,
            signer: seat as u32,
            sig: Signature([0; 96]),
        };
        if let Some(v) = emit(&base, &crypto, &signer, &verifier, &batch, desired) {
            prepares.push(v);
        }
        replicas.push((core, signer));
    }
    let qc = form_qc(&crypto, keys.len(), &prepares.iter().collect::<Vec<_>>()).unwrap();
    verifier.verify_qc(&qc).unwrap();
    fs::write(
        output.join("prepare-qc.nrt"),
        norito::encode_canonical(&qc).unwrap(),
    )
    .unwrap();
    let mut commits = Vec::new();
    for (seat, (mut core, signer)) in replicas.into_iter().enumerate() {
        let batch = core.handle(
            108,
            Event::Message {
                from: author.public_key().clone(),
                msg: WireMessage::Qc(qc.clone()),
            },
        );
        let expected = Vote {
            instance: h.instance,
            epoch: ctx,
            kind: VoteKind::Commit,
            height: 2,
            view: 1,
            block_hash: block,
            result,
            signer: seat as u32,
            sig: Signature([0; 96]),
        };
        if let Some(v) = emit(
            &output.join(format!("seat-{seat}")),
            &crypto,
            &signer,
            &verifier,
            &batch,
            expected,
        ) {
            commits.push(v);
        }
    }
    let commit = form_qc(&crypto, keys.len(), &commits.iter().collect::<Vec<_>>()).unwrap();
    fs::write(
        output.join("commit-qc.nrt"),
        norito::encode_canonical(&commit).unwrap(),
    )
    .unwrap();
    println!(
        "4 real timeouts, 4 threshold joins and {} active prepares/{} commits in view 1",
        prepares.len(),
        commits.len()
    );
}
