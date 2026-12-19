//! Restore each actual local safety history at its committed tip, then dispatch the
//! next funded proposal, execution and PrepareQC through stock Core.
use super::*;
use iroha_sumeragi::message::{BlockHeader, Qc};
use iroha_sumeragi::topology::initial_stage;

pub(super) fn generate(
    history: &[BlockHeader],
    capture: &Path,
    prior_custody: &Path,
    output: &Path,
    parent_qc: &Qc,
    result: Hash32,
    window: u64,
) -> (BlockHeader, Qc) {
    let header = history.last().expect("committed predecessor header");
    let height = parent_qc.height.checked_add(1).unwrap();
    assert!(height >= 3 && height < u64::MAX);
    let source = capture.join("fresh-proposal");
    let mut message = {
        let wire = fs::read(source.join("message.nrt")).unwrap();
        WireMessage::decode(&wire, wire.len()).unwrap()
    };
    let budget = AllocationBudget::new(1 << 27);
    message.admit_owned_bytes(&budget).unwrap();
    let WireMessage::Proposal(proposal) = message else {
        panic!("expected fresh successor proposal")
    };
    let h = &proposal.proposal.header;
    let instance = h.instance;
    assert_eq!(
        (h.height, h.origin_view, proposal.proposal.view),
        (height, 0, 0)
    );
    assert_eq!(proposal.proposal.parent_qc.as_ref(), Some(parent_qc));
    assert!(proposal.proposal.justify.is_none());
    assert_eq!(
        (h.parent_hash, h.parent_result),
        (parent_qc.block_hash, parent_qc.result)
    );
    let schedule: ConsensusSchedule =
        norito::codec::decode_adaptive(&fs::read(capture.join("consensus-schedule.bare")).unwrap())
            .unwrap();
    let slot = schedule.ready(height).unwrap();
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
    assert_eq!(header.hash(&crypto), parent_qc.block_hash);
    let verifier = Verifier::new(&crypto, &instance, &cfg.epoch.id, &cfg.committee);
    verifier.verify_qc(parent_qc).unwrap();
    let topo = |height| {
        Topology::compute(
            &crypto,
            &instance,
            &cfg.epoch,
            &cfg.committee,
            height,
            1,
            window,
            &[],
        )
    };
    let stage = initial_stage(&topo(parent_qc.height), Some(parent_qc));
    let topology = topo(height);
    let leader = topology.leader(0);
    assert_eq!(h.proposer, leader);
    verifier
        .verify_proposal_signature(leader, &proposal.proposal)
        .unwrap();
    let keys = fixture_keys();
    let author = KeyPairSigner::new(&keys[leader as usize]).unwrap();
    let payload = fs::read(capture.join("block.nrt")).unwrap();
    let mut bytes = PayloadBytes::from_untrusted(payload.clone()).unwrap();
    bytes.admit(&budget).unwrap();
    let body = PayloadAuthoring::new(h.clone(), bytes)
        .complete(instance, &cfg, &budget, &crypto, &author)
        .unwrap_or_else(|(_, err)| panic!("H{height} availability: {err:?}"))
        .body;
    assert_eq!(body.header(), h);
    assert_eq!(body.availability(), &proposal.availability);
    let block = body.hash(&crypto);
    fs::create_dir(output).unwrap();
    fs::write(output.join("block-hash"), block.0).unwrap();
    fs::write(output.join("result.bin"), result.0).unwrap();
    let mut replicas = Vec::new();
    let mut prepares = Vec::new();
    let mut commits = Vec::new();
    for (i, pair) in keys.iter().enumerate() {
        let seat = i as u32;
        let key = cfg.committee.get(seat).unwrap();
        let base = output.join(format!("seat-{seat}"));
        let dir = base.join("records");
        fs::create_dir_all(&dir).unwrap();
        let original = prior_custody.join(format!("seat-{seat}"));
        let store = FileRecordStore::open(&dir, base.join("installation.log")).unwrap();
        register_generated_key(&store, key).unwrap();
        install(
            &store,
            &crypto,
            &instance,
            h.epoch,
            &[(key.clone(), false)],
            1,
            None,
        )
        .unwrap();
        let prior = if original.join("locked.record").is_file() {
            fs::read(original.join("locked.record")).unwrap()
        } else if height == 3 {
            fs::read(prior_custody.join(format!("genesis-seat-{seat}/initial.record"))).unwrap()
        } else {
            fs::read(original.join("initial.record")).unwrap()
        };
        if original.join("locked.record").is_file() {
            // An earlier valid on-disk image predates the local H2/H3 Commit.
            // Rust R3 classifies it against the tip by height. The Makoto custody
            // policy also cross-checks a signing key's known quorum participation.
            let old = fs::read(original.join("signed.record")).unwrap();
            let decoded = SafetyRecord::decode(&crypto, &old).unwrap();
            assert!(decoded.lock.is_none() && decoded.prepare_signature.is_some());
            assert_eq!(
                iroha_sumeragi::safety::RestartPlan::classify(Some(decoded), parent_qc.height),
                iroha_sumeragi::safety::RestartPlan::Past
            );
            fs::write(base.join("r3-past.record"), old).unwrap();
        }
        fs::write(base.join("prior.record"), &prior).unwrap();
        let starting = if seat == leader {
            // This elected author already sent the original proposal. Restore its
            // real signed bytes in the exact structure retained by the stock signer.
            let mut record = SafetyRecord::fresh(
                instance,
                h.epoch,
                key.clone(),
                height,
                Some(parent_qc.clone()),
            );
            record.proposal = Some(RecordedProposal {
                view: 0,
                block_hash: block,
                justify: None,
            });
            record.proposal_signature = Some(proposal.proposal.sig);
            record.encode(&crypto).unwrap()
        } else {
            prior
        };
        SafetyRecord::decode(&crypto, &starting).unwrap();
        store.write(&instance, key, &starting).unwrap();
        fs::write(base.join("initial.record"), starting).unwrap();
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
        let scalar = dir.join("validator.key");
        fs::write(&scalar, pair.private_key().to_bytes().1).unwrap();
        fs::set_permissions(&scalar, fs::Permissions::from_mode(0o600)).unwrap();
        let signer = Arc::new(ObservedSigner {
            signer: KeyPairSigner::new(pair).unwrap(),
            log: Mutex::new(vec![]),
        });
        assert_eq!(signer.public_key(), key);
        let configs = (parent_qc.height..=height + 1)
            .map(|n| {
                (
                    n,
                    ConfigSlot::Ready(schedule.ready(n).unwrap().height_config().unwrap()),
                )
            })
            .collect();
        let init = Init {
            instance,
            records: vec![(key.clone(), store.load(&instance, key).unwrap(), false)],
            genesis_height: 1,
            demotion_window: window,
            nonce: 123,
            tip: CommittedTip {
                height: parent_qc.height,
                block_hash: parent_qc.block_hash,
                result: parent_qc.result,
                header: Some(header.clone()),
                commit_qc: Some(parent_qc.clone()),
            },
            configs,
            recent_headers: history.to_vec(),
        };
        if seat == leader {
            let mut before_authoring = init.clone();
            before_authoring.records[0].1 = iroha_sumeragi::safety::RecordState::Present(
                fs::read(base.join("prior.record")).unwrap(),
            );
            leader::generate(
                &before_authoring,
                &proposal,
                &payload,
                &make_crypto,
                &signer.signer,
                output,
            );
            assert_eq!(
                fs::read(output.join("author/signed.record")).unwrap(),
                fs::read(base.join("initial.record")).unwrap()
            );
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
                from: author.public_key().clone(),
                msg: WireMessage::Proposal(proposal.clone()),
            },
        ));
        actions.extend(core.handle(
            102,
            Event::BodyAvailable {
                block: body.clone(),
            },
        ));
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::PersistSafety(_)))
        );
        let request = actions
            .iter()
            .find_map(|a| match a {
                Action::Execute { req, block: b, .. } if b.hash(&crypto) == block => Some(*req),
                _ => None,
            })
            .unwrap();
        let owner = Shared::new(
            Owner {
                block,
                result,
                instance,
                epoch: h.epoch,
                height,
            },
            (),
        );
        let actions = core.handle(
            103,
            Event::Executed {
                block_hash: block,
                req: request,
                outcome: ExecOutcome::Valid {
                    result,
                    admission: ExecutionAdmission::from_owner(
                        owner.project::<dyn PrepareAdmission>(|w| w),
                    ),
                },
            },
        );
        let expected = Vote {
            kind: VoteKind::Prepare,
            instance,
            epoch: h.epoch,
            height,
            view: 0,
            block_hash: block,
            result,
            signer: seat,
            sig: Signature([0; 96]),
        };
        let got = emit(
            &base,
            &crypto,
            &signer,
            &verifier,
            &actions,
            expected.clone(),
        );
        let active = stage != 0 || topology.round(0).in_set_a(seat);
        assert_eq!(got.is_some(), active);
        if let Some(v) = got {
            prepares.push(v);
        }
        replicas.push((core, signer, base, expected, active));
    }
    let pqc = form_qc(&crypto, keys.len(), &prepares.iter().collect::<Vec<_>>()).unwrap();
    verifier.verify_qc(&pqc).unwrap();
    fs::write(
        output.join("prepare-qc.nrt"),
        norito::encode_canonical(&pqc).unwrap(),
    )
    .unwrap();
    for (mut core, signer, base, mut expected, active) in replicas {
        expected.kind = VoteKind::Commit;
        let actions = core.handle(
            104,
            Event::Message {
                from: author.public_key().clone(),
                msg: WireMessage::Qc(pqc.clone()),
            },
        );
        let got = emit(&base, &crypto, &signer, &verifier, &actions, expected);
        assert_eq!(got.is_some(), active);
        if let Some(v) = got {
            commits.push(v);
        }
    }
    let cqc = form_qc(&crypto, keys.len(), &commits.iter().collect::<Vec<_>>()).unwrap();
    verifier.verify_qc(&cqc).unwrap();
    fs::write(
        output.join("commit-qc.nrt"),
        norito::encode_canonical(&cqc).unwrap(),
    )
    .unwrap();
    println!(
        "H{height} leader {leader}, initial stage {stage}, actual signer seats {:?}, R {result:?}",
        commits.iter().map(|vote| vote.signer).collect::<Vec<_>>()
    );
    (h.clone(), cqc)
}
