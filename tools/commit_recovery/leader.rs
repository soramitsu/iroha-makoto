//! Exercise the installed proposer through its own BuildPayload/Control/Author loop.
use super::*;
use iroha_sumeragi::{
    message::ProposalMessage,
    preimage,
    proposal_admission::{
        BuiltPayload, ProposalAdmission, ProposalAdmissionOwner, ProposalSigningRequest,
    },
};

#[derive(Debug)]
struct Original {
    proposal: ProposalMessage,
    block: Hash32,
    attachments: Hash32,
    payload: PayloadBytes,
    admit: bool,
}

impl ProposalAdmissionOwner for Original {
    fn check(&self, request: &ProposalSigningRequest) -> Result<(), SigningError> {
        let p = &self.proposal.proposal;
        let h = &p.header;
        if self.admit
            && request.instance() == h.instance
            && request.epoch() == h.epoch
            && request.height() == h.height
            && request.view() == p.view
            && !request.certified()
            && request.parent_hash() == h.parent_hash
            && request.parent_result() == h.parent_result
            && request.block_hash() == self.block
            && request.attachments_digest() == self.attachments
            && request.payload_hash() == h.payload_hash
            && request.payload().as_slice() == self.payload.as_slice()
        {
            Ok(())
        } else {
            Err(SigningError::Refused)
        }
    }
}

/// Candidate application input is the original funded capture. Core starts with
/// its recorded prefix, chooses its own fresh header and emits both physical generations.
pub(super) fn generate(
    init: &Init,
    expected: &ProposalMessage,
    payload: &[u8],
    make_crypto: impl Fn() -> BlsCrypto,
    signer: &KeyPairSigner,
    output: &Path,
) {
    let h = &expected.proposal.header;
    let crypto = make_crypto();
    let keys = fixture_keys();
    assert_eq!(
        signer.public_key(),
        KeyPairSigner::new(&keys[h.proposer as usize])
            .unwrap()
            .public_key()
    );
    let candidate = WireMessage::Proposal(Box::new(expected.clone()))
        .encode()
        .unwrap();
    let block = h.hash(&crypto);
    let attachments = preimage::att_digest(
        &crypto,
        expected.proposal.justify.as_ref(),
        expected.proposal.parent_qc.as_ref(),
    );
    for admit in [false, true] {
        let dir = output.join(if admit { "author" } else { "author-refused" });
        fs::create_dir(&dir).unwrap();
        let budget = AllocationBudget::new(1 << 26);
        let mut bytes = PayloadBytes::from_untrusted(payload.to_vec()).unwrap();
        bytes.admit(&budget).unwrap();
        let owner = Shared::new(
            Original {
                proposal: expected.clone(),
                block,
                attachments,
                payload: bytes.clone(),
                admit,
            },
            (),
        );
        let auth = ProposalAdmission::from_owner(
            owner.project::<dyn ProposalAdmissionOwner>(|owner| owner),
        );
        let signer = Arc::new(ObservedSigner {
            signer: KeyPairSigner::new(&keys[h.proposer as usize]).unwrap(),
            log: Mutex::new(vec![]),
        });
        let (mut core, mut batch) = Core::new(
            LocalParams::default(),
            init.clone(),
            vec![signer.clone()],
            Box::new(make_crypto()),
            budget.clone(),
            100,
        )
        .unwrap();
        let mut now = 100;
        if let Some(tc) = &expected.proposal.justify {
            now = 101;
            batch = core.handle(
                now,
                Event::Message {
                    from: signer.public_key().clone(),
                    msg: WireMessage::Tc(Box::new(tc.clone())),
                },
            );
        }
        signer.log.lock().unwrap().clear();
        let mut req = None;
        for _ in 0..100 {
            req = batch.iter().find_map(|action| match action {
                Action::BuildPayload {
                    req, height, view, ..
                } if (*height, *view) == (h.height, h.origin_view) => Some(*req),
                _ => None,
            });
            if req.is_some() {
                break;
            }
            now = core.next_wakeup().max(now + 1);
            batch = core.handle(now, Event::Tick);
        }
        let req = req.expect("opening scheduled build");
        let witness = core
            .handle(
                now,
                Event::PayloadBuilt {
                    req,
                    payload: Some(BuiltPayload {
                        payload: bytes,
                        admission: auth,
                    }),
                },
            )
            .into_iter()
            .find_map(|action| match action {
                Action::BuildControlWitness { req: r, context } if r == req => Some(context),
                _ => None,
            })
            .expect("application control request");
        assert_eq!(
            (
                witness.height,
                witness.view,
                witness.epoch,
                witness.parent_hash,
                witness.parent_result
            ),
            (
                h.height,
                h.origin_view,
                h.epoch,
                h.parent_hash,
                h.parent_result
            )
        );
        let job = core
            .handle(
                now,
                Event::ControlWitnessBuilt {
                    req,
                    context: witness,
                    witness: h.control_witness,
                },
            )
            .into_iter()
            .find_map(|action| match action {
                Action::AuthorPayload {
                    req: r,
                    config,
                    header,
                    payload,
                } if r == req => Some((config, header, payload)),
                _ => None,
            })
            .expect("funded original availability request");
        let body = PayloadAuthoring::new(job.1, job.2)
            .complete(h.instance, &job.0, &budget, &crypto, &*signer)
            .unwrap_or_else(|(_, e)| panic!("stock original author: {e:?}"))
            .body;
        assert_eq!(body.header(), h);
        assert_eq!(body.availability(), &expected.availability);
        let shares: Vec<u8> = signer
            .log
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(_, s)| s.0)
            .collect();
        let frame = body.availability().as_slice();
        let rows = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(shares, frame[4 + rows * 32..]);
        fs::write(dir.join("availability-shares.bin"), &shares).unwrap();
        let mut reserved = false;
        let mut signed = false;
        let mut published = false;
        for action in core.handle(now, Event::PayloadAuthored { req, body }) {
            match action {
                Action::PersistSafety(record) if record.proposal.is_some() => {
                    let selected = record.proposal.as_ref().unwrap();
                    assert_eq!(
                        (
                            selected.view,
                            selected.block_hash,
                            selected.justify.as_ref()
                        ),
                        (h.origin_view, block, expected.proposal.justify.as_ref())
                    );
                    assert_eq!(record.parent_commit_qc, expected.proposal.parent_qc);
                    let original = record.encode(&crypto).unwrap();
                    assert_eq!(SafetyRecord::decode(&crypto, &original).unwrap(), *record);
                    match record.proposal_signature {
                        None => {
                            assert!(!signed);
                            reserved = true;
                            fs::write(dir.join("reserved.record"), original).unwrap();
                        }
                        Some(sig) => {
                            assert!(reserved && admit);
                            assert_eq!(sig, expected.proposal.sig);
                            signed = true;
                            fs::write(dir.join("signed.record"), original).unwrap();
                        }
                    }
                }
                Action::Broadcast {
                    msg: WireMessage::Proposal(p),
                    ..
                } => {
                    assert!(signed);
                    let wire = WireMessage::Proposal(p).encode().unwrap();
                    assert_eq!(wire, candidate);
                    published = true;
                    fs::write(dir.join("message.nrt"), wire).unwrap();
                }
                _ => (),
            }
        }
        assert!(reserved);
        assert_eq!((signed, published), (admit, admit));
        assert_eq!(
            signer.log.lock().unwrap().len(),
            rows + 1 + usize::from(admit)
        );
        if admit {
            fs::write(dir.join("proposal.sig"), expected.proposal.sig.0).unwrap();
        }
    }
}
