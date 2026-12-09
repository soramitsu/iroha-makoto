//! Install the public CertifiedTestChain fixture owners at H1. No votes, locks,
//! signed proposals or later records are imported from the reference.
use iroha_core::sumeragi::{
    crypto::BlsCrypto,
    driver::traits::RecordStore,
    records::{FileRecordStore, install, register_generated_key},
    test_chain::fixture_keys,
};
use iroha_data_model::{parameter::Parameters, sumeragi_finality::ConsensusSchedule};
use iroha_sumeragi::{topology::Topology, types::Hash32};
use std::{env, fs, io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf};

fn main() {
    let mut args = env::args_os().skip(1);
    let capture = PathBuf::from(args.next().unwrap());
    let out = PathBuf::from(args.next().unwrap());
    assert!(args.next().is_none());
    let schedule: ConsensusSchedule = norito::codec::decode_bare_with_layout(
        &fs::read(capture.join("height-1/consensus-schedule.bare")).unwrap(),
        norito::core::WireLayout::Compact,
    )
    .unwrap();
    let slot = schedule.ready(2).unwrap();
    let config = slot.height_config().unwrap();
    let instance = Hash32(
        fs::read(capture.join("height-2/instance.bin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let crypto = BlsCrypto::new();
    for member in &slot.epoch.committee {
        crypto
            .admit(member.validator.public_key(), &member.proof_of_possession)
            .unwrap();
    }
    fs::create_dir(&out).unwrap();
    // The exporter emits topology.bin only for descendants of H2.
    let parameters: Parameters = norito::codec::decode_bare_with_layout(
        &fs::read(capture.join("height-1/parameters.bare")).unwrap(),
        norito::core::WireLayout::Compact,
    )
    .unwrap();
    let topology = Topology::compute(
        &crypto,
        &instance,
        &config.epoch,
        &config.committee,
        2,
        1,
        parameters.sumeragi().demotion_window.get(),
        &[],
    );
    let round = topology.round(0);
    let mask = round.set_a().iter().fold(0u32, |m, seat| m | 1 << seat);
    let mut words = vec![topology.permutation().len() as u32];
    words.extend(topology.permutation());
    words.extend([round.leader(), round.proxy_tail(), mask]);
    fs::write(
        out.join("topology.bin"),
        words
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    for height in 2..=21 {
        let source = capture.join(format!("height-{height}/block.nrt"));
        let block = iroha_data_model::block::decode_framed_signed_block(&fs::read(source).unwrap())
            .unwrap();
        let dir = out.join(format!("height-{height}"));
        fs::create_dir(&dir).unwrap();
        for (index, tx) in block.external_transactions().enumerate() {
            fs::write(
                dir.join(format!("{index}.nrt")),
                norito::encode_canonical(tx).unwrap(),
            )
            .unwrap();
        }
        let ms = u64::try_from(block.header().creation_time().as_millis()).unwrap();
        fs::write(dir.join("clock.bin"), ms.to_le_bytes()).unwrap();
    }
    let keys = fixture_keys();
    assert_eq!(keys.len(), slot.epoch.committee.len());
    for (seat, member) in slot.epoch.committee.iter().enumerate() {
        let pair = keys
            .iter()
            .find(|p| p.public_key() == member.validator.public_key())
            .unwrap();
        let key = config.committee.get(seat as u32).unwrap();
        let base = out.join(seat.to_string());
        let dir = base.join("records");
        fs::create_dir_all(&dir).unwrap();
        fs::write(base.join("validator.pub"), key.as_bytes()).unwrap();
        let store = FileRecordStore::open(&dir, base.join("installation.log")).unwrap();
        register_generated_key(&store, key).unwrap();
        install(
            &store,
            &crypto,
            &instance,
            config.epoch.id,
            &[(key.clone(), false)],
            1,
            None,
        )
        .unwrap();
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
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join("validator.key"))
            .unwrap()
            .write_all(&pair.private_key().to_bytes().1)
            .unwrap();
    }
}
