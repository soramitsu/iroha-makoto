//! Independent clock readings and signed block times through the Rust H2 executor.
use iroha_core::{
    state::{World, WorldReadOnly},
    sumeragi::test_chain::{CertifiedTestChain, TestChainConfig},
};
use iroha_crypto::{Algorithm, KeyPair};
use iroha_data_model::{Level, prelude::*, transaction::FeePaymentIntent};
use iroha_primitives::time::TimeSource;
use std::{error::Error, num::NonZeroU64, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let start = 4_000_000_000;
    let cadence = 10;
    let key = KeyPair::from_seed(vec![19; 32], Algorithm::Ed25519);
    let account = AccountId::new(key.public_key().clone());
    let mut cfg = TestChainConfig::new(World::new(), start);
    cfg.genesis_block_cadence_ms = NonZeroU64::new(cadence).unwrap();
    cfg.clock_bootstrap_in_genesis = true;
    cfg.genesis_instructions
        .push(Register::account(Account::new(account.clone())).into());
    let (clock, source) = TimeSource::new_mock(Duration::from_millis(start));
    let prepared = CertifiedTestChain::prepare(cfg).map_err(|e| format!("{e:?}"))?;
    let mut chain = CertifiedTestChain::from_prepared_with_time_source(prepared, source)
        .map_err(|e| format!("{e:?}"))?;
    let parent = u64::try_from(chain.genesis().header().creation_time().as_millis())?;
    let drift = u64::try_from(
        chain
            .state()
            .world_view()
            .parameters()
            .sumeragi()
            .max_clock_drift()
            .as_millis(),
    )?;
    let mut tx = TransactionBuilder::new(
        chain.network_id(),
        account,
        FeePaymentIntent::authority(vec![], None),
    )
    .with_instructions([Log::new(Level::INFO, "time".to_owned())]);
    tx.set_creation_time(Duration::from_millis(parent - 2));
    tx.set_ttl(Duration::from_secs(60));
    let valid = chain.proposal(None, vec![tx.try_sign(key.private_key())?]);
    let floor = parent + cadence;
    assert_eq!(valid.header().creation_time(), Duration::from_millis(floor));
    for (offset, expected) in [
        (-1i64, false),
        (0, false),
        (9, false),
        (10, true),
        (11, true),
    ] {
        let candidate = parent.checked_add_signed(offset).unwrap();
        let mut signed = valid.clone();
        let mut hdr = signed.header();
        hdr.creation_time_ms = candidate;
        signed.replace_header_for_testing(hdr);
        clock.set(Duration::from_millis(candidate));
        let got = chain.begin_proposal(signed, Default::default()).is_ok();
        assert_eq!(got, expected, "parent floor at {offset}");
        println!(
            "{parent} {candidate} {cadence} {candidate} {drift} {}",
            u8::from(got)
        );
    }
    let source = chain.author_proposal(valid, Default::default());
    for (observed, expected) in [
        (floor - drift - 1, false),
        (floor - drift, true),
        (floor, true),
        (floor + 1, true),
    ] {
        clock.set(Duration::from_millis(observed));
        let execution = chain.begin_available_proposal(source.clone());
        if !expected {
            assert!(
                execution
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.contains("ClockAhead")),
                "{:?}",
                execution.err()
            );
        } else {
            assert!(execution.is_ok(), "{:?}", execution.err());
        }
        println!(
            "{parent} {floor} {cadence} {observed} {drift} {}",
            u8::from(expected)
        );
    }
    Ok(())
}
