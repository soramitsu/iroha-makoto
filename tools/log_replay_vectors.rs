//! Emit signed Compact proposals and their stock Rust gas charges for check_log_replay.py.
use iroha_core::{
    gas::{DEFAULT_ZK_GAS, meter_instruction},
    retail_fee::ASSESSMENT_MARKER_PREFIX,
    sumeragi::payload,
};
use iroha_crypto::{Algorithm, Hash, HashOf, KeyPair};
use iroha_data_model::{
    Level, NetworkId,
    block::consensus::{NexusFeeReceipt, NexusFeeScheduleInputs, NexusFeeSettlementV1},
    block::{BlockHeader, BlockSignatures, builder::BlockBuilder},
    nexus::FeeDebitSource,
    prelude::*,
    transaction::{FeeChargeKind, FeeChargeLimit, FeePaymentIntent},
};
use std::{error::Error, time::Duration};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    iroha_data_model::isi::set_instruction_registry(
        iroha_data_model::instruction_registry::default(),
    );
    let genesis = HashOf::<BlockHeader>::from_untyped_unchecked(Hash::prehashed([7; 32]));
    let network = NetworkId::from_genesis_hash(genesis);
    let key = KeyPair::from_seed(vec![42; 32], Algorithm::Ed25519);
    let signer = AccountId::new(key.public_key().clone());
    let mut uuid = [5; 16];
    uuid[6] = 0x40;
    uuid[8] = 0x80;
    let definition = AssetDefinitionId::from_uuid_bytes(uuid)?;
    let asset = AssetId::new(definition.clone(), signer.clone());
    let log = |level, msg: &str| InstructionBox::from(Log::new(level, msg.to_owned()));
    let mint =
        |n: u64| InstructionBox::from(Mint::asset_quantity(Quantity::from(n), asset.clone()));
    let burn =
        |n: u64| InstructionBox::from(Burn::asset_quantity(Quantity::from(n), asset.clone()));
    let cases = [
        ("log_only", vec![log(Level::TRACE, "")], 1, 0u64, 5),
        ("utf8", vec![log(Level::ERROR, "été 日本")], 1, 0, 5),
        (
            "all_logs",
            vec![
                log(Level::DEBUG, "one"),
                log(Level::INFO, "two"),
                log(Level::WARN, "three"),
            ],
            1,
            0,
            5,
        ),
        (
            "mixed",
            vec![
                log(Level::TRACE, "before"),
                mint(7u64),
                log(Level::INFO, "after"),
            ],
            1,
            7,
            4,
        ),
        (
            "rollback",
            vec![
                mint(7),
                log(Level::WARN, "middle"),
                burn(2000),
                log(Level::ERROR, "last"),
            ],
            130,
            0,
            4,
        ),
        (
            "reserved",
            vec![log(Level::INFO, ASSESSMENT_MARKER_PREFIX)],
            255,
            0,
            0,
        ),
        (
            "reserved_mixed",
            vec![
                mint(7),
                log(Level::DEBUG, &format!("{ASSESSMENT_MARKER_PREFIX}x")),
            ],
            255,
            0,
            0,
        ),
        (
            "includes_prefix",
            vec![log(
                Level::WARN,
                &format!("note: {ASSESSMENT_MARKER_PREFIX}"),
            )],
            1,
            0,
            5,
        ),
        (
            "zero_mint",
            vec![
                log(Level::INFO, "before"),
                mint(0),
                log(Level::WARN, "after"),
            ],
            131,
            0,
            4,
        ),
        (
            "unprojected_type",
            vec![
                Register::domain(Domain::new(iroha_model_base::domain::DomainId::try_new(
                    "wonderland",
                    "universal",
                )?))
                .into(),
            ],
            255,
            0,
            0,
        ),
    ];
    for (name, instructions, outcome, delta, kind) in cases {
        let count = instructions.len();
        let mut gas = 0;
        for item in &instructions {
            gas += meter_instruction(item, &DEFAULT_ZK_GAS)?;
        }
        let limits = vec![FeeChargeLimit {
            kind: FeeChargeKind::Nexus,
            asset_definition_id: definition.clone(),
            max_amount: Quantity::from(1000u64),
        }];
        let mut transaction = TransactionBuilder::new(
            network,
            signer.clone(),
            FeePaymentIntent::authority(limits, None),
        )
        .with_instructions(instructions);
        transaction.set_creation_time(Duration::from_millis(42));
        transaction.set_ttl(Duration::from_secs(60));
        let transaction = transaction.sign(key.private_key());
        transaction.verify_signature()?;
        let payload_bytes = norito::canonical_frame_len(transaction.payload())? as u64;
        let mut builder = BlockBuilder::new(BlockHeader::new(
            2.try_into()?,
            Some(genesis),
            None,
            2000,
            0,
        ));
        builder.push_transaction(transaction);
        let proposal = builder.build(BlockSignatures::default());
        let wire = payload::encode(&proposal)?;
        let original = proposal
            .network_entrypoint_at(0)
            .ok_or("missing signed entry")?;
        let receipt = NexusFeeReceipt {
            version: NexusFeeReceipt::VERSION,
            source_id: *Hash::from(original.hash()).as_ref(),
            dataspace_id: 0u64.into(),
            lane_id: 0u32.into(),
            block_height: 2,
            debit_source: FeeDebitSource::Account(signer.clone()),
            fee_asset_id: definition.clone(),
            program_revision: None,
            lease_id: None,
            fee_amount: Quantity::from(gas + count as u64),
            settlement: NexusFeeSettlementV1::Burn,
            schedule: NexusFeeScheduleInputs {
                tx_bytes_len: payload_bytes,
                instruction_count: count as u64,
                gas_used: gas,
                base_fee: Quantity::zero(),
                per_byte_fee: Quantity::zero(),
                per_instruction_fee: Quantity::one(),
                per_gas_unit_fee: Quantity::one(),
            },
        };
        receipt.validate_for_network_input(original, 2)?;
        let fee =
            norito::codec::encode_bare_with_layout(&receipt, norito::core::WireLayout::Compact)?;
        let mut wrong = receipt.clone();
        wrong.fee_amount = Quantity::from(gas + count as u64 + 1);
        assert!(wrong.validate_for_network_input(original, 2).is_err());
        let wrong_charge =
            norito::codec::encode_bare_with_layout(&wrong, norito::core::WireLayout::Compact)?;
        // A different internally consistent quote still has to agree with execution's actual gas.
        wrong.schedule.gas_used += 1;
        let wrong_gas =
            norito::codec::encode_bare_with_layout(&wrong, norito::core::WireLayout::Compact)?;
        let balance = if outcome == 255 {
            1000
        } else {
            1000 + delta - gas - count as u64
        };
        println!(
            "{name} {outcome} {kind} {count} {gas} {balance} {} {} {} {} {} {} {}",
            hex(network.as_bytes()),
            hex(key.public_key().to_bytes().1),
            hex(&uuid),
            hex(&wire),
            hex(&fee),
            hex(&wrong_charge),
            hex(&wrong_gas)
        );
    }
    Ok(())
}
