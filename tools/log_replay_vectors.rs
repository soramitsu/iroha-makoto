//! Generate signed Compact proposals and execute their native instructions against a Rust World.
use iroha_core::{
    gas::{DEFAULT_ZK_GAS, meter_instruction},
    kura::Kura,
    query::store::LiveQueryStore,
    retail_fee::ASSESSMENT_MARKER_PREFIX,
    smartcontracts::Execute,
    state::{State, World, WorldReadOnly},
    sumeragi::payload,
};
use iroha_crypto::{Algorithm, Hash, HashOf, KeyPair};
use iroha_data_model::{
    Level, NetworkId,
    block::consensus::{NexusFeeReceipt, NexusFeeScheduleInputs, NexusFeeSettlementV1},
    block::{BlockHeader, BlockSignatures, builder::BlockBuilder},
    isi::error::InstructionExecutionError,
    nexus::FeeDebitSource,
    prelude::*,
    transaction::{FeeChargeKind, FeeChargeLimit, FeePaymentIntent},
};
use mv::storage::StorageReadOnly;
use std::{error::Error, time::Duration};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixture_state(
    signer: &AccountId,
    definition: &AssetDefinitionId,
    network: NetworkId,
) -> Result<State, Box<dyn Error>> {
    let domain = Domain::new(iroha_model_base::domain::DomainId::try_new(
        "test",
        "universal",
    )?)
    .build(signer);
    let account = Account::new(signer.clone()).build(signer);
    let definition_record = AssetDefinition::numeric(
        definition.clone(),
        "asset",
        iroha_data_model::asset::AssetBalancePolicy::Global,
        None,
    )
    .build(signer);
    Ok(State::new_with_chain_and_network_id_for_testing(
        World::with([domain], [account], [definition_record]),
        Kura::blank_kura_for_testing(),
        LiveQueryStore::start_test(),
        "log-replay".parse()?,
        network,
    ))
}

fn execute_signed_instructions(
    state: &State,
    header: BlockHeader,
    asset: &AssetId,
    transaction: &SignedTransaction,
    projected_kind: u8,
) -> Result<(u8, u64), Box<dyn Error>> {
    // Run each signed entry in its own block overlay with one funded account.
    // The native handlers own ledger effects. This fixture supplies the authority
    // directly and tests entry signatures and the receipt schedule separately.
    let signer = transaction.authority();
    let mut block = state.try_block(header)?;
    let mut seed = block.try_transaction()?;
    Mint::asset_quantity(Quantity::from(1000u64), asset.clone()).execute(signer, &mut seed)?;
    seed.apply();
    let Executable::Instructions(instructions) = transaction.instructions() else {
        return Err("expected native instructions".into());
    };
    let mut batch = block.try_transaction()?;
    let execution = instructions.iter().try_for_each(|instruction| {
        let isi = instruction.as_any();
        if let Some(value) = isi.downcast_ref::<Log>() {
            value.clone().execute(signer, &mut batch)
        } else if let Some(value) = isi.downcast_ref::<MintBox>() {
            value.clone().execute(signer, &mut batch)
        } else if let Some(value) = isi.downcast_ref::<BurnBox>() {
            value.clone().execute(signer, &mut batch)
        } else if let Some(value) = isi.downcast_ref::<RegisterBox>() {
            value.clone().execute(signer, &mut batch)
        } else {
            panic!("missing Rust handler for signed instruction {instruction:?}");
        }
    });
    if execution.is_ok() {
        batch.apply();
    } else {
        drop(batch);
    }

    let held = &block
        .world()
        .assets()
        .get(asset)
        .ok_or("funded asset disappeared")?
        .0;
    let supply = block
        .world()
        .asset_definition(asset.definition())?
        .total_quantity;
    if held != &supply || held.scale() != 0 {
        return Err("sole account balance differs from the integral supply".into());
    }
    let closing = u64::try_from(
        held.as_numeric()
            .try_mantissa_u128()
            .ok_or("unrepresentable balance")?,
    )?;
    let reserved_log = instructions.iter().any(|i| {
        i.as_any()
            .downcast_ref::<Log>()
            .is_some_and(|log| log.msg.starts_with(ASSESSMENT_MARKER_PREFIX))
    });
    let outcome = match (projected_kind, &execution) {
        (0, Err(InstructionExecutionError::InvariantViolation(reason)))
            if reserved_log && &**reason == "Validation failed" =>
        {
            255
        }
        (0, Ok(())) if !reserved_log => 255,
        (4 | 5, Ok(())) if !reserved_log => 1,
        (4, Err(InstructionExecutionError::InvariantViolation(reason)))
            if &**reason == "insufficient fee custody balance" =>
        {
            130
        }
        (4, Err(InstructionExecutionError::InvariantViolation(reason)))
            if &**reason == "asset mint amount must be non-zero" =>
        {
            131
        }
        _ => return Err(format!("unexpected Rust instruction result {execution:?}").into()),
    };
    Ok((outcome, closing))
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
    let state = fixture_state(&signer, &definition, network)?;
    let log = |level, msg: &str| InstructionBox::from(Log::new(level, msg.to_owned()));
    let mint =
        |n: u64| InstructionBox::from(Mint::asset_quantity(Quantity::from(n), asset.clone()));
    let burn =
        |n: u64| InstructionBox::from(Burn::asset_quantity(Quantity::from(n), asset.clone()));
    let cases = [
        ("log_only", vec![log(Level::TRACE, "")], 5),
        ("utf8", vec![log(Level::ERROR, "été 日本")], 5),
        (
            "all_logs",
            vec![
                log(Level::DEBUG, "one"),
                log(Level::INFO, "two"),
                log(Level::WARN, "three"),
            ],
            5,
        ),
        (
            "mixed",
            vec![
                log(Level::TRACE, "before"),
                mint(7u64),
                log(Level::INFO, "after"),
            ],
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
            4,
        ),
        (
            "reserved",
            vec![log(Level::INFO, ASSESSMENT_MARKER_PREFIX)],
            0,
        ),
        (
            "reserved_mixed",
            vec![
                mint(7),
                log(Level::DEBUG, &format!("{ASSESSMENT_MARKER_PREFIX}x")),
            ],
            0,
        ),
        (
            "includes_prefix",
            vec![log(
                Level::WARN,
                &format!("note: {ASSESSMENT_MARKER_PREFIX}"),
            )],
            5,
        ),
        (
            "zero_mint",
            vec![
                log(Level::INFO, "before"),
                mint(0),
                log(Level::WARN, "after"),
            ],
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
            0,
        ),
    ];
    for (name, instructions, kind) in cases {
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
        let header = BlockHeader::new(2.try_into()?, Some(genesis), None, 2000, 0);
        let (outcome, native_closing) =
            execute_signed_instructions(&state, header, &asset, &transaction, kind)?;
        let payload_bytes = norito::canonical_frame_len(transaction.payload())? as u64;
        let mut builder = BlockBuilder::new(header);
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
        // Makoto defers the whole projection at 255. For covered rows deduct the
        // independently generated receipt from the post-execution Rust balance.
        let balance = if outcome == 255 {
            native_closing
        } else {
            native_closing
                .checked_sub(gas + count as u64)
                .ok_or("fixture cannot cover receipt")?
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
