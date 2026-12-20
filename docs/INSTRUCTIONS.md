# Ordinary validator instruction coverage

Regenerate with `python3 tools/instruction_inventory.py RUST_TREE` at the pinned revision. Append `--check` to verify this file against both checkouts.

[Rust `a1fce15b31`](../fixtures/rust-reference.json) registers 465 instruction wire IDs. Current whole-block replay (`wire_profile=2`) has [entries](../fixtures/typed_payload/instructions.tsv) for all 465. 410 registrations require a typed frame. The other 55 allow an opaque carrier. The [differential check](../tools/typed_payload/README.md) tests decoding and authentication. It establishes no ordinary execution result.

The [current supply projection](../tools/check_log_replay.py) independently executes signed Log, Mint and Burn batches for one Ed25519 issuer holding the full Global supply. It checks the Nexus fee receipt and computes rollback and fee burn. The operator supplies the opening values.

The [current World comparison](../tools/check_current_world.py) checks 11 signed Global batches of Log, Mint, Burn and Transfer at height 2. It authenticates the original rows, compares the entire closing snapshot and verifies the instruction and fee event root. It covers shared and separate fee assets, rollback and zero mint. It excludes scheduling, delegation and mints that close an issuance budget.

The [historical decoder](../tools/typed_payload/evidence/instructions.tsv) has 455 entries. The table below reports historical coverage for the ordinary validator. 14 IDs have earlier execution comparisons, 441 have decoder entries alone and 10 are missing from the historical table. Earlier comparisons cover selected cases, including committed rejections. Other variants can stop publication.

Rust `a1fce15b31` lacks the `--resources` generator for account and domain lifecycle cases. To check the archived case labels as well, append `--historical-resources PATH` with a Rust checkout at `84f03f342b74cefaa728178964aa3274a98acd2a`.

Genesis construction, historical receipt verification and contract host calls have separate entry points. In particular the peer can read genesis parameters and verify historical proof receipts.

## Trigger dispatch

Rust keys its trigger registry by `TriggeringEventType`. Baseline and C10 share the kinds below. Both expose `TriggerCompleted` as an additional event filter. The ordinary peer requires empty trigger tables before executing a block. The table reports dispatch separately from decoding a registration instruction. [Admission checks](../bins/iroha3_peer/src/ledger_writes.mkt)

| Registry kind | Filters or timing | Execution |
| --- | --- | --- |
| Pipeline | Transaction, Block, Witness | Refused |
| Data | Any, Peer, Domain, Account, Asset, AssetDefinition, Nft, Rwa, Trigger, Role, Configuration, Executor, Proof, VerifyingKey, RuntimeUpgrade, Soradns, Sorafs, Musubi, SpaceDirectory, Escrow, Oracle, Social, Bridge, Governance, GameSession, Sccp, KagemushaLoadCommitted, Bond | Refused |
| Time | PreCommit, Schedule | Refused |
| ExecuteTrigger | By call | Refused |

## Instructions

| Wire ID | Rust type | Historical status | Historical scope |
| --- | --- | --- | --- |
| `consensus::DisableConsensusKey` | `DisableConsensusKey` | Decoded only |  |
| `consensus::RegisterConsensusKey` | `RegisterConsensusKey` | Decoded only |  |
| `consensus::RotateConsensusKey` | `RotateConsensusKey` | Decoded only |  |
| `identity::ActivateIdentifierPolicy` | `ActivateIdentifierPolicy` | Decoded only |  |
| `identity::ActivateRamLfeProgramPolicy` | `ActivateRamLfeProgramPolicy` | Decoded only |  |
| `identity::ClaimIdentifier` | `ClaimIdentifier` | Decoded only |  |
| `identity::DeactivateRamLfeProgramPolicy` | `DeactivateRamLfeProgramPolicy` | Decoded only |  |
| `identity::RegisterIdentifierPolicy` | `RegisterIdentifierPolicy` | Decoded only |  |
| `identity::RegisterRamLfeProgramPolicy` | `RegisterRamLfeProgramPolicy` | Decoded only |  |
| `identity::RevokeIdentifier` | `RevokeIdentifier` | Decoded only |  |
| `iroha.account.alias.primary.compare_and_set` | `CompareAndSetPrimaryAccountAlias` | Decoded only |  |
| `iroha.account.alias.rebind` | `RebindAccountAlias` | Decoded only |  |
| `iroha.account.controller.replace` | `ReplaceAccountController` | Decoded only |  |
| `iroha.account.recovery.approve` | `ApproveAccountRecovery` | Decoded only |  |
| `iroha.account.recovery.cancel` | `CancelAccountRecovery` | Decoded only |  |
| `iroha.account.recovery.finalize` | `FinalizeAccountRecovery` | Decoded only |  |
| `iroha.account.recovery.policy.clear` | `ClearAccountRecoveryPolicy` | Decoded only |  |
| `iroha.account.recovery.policy.set` | `SetAccountRecoveryPolicy` | Decoded only |  |
| `iroha.account.recovery.propose` | `ProposeAccountRecovery` | Decoded only |  |
| `iroha.account.signing_key.set.v1` | `SetAccountSigningKeyV1` | Decoded only |  |
| `iroha.alias.auto_renew.configure` | `ConfigureAliasAutoRenew` | Decoded only |  |
| `iroha.alias.ensure` | `EnsureAlias` | Decoded only |  |
| `iroha.alias.lease.renew` | `RenewAliasLease` | Decoded only |  |
| `iroha.asset.escrow.read_scope.initialize.v1` | `InitializeAssetEscrowReadScopeV1` | Decoded only |  |
| `iroha.asset.fi.context.assert.v1` | `AssertAssetFiContextV1` | Decoded only |  |
| `iroha.asset.fi.link.attestation.set.v1` | `SetAssetFiLinkAttestationV1` | Decoded only |  |
| `iroha.asset.fi.link.set.v1` | `SetAssetFiLinkV1` | Decoded only |  |
| `iroha.asset.fi.link.transfer.v1` | `TransferToLinkedFiV1` | Decoded only |  |
| `iroha.asset.fi.set.v1` | `SetAssetFiV1` | Decoded only |  |
| `iroha.asset.fi.transfer_receipt.assert.v1` | `AssertAssetFiTransferReceiptV1` | Decoded only |  |
| `iroha.asset.holding_limit.set` | `SetAssetHoldingLimit` | Decoded only |  |
| `iroha.asset.lock.controlled.cancel.v1` | `CancelControlledAssetLockV1` | Decoded only |  |
| `iroha.asset.lock.controlled.drawdown.v1` | `DrawdownControlledAssetLockV1` | Decoded only |  |
| `iroha.asset.lock.controlled.expire.v1` | `ExpireControlledAssetLockV1` | Decoded only |  |
| `iroha.asset.lock.controlled.open.v1` | `OpenControlledAssetLockV1` | Decoded only |  |
| `iroha.asset.retail_day.activate.v1` | `ActivateRetailDailyLimitV1` | Decoded only |  |
| `iroha.asset.retail_day.identity.bind.v1` | `BindRetailIdentityV1` | Decoded only |  |
| `iroha.asset.retail_day.monetary_movement.v1` | `RetailMonetaryMovementV1` | Decoded only |  |
| `iroha.asset.transfer.availability.set` | `SetAssetTransferAvailability` | Decoded only |  |
| `iroha.asset.transfer.blacklist.set` | `SetAssetTransferBlacklist` | Decoded only |  |
| `iroha.asset.transfer.control.set` | `SetAssetTransferControl` | Decoded only |  |
| `iroha.asset.uid.enrollment.activate.v1` | `ActivateAssetUidEnrollmentV1` | Decoded only |  |
| `iroha.asset.uid.policy.reader.set.v1` | `SetAssetUidPolicyReaderV1` | Decoded only |  |
| `iroha.asset.uid.policy.set.v1` | `SetAssetUidPolicyV1` | Decoded only |  |
| `iroha.asset.uid.system.set.v1` | `SetAssetUidSystemAccountV1` | Decoded only |  |
| `iroha.asset_definition.alias.set` | `SetAssetDefinitionAlias` | Decoded only |  |
| `iroha.asset_definition.dataspace.register.v1` | `RegisterDataspaceAssetDefinition` | Decoded only |  |
| `iroha.bond` | `BondInstructionBox` | Decoded only |  |
| `iroha.burn` | `BurnBox` | Earlier comparison | [Numeric assets](../tools/check_separate_assets.py) |
| `iroha.chain.keepalive.v1` | `Keepalive` | Decoded only |  |
| `iroha.consensus.threshold-key-lifecycle.apply.v1` | `ApplyThresholdKeyLifecycleCertificateV1` | Earlier comparison | [Initial threshold key installation](../tools/epoch_execution/check.py) |
| `iroha.contract.alias.set` | `SetContractAlias` | Decoded only |  |
| `iroha.custom` | `CustomInstruction` | Decoded only |  |
| `iroha.defi` | `DeFiInstructionBox` | Decoded only |  |
| `iroha.execute_trigger` | `ExecuteTrigger` | Decoded only |  |
| `iroha.game_partition.acknowledge_import.v1` | `AcknowledgeGameUnitImportV1` | Decoded only |  |
| `iroha.game_partition.advance.v1` | `AdvanceGameUnitV1` | Decoded only |  |
| `iroha.game_partition.cancel_export_request.v1` | `CancelGameUnitExportRequestV1` | Decoded only |  |
| `iroha.game_partition.cancel_import_reservation.v1` | `CancelReservedGameUnitImportV1` | Decoded only |  |
| `iroha.game_partition.export.v1` | `ExportGameUnitV1` | Decoded only |  |
| `iroha.game_partition.export_reserved.v1` | `ExportReservedGameUnitV1` | Decoded only |  |
| `iroha.game_partition.import.v1` | `ImportGameUnitV1` | Decoded only |  |
| `iroha.game_partition.import_reserved.v1` | `ImportReservedGameUnitV1` | Decoded only |  |
| `iroha.game_partition.install.v1` | `InstallGamePartitionV1` | Decoded only |  |
| `iroha.game_partition.register_peer.v1` | `RegisterGamePartitionPeerV1` | Decoded only |  |
| `iroha.game_partition.request_export.v1` | `RequestGameUnitExportV1` | Decoded only |  |
| `iroha.game_partition.reserve_import.v1` | `ReserveGameUnitImportV1` | Decoded only |  |
| `iroha.game_partition.seed.v1` | `SeedGameUnitV1` | Decoded only |  |
| `iroha.governance.parliament.anonymous.attempt.create.v1` | `CreateAnonymousParliamentAttemptV1` | Decoded only |  |
| `iroha.governance.parliament.anonymous.runtime_upgrade.create.v1` | `CreateAnonymousRuntimeUpgradeAttemptV1` | Decoded only |  |
| `iroha.governance.parliament.anonymous.transition.submit.v1` | `SubmitAnonymousParliamentTransitionV1` | Decoded only |  |
| `iroha.governance.parliament.attempt.create.v1` | `CreateParliamentGovernanceAttemptV1` | Decoded only |  |
| `iroha.governance.parliament.credential.register.v1` | `RegisterParliamentCredentialV1` | Decoded only |  |
| `iroha.governance.parliament.transition.submit.v1` | `SubmitParliamentLifecycleTransitionV1` | Decoded only |  |
| `iroha.grant` | `GrantBox` | Earlier comparison | [Selected permissions and role membership](../tools/check_separate_assets.py) |
| `iroha.instruction.v1::bridge::RecordBridgeReceipt` | `RecordBridgeReceipt` | Decoded only |  |
| `iroha.instruction.v1::bridge::SubmitBridgeProof` | `SubmitBridgeProof` | Decoded only |  |
| `iroha.instruction.v1::confidential::PublishPedersenParams` | `PublishPedersenParams` | Decoded only |  |
| `iroha.instruction.v1::confidential::PublishPoseidonParams` | `PublishPoseidonParams` | Decoded only |  |
| `iroha.instruction.v1::confidential::SetPedersenParamsLifecycle` | `SetPedersenParamsLifecycle` | Decoded only |  |
| `iroha.instruction.v1::confidential::SetPoseidonParamsLifecycle` | `SetPoseidonParamsLifecycle` | Decoded only |  |
| `iroha.instruction.v1::content::PublishContentBundle` | `PublishContentBundle` | Decoded only |  |
| `iroha.instruction.v1::content::RetireContentBundle` | `RetireContentBundle` | Decoded only |  |
| `iroha.instruction.v1::escrow::AcceptAssetEscrow` | `AcceptAssetEscrow` | Decoded only |  |
| `iroha.instruction.v1::escrow::AttestEscrowCondition` | `AttestEscrowCondition` | Decoded only |  |
| `iroha.instruction.v1::escrow::CancelAssetEscrow` | `CancelAssetEscrow` | Decoded only |  |
| `iroha.instruction.v1::escrow::CancelAssetLock` | `CancelAssetLock` | Decoded only |  |
| `iroha.instruction.v1::escrow::DrawdownAssetLock` | `DrawdownAssetLock` | Decoded only |  |
| `iroha.instruction.v1::escrow::ExpireAssetLock` | `ExpireAssetLock` | Decoded only |  |
| `iroha.instruction.v1::escrow::ExpireConditionalEscrow` | `ExpireConditionalEscrow` | Decoded only |  |
| `iroha.instruction.v1::escrow::MarkEscrowPaymentSent` | `MarkEscrowPaymentSent` | Decoded only |  |
| `iroha.instruction.v1::escrow::OpenAssetEscrow` | `OpenAssetEscrow` | Decoded only |  |
| `iroha.instruction.v1::escrow::OpenAssetLock` | `OpenAssetLock` | Decoded only |  |
| `iroha.instruction.v1::escrow::OpenConditionalEscrow` | `OpenConditionalEscrow` | Decoded only |  |
| `iroha.instruction.v1::escrow::OpenEscrowDispute` | `OpenEscrowDispute` | Decoded only |  |
| `iroha.instruction.v1::escrow::ReleaseAssetEscrow` | `ReleaseAssetEscrow` | Decoded only |  |
| `iroha.instruction.v1::escrow::ResolveEscrowDispute` | `ResolveEscrowDispute` | Decoded only |  |
| `iroha.instruction.v1::game::AdvanceGameDeadlineV1` | `AdvanceGameDeadlineV1` | Decoded only |  |
| `iroha.instruction.v1::game::ChallengeGameSessionV1` | `ChallengeGameSessionV1` | Decoded only |  |
| `iroha.instruction.v1::game::ClaimGamePayoutV1` | `ClaimGamePayoutV1` | Decoded only |  |
| `iroha.instruction.v1::game::CommitGameCheckpointV1` | `CommitGameCheckpointV1` | Decoded only |  |
| `iroha.instruction.v1::game::CommitGameInputsV1` | `CommitGameInputsV1` | Decoded only |  |
| `iroha.instruction.v1::game::ExpireGameSessionV1` | `ExpireGameSessionV1` | Decoded only |  |
| `iroha.instruction.v1::game::JoinGameSessionV1` | `JoinGameSessionV1` | Decoded only |  |
| `iroha.instruction.v1::game::OpenGameSessionV1` | `OpenGameSessionV1` | Decoded only |  |
| `iroha.instruction.v1::game::RegisterExecutionProofProfileV1` | `RegisterExecutionProofProfileV1` | Decoded only |  |
| `iroha.instruction.v1::game::RevealGameInputsV1` | `RevealGameInputsV1` | Decoded only |  |
| `iroha.instruction.v1::game::SettleGameSessionV1` | `SettleGameSessionV1` | Decoded only |  |
| `iroha.instruction.v1::game::StakeGameItemV1` | `StakeGameItemV1` | Decoded only |  |
| `iroha.instruction.v1::game::StartGameSessionV1` | `StartGameSessionV1` | Decoded only |  |
| `iroha.instruction.v1::game::VerifyExecutionProofV1` | `VerifyExecutionProofV1` | Decoded only |  |
| `iroha.instruction.v1::governance::CastPlainBallot` | `CastPlainBallot` | Decoded only |  |
| `iroha.instruction.v1::governance::CastZkBallot` | `CastZkBallot` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeContractEmergencyHold` | `ProposeContractEmergencyHold` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeContractLifecycleGovernance` | `ProposeContractLifecycleGovernance` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeDeployContract` | `ProposeDeployContract` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeEndorsedRuntimeUpgradeProposal` | `ProposeEndorsedRuntimeUpgradeProposal` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeGlobalDataTriggerPermissionGovernance` | `ProposeGlobalDataTriggerPermissionGovernance` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeRuntimeUpgradeProposal` | `ProposeRuntimeUpgradeProposal` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeSccpRouteGovernance` | `ProposeSccpRouteGovernance` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeSorafsProviderGovernance` | `ProposeSorafsProviderGovernance` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeValidationFeePayoutLifecycle` | `ProposeValidationFeePayoutLifecycle` | Decoded only |  |
| `iroha.instruction.v1::governance::ProposeValidationFeePolicy` | `ProposeValidationFeePolicy` | Decoded only |  |
| `iroha.instruction.v1::governance::RegisterCitizen` | `RegisterCitizen` | Decoded only |  |
| `iroha.instruction.v1::governance::RestituteGovernanceLock` | `RestituteGovernanceLock` | Decoded only |  |
| `iroha.instruction.v1::governance::SlashGovernanceLock` | `SlashGovernanceLock` | Decoded only |  |
| `iroha.instruction.v1::governance::UnregisterCitizen` | `UnregisterCitizen` | Decoded only |  |
| `iroha.instruction.v1::governance::UpdatePlainConviction` | `UpdatePlainConviction` | Decoded only |  |
| `iroha.instruction.v1::kaigi::CreateKaigi` | `CreateKaigi` | Decoded only |  |
| `iroha.instruction.v1::kaigi::EndKaigi` | `EndKaigi` | Decoded only |  |
| `iroha.instruction.v1::kaigi::JoinKaigi` | `JoinKaigi` | Decoded only |  |
| `iroha.instruction.v1::kaigi::LeaveKaigi` | `LeaveKaigi` | Decoded only |  |
| `iroha.instruction.v1::kaigi::RecordKaigiUsage` | `RecordKaigiUsage` | Decoded only |  |
| `iroha.instruction.v1::kaigi::RegisterKaigiRelay` | `RegisterKaigiRelay` | Decoded only |  |
| `iroha.instruction.v1::kaigi::ReportKaigiRelayHealth` | `ReportKaigiRelayHealth` | Decoded only |  |
| `iroha.instruction.v1::kaigi::SetKaigiRelayManifest` | `SetKaigiRelayManifest` | Decoded only |  |
| `iroha.instruction.v1::kaigi::UnregisterKaigiRelay` | `UnregisterKaigiRelay` | Decoded only |  |
| `iroha.instruction.v1::ministry::SubmitAgendaProposal` | `SubmitAgendaProposal` | Decoded only |  |
| `iroha.instruction.v1::nft_market::BuyNftV1` | `BuyNftV1` | Decoded only |  |
| `iroha.instruction.v1::nft_market::CancelNftOfferV1` | `CancelNftOfferV1` | Decoded only |  |
| `iroha.instruction.v1::nft_market::OfferNftV1` | `OfferNftV1` | Decoded only |  |
| `iroha.instruction.v1::oracle::AggregateOracleFeed` | `AggregateOracleFeed` | Decoded only |  |
| `iroha.instruction.v1::oracle::OpenOracleDispute` | `OpenOracleDispute` | Decoded only |  |
| `iroha.instruction.v1::oracle::ProposeOracleChange` | `ProposeOracleChange` | Decoded only |  |
| `iroha.instruction.v1::oracle::RecordTwitterBinding` | `RecordTwitterBinding` | Decoded only |  |
| `iroha.instruction.v1::oracle::RegisterOracleFeed` | `RegisterOracleFeed` | Decoded only |  |
| `iroha.instruction.v1::oracle::ResolveOracleDispute` | `ResolveOracleDispute` | Decoded only |  |
| `iroha.instruction.v1::oracle::RevokeTwitterBinding` | `RevokeTwitterBinding` | Decoded only |  |
| `iroha.instruction.v1::oracle::RollbackOracleChange` | `RollbackOracleChange` | Decoded only |  |
| `iroha.instruction.v1::oracle::SubmitDefiOracleAttestation` | `SubmitDefiOracleAttestation` | Decoded only |  |
| `iroha.instruction.v1::oracle::SubmitOracleObservation` | `SubmitOracleObservation` | Decoded only |  |
| `iroha.instruction.v1::oracle::VoteOracleChangeStage` | `VoteOracleChangeStage` | Decoded only |  |
| `iroha.instruction.v1::sccp::AcceptSccpPausePanelSeatV1` | `AcceptSccpPausePanelSeatV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::AdvanceSccpLightClientV1` | `AdvanceSccpLightClientV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::EndorseSccpFastPauseV1` | `EndorseSccpFastPauseV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::InitializeSccpV1` | `InitializeSccpV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::ProveSccpForgedMintV1` | `ProveSccpForgedMintV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::RecordSccpMessage` | `RecordSccpMessage` | Decoded only |  |
| `iroha.instruction.v1::sccp::ReportSccpLightClientEquivocationV1` | `ReportSccpLightClientEquivocationV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::SettleSccpV1` | `SettleSccpV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::SubmitSccpForgeryEvidenceV1` | `SubmitSccpForgeryEvidenceV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::SubmitSccpInboundMessageV1` | `SubmitSccpInboundMessageV1` | Decoded only |  |
| `iroha.instruction.v1::sccp::SubmitSccpOutboundVoidV1` | `SubmitSccpOutboundVoidV1` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::AcceptContractOwnership` | `AcceptContractOwnership` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::ActivateContractInstance` | `ActivateContractInstance` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::CancelContractOwnershipOffer` | `CancelContractOwnershipOffer` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::CancelSmartContractCodeUpload` | `CancelSmartContractCodeUpload` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::CommitContractDeployment` | `CommitContractDeployment` | Earlier comparison | [Ordered three-instruction deployment](../tools/check_contract_state.py) |
| `iroha.instruction.v1::smart_contract_code::DeactivateContractInstance` | `DeactivateContractInstance` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::FinalizeSmartContractCodeUpload` | `FinalizeSmartContractCodeUpload` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::OfferContractOwnership` | `OfferContractOwnership` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::RegisterSmartContractBytes` | `RegisterSmartContractBytes` | Earlier comparison | [Ordered three-instruction deployment](../tools/check_contract_state.py) |
| `iroha.instruction.v1::smart_contract_code::RegisterSmartContractCode` | `RegisterSmartContractCode` | Earlier comparison | [Ordered three-instruction deployment](../tools/check_contract_state.py) |
| `iroha.instruction.v1::smart_contract_code::RemoveSmartContractBytes` | `RemoveSmartContractBytes` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::SetContractParliamentDelegation` | `SetContractParliamentDelegation` | Decoded only |  |
| `iroha.instruction.v1::smart_contract_code::UploadSmartContractCodeChunk` | `UploadSmartContractCodeChunk` | Decoded only |  |
| `iroha.instruction.v1::social::CancelTwitterEscrow` | `CancelTwitterEscrow` | Decoded only |  |
| `iroha.instruction.v1::social::ClaimTwitterFollowReward` | `ClaimTwitterFollowReward` | Decoded only |  |
| `iroha.instruction.v1::social::SendToTwitter` | `SendToTwitter` | Decoded only |  |
| `iroha.instruction.v1::soracloud::DeleteSoracloudServiceConfig` | `DeleteSoracloudServiceConfig` | Decoded only |  |
| `iroha.instruction.v1::soracloud::DeleteSoracloudServiceSecret` | `DeleteSoracloudServiceSecret` | Decoded only |  |
| `iroha.instruction.v1::soracloud::DeploySoracloudAppInfra` | `DeploySoracloudAppInfra` | Decoded only |  |
| `iroha.instruction.v1::soracloud::SetSoracloudServiceConfig` | `SetSoracloudServiceConfig` | Decoded only |  |
| `iroha.instruction.v1::soracloud::SetSoracloudServiceSecret` | `SetSoracloudServiceSecret` | Decoded only |  |
| `iroha.instruction.v1::soracloud::UpgradeSoracloudAppInfra` | `UpgradeSoracloudAppInfra` | Decoded only |  |
| `iroha.instruction.v1::soradns::AddReleaseSigner` | `AddReleaseSigner` | Decoded only |  |
| `iroha.instruction.v1::soradns::PublishDirectory` | `PublishDirectory` | Decoded only |  |
| `iroha.instruction.v1::soradns::RemoveReleaseSigner` | `RemoveReleaseSigner` | Decoded only |  |
| `iroha.instruction.v1::soradns::RevokeResolver` | `RevokeResolver` | Decoded only |  |
| `iroha.instruction.v1::soradns::SetDirectoryRotationPolicy` | `SetDirectoryRotationPolicy` | Decoded only |  |
| `iroha.instruction.v1::soradns::SubmitDirectoryDraft` | `SubmitDirectoryDraft` | Decoded only |  |
| `iroha.instruction.v1::soradns::UnrevokeResolver` | `UnrevokeResolver` | Decoded only |  |
| `iroha.instruction.v1::sorafs::AcceptSorafsModerationJurorAssignment` | `AcceptSorafsModerationJurorAssignment` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ActivateSorafsModerationCase` | `ActivateSorafsModerationCase` | Decoded only |  |
| `iroha.instruction.v1::sorafs::AdvanceSorafsReserveLifecycle` | `AdvanceSorafsReserveLifecycle` | Decoded only |  |
| `iroha.instruction.v1::sorafs::AppendSorafsPorReputationJournalEntry` | `AppendSorafsPorReputationJournalEntry` | Decoded only |  |
| `iroha.instruction.v1::sorafs::AppendSorafsStreamTokenReputationJournalEntry` | `AppendSorafsStreamTokenReputationJournalEntry` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ApplySorafsRepairTaskAction` | `ApplySorafsRepairTaskAction` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ApprovePinManifest` | `ApprovePinManifest` | Decoded only |  |
| `iroha.instruction.v1::sorafs::BindManifestAlias` | `BindManifestAlias` | Decoded only |  |
| `iroha.instruction.v1::sorafs::CancelSorafsOrderbookOrder` | `CancelSorafsOrderbookOrder` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ChargeSorafsReserveRent` | `ChargeSorafsReserveRent` | Decoded only |  |
| `iroha.instruction.v1::sorafs::CommitSorafsPopCredentialBatch` | `CommitSorafsPopCredentialBatch` | Decoded only |  |
| `iroha.instruction.v1::sorafs::CompleteReplicationOrder` | `CompleteReplicationOrder` | Decoded only |  |
| `iroha.instruction.v1::sorafs::DecideSorafsReserveAppeal` | `DecideSorafsReserveAppeal` | Decoded only |  |
| `iroha.instruction.v1::sorafs::DecideSorafsReserveMovement` | `DecideSorafsReserveMovement` | Decoded only |  |
| `iroha.instruction.v1::sorafs::DrawSorafsReserveCredit` | `DrawSorafsReserveCredit` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ExpireReplicationOrder` | `ExpireReplicationOrder` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ExpireSorafsModerationChallenge` | `ExpireSorafsModerationChallenge` | Decoded only |  |
| `iroha.instruction.v1::sorafs::FinalizeSorafsModerationCase` | `FinalizeSorafsModerationCase` | Decoded only |  |
| `iroha.instruction.v1::sorafs::FinalizeSorafsModerationSortition` | `FinalizeSorafsModerationSortition` | Decoded only |  |
| `iroha.instruction.v1::sorafs::IssueReplicationOrder` | `IssueReplicationOrder` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MaintainSorafsOrderbook` | `MaintainSorafsOrderbook` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MatchSorafsOrderbook` | `MatchSorafsOrderbook` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MutateSorafsFinalPromotionAccountCustody` | `MutateSorafsFinalPromotionAccountCustody` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MutateSorafsFinalPromotionAuthority` | `MutateSorafsFinalPromotionAuthority` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MutateSorafsReleaseManifestAuthority` | `MutateSorafsReleaseManifestAuthority` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MutateSorafsStreamTokenAuthority` | `MutateSorafsStreamTokenAuthority` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MutateSorafsStreamTokenCustody` | `MutateSorafsStreamTokenCustody` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MutateSorafsStreamTokenGateway` | `MutateSorafsStreamTokenGateway` | Decoded only |  |
| `iroha.instruction.v1::sorafs::MutateSorafsTopologyAuthority` | `MutateSorafsTopologyAuthority` | Decoded only |  |
| `iroha.instruction.v1::sorafs::PublishSorafsPopRevocationList` | `PublishSorafsPopRevocationList` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RaiseSorafsModerationChallenge` | `RaiseSorafsModerationChallenge` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RecordCapacityTelemetry` | `RecordCapacityTelemetry` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RecordSorafsOrderbookSettlementReceipt` | `RecordSorafsOrderbookSettlementReceipt` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RegisterCapacityDeclaration` | `RegisterCapacityDeclaration` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RegisterCapacityDispute` | `RegisterCapacityDispute` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RegisterPinManifest` | `RegisterPinManifest` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RegisterProviderOwner` | `RegisterProviderOwner` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RegisterSorafsModerationJurorEligibility` | `RegisterSorafsModerationJurorEligibility` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RegisterSorafsReserveAccount` | `RegisterSorafsReserveAccount` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RepaySorafsReserveCredit` | `RepaySorafsReserveCredit` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RequestSorafsReserveMovement` | `RequestSorafsReserveMovement` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ResolveSorafsCapacityDispute` | `ResolveSorafsCapacityDispute` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ResolveSorafsModerationChallenge` | `ResolveSorafsModerationChallenge` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RetirePinManifest` | `RetirePinManifest` | Decoded only |  |
| `iroha.instruction.v1::sorafs::ReviseReplicationOrderAssignments` | `ReviseReplicationOrderAssignments` | Decoded only |  |
| `iroha.instruction.v1::sorafs::RevokeProviderIngestCompletionAuthority` | `RevokeProviderIngestCompletionAuthority` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetPricingSchedule` | `SetPricingSchedule` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetProviderIngestCompletionAuthority` | `SetProviderIngestCompletionAuthority` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetSorafsModerationPolicy` | `SetSorafsModerationPolicy` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetSorafsOrderbookPolicy` | `SetSorafsOrderbookPolicy` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetSorafsPopIssuerPolicy` | `SetSorafsPopIssuerPolicy` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetSorafsProofOutcomeSignerPolicy` | `SetSorafsProofOutcomeSignerPolicy` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetSorafsReputationJournalAuthorityPolicy` | `SetSorafsReputationJournalAuthorityPolicy` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SetSorafsReservePolicy` | `SetSorafsReservePolicy` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsModerationAppeal` | `SubmitSorafsModerationAppeal` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsModerationCommit` | `SubmitSorafsModerationCommit` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsModerationReveal` | `SubmitSorafsModerationReveal` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsOrderbookOrder` | `SubmitSorafsOrderbookOrder` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsProofOutcome` | `SubmitSorafsProofOutcome` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsRepairAppeal` | `SubmitSorafsRepairAppeal` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsRepairTask` | `SubmitSorafsRepairTask` | Decoded only |  |
| `iroha.instruction.v1::sorafs::SubmitSorafsReserveAppeal` | `SubmitSorafsReserveAppeal` | Decoded only |  |
| `iroha.instruction.v1::sorafs::UnregisterProviderOwner` | `UnregisterProviderOwner` | Decoded only |  |
| `iroha.instruction.v1::sorafs::UpsertProviderCredit` | `UpsertProviderCredit` | Decoded only |  |
| `iroha.instruction.v1::space_directory::ExpireSpaceDirectoryManifest` | `ExpireSpaceDirectoryManifest` | Decoded only |  |
| `iroha.instruction.v1::space_directory::PublishSpaceDirectoryManifest` | `PublishSpaceDirectoryManifest` | Decoded only |  |
| `iroha.instruction.v1::space_directory::RevokeSpaceDirectoryManifest` | `RevokeSpaceDirectoryManifest` | Decoded only |  |
| `iroha.instruction.v1::staking::BondPublicLaneStake` | `BondPublicLaneStake` | Decoded only |  |
| `iroha.instruction.v1::staking::ClaimPublicLaneRewards` | `ClaimPublicLaneRewards` | Decoded only |  |
| `iroha.instruction.v1::staking::FinalizePublicLaneUnbond` | `FinalizePublicLaneUnbond` | Decoded only |  |
| `iroha.instruction.v1::staking::RegisterPublicLaneValidator` | `RegisterPublicLaneValidator` | Decoded only |  |
| `iroha.instruction.v1::staking::SchedulePublicLaneUnbond` | `SchedulePublicLaneUnbond` | Decoded only |  |
| `iroha.instruction.v1::staking::SlashPublicLaneValidator` | `SlashPublicLaneValidator` | Decoded only |  |
| `iroha.instruction.v1::transparent::AddSignatory` | `AddSignatory` | Decoded only |  |
| `iroha.instruction.v1::transparent::RemoveAssetKeyValue` | `RemoveAssetKeyValue` | Decoded only |  |
| `iroha.instruction.v1::transparent::RemoveSignatory` | `RemoveSignatory` | Decoded only |  |
| `iroha.instruction.v1::transparent::SetAccountQuorum` | `SetAccountQuorum` | Decoded only |  |
| `iroha.instruction.v1::transparent::SetAssetKeyValue` | `SetAssetKeyValue` | Decoded only |  |
| `iroha.instruction.v1::verifying_keys::RegisterVerifyingKey` | `RegisterVerifyingKey` | Decoded only |  |
| `iroha.instruction.v1::verifying_keys::UpdateVerifyingKey` | `UpdateVerifyingKey` | Decoded only |  |
| `iroha.instruction.v1::vpn::OpenVpnLeaseEscrow` | `OpenVpnLeaseEscrow` | Decoded only |  |
| `iroha.instruction.v1::vpn::RefundExpiredVpnLease` | `RefundExpiredVpnLease` | Decoded only |  |
| `iroha.instruction.v1::vpn::SettleVpnLease` | `SettleVpnLease` | Decoded only |  |
| `iroha.instruction.v1::zk::CreateElection` | `CreateElection` | Decoded only |  |
| `iroha.instruction.v1::zk::FinalizeElection` | `FinalizeElection` | Decoded only |  |
| `iroha.instruction.v1::zk::PruneProofs` | `PruneProofs` | Decoded only |  |
| `iroha.instruction.v1::zk::RegisterZkAsset` | `RegisterZkAsset` | Decoded only |  |
| `iroha.instruction.v1::zk::SubmitBallot` | `SubmitBallot` | Decoded only |  |
| `iroha.instruction.v1::zk::VerifyProof` | `VerifyProof` | Decoded only |  |
| `iroha.invalid_instruction` | `InvalidInstruction` | Decoded only |  |
| `iroha.kagemusha.spartan.activate.v1` | `ActivateKagemushaSpartanV1` | Decoded only |  |
| `iroha.kagemusha.spartan.programs.install.v1` | `InstallKagemushaSpartanProgramsV1` | Decoded only |  |
| `iroha.kagemusha.spartan.unload.v1` | `UnloadKagemushaSpartanV1` | Decoded only |  |
| `iroha.kagemusha.wallet.ledger.v1` | `KagemushaWalletLedgerV1` | Decoded only |  |
| `iroha.log` | `Log` | Earlier comparison | [Ordinary logs](../tools/check_log_replay.py) |
| `iroha.mint` | `MintBox` | Earlier comparison | [Numeric assets](../tools/check_separate_assets.py) |
| `iroha.musubi.v1.alias.register` | `RegisterMusubiAliasV1` | Decoded only |  |
| `iroha.musubi.v1.archive.register` | `RegisterMusubiArchiveV1` | Decoded only |  |
| `iroha.musubi.v1.archive_location.add` | `AddMusubiArchiveLocationV1` | Decoded only |  |
| `iroha.musubi.v1.archive_location.retire` | `RetireMusubiArchiveLocationV1` | Decoded only |  |
| `iroha.musubi.v1.namespace_binding.register` | `RegisterMusubiNamespaceBindingV1` | Decoded only |  |
| `iroha.musubi.v1.package_member.accept` | `AcceptMusubiPackageMaintainerV1` | Decoded only |  |
| `iroha.musubi.v1.package_member.invitation.revoke` | `RevokeMusubiPackageMaintainerInvitationV1` | Decoded only |  |
| `iroha.musubi.v1.package_member.invite` | `InviteMusubiPackageMaintainerV1` | Decoded only |  |
| `iroha.musubi.v1.package_member.remove` | `RemoveMusubiPackageMaintainerV1` | Decoded only |  |
| `iroha.musubi.v1.package_member.set_role` | `SetMusubiPackageMaintainerRoleV1` | Decoded only |  |
| `iroha.musubi.v1.package_metadata.set` | `SetMusubiPackageMetadataV1` | Decoded only |  |
| `iroha.musubi.v1.parliament.alias_retarget` | `RetargetMusubiAliasV1` | Decoded only |  |
| `iroha.musubi.v1.parliament.artifact_takedown` | `SetMusubiArtifactTakedownV1` | Decoded only |  |
| `iroha.musubi.v1.parliament.package_recover` | `RecoverMusubiPackageV1` | Decoded only |  |
| `iroha.musubi.v1.parliament.registry_policy.set` | `SetMusubiRegistryPolicyV1` | Decoded only |  |
| `iroha.musubi.v1.pin_outbox.advance` | `AdvanceMusubiPinOutboxV1` | Decoded only |  |
| `iroha.musubi.v1.pin_outbox.check` | `CheckMusubiPinOutboxV1` | Decoded only |  |
| `iroha.musubi.v1.provider_bundle_attestation.register` | `RegisterMusubiProviderBundleAttestationV1` | Decoded only |  |
| `iroha.musubi.v1.release.publish` | `PublishMusubiReleaseV1` | Decoded only |  |
| `iroha.musubi.v1.release_digest.assert` | `AssertMusubiReleaseDigestV1` | Decoded only |  |
| `iroha.musubi.v1.release_yank.set` | `SetMusubiReleaseYankV1` | Decoded only |  |
| `iroha.peer.committee.register_with_pop` | `RegisterCommitteePeerWithPop` | Decoded only |  |
| `iroha.privacy.bootstrap_ironwood_pool.v1` | `BootstrapPrivacyIronwoodPoolV1` | Decoded only |  |
| `iroha.privacy.bootstrap_orchard_pool.v1` | `BootstrapPrivacyOrchardPoolV1` | Decoded only |  |
| `iroha.privacy.bootstrap_pgc_accounts.v1` | `BootstrapPrivacyPgcAccountsV1` | Decoded only |  |
| `iroha.privacy.bootstrap_proof_managed_pool.v1` | `BootstrapPrivacyProofManagedPoolV1` | Decoded only |  |
| `iroha.privacy.bootstrap_zk_ams_registry.v1` | `BootstrapPrivacyZkAmsRegistryV1` | Decoded only |  |
| `iroha.privacy.publish_root.v1` | `PublishPrivacyRootV1` | Decoded only |  |
| `iroha.privacy.register_bootle_lantern_issuer_policy.v1` | `RegisterPrivacyBootleLanternIssuerPolicyV1` | Decoded only |  |
| `iroha.privacy.register_vega_issuer.v1` | `RegisterPrivacyVegaIssuerV1` | Decoded only |  |
| `iroha.privacy.register_zk_ace_policy.v1` | `RegisterPrivacyZkAcePolicyV1` | Decoded only |  |
| `iroha.privacy.register_zk_x509_certificate_policy.v1` | `RegisterPrivacyZkX509CertificatePolicyV1` | Decoded only |  |
| `iroha.privacy.register_zk_x509_crl.v1` | `RegisterPrivacyZkX509CrlV1` | Decoded only |  |
| `iroha.privacy.register_zk_x509_trust_anchor.v1` | `RegisterPrivacyZkX509TrustAnchorV1` | Decoded only |  |
| `iroha.privacy.revoke_bootle_lantern_issuer_policy.v1` | `RevokePrivacyBootleLanternIssuerPolicyV1` | Decoded only |  |
| `iroha.privacy.revoke_vega_issuer.v1` | `RevokePrivacyVegaIssuerV1` | Decoded only |  |
| `iroha.privacy.revoke_zk_ace_policy.v1` | `RevokePrivacyZkAcePolicyV1` | Decoded only |  |
| `iroha.privacy.revoke_zk_x509_certificate_policy.v1` | `RevokePrivacyZkX509CertificatePolicyV1` | Decoded only |  |
| `iroha.privacy.revoke_zk_x509_crl.v1` | `RevokePrivacyZkX509CrlV1` | Decoded only |  |
| `iroha.privacy.revoke_zk_x509_trust_anchor.v1` | `RevokePrivacyZkX509TrustAnchorV1` | Decoded only |  |
| `iroha.privacy.rotate_bootle_lantern_issuer_policy.v1` | `RotatePrivacyBootleLanternIssuerPolicyV1` | Decoded only |  |
| `iroha.privacy.rotate_vega_issuer.v1` | `RotatePrivacyVegaIssuerV1` | Decoded only |  |
| `iroha.privacy.rotate_zk_ace_policy.v1` | `RotatePrivacyZkAcePolicyV1` | Decoded only |  |
| `iroha.privacy.rotate_zk_x509_certificate_policy.v1` | `RotatePrivacyZkX509CertificatePolicyV1` | Decoded only |  |
| `iroha.privacy.rotate_zk_x509_crl.v1` | `RotatePrivacyZkX509CrlV1` | Decoded only |  |
| `iroha.privacy.rotate_zk_x509_trust_anchor.v1` | `RotatePrivacyZkX509TrustAnchorV1` | Decoded only |  |
| `iroha.privacy.schedule_consensus_policy_update.v1` | `SchedulePrivacyConsensusPolicyUpdateV1` | Decoded only |  |
| `iroha.privacy.schedule_ironwood_limits_update.v1` | `SchedulePrivacyIronwoodLimitsUpdateV1` | Decoded only |  |
| `iroha.privacy.schedule_protocol_limits_update.v1` | `SchedulePrivacyProtocolLimitsUpdateV1` | Decoded only |  |
| `iroha.privacy.submit_ironwood_proof.v1` | `SubmitPrivacyIronwoodProofV1` | Decoded only |  |
| `iroha.privacy.submit_proof.v1` | `SubmitPrivacyProofV1` | Decoded only |  |
| `iroha.privacy.submit_zk_x509_certificate.v1` | `SubmitPrivacyZkX509CertificateV1` | Decoded only |  |
| `iroha.private_dataspace.anchor.v1` | `AnchorPrivateDataspace` | Decoded only |  |
| `iroha.private_dataspace.register.v1` | `RegisterPrivateDataspace` | Decoded only |  |
| `iroha.private_settlement.abort_atomic_bundle.v1` | `AbortAtomicPrivateSettlementV1` | Decoded only |  |
| `iroha.private_settlement.activate_padded_pool.v1` | `ActivatePaddedPrivateSettlementPoolV1` | Missing |  |
| `iroha.private_settlement.activate_pool.v1` | `ActivatePrivateSettlementPoolV1` | Decoded only |  |
| `iroha.private_settlement.finalize_atomic_bundle.v1` | `FinalizeAtomicPrivateSettlementV1` | Decoded only |  |
| `iroha.private_settlement.register_atomic_prepare.v1` | `RegisterAtomicPrivateSettlementPrepareV1` | Decoded only |  |
| `iroha.private_settlement.rotate_padded_pool_policy.v1` | `RotatePaddedPrivateSettlementPoolPolicyV1` | Missing |  |
| `iroha.private_settlement.rotate_pool_policy.v1` | `RotatePrivateSettlementPoolPolicyV1` | Decoded only |  |
| `iroha.private_swap.record_priced_commit.v1` | `RecordPricedSettlementCommitV1` | Missing |  |
| `iroha.private_swap.register_pool.v1` | `RegisterPrivateSwapPoolV1` | Missing |  |
| `iroha.private_swap.register_priced_prepare.v1` | `RegisterPricedSettlementPrepareV1` | Missing |  |
| `iroha.private_swap.release_expired.v1` | `ReleaseExpiredPricedSettlementV1` | Missing |  |
| `iroha.private_swap.update_pool.v1` | `UpdatePrivateSwapPoolV1` | Missing |  |
| `iroha.register` | `RegisterBox` | Earlier comparison | [Account creation](../tools/check_account_execution.py), [Initial domain reservation and account creation with metadata](../tools/check_separate_assets.py), [Role](../tools/check_separate_assets.py) |
| `iroha.remove_key_value` | `RemoveKeyValueBox` | Earlier comparison | [Account metadata](../tools/check_account_execution.py) |
| `iroha.repo` | `RepoInstructionBox` | Decoded only |  |
| `iroha.revoke` | `RevokeBox` | Earlier comparison | [Selected permissions and role membership](../tools/check_separate_assets.py) |
| `iroha.runtime.boundary.anchor.v1` | `RatifyRuntimeAdoptionAnchorV1` | Decoded only |  |
| `iroha.runtime.boundary.floor.v1` | `RaiseRuntimeStartupFloorV1` | Decoded only |  |
| `iroha.runtime.child_admin.attest.v1` | `AttestChildRuntimeSupportV1` | Decoded only |  |
| `iroha.runtime.child_admin.authorize.v1` | `AuthorizeChildRuntimeActionV1` | Decoded only |  |
| `iroha.runtime.consent.multisig.current.v1` | `ProposeCurrentBindingMultisigV1` | Decoded only |  |
| `iroha.runtime.consent.trigger.current.v1` | `RegisterCurrentBindingTriggerV1` | Decoded only |  |
| `iroha.runtime.contain.v1` | `ContainRuntimeV1` | Decoded only |  |
| `iroha.runtime.generic_carrier.stage_artifact.v1` | `StageRuntimeCarrierArtifactV1` | Decoded only |  |
| `iroha.runtime.obligation.complete.v1` | `CompleteRuntimeObligationV1` | Decoded only |  |
| `iroha.runtime.obligation.contract.register.v1` | `RegisterContractRuntimeObligationV1` | Decoded only |  |
| `iroha.runtime.obligation.register.v1` | `RegisterRuntimeObligationV1` | Decoded only |  |
| `iroha.runtime.parliament_candidate_activation.schedule.v1` | `ScheduleParliamentCandidateActivationV1` | Missing |  |
| `iroha.runtime.retirement.finalize.v1` | `RetireRuntimeDefinitionV1` | Decoded only |  |
| `iroha.runtime.support.attest.v1` | `AttestRuntimeSupportV1` | Decoded only |  |
| `iroha.runtime.taira_keyed_state.schedule.v1` | `ScheduleTairaKeyedStateV1` | Decoded only |  |
| `iroha.runtime.taira_parliament_bootstrap.schedule.v1` | `ScheduleTairaParliamentBootstrapV1` | Decoded only |  |
| `iroha.runtime.taira_read_scope.schedule.v1` | `ScheduleTairaReadScopeV1` | Decoded only |  |
| `iroha.runtime.taira_time_ironwood.schedule.v1` | `ScheduleTairaTimeIronwoodV1` | Decoded only |  |
| `iroha.rwa` | `RwaInstructionBox` | Decoded only |  |
| `iroha.sccp.fund_reconciliation.v1` | `FundSccpReconciliationV1` | Missing |  |
| `iroha.sccp.prove_rotation.v1` | `ProveSccpRotationV1` | Missing |  |
| `iroha.set_key_value` | `SetKeyValueBox` | Earlier comparison | [Account metadata](../tools/check_account_execution.py) |
| `iroha.set_parameter` | `SetParameter` | Decoded only |  |
| `iroha.settlement` | `SettlementInstructionBox` | Decoded only |  |
| `iroha.smart_contract.code.c10.register.v1` | `RegisterSmartContractCodeC10V1` | Decoded only |  |
| `iroha.sorafs.authority.attempt.create.v1` | `CreateSorafsAuthorityParliamentAttemptV1` | Decoded only |  |
| `iroha.sorafs.authority.propose.v1` | `ProposeSorafsAuthorityGovernanceV1` | Decoded only |  |
| `iroha.sorafs.bootstrap.repair.apply.v1` | `ApplySorafsRepairV1` | Decoded only |  |
| `iroha.sorafs.v1.provider_admission.initialize` | `InitializeSorafsProviderAdmissionV1` | Decoded only |  |
| `iroha.sorafs.v1.publication.assert` | `AssertSorafsPublicationV1` | Decoded only |  |
| `iroha.staking.activate_public_lane_validator` | `ActivatePublicLaneValidator` | Decoded only |  |
| `iroha.staking.exit_public_lane_validator` | `ExitPublicLaneValidator` | Decoded only |  |
| `iroha.staking.rebind_public_lane_validator_peer` | `RebindPublicLaneValidatorPeer` | Decoded only |  |
| `iroha.staking.register_public_lane_candidate` | `RegisterPublicLaneCandidate` | Decoded only |  |
| `iroha.sumeragi.amx.begin.v1` | `BeginAmxV1` | Decoded only |  |
| `iroha.sumeragi.amx.expire.v1` | `ExpireAmxV1` | Decoded only |  |
| `iroha.sumeragi.amx.prepare.v1` | `PrepareAmxV1` | Decoded only |  |
| `iroha.sumeragi.amx.register_dataspace.v1` | `RegisterAmxDataspaceV1` | Decoded only |  |
| `iroha.sumeragi.amx.register_participant.v1` | `RegisterAmxParticipantV1` | Decoded only |  |
| `iroha.sumeragi.amx.relay_global_handoff.v1` | `RelayGlobalAmxHandoffV1` | Decoded only |  |
| `iroha.sumeragi.amx.relay_handoff.v1` | `RelayAmxHandoffV1` | Decoded only |  |
| `iroha.sumeragi.amx.relay_prepared.v1` | `RelayAmxPreparedV1` | Decoded only |  |
| `iroha.sumeragi.amx.settle.v1` | `SettleAmxV1` | Decoded only |  |
| `iroha.transfer` | `TransferBox` | Earlier comparison | [Global numeric assets](../tools/check_separate_assets.py) |
| `iroha.transfer_batch` | `TransferAssetBatch` | Decoded only |  |
| `iroha.trigger.c10.register.v1` | `RegisterTriggerC10V1` | Decoded only |  |
| `iroha.unregister` | `UnregisterBox` | Earlier comparison | [Initial domain and account removal, including funded accounts](../tools/check_separate_assets.py), [Role](../tools/check_separate_assets.py) |
| `iroha.upgrade` | `Upgrade` | Decoded only |  |
| `nexus::ActivateFeeSponsorProgramRevision` | `ActivateFeeSponsorProgramRevision` | Decoded only |  |
| `nexus::BeginCloseFeeSponsorProgram` | `BeginCloseFeeSponsorProgram` | Decoded only |  |
| `nexus::CloseFeeSponsorProgram` | `CloseFeeSponsorProgram` | Decoded only |  |
| `nexus::CreateFeeSponsorProgram` | `CreateFeeSponsorProgram` | Decoded only |  |
| `nexus::EnrollFeeSponsorBeneficiary` | `EnrollFeeSponsorBeneficiary` | Decoded only |  |
| `nexus::FundFeeSponsorProgram` | `FundFeeSponsorProgram` | Decoded only |  |
| `nexus::PauseFeeSponsorProgram` | `PauseFeeSponsorProgram` | Decoded only |  |
| `nexus::RegisterDomainCommittee` | `RegisterDomainCommittee` | Decoded only |  |
| `nexus::RegisterVerifiedFeeSponsorVaultAllocation` | `RegisterVerifiedFeeSponsorVaultAllocation` | Decoded only |  |
| `nexus::SetDomainEndorsementPolicy` | `SetDomainEndorsementPolicy` | Decoded only |  |
| `nexus::StageFeeSponsorProgramRevision` | `StageFeeSponsorProgramRevision` | Decoded only |  |
| `nexus::SubmitDomainEndorsement` | `SubmitDomainEndorsement` | Decoded only |  |
| `nexus::UnenrollFeeSponsorBeneficiary` | `UnenrollFeeSponsorBeneficiary` | Decoded only |  |
| `nexus::WithdrawFeeSponsorProgram` | `WithdrawFeeSponsorProgram` | Decoded only |  |
| `soracloud::AcknowledgeSoracloudAgentMessage` | `AcknowledgeSoracloudAgentMessage` | Decoded only |  |
| `soracloud::AdvanceSoracloudRollout` | `AdvanceSoracloudRollout` | Decoded only |  |
| `soracloud::AdvertiseSoracloudInrouHost` | `AdvertiseSoracloudInrouHost` | Decoded only |  |
| `soracloud::AllowSoracloudAgentAutonomyArtifact` | `AllowSoracloudAgentAutonomyArtifact` | Decoded only |  |
| `soracloud::ApplySoracloudOrderedMailboxResult` | `ApplySoracloudOrderedMailboxResult` | Decoded only |  |
| `soracloud::ApproveSoracloudAgentWalletSpend` | `ApproveSoracloudAgentWalletSpend` | Decoded only |  |
| `soracloud::CheckpointSoracloudTrainingJob` | `CheckpointSoracloudTrainingJob` | Decoded only |  |
| `soracloud::ClearSoracloudInrouReplicaRuntimeState` | `ClearSoracloudInrouReplicaRuntimeState` | Decoded only |  |
| `soracloud::DeploySoracloudAgentApartment` | `DeploySoracloudAgentApartment` | Decoded only |  |
| `soracloud::DeploySoracloudService` | `DeploySoracloudService` | Decoded only |  |
| `soracloud::EnqueueSoracloudAgentMessage` | `EnqueueSoracloudAgentMessage` | Decoded only |  |
| `soracloud::FinalizeSoracloudUploadedModelBundle` | `FinalizeSoracloudUploadedModelBundle` | Decoded only |  |
| `soracloud::JoinSoracloudHfSharedLease` | `JoinSoracloudHfSharedLease` | Decoded only |  |
| `soracloud::LeaveSoracloudHfSharedLease` | `LeaveSoracloudHfSharedLease` | Decoded only |  |
| `soracloud::MutateSoracloudState` | `MutateSoracloudState` | Decoded only |  |
| `soracloud::PromoteSoracloudModelWeight` | `PromoteSoracloudModelWeight` | Decoded only |  |
| `soracloud::ReconcileSoracloudInrouPlacements` | `ReconcileSoracloudInrouPlacements` | Decoded only |  |
| `soracloud::RecordSoracloudAgentAutonomyExecution` | `RecordSoracloudAgentAutonomyExecution` | Decoded only |  |
| `soracloud::RecordSoracloudDecryptionRequest` | `RecordSoracloudDecryptionRequest` | Decoded only |  |
| `soracloud::RecordSoracloudMailboxMessage` | `RecordSoracloudMailboxMessage` | Decoded only |  |
| `soracloud::RecordSoracloudRuntimeReceipt` | `RecordSoracloudRuntimeReceipt` | Decoded only |  |
| `soracloud::RegisterSoracloudFhePolicy` | `RegisterSoracloudFhePolicy` | Decoded only |  |
| `soracloud::RegisterSoracloudModelArtifact` | `RegisterSoracloudModelArtifact` | Decoded only |  |
| `soracloud::RegisterSoracloudModelWeight` | `RegisterSoracloudModelWeight` | Decoded only |  |
| `soracloud::RegisterSoracloudUploadedModelBundle` | `RegisterSoracloudUploadedModelBundle` | Decoded only |  |
| `soracloud::RenewSoracloudAgentLease` | `RenewSoracloudAgentLease` | Decoded only |  |
| `soracloud::RenewSoracloudHfSharedLease` | `RenewSoracloudHfSharedLease` | Decoded only |  |
| `soracloud::ReportSoracloudServiceLeaseUsage` | `ReportSoracloudServiceLeaseUsage` | Decoded only |  |
| `soracloud::RequestSoracloudAgentWalletSpend` | `RequestSoracloudAgentWalletSpend` | Decoded only |  |
| `soracloud::RestartSoracloudAgentApartment` | `RestartSoracloudAgentApartment` | Decoded only |  |
| `soracloud::RetrySoracloudTrainingJob` | `RetrySoracloudTrainingJob` | Decoded only |  |
| `soracloud::RevokeSoracloudAgentPolicy` | `RevokeSoracloudAgentPolicy` | Decoded only |  |
| `soracloud::RevokeSoracloudFhePolicy` | `RevokeSoracloudFhePolicy` | Decoded only |  |
| `soracloud::RollbackSoracloudModelWeight` | `RollbackSoracloudModelWeight` | Decoded only |  |
| `soracloud::RollbackSoracloudService` | `RollbackSoracloudService` | Decoded only |  |
| `soracloud::RotateSoracloudFhePolicy` | `RotateSoracloudFhePolicy` | Decoded only |  |
| `soracloud::RunSoracloudAgentAutonomy` | `RunSoracloudAgentAutonomy` | Decoded only |  |
| `soracloud::RunSoracloudFheJob` | `RunSoracloudFheJob` | Decoded only |  |
| `soracloud::SetSoracloudInrouReplicaRuntimeState` | `SetSoracloudInrouReplicaRuntimeState` | Decoded only |  |
| `soracloud::SetSoracloudRuntimeState` | `SetSoracloudRuntimeState` | Decoded only |  |
| `soracloud::StartSoracloudTrainingJob` | `StartSoracloudTrainingJob` | Decoded only |  |
| `soracloud::UpgradeSoracloudService` | `UpgradeSoracloudService` | Decoded only |  |
| `soracloud::WithdrawSoracloudInrouHost` | `WithdrawSoracloudInrouHost` | Decoded only |  |
| `zk::CancelConfidentialPolicyTransition` | `CancelConfidentialPolicyTransition` | Decoded only |  |
| `zk::ScheduleConfidentialPolicyTransition` | `ScheduleConfidentialPolicyTransition` | Decoded only |  |
