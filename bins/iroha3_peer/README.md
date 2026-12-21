# Makoto Iroha 3 peer

The checked-native `iroha3_peer` executable connects to operator-pinned Rust validators, requests committed history, and stores the evidence for each verified height. Makoto implements the P2P handshake, signed identity exchange, receive-credit flow control, relay envelopes, certificate and availability checks, and history publication. The native runtime uses OS file and socket calls, OpenSSL 3.5+, and the blst C signing primitive. The observer has a dedicated BLS-normal identity outside the committee.

## Verify a current signed history

The current observer accepts the BLS committee and committed account format in the [Rust fixture](../../fixtures/native-finality/manifest.json). Once the peer is built, the [offline comparison](../../docs/CONFORMANCE.md) exercises the following path. For your own network supply independently trusted pins for the complete genesis file, genesis execution result and Ed25519 issuer. Never use the public test-chain keys for deployment.

```sh
peer=target/check/bins/iroha3_peer/target/debug/iroha3_peer
mkdir current-checkpoint
"$peer" genesis-anchor-current "$GENESIS_WIRE" "$GENESIS_SHA256" "$GENESIS_RESULT" \
    current-checkpoint "$CHAIN_ID" "$GENESIS_ED25519_KEY_HEX"
"$peer" genesis-roster current-checkpoint/checkpoint.json "$GENESIS_WIRE" \
    "$GENESIS_SHA256" "$GENESIS_ED25519_KEY_HEX"
"$peer" replay-wire current-checkpoint/checkpoint.json "$ARCHIVE" 4
```

For read-only replay from genesis, use one command. The peer keeps the verified roster in memory, emits the H1 receipt and then emits the verified prefix through the requested height. It leaves the archive untouched. A failed successor returns 19 after the last valid receipt.

```sh
"$peer" replay-genesis-current "$GENESIS_WIRE" "$ARCHIVE" "$GENESIS_SHA256" \
    "$GENESIS_RESULT" "$CHAIN_ID" "$GENESIS_ED25519_KEY_HEX" 4
```

Both paths derive the validator roster, epoch and layout from authenticated genesis. The operator still supplies the result commitment. The current observer leaves the ledger’s address discriminant unset and rejects a supplied one during anchor creation. Use `checkpoint-wire` to save a later checkpoint. The peer preserves the local `"wire_profile": 2` setting across restart. This selects counted BLS aggregates and verifies the typed transactions and authority witnesses during whole-block replay. It refuses unknown profiles. Omitting the field selects the earlier wrapped signature format.

For a current archive, `"$peer" network-decisions current-checkpoint/checkpoint.json "$ARCHIVE" 4` reports the certified outcomes through height 4. Each line is `decision HEIGHT INPUT_INDEX OUTPUT_INDEX APPLIED`, with zero-based indices and a final 1 for applied or 0 for rejected. The two indices can differ when a governance casting clock starts the block. Each reported block must contain at least one external input and contiguous ordinary or C10 network rows without fees or additional effects. Unsupported rows stop the report before that block. This reads certified outcomes without executing the transactions.

## Calculate current supply effects

For a sole Ed25519 issuer holding the entire supply of an uncapped Global asset, the peer can execute one signed native batch from a resultless proposal. It accepts ordinary Log messages and Mint and Burn of that issuer's own holding. The operator supplies the opening balance and the four governed fee rates, all in whole units.

```sh
"$peer" supply-effects-current "$PROPOSAL" "$RECEIPT" "$NETWORK_ID" "$OWNER_KEY" \
    "$ASSET_ID" "$OPENING" "$BASE" "$PER_BYTE" "$PER_INSTRUCTION" "$PER_GAS"
```

Use hex for the 32-byte network ID, 32-byte Ed25519 public key and 16-byte asset definition ID. The receipt file contains a bare compact Nexus direct burn receipt. For a zero-cost schedule supply an empty file. The peer checks the fee against the original input, height, payer, gas and billable bytes, including the bare authority witness. A failed batch rolls back its business effects and still pays the applicable fee.

Success prints `supply-effects HEIGHT DECISION KIND CLOSING`. The [local decision codes](../../libraries/iroha_data_model/src/decision_code.spec.mkt) include 1 for applied, 130 for insufficient fee custody balance and 145 for zero mint. Kinds 2, 3, 4 and 5 mean mint, burn, mixed and log. The peer checks that the closing balance equals the remaining supply. An invalid or unsupported input produces no line. This offline calculation does not authenticate the opening against a parent World or publish State. The [Rust comparison](../../tools/check_log_replay.py) includes a worked example for each outcome.

## Execute a current instruction batch

```sh
"$peer" execute-instructions-current "$INPUT_DIR" "$NETWORK_ID" "$PARENT_WORLD_ROOT" \
    "$PARENT_IROHA_HASH" "$HEIGHT" "$OUTPUT_DIR"
```

This mode executes one signed Global batch of ordinary Log, Mint, Burn and Transfer instructions. The transaction uses a single Ed25519 authority witness. Each selected account must have its default World value. The owners of both definitions must be selected. The definition owner must sign a mint. Both definitions must be unscoped and free of issuer-subject restrictions. A mint that exhausts a finite budget is outside this mode. Transfers and burns spend the signer's own balance. The fee asset can differ from the selected asset.

Supply the original `block.nrt`, `opening.nrt`, `opening.json`, `parameters.bare`, `definition.bare`, `fee-definition.bare`, `fee-holdings.json` and `contract-keys.bare` in the input directory. The caller pins the predecessor root, header hash and deployment independently. The peer checks the resultless proposal header, authenticates the signed transaction, the relevant World rows and the direct fee schedule before computing the closing World. An instruction refusal rolls back provisional writes and retains the applicable fee.

The optional output directory must already exist. Publication creates `instruction-world.nrt` exclusively. The peer prints the transaction verdict, closing World root and handler event count and root only after a successful check and any requested publication. An empty event sequence prints a count of zero with no digest. The result covers the instruction and fee phase. Block scheduling, the clock event, author authentication and certification are separate steps. [Compare the Rust cases](../../tools/check_current_world.py)

## Deploy a C10 contract

```sh
"$peer" execute-deployment-current "$INPUT_DIR" "$NETWORK_ID" "$PARENT_WORLD_ROOT" \
    "$PARENT_IROHA_HASH" 2 "$OUTPUT_DIR"
```

Supply the eight instruction inputs, the genesis block as `parent.wire`, the parent `consensus-schedule.bare` and the deploying account's original `permissions.bare`. The genesis application hash equals the network ID. This first deployment requires an ordinary owner without a recorded controller and empty contract tables. An exact direct grant authorizes the Universal alias. If the authenticated permission set has no alias management token and there are no assigned roles, the peer can prove denial. It discards the deployment, retaining the controller, fee and schedule changes. Other grants and inherited permissions require further evaluation.

For another owner's first deployment, replace `2` with the successor height and supply the immediately preceding block and its application hash. Supply `contract-aliases.bare`, the complete compact map of prior contract addresses to alias bindings. The peer checks the table size and every row against the predecessor World and rejects repeated addresses or names. The new owner starts at nonce zero and needs its own direct permission, unused alias, new code and unrecorded controller. The [two-owner comparison](../../tools/check_current_owners.py) deploys at heights two and three, then gives each subject a separate grant transaction.

The peer reads the code, manifest, signature and intended address from the signed three-instruction batch. It verifies the derived address, creates the protocol account, records the controller, advances the deployer's nonce and writes the contract, lifecycle and alias rows. The output has the same format as the deployed call below. The [sequential comparison](../../tools/check_current_deployment.py) uses each published World as the next input.

To deploy two addresses in the same transaction, supply both direct alias grants in the original permission set. Sign two successive registration triples for distinct code. To share one registration, append only a second `CommitContractDeployment` to the first triple. The signed nonces must be zero and one. Two distinct images cost 1,295 gas and shared code costs 847. Each quote includes the owner's initial controller record once. Both addresses need a distinct alias and a derived protocol subject. The peer requires both activations to succeed in this profile.

## Execute a deployed C10 call

```sh
"$peer" execute-contract-current "$INPUT_DIR" "$NETWORK_ID" "$PARENT_WORLD_ROOT" \
    "$PARENT_IROHA_HASH" "$HEIGHT" "$OUTPUT_DIR"
```

Supply the eight instruction inputs above plus the signed predecessor `parent.wire`, its `consensus-schedule.bare` and the deployment originals `code.bare`, `manifest.bare`, `artifact.bare`, `subject-binding.bare` and `signing.nrt`. Use the predecessor's Iroha application hash for ancestry and time. The certified consensus tip in `opening.json` can differ. Authenticate finality independently.

This profile supports one Ed25519 transaction calling a live Universal deployment. The signer must be the direct owner and manifest signer. The entry must be a public Kotoage returning Unit, Boolean or Int. Stateless entries can take one to sixteen parameters in any combination of Boolean and Int. Unit and Boolean entries also allow no arguments. A signed human-readable review can bind the universal address, code hash, entrypoint and one named Boolean payload to its signed argument record. A parameterized call must carry its original argument record with the correct schema, canonical value and sufficient preparation allowance. This profile limits deployments to a single Kotoage. Rust also rejects Views as top-level transactions. The peer checks the address, protocol subject, deployment revision, owner nonce, code hash, ABI and manifest signature against the pinned predecessor. The fee payer must cover the signed gas limit before execution. Execution is limited by the block gas budget and settlement uses gas spent. An issuer outside the selected holdings receives no authority.

A Unit entry can use `STATE_HAS` and `STATE_LEN` for one declared Boolean. The peer derives the key from the canonical address and the signed state name. When the parent World contains the key, supply its original compact byte vector as `state.bare`, including the eight-byte length. A missing key is proved by the authenticated World and needs no file. A local file cannot create a missing row.

A signed writer can declare Int, Decimal, Quantity, Bool, String, Bytes, Name or Unit. The signed interface fixes the type before the first insertion. The guest can also use `STATE_GET`, `STATE_SET`, `STATE_DEL` and `STATE_COUNT`. The peer verifies the entire ordered `contract-keys.bare` inventory against the opening World before execution. COUNT observes the staged value, including a provisional deletion. It bills all examined keys sharing the text prefix and returns the number of live exact matches and slash descendants. A key such as `balance_extra` costs gas when counting `balance` and contributes zero to the count. The peer checks the original record against the declared type and enforces the contract output limits. A failed call retains the opening value and pays for the work already done. The [Rust writer histories](../../tools/check_current_state_write.py) cover replacement, deletion, permission denial, output limits and rollback.

When publishing a writer result, the peer locks the directory, stores the retained `state.bare` first and creates `instruction-world.nrt` last. Treat the World as the completion marker. An interrupted publication can reuse an identical original. A different original, any state file for an absent closing row or an existing marker prevents publication.

The output adds `contract-gas 0 GAS` before the verdict. Successful calls and paid failures advance the schedule and include the block Time event after the fee events. Optional publication uses the same exclusive filename as instruction execution. A missing original exits 12. Unsupported or inconsistent evidence exits 19. [Replay the Rust Worlds](../../tools/check_current_contract.py).

With an output directory, append `--outputs` to either C10 command to report the fee receipt, Network execution output, input and output roots, and executed block before certification. Byte strings start with their length followed by decimal bytes. Roots contain 32 decimal bytes after the height. The peer checks the fee against the signed transaction and measured work, verifies the input root and assembles the block before publishing the World. [Compare the Rust executions](../../tools/check_current_outputs.py)

Use `--result` in place of `--outputs` to include the parent, post-execution and ordinary write witness roots and the final consensus result. Supply the original `genesis-amx.bare` and `asset-incarnation.bare` as well. The peer checks the lane against the authenticated parameters and the fee asset incarnation against the World. It constructs the complete effect record, state witness and result preimage locally. This example uses a single currency, a retained direct burn and an empty role table. For nonempty role tables, supply the complete `roles.bare` inventory described below. [Check the Rust results](../../tools/check_current_result.py)

For a group of two to sixteen scalar declarations or one Boolean-key map, supply `state.bare` as the concatenated bare byte vectors of present records in ascending physical path order. Skip absent keys. The peer derives this ordering and presence from the signed interface and authenticated World. It checks the exact extent and hash of every supplied record. A single item and byte allowance covers all changes. The output uses the same ordering and can be reused in the next call. A missing or changed original stops local replay. When the World authenticates a malformed nonempty value or a different record type, GET charges for the read and traps at its instruction. The original bytes survive rollback. A contract abort with an undeclared descriptor produces NoritoInvalid.

For a Boolean-key map the peer derives both paths from the declared name and the hex encoding of each complete key record. The writer supports each of the eight scalar value types. With one populated key, supply only that key’s original. Current single-key and grouped writers can each hold 2,048 bytes per framed value. Supply the eight-byte World length in addition to the record. The historical single-key limit is 1,024 bytes.

A read-only Boolean map can also use COUNT and SCAN. Both consume the authenticated physical key inventory. SCAN verifies the cursor scope and accepts a page size from one to 64. A scan can require more available gas than the final fee reflects. The exact-boundary example reserves 86,959 gas and consumes 3,833.

A deployed writer can read the current height and logical time. Both `CURRENT_TIME_MS` and `SYSVAR_BLOCK_TIME_MS` return the signed transaction creation time for an ordinary call. `GET_AUTHORITY` and `SYSVAR_AUTHORITY` return the signing account. `SYSVAR_CONTRACT_SUBJECT` returns the deployed protocol account. The address and entrypoint services return the selected address and name as Blob values. The [context comparison](../../tools/check_current_context.py) checks these values during execution.

A deployed writer with a wildcard or a named ledger hint in either list can use `GET_ACCOUNT_BALANCE` on the signer’s Global fee and business assets. When the fee currency is separate, the same guest can also query deployers and recipients among the opening accounts. The signer needs a matching `CanReadAccountData` grant for each other account or a ledger-wide `CanReadAllLedgerData` grant. Direct grants and grants inherited from assigned roles combine. A successful query gives no authority to move the asset. The peer authenticates the Initial executor, account, active parameters, definition and holding against the opening World. The VM sees settled movements of preceding batch items, including earlier credits to a recipient. The guest’s own movements and the current automatic fee burn are still pending. A proven permission denial is a paid fault. Missing evidence or an unsupported account and asset pair defers execution. A paid guest fault discards the tentative state and still incurs the metered fee.

A deployed Unit writer can queue up to 32 positive `TRANSFER_ASSET_SCOPED` instructions across up to two business definitions. Each transfer selects a registered recipient and a transparent Global holding of the deployer. A self-transfer checks liquidity and credits the post-debit amount. The call must declare a ledger write. An optional DataSpaceId is checked, then the Global policy selects the same holding. Each call must return successfully before the executor can apply its instructions.

The first direct grant transaction can give the deployed protocol subject up to seven distinct rights for the same signer. Each right names one operation and one Global holding. The two business definitions can have independent mint, burn and transfer grants. One additional burn right can name the separate fee holding. Submit the owner’s signed transaction through the same current execution command. The peer emits events in signed order and publishes the sorted `subject-permissions.bare` with the World. Supply this original alongside the deployment inputs on subsequent calls. The peer checks the complete set against the opening World and binds the source holding, chain and signer.

The deployer can [assign roles](../../tools/check_current_owner_movement.py) to its first subject. The Initial executor lets the signer pass on mint, burn and transfer permissions through a role the signer holds. This includes a permission naming another account. The peer checks each permission against the authenticated role and the opened definitions. At execution, a permission for another holder gives the subject no authority to debit its deployer. A `WithDefinition` permission covers all holders of that definition. One signed transaction can contain up to fourteen assignments and direct grants together, with at most seven direct grants. Each instruction costs 96 gas. Events follow signed order. A role-only assignment preserves any earlier direct set and publishes only the new World.

At call time supply `roles.bare` and, if a direct set exists, its original `subject-permissions.bare` for that target. The guest can spend only with the subject’s combined authority. A role assigned only to the signer gives the guest no rights. A missing operation rolls back the whole signed batch after charging its fee. Missing evidence prevents settlement.

For a paired deployment, the owner can grant both subjects rights under one signature. Place all grants to the first address before the grants to the second. The limit is seven distinct grants per subject. Each instruction costs 96 gas. Both subjects may receive the same permissions, and the stored sets remain independent. The peer publishes both bare sets together in `subject-permissions.bare`, in deployment order. Split the two self-delimiting sets and supply them by first appearance in the next proposal. The [mixed-target checker](../../tools/check_current_targets.py) demonstrates that handoff for both orders.

A writer can also mix up to 32 transfers, mints and burns in any order. Each transfer requires `CanTransferAsset` or `CanTransferAssetWithDefinition` for its source and may select a different registered recipient. Mixed operations on two business definitions require a separate fee currency. Minting requires an unlimited definition owned by the deployer and either `CanMintAssetToAccount` or `CanMintAssetWithDefinition`. Burning requires `CanBurnAsset` or `CanBurnAssetWithDefinition`. A balance query during guest execution sees the opening holding. After a successful guest return each instruction sees all earlier provisional changes. A failed return discards the queue before authorization.

One signed transaction can call several deployed writers or repeat the same one in an `Executable::Batch`. The items share a gas limit, a maximum of 32 movements in total and a single automatic fee. Each item starts with the provisional holdings, supplies and State left by earlier items. A later trap or refusal discards all items and charges gas through the failure. Successful transfers share one transcript group in item order.

A block can also contain separately signed transactions to one or more ledger writers. The peer tracks up to 128 signatures, 32 movements per signature and 128 committed movements in total. A refusal rolls back only the affected transaction. The next signature sees all previous fees, including the fee paid for a refusal. An earlier full debit can therefore leave a later call without a source holding. Supply the opening holdings once for the whole block. Receipts and FASTPQ journals follow proposal order. Successful transfers retain their order within each signature, and the witness sorts the groups by transaction hash.

For calls to distinct addresses, use public State writers. A signed batch can mix single-key writers and groups of declared scalar keys, including writers with no ledger movements. The block can open up to sixteen physical keys across all addresses. Returning to an address reuses its slots. Boolean-key maps still require a single target. For each deployer the opening account metadata must contain only the deployment nonce. It must cover the distinct addresses of that deployer in the proposal and be at most sixteen. The signed manifest, active subject binding and recorded controller must agree on the deployer. Each call selects its own State keys and the subject whose grants authorize its effects. A later call to an earlier address sees the latest values in that transaction or the preceding committed values.

A batch that switches addresses can stand alone or accompany other signed calls. Use public writers with direct grants and a separate fee currency. A, B, A pays a single fee from the signer. Transfers and supply changes use the deployer selected by each item, even when B spends a credit from A. A failed debit identifies that item's holding. If any item fails, all touched addresses retain their original State and the signer still pays for work through that item. A later signature sees the last committed values, including changes made by earlier signatures to those same addresses. A State-only signature can run before or after the mixed batch. It has its own fee and no business movements.

Each address selects its own signed parameter names, types and order. For example, one [Rust batch](../../tools/check_current_owner_typed.py) calls A with (true, −2) and B with (2¹²⁸, true). A Bool occupies one word. An Int occupies one word pointing into that invocation’s INPUT area. Every call gets a fresh table, even on a return to the same address. An argument-free entry takes no record.

The peer checks the signed batch and its wire format before dispatch. At a mixed batch item it checks the record against the deployed entry and reserves preparation gas from the remaining budget. Missing or incompatible arguments and insufficient preparation gas reject the batch before that guest starts. The signer pays the fixed charge, any controller insertion and gas already spent. A VM trap also charges the failed guest’s execution. Either failure discards all provisional business movements and State changes in that signature.

Number the evidence by first appearance in the signed proposal, including failed calls. For the first address supply the usual `code.bare`, `artifact.bare`, `manifest.bare`, `signing.nrt`, `subject-binding.bare`, `subject-permissions.bare` and any opening `state.bare`. Add `1-` to the filenames for the second address, `2-` for the third and so on. For A, B, A the third call reuses the unprefixed evidence. The closing `state.bare` concatenates the bare vector encodings of present values. It follows the first appearance of each address and ascending physical path order within that address. It contains no address markers or placeholders for absent keys.

For example, in [the grouped batch](../../tools/check_current_owner_group.py) A declares `balance`, `slot2`, `slot1` and B declares `balance`, `reserve`. A, B publishes A’s `balance`, `slot1`, `slot2` followed by B’s `balance`, `reserve`. To reopen that output in B, A, B order, supply B’s two vectors in `state.bare` and A’s three in `1-state.bare`. Use each vector’s eight-byte length when splitting records. The two `balance` values are independent. A paid failure restores both groups and publishes the originals in the new address order.

In a block of independently signed `Anyone` ledger calls, a registered Ed25519 signer can pay from its separate Global fee holding for any target, including the first. The signer changes the caller context and the fee receipt. The contract still acts on the deployer’s holdings with the subject’s grants. A missing source refers to that holding. The peer verifies each controller against the opening World, records a first-use signer for 143 gas and reuses the record on subsequent calls, including after a paid rejection. A separate payer requires a distinct fee asset. Only the payer can explicitly burn its fee asset.

[Balance queries across targets](../../tools/check_current_owner_balance.py) use the current signer's authenticated Global holdings. Each guest can read the fee asset and either or both business assets, even on a contract deployed by another account. The guest sees earlier successful items in the batch and prior signatures' fees. Its own queued movements become visible when it returns successfully. A fully debited holding has no row and reads as zero. The missing-row lookup costs extra gas.

A guest can name a deployer or a recipient literally. Each invocation can query up to three definitions per holder across the opening’s 128 accounts, including the signer. A `CanReadAccountData` grant naming B in canonical I105 authorizes B’s holdings. A subsequent read of C needs its own authorization. The signer can also use `CanReadAllLedgerData` with a null payload.

When the opening World has roles, supply `roles.bare` at every height, including deployment and grant blocks. Encode an eight-byte little-endian count followed by compact length-prefixed bare Role records in ascending World key order. The peer checks the complete inventory against the World and projects all grants and epochs into the execution witness. The current C10 path accepts up to 512 roles, 1,024 permission tuples in total and 1 MiB of role originals. Each membership is proved separately from the opening World using the compact pair of current AccountId and RoleId.

Supply the signer’s direct set in `N.reader-permissions.bare`, where N starts at 1 in the account order of `opening.json`. Omit it for a proved absent row or when assigned roles alone prove every requested read. A paid denial requires evidence of all applicable grants. A missing required original returns 12. A mismatched original returns 19. Query permission does not authorize the contract subject to move or burn assets.

For a second business asset supply `additional-opening.json` in the same format as `opening.json`, with the same parent and account order. Supply its original `additional-definition.bare` too. The peer authenticates each balance independently, including the absence of a row after a full debit. Use `null` for an absent holding. The first credit creates the row and emits one creation event. A later failure rolls back both. Result and certified execution also require `additional-asset-incarnation.bare`. The peer checks that each incarnation belongs to its selected definition.

For a distinct fee currency, supply its definition, holdings and incarnation separately from the business asset. Each transfer contributes a transcript. Each mint or burn updates only the selected supply. A mint can recreate a fully depleted holding. An explicit burn on the fee holding needs its own grant. It reduces the available balance before the execution fee is charged. Each guest effect binds the contract subject. Only the final automatic charge binds the signer and appears on the fee receipt. An established missing permission, missing source, overdraft or settlement shortfall discards provisional movements, events and State writes, charges the metered fee and republishes the prior State original if present. Missing or inconsistent originals and unresolved roles defer execution. The [signed ledger comparison](../../tools/check_current_ledger.py) covers settlement and paid rollback.

A signed atomic batch can repeat the same argument-free single-key or grouped writer. A writer with one Boolean slot can take a distinct record with up to sixteen Bool or Int arguments in each batch item. The governed instruction limit applies to the item count. The signed 129-call example occupies one transaction position. The peer checks the target and schema across the full signed sequence, then prepares each record against the remaining gas as the call starts. A batch has no standalone review metadata. Each invocation sees the previous writes and gets fresh output limits. All invocations draw from one signed gas cap. A paid fault stops the batch and restores its opening, including writes from earlier successful invocations. The transaction has one receipt. The automatic fee is deducted after the batch. Between invocations, the peer rebuilds the exact State key in its prefix while retaining the unchanged neighbours.

A proposal can contain up to 128 separately signed transactions from one owner to the same single-key or grouped writer. A single Boolean slot writer may accept one Boolean argument and a matching review per transaction. The peer executes in proposal order. Each signature has a distinct intent, gas allowance and receipt. A paid fault leaves earlier successful writes intact and charges the payer before the next transaction. The block gas limit and available balance still apply across the whole proposal. The signed [Rust examples](../../tools/check_current_state_block.py) put the failure between two successes.

A proposal can also contain separately signed invocations of the same stateless entry with different typed arguments. The peer validates each record and optional review against that source’s signature, target and schema. It starts each invocation with a new argument table, including after a paid rejection. The [reviewed Boolean block](../../tools/check_current_review.py) checks a failure between two successes. The [mixed block](../../tools/check_current_mixed.py) swaps two differently sized integer arguments after a paid failure. The new order changes the cost of validating the result.

The [Boolean writer comparisons](../../tools/check_current_review.py) exercise both forms. A false approval stages a replacement but fails the protected Unit return at byte 56. With separate signatures, only that call loses its write. Inside an atomic batch the earlier successful SET also rolls back. In both cases the fee includes the failed invocation.

For multiple transactions, the command prints one `contract-gas INDEX GAS` per transaction followed by all `outcome INDEX VERDICT` rows. The zero-based index is the proposal position. In output modes the receipt and execution output for each index precede the two block roots.

For a paid state fault the peer retains the fee and rolls back all writes. The receipt distinguishes a missing protected result from a nonzero Unit result, an explicit abort, division by zero, cycle exhaustion and a reserved key. A missing result carries the original control-flow admission error even when several failures share the same local verdict.

To require finality before publication, use `--certified CHECKPOINT` in place of `--result` and include `HEIGHT.wire` in the input directory. The operator supplies an independently trusted current checkpoint for height `HEIGHT - 1`. The peer verifies both parent links, the counted BLS CommitQC and signed availability, and requires the exact proposal, execution result preimage and closing World from local execution. On success the last line reports the certified height, block hash and result hash. This command publishes the World once and leaves the checkpoint unchanged. [Replay the signed histories](../../tools/check_current_certified.py)

## Execute a C10 program

These local workers run public programs on a fresh VM. They do not vote, change the World or accept an authenticated ledger invocation.

```sh
"$peer" run-c10 < requests.bin
"$peer" run-c10-unit DIR ENTRY GAS SIGNER_HEX CODE_HASH_HEX
"$peer" run-c10-bool DIR ENTRY GAS SIGNER_HEX CODE_HASH_HEX
"$peer" run-c10-int DIR ENTRY GAS SIGNER_HEX CODE_HASH_HEX
```

`run-c10` reads a sequence of little-endian frames. Each starts with the 64-bit size of the remaining frame. The next 35 unsigned 64-bit words are profile (0 for ABI V1, 1 for GenericCarrier), gas, trace override and r0 through r31. Set r0 and r31 to zero. The VM derives the stack top from construction gas. The remaining bytes are the original image including its 48-byte header, up to 1,048,624 bytes in total. A truncated or oversized frame exits 19 without a row for that frame. A complete request refused at load emits `1`.

The signed commands take a decimal gas limit, a trusted 32-byte Ed25519 key and a registered 32-byte code hash in hex. Supply the original image, canonical signature payload and detached 64-byte signature in `unit.to`, `unit.manifest` and `unit.signature` under DIR. Boolean calls use the same names with the `bool` prefix. Include `unit.record` or `bool.record` respectively exactly when the entry declares parameters. Int calls require `int.to`, `int.manifest`, `int.signature` and `int.record`. For all three result types, supply the original signed argument record in declaration order. Each Boolean uses its scalar atom and each Int uses a pointer atom with a complete canonical envelope. The signed worker accepts a single public callable. Programs with Int arguments or results can use signed comparisons, checked negation, addition, subtraction, multiplication, division, remainder and input TLV publication. Other host calls remain outside this profile. It checks that the executable, interface, entry and signature agree before executing any guest code. Bad syntax exits 64, missing required files exit 12 and refused bindings or invalid records exit 19.

A completed request prints one decimal line containing the status, PC, remaining gas, cycles and all 32 registers. Signed calls append the returned word count and word. Unit returns `1 0`, Boolean returns `1 0` or `1 1`, and traps append `0 0`. An Int call returns the result count and pointer followed by eight unsigned 64-bit words, least significant first. Together these encode the sign-extended 512-bit result. All ten fields are zero after a trap. Status 0 means successful termination. The [comparison adapter](../../tools/c10/state.rs) defines the trap codes. Division by zero keeps status 11. The other twelve NumericFaultV1 variants use diagnostic statuses 23 through 34 in tag order. The receipt retains the original ABI tag. Status 255 is a local limit or unsupported operation, including exhaustion of the worker's one-million-instruction slice. Never use it as a guest verdict. See the [Rust comparisons](../../tools/c10/README.md) for reproducible inputs.

The service and voting comparisons below use the historical profile. Current validator qualification remains open.

## Start the round service

```sh
iroha3_peer serve "$GENESIS_INPUT" "$CHECKPOINT" genesis "$ARCHIVE" "$PEER_PROFILE" "$OBSERVER_KEY"
```

Place the deployed signed genesis block in `$GENESIS_INPUT/parent.wire` and its signed route commitment preimage in `genesis-amx.bare`. Supply the trusted H1 checkpoint and an existing writable archive directory. The service executes the genesis program locally, retains its complete World in `genesis.world.nrt`, and binds the network, consensus instance, initial consensus result and World root in `genesis.anchor`. At startup it reopens the published Kura blocks and their result-addressed execution States in height order before connecting. To serve through a particular height and exit after answering the certified range request, append that height to the command.

The enrolled remote and local service identities operate as observers. After checking the elected proposal and signed availability table, the service requests the body from the remote peer and reconstructs it from authenticated RS16 rows. Duplicate rows must authenticate and count once toward recovery. The service checks the reconstructed signed block and the entire codeword before retaining the body, executes the ordinary ledger, verifies round votes, and publishes the certified block and State. The archive also holds each accepted original under a digest of its proposal message. The connection can carry consecutive rounds, including the next proposal arriving before the prior commit shares. A transport interruption reopens the durable cut before reconnecting. An inconsistent deployment, State, signature or availability row stops the service. The committee custody commands below provide local signatures under an installed validator identity.

`tools/consensus_relay/check_service.py` drives the command on loopback against the stock Rust `makoto_observer_round` example, with supplied Rust certified originals and the stock vote exporter from `tools/timeout_round/reference.rs`.

## Run an installed voting seat

```sh
iroha3_peer participate "$GENESIS_INPUT" "$CHECKPOINT" genesis "$ARCHIVE" \
  "$RECORDS" "$STORE_ID" "$SEAT" "$PORT" "$THROUGH"
```

This command connects to an operator relay on IPv4 loopback and handles consecutive ordinary view-zero rounds through the requested height. Each payload has a four-byte little-endian length. Proposals, votes and certificates use the Rust Sumeragi `WireMessage` encoding. The relay connection itself is local and unencrypted. Committee signatures authenticate the messages. Keep this socket on a trusted host. The command leaves direct validator enrollment over SoraNet disabled while the full Baseline runtime remains incomplete.

1. Send the elected signed proposal and the original application body as two frames. Each seat checks signed availability, executes independently and opens its own installed custody directory. An eligible seat returns its durable Prepare. A passive seat returns an empty frame.
2. Forward the distinct Prepare votes to each active seat. After authenticating a quorum on its own result and persisting the lock, each returns the PrepareQC and its Commit.
3. Forward distinct Commit votes to every seat. Each forms a CommitQC and publishes the certified block and State. It returns the certificate only after reopening the same height, block and execution result from disk.

The relay can stop progress. It cannot install a signer, select the committee or substitute an execution result. Restart with the same files. After a saved Prepare, repeat the proposal and body. After locking, prefix those two frames with the PrepareQC. The signer verifies that certificate against its existing signed subject and returns the certificate and Commit. This recovery path cannot issue a fresh Prepare. A published height is recovered from the archive on startup.

The mixed test uses one Rust voting Core and three native seats. The command uses the same `makoto_certified_world_execution` example that generates the ordinary H2 through H6 captures. Use the stock checkout containing the participant support module and the matching Core rlib.

```sh
(cd "$IROHA" && cargo build -p iroha_core --features dev-tools,iroha-core-tests \
  --example makoto_certified_world_execution)
"$EXAMPLE" "$FIXTURES"
python3 tools/commit_recovery/certified.py --iroha "$IROHA" --core "$IROHA_CORE_RLIB" \
  --capture-dir "$FIXTURES" --output "$STOCK_CUSTODY"
python3 tools/consensus_relay/check_participant.py --peer "$PEER" --participant "$EXAMPLE" \
  --stock "$FIXTURES" --custody "$STOCK_CUSTODY"
```

Supply the built example executable as `EXAMPLE`. The test starts with the signed genesis deployment and untouched H1 safety records. The elected leader authors each proposal over the fixture transactions. At H4 the Rust seat takes its turn as leader. The example requires a permissioned genesis, submits the empty control witness to the native executor, and obtains its signing admission for that exact body before Core publishes the proposal. At H5 it leaves the initial voting set, independently verifies the three Makoto votes in the committing quorum and applies the block. At H6 it votes again.

The Rust fixture reopens its voting Core and safety store at each height while keeping the applied chain alive. It checks each constituent signature and reconstructs certificates from the original shares. The test interrupts native signers at both phases, restarts all native processes across heights, compares the complete Worlds and certified wires, and checks refusal of altered signatures, a different leader, altered payload bytes, a wrong-phase certificate and duplicate votes. Add `--continuous` to keep the native participants running throughout, or `--through HEIGHT` to end earlier. The independent `prove_service.py` check covers the publication acknowledgement condition and existing observer release rules.

## Ordinary validator rounds

The validator candidate accepts the original signed Sumeragi proposal and its available application in `proposal-message.nrt` and `block.nrt`. For the first round, supply the authenticated genesis checkpoint, the independently pinned genesis World root and the original files described below. An installed committee member can produce votes using the custody candidate. The peer can ingest local vote records and canonical Rust Sumeragi network votes. `round-packet VOTE_OR_QC OUTPUT_DIR` produces a `round-message.nrt` ready for Sumeragi transport. `commit-round` and `finalize-round` accept either a typed certificate or its network message.

```sh
iroha3_peer execute-round "$GENESIS_INPUT" "$CHECKPOINT" "$GENESIS_WORLD"
iroha3_peer form-round "$GENESIS_INPUT" "$CHECKPOINT" "$GENESIS_WORLD" commit "$VOTES_OUT" "$VOTE1" "$VOTE2" "$VOTE3"
iroha3_peer finalize-round "$GENESIS_INPUT" "$CHECKPOINT" "$GENESIS_WORLD" "$VOTES_OUT/commit-qc.nrt" "$STORE"
iroha3_peer execute-next-round "$GENESIS_INPUT" "$CHECKPOINT" "$GENESIS_WORLD" "$STORE" "$NEXT_INPUT"
iroha3_peer finalize-next-round "$GENESIS_INPUT" "$CHECKPOINT" "$GENESIS_WORLD" "$STORE" "$NEXT_INPUT" "$NEXT_COMMIT_QC" "$STORE"
```

A fresh proposal at view $v>0$ must include a quorum timeout for $v-1$ with no carried PrepareQC. The execution worker checks its application header, available payload and elected author at $v$. The `form-round` and `finalize-round` commands bind their votes and certificates to that same view. The corresponding `-next-round` commands also verify the complete retained parent history. Local signing and lock recovery require a physical safety record for the entered view.

On ordinary height-two startup, place the signed genesis Kura record in `parent.wire`, its World snapshot in `opening.nrt`, the retained schedule in `consensus-schedule.bare` and the signed genesis AMX commitment preimage in `genesis-amx.bare`. The peer verifies the genesis issuer, signed transactions and committee proofs. It executes the ordinary account registrations, asset registrations, ownership transfers, mints and parameter setters to reconstruct the opening ledger. It checks all account, asset definition, Global holding and AXT incarnation rows with their exact table counts. It also constructs the 771 frozen native runtime definitions from their declaration schemas, recomputes their identifiers and compares the initial runtime selection and each World row. The independent genesis World root still authenticates the remaining State and consensus fields.

The ordinary validator can start without `opening.json`, `definition.bare`, `fee-definition.bare`, `fee-holdings.json`, `parameters.bare`, `contract-keys.bare`, `asset-incarnation.bare` and `fee-asset-incarnation.bare`. If supplied, those files must match the signed opening. An optional `opening.json` can select a subset of accounts and the business asset. Otherwise the worker takes the registered accounts, selects the asset from the signed quantity operations and uses the governed fee currency for a block without quantity operations. Subsequent rounds restore the ledger from the locally published state.

Use existing directories for the store and outputs. Finalization first durably writes the complete State as `<result hash>.state`. When a fresh proposal originated after a timeout, it also stores the elected leader's original signed envelope in `<height>.proposal.nrt`. The peer publishes `<height>.wire` last. A restart checks the original timeout and ordered skipped leaders before they can affect subsequent leader selection. Retrying the same proposal and certificate recovers an interrupted publication. At height three the peer reopens its height-two files, authenticates the inner service certificate, and rebuilds the membership frontier from the certified history before it accepts new transactions. A process that executes successive blocks, such as the participant, rebuilds the frontier once and then extends it by each certified parent, so a block's cost does not grow with the chain. A restarted process rebuilds it again from the signed genesis and every archived block. This path covers the ordinary single-lane asset and fee profile described in the parity report. [Validator execution coverage](../../docs/PARITY.md)

## Current validator admission

The stock four-validator network in the [admission test](../../../iroha/tests/interop/makoto/check_profile_bootstrap.py) requires the baseline IVM host `abi.v1`, matching SM2 support and confidential verification. The current nonvoter verifies certificates and blocks, including transactions signed with an SM2 authority. It advertises SM2 verification, an empty set of complete IVM host profiles and confidential observer mode. Rust rejects it during the authenticated handshake and the history directory receives no block records. The full-size and rotating-committee SoraNet captures exercised transport using a stock capability declaration. Their certificates, rows and block originals can be replayed offline with the current executable.

## Replay a registered contract's context

`contract-context CHECKPOINT EVIDENCE_DIR HEIGHT` checks the applied result of one externally signed, authority-paid call to a registered public, zero-argument Unit contract in the universal data space. The guest exposes its observed height in r5 and logical time in r6. Each intermediate block needs its canonical `H.wire`. At the target's predecessor supply its canonical World snapshot `H.world.nrt`, the contract's bare `H.artifact.bare`, `H.code.bare` and `H.manifest.bare` registry originals, and its manifest signing frame `H.signing.nrt`. A direct predecessor checkpoint also needs its own executed wire.

The command authenticates the CommitQC, the two parent links, the applied network transaction, its signature and gas limit, the predecessor account and Initial executor, and the exact registered address, code and signed manifest. The VM supplies the selected block's height and the signed transaction's creation time to the guest. On success the peer prints `Context HEIGHT BLOCK_TIME_MS GUEST_TIME_MS IVM_GAS`. Rust uses transaction creation time for both `CURRENT_TIME_MS` and `SYSVAR_BLOCK_TIME_MS` in a deployed contract call. The certified block header separately supplies `BLOCK_TIME_MS`. This receipt covers guest execution and the observed clocks. Fee settlement and full State replay belong to broader node qualification.

The stock capture deploys the signed manifest and code at height 2 and calls the contract at height 3. The Rust witness reads the gas limit and both timestamps from the original certified block. Replay checks both checkpoints, corrupt and missing originals, and an optional certified rejection from a separate chain. [Four-validator capture](../../../iroha/tests/interop/makoto/check_contract_context.py) · [Makoto differential](../../../iroha/tests/interop/makoto/check_contract_context_replay.py)

For this unaliased, zero-argument execution, a transaction carrying review metadata must bind the same address, expected code hash and entrypoint as the signed invocation. The node accepts a call with none of the review keys. Alias-bound calls need a separate proof of the live alias, and a zero-argument entrypoint cannot receive a payload.

The companion `contract-authority CHECKPOINT EVIDENCE_DIR HEIGHT` command authenticates the same inputs and binds the Ed25519 caller from the original signed transaction. It checks that the handles retained in r5 and r6 are distinct and both contain the full canonical AccountId. Its receipt prints `Authority HEIGHT IVM_GAS` followed by the 32 public key bytes in decimal. The stock comparison guest also checks both handles against its typed account literal. Run the differential with `--authority` on the matching capture.

`contract-state CHECKPOINT EVIDENCE_DIR HEIGHT` authenticates the same signed
registration and predecessor World. It reexecutes a public Unit entry with one
read-only scalar and requires successful STATE_HAS and STATE_LEN observations.
The bound address determines the physical key. Supply
`<parent>.subject-binding.bare` for the revision-one active direct deployment.
The caller must be the original owner. The peer checks the derived runtime
subject and account, both code hashes and absence of a pending owner, delegation
or emergency hold. For a present row, supply
`<parent>.state.bare`, the original compact byte vector including its eight-byte
count. The peer checks its commitment and reports presence, payload length and
the actual gas charge. For an absent row it ignores loose value files.

The stock in-process example `makoto_certified_world_execution` with arguments
`OUTPUT --contract-state` registers and deploys the code in a signed transaction,
executes the two reads and certifies a later out-of-gas refusal at the second
read. Run `python3 tools/check_contract_state.py PEER OUTPUT` to compare the
receipt with the stock Worker and check altered or missing originals.

At height two, `execute-block` and `execute-round` can process the first Universal
deployment. The authority signs all three instructions in one transaction and signs
the manifest. An exact direct alias grant permits deployment. The peer derives the
address, subject, lifecycle, nonce and four events, and retains the registration in
`ordinary-state.nrt`. At height three a restarted peer can use that state and the next
proposal and parent wire. It checks the retained values against the parent World.

The profile requires an ordinary fresh owner, a supported scalar contract, empty
contract tables, and absence of a protected namespace policy. When the authority
has no direct alias management token and the role assignment table is empty,
the third instruction fails. The peer charges 576 gas across the three instructions
and discards registration writes and events. It declines unresolved permission
scopes. Generate a second stock capture with `DENIED --contract-no-grant` and pass
`--denied DENIED` to the comparison. The positive test also supports
`--contract-pointer-state`.

Before the alias check, stock Rust verifies the deployed image when the
first instruction runs. An entry that marks its hints complete must cover
every reachable syscall: a State read needs a `state:` key or the wildcard
in either list, a State write one in the write list, whatever name follows
`state:`. Otherwise the transaction is committed as rejected with
`InvalidParameter(SmartContract)` naming the lowest uncovered syscall, and
pays the same 576 gas. The peer scans the straight-line image of an
admitted deployment up to its first `CONTRACT_ABORT`, where Rust's
reachability stops, and commits that rejection. An image with any other
control flow, an unchecked literal stage or a syscall of a ledger, dynamic
or unregistered access class is refused locally (exit 40), because the
peer cannot name Rust's verdict for it. Capture
`HINTS/{empty,read-only,decoy}` with `--contract-hints KIND` and pass
`--hints HINTS` to compare both refusals and the deployment and calls of
the `decoy` hint.

Rust compares the code length with the custom parameter
`max_contract_code_bytes` before it verifies the image and checks
`max_cycles` against 1,000,000 after it; the peer commits both rejections.
`--contract-artifact KIND` captures every other artifact shape Rust's
verifier refuses or admits (code cap, cycle bound, literal tables, opcodes,
control flow, callables, fingerprints, DBG1, truncated and oversized images,
entry names, call inputs). `python3 tools/check_contract_artifacts.py PEER
ARTIFACTS WORK` classifies each capture as matched, a differing field, a local
refusal or a trap; the specification of `contract_context::deployment` lists
the shapes refused locally. `iroha3_peer artifact-gate DIR` admits one signed
image offline, and `python3 tools/compare_artifact_gate.py PEER IMAGES WORK`
compares it with Rust's verdicts for the images `--grammar-images OUT`
writes. A `HINTS/abort-tail` capture, when present, is compared as a
deployment only: its uncovered SET follows a `CONTRACT_ABORT`, so Rust
deploys it. Replay the pure deployment obligations with
`python3 tools/prove_contract_deployment.py --kamotsu PATH`. That command
elaborates every goal of the staged program first, about 19,700 goals.
`--stage DIRECTORY` writes the same package for a prover that elaborates
only the selected items' goals.

The cold archive test runs `execute-block` on the signed call proposal. It supplies
the code, manifest, signing frame, artifact key and subject binding under their
parent-height filenames in the input directory. Include
`<parent>.owner-account.bare` when the deployer's original account is not
already retained. A cold report at height three or later also needs
`genesis.wire` and intervening numbered wires before `parent.wire`. The operator
supplies the trusted parent header and World hashes. The peer reconstructs
transaction membership along that header chain. Normal voting also checks the
stored cursor, node arena and certified history.

The ordinary execution profile admits signed calls to registered Unit entries.
A block can contain up to 128 independently signed calls to the same two-
through eight-slot contract. Each call reopens the preceding transaction's
state and uses its own gas and output budget. A paid failure rolls back
that call's writes before the next call runs. A signed atomic Batch of up
to 128 contract calls to one such contract runs its calls in order, each
against the writes of the calls before it. As in stock Rust, every call
receives the full governed output ceilings and the signed gas limit less
the gas already used. The first failing call ends the Batch, discards
every write of the transaction and pays the gas of all calls it ran.
Single-slot contracts, mixed instruction/contract blocks, Batches with
native instructions and Batches across contracts require a separate
execution path for multiple calls. Guests can use baseline Int and Decimal
operations and declare one to eight durable scalars of type Int, Decimal,
Quantity, Bool, String, Bytes, Name or Unit. A contract with two to eight
scalar declarations can GET, SET and DEL each one. The peer authenticates
their original values or absence in the current World and publishes the
final changes after protected return and fee settlement. One-slot entries
also support HAS, LEN and prefix enumeration. A read-only Boolean-key map
can hold the same value types. COUNT and SCAN use the scoped physical
ordering, including lexical neighbours examined during traversal. A paid
trap discards all staged mutations and commits the fault site, typed
reason and fee.

Cold execution needs each scoped row original as
`<parent>.state-<lowercase physical key digest>.bare`, including the original
eight-byte value length. The sorted physical key vector opens the complete
table. A restarted worker verifies the retained originals against the parent
World and requires every scoped value in its bank. Records fit a 1024-byte
payload. The worker defers unsupported declarations, map writes, overlarge
books and calls outside the admitted instruction and workspace bounds.

Writable entries install the item and byte ceilings from the authenticated
parent parameters. Each syscall reserves the retained effect before staging
its mutation. A limit violation produces a paid fault and rolls back the
invocation. Pass `--output-limits DIRECTORY` to compare the certified
226-, 227- and 228-byte cases. Stock Rust labels the refused 226-byte
reservation 190. In the single-slot fixture each SET reserves its new
stored record plus 131 bytes, never offset by the predecessor, and a DEL
reserves 139. Pass
`--boundary DIRECTORY` to require the certified byte, deletion, gas and
arithmetic boundary captures with their exact decisions, charges and
fault sites. Produce each with
`MAKOTO_OUTPUT_BYTES=B MAKOTO_OUTPUT_ITEMS=I MAKOTO_CASES=GAS:DECISION,...`
and `makoto_certified_world_execution CAPTURES/NAME --contract-typed TYPE MODE`.
`MAKOTO_CASES` sets one signed transaction per height from three; the
limits are optional. The single-slot modes are `write`, `clear`,
`del-only`, `del-first`, `set-twice`, the funded fault modes and
`arith-divu`, `arith-rem`, `arith-remu`, `arith-divceil`, `arith-abs`,
`arith-divmin` and `arith-remmin`. The two-slot GET/SET fixture uses
`--contract-typed bool items-get N` for item caps of 1, 2 or 3.
The older `items` guest uses multi-slot HAS; with ivm fc2db52 the general
host runs it, so compare those captures with `--typed`. The certified multi-state modes are `multi-slots N` and
`multi-delete N` (two through eight), `multi-hints`, `multi-foreign-get`,
`multi-cycle`, and `multi-contract-abort`. Run the comparison with
`--typed CAPTURES --kamotsu KAMOTSU`. A capture listed with
`--refusal CAPTURE HEIGHT EXIT` is checked for that specific local status
and an empty publication directory. The nine-state deployment refuses at
height two (40), an oversized opening or record at height three (42),
and a malformed original authenticated by the World at height three (43).
Changed or missing evidence for the same cold execution refuses with 41.

The peer publishes cycle exhaustion, ABORT, invalid and missing Unit results,
scalar arithmetic traps and the certified staged numeric faults. The
undeclared CONTRACT_ABORT descriptor produces a metered NoritoInvalid
fault. Baseline ABI v1 allows all production pointer types. Invalid Unit
results trap at the return opcode inside the VM. The post-run
ReturnValidation path requires a broader result schema or host effects.
A single Boolean argument with its signed address, code hash, selector and
payload review is admitted for an entry returning Unit without retained
effects. The peer checks the registered schema, parameter name and value
against the original argument record. Run
`tools/check_contract_state.py PEER STATE_READS --typed CAPTURES --general-state --kamotsu KAMOTSU`
to require the full multi-slot fixture set, its exact gas boundaries and its
local refusal classes. Produce each capture with the stock dev-tools example
`makoto_certified_world_execution CAPTURES/NAME --contract-typed TYPE MODE [N]`.
For `slots-N` use `bool multi-slots N` (2–9), for `slots-TYPE` use
`TYPE multi-slots 2`, and for `delete-N` use `bool multi-delete N` (2 and 8).
For `items-N` use `bool items-get N` (1–3), for `batch-N` use
`bool batch-items N` (1–2) and for `batch-fail` use `bool batch-fail`.
The remaining modes use Bool except `large-open` and `large-set`, which
use Bytes. Prefix the mode with `multi-` for `fee-read`, `hints-gas`, `malformed-open`, `large-open`, `large-set`,
`cycle` and `contract-abort`. Use `multi-hints` for `narrow-hints`,
`multi-foreign-get` for `foreign` and the capture name itself for
`argument`, `map-write`, `block-calls` and `block-rollback`.

The certified `block-calls` and `block-rollback` guests exercise three
signed transactions in proposal order. Other argument lists, non-Unit
returns, records above 1024 bytes and map mutations remain outside the
profile. The `batch-fail` capture's second call runs out of gas after the
first call wrote both slots; the next Batch starts from the original
values.

The contract worker returns exit 40 for a verified unsupported shape,
41 when contract evidence fails authentication, 42 for a local deferral,
and 43 for a detected binding or publication invariant failure. Existing
structural and certificate checks keep their command status codes.

`SliceComplete` continues the guest instruction loop. The admitted body
ends in a protected return. Missing halt, fetch, invalid opcode, external
instruction and unknown syscall stops need a signed program that both
passes entry admission and reaches that stop in the stock Worker.
Generic-syscall policy and vector-mode or vector-length stops require their
corresponding instruction families. A memory fault, invalid register index
or a different protected return-integrity failure requires a certified
guest that reaches that operation, with the stock position and gas.
Workspace exhaustion and refused or omitted State openings are local
failures. The peer has no certified post-run `ReturnValidation` result for
a non-Unit schema or for rejected queued effects.

Generate the stock write, clear and
reserved fixtures under one directory with the corresponding
`--contract-state-write`, `--contract-state-clear` and
`--contract-state-reserved` example options. Pass
`--mutations DIRECTORY --kamotsu PATH` to the comparison to verify restart,
fee-paying rollback, inverse key edits and exact result commitments.

For typed comparisons, generate each child of a separate directory with
`makoto_certified_world_execution OUTPUT --contract-typed TYPE MODE [GAS ...]`.
Use each lowercase scalar type with `write`, `remove` and `scan`. The last
two start with extra rows in the trusted opening World. The comparison
uses the supplied World root for those cuts and checks that genesis-only
reconstruction refuses the extra rows. The stock worker signs and certifies
the deployment and its successors. Use `arithmetic` for Int or Decimal to
run the complete numeric family in one deployed call. Use `gas` or `scan-gas`
with failing budgets, and `wrong`, `native`, `bad-limit`, `bad-cursor` or
`wrong-scope` for typed refusals. For the three-page Bool guest, `bool scan-gas
998 84070 85514 85515 86958` reaches successive funding checks and `bool scan
86959` completes. Use `bool remove-gas 840 930 1020 1102` for rollback
followed by a funded deletion. Pass `--typed DIRECTORY` to the comparison to
replay these cuts with fresh processes, cold openings and altered retained data.

`contract-chain-id CHECKPOINT EVIDENCE_DIR HEIGHT` supplies the chain label authenticated by the checkpoint to the deployed guest. It checks the original Blob returned by SYSVAR_CHAIN_ID and reports the gas used. The stock CoreHost charged 134 gas for the test contract. A missing or changed label is refused. Replay the corresponding four-validator capture with `--chain-id`.

The `contract-boolean CHECKPOINT EVIDENCE_DIR HEIGHT` command checks a public Kotoage with one Boolean parameter and a Unit result. It binds the schema and parameter name to the authenticated predecessor's registered artifact. When the signed transaction contains review fields, the JSON object must name that parameter and its Boolean must match the original Norito argument record. The node executes that record through the metered argument table and compares the guest's retained r5 value before printing `Boolean HEIGHT IVM_GAS true|false`. The four-validator comparison guest returns Unit for true. It faults on false, and the capture also exercises mismatched and missing review payloads. Run `check_contract_context_replay.py --boolean` with this capture.

The `contract-identity CHECKPOINT EVIDENCE_DIR HEIGHT` command checks the deployed address and entrypoint retained in guest registers r5 and r6. The invocation signs the address, code hash and selector. The predecessor World binds the address to that registered program. Both returned values must be complete Blob TLVs at distinct addresses. The receipt prints the height and metered IVM gas followed by the 60 address bytes and the selected entrypoint bytes. The stock guest compares each Blob against its independently embedded expected literal. The stock capture also queries the account-signed Torii simulation against the registered H2 state.

## Verify a retained confidential proof

`verify-confidential` checks a canonical Rust proof envelope and the selected compiled verifier key against an independently supplied public column. Supply the exact backend labels from the proof and key containers and the canonical Vesta parameters for the selected relation. Use degree 13 for `transfer`, `full` and `change`, and degree 12 for Kaigi `authorization` and `usage`. A successful check prints `verified` and exits zero. Invalid evidence exits 3 and a file or argument error exits 2.

```sh
iroha3_peer verify-confidential transfer pipa-r/pasta transfer.envelope pipa-r/pasta transfer.carrier transfer.inputs vesta-k13.params
```

`proof-receipt CHECKPOINT EVIDENCE_DIR VESTA_PARAMS [HEIGHT]` audits the stock generic `VerifyProof` instruction at a specified height of at least 3. The default is the checkpoint's immediate successor. Supply canonical `H.wire` files for all successors through the target. For the target and its predecessor supply both `.world.nrt` snapshots, the predecessor's `.registry.bare` and the target's `.receipt.bare`. Include the predecessor's `.wire` when it is the starting checkpoint. Use decimal heights in filenames. The registry original is the complete hashed-key-ordered compact vector of verifying-key IDs and records. One signed-genesis checkpoint can authenticate a sequence of audits, including any intervening committee elections.

The node checks the successor's BLS CommitQC, both parent hashes and the executed block commitment. It requires a signed transaction creation time strictly earlier than the block timestamp, selects the original instruction from the single applied transaction, authenticates the signed account’s registration and the Initial executor in the predecessor World, proves the registry entry and prior absence of the proof ID, runs its selected verifier and compares the complete retained record with the successor World. A match prints `Verified HEIGHT` or `Rejected HEIGHT` and exits zero. A missing or inconsistent record, wrong verification parameters or a bad certificate exits 19. The command covers a single-instruction external transaction and the five native PIPA-R relations. Transaction fees, permission checks and automatic pruning remain part of full State replay.

The command checks the retained relation offline. Ledger execution separately selects an active registry record, enforces permissions and records a successful proof. The peer continues to declare its capabilities through the authenticated profile. [Node conformance check](../../../iroha/tests/interop/makoto/check_confidential_proofs.py) · [Confidential protocol boundaries](../../../iroha/specs/confidential_assets.md)

## Build

On arm64 macOS, install OpenSSL 3.5 or newer and follow the [repository build instructions](../../README.md#build) to build the validator compiler with `os_bls_partial` and stage the blst C library. Set `MAKOTO_BLST_PREFIX` to the absolute staging directory containing `include/blst.h` and `lib/libblst.a`.

The repository check builds the peer from the selected library commits under `target/check`. If your working directories in `libraries/` already contain those revisions, you can also build and test the peer directly from the repository root.

```sh
.toolchain/target-observer/release/kamotsu --package bins/iroha3_peer build
.toolchain/target-observer/release/kamotsu --package bins/iroha3_peer test --native
```

The first command writes the checked executable to `bins/iroha3_peer/target/debug/iroha3_peer` with runtime safety checks at each fault site. The second runs the tests and examples in the interpreter and compares each result with native execution.

Before committing, run [`tools/check.sh` with the validator revisions](../../README.md#build) to check both node packages independently of local library changes. [Toolchain notes](../../docs/PARITY.md#toolchain)

## Bootstrap

Enroll a dedicated observer identity for transport on a permissioned network. The native peer can prepare its checkpoint and public connection profile directly from the operator’s inputs. Set `peer=bins/iroha3_peer/target/debug/iroha3_peer` from this repository's root. Keep the 32-byte raw BLS signing key for this observer in an owner-only file.

For each source, provide the observer-role configuration, original signed genesis, trusted SHA-256 of that file and the source's 48-byte BLS public key in hexadecimal. The configuration must identify that source as a trusted peer. The peer resolves inherited configuration files and checks the configured genesis hash and issuer against the original. Give each source a separate output directory.

```sh
mkdir primary
"$peer" peer-profile "$OBSERVER_TOML" "$SIGNED_GENESIS" "$SIGNED_GENESIS_SHA256" \
    "$REMOTE_BLS_KEY_HEX" "$POLICY_JSON" primary
```

Use `primary/peer.profile` with `sync` or `follow`. The policy JSON carries the deployment's `nexus_policy` and the release's `confidential_policy` (32-byte hexadecimal digests), `host_profiles` (up to eight distinct 32-byte hexadecimal identities), `rules_version` (an unsigned 32-bit integer), and `sm_enabled` (a boolean). Obtain these public inputs through the deployment and release owners. These inputs pin the remote validator. The observer constructs and checks its local release features independently. The output contains only public connection data. The command preserves any existing profile.

For an independent Rust export, the checkpoint exporter reads canonical validator Kura records to authenticate the genesis result and its first certified successor. Use height two for the minimum initial interval. The Rust profile exporter can also prepare the observer's signing key from its local configuration. Run these commands from the Rust checkout `../iroha`.

```sh
scripts/cargo_fast.sh --stable-local-metadata --incremental -- build --locked -p iroha_core \
    --example makoto_peer_checkpoint --example makoto_peer_profile

target/debug/examples/makoto_peer_checkpoint \
    --genesis "$SIGNED_GENESIS" --genesis-hash "$GENESIS_HASH" --chain-id "$CHAIN_ID" \
    --store "$VALIDATOR_KURA" --last-height 2 > checkpoint.json
target/debug/examples/makoto_peer_profile \
    "$OBSERVER_TOML" "$SIGNED_GENESIS" "$REMOTE_BLS_PUBLIC_KEY" peer.profile observer.key
```

To check a genesis checkpoint directly in Makoto, obtain the SHA-256 digest of the complete signed genesis file from the trusted operator. Run the following on the observer machine.

```sh
"$peer" genesis-roster checkpoint.json genesis.signed.nrt "$SIGNED_GENESIS_SHA256"
```

This command compares the height-one header, ordered BLS keys and original proofs of possession against the checkpoint. It reconstructs the Global initial epoch from the signed consensus metadata, election policy, roster and RS16 layout, then checks the epoch context ID and its inclusive last height. The checkpoint’s execution result remains a separate trust input. Append the operator's independently trusted Ed25519 genesis public key as 64 hexadecimal digits to verify the single index-zero header signature, every transaction's authority and genesis-domain signature, and the ordered transaction Merkle commitment. It prints the number of verified seats. The digest is the SHA-256 of the file, distinct from the Iroha genesis header hash. Use `checkpoint-at` to authenticate subsequent authority changes from the trusted checkpoint.

Makoto can also create the height-one checkpoint directly. Obtain the original signed genesis, its SHA-256, its Ed25519 issuer, the chain label and the trusted height-one execution result through your deployment’s trust channel. The execution result binds the parent of the first certificate the observer accepts. Supply the optional I105 chain discriminator when required for State reads.

```sh
mkdir genesis-checkpoint
"$peer" genesis-anchor genesis.signed.nrt "$SIGNED_GENESIS_SHA256" "$GENESIS_RESULT" \
    genesis-checkpoint "$CHAIN_ID" "$GENESIS_ED25519_KEY_HEX"
```

Use `genesis-checkpoint/checkpoint.json` with `sync`, `follow` or `replay`. The peer writes the file once and preserves an existing anchor.

Copy the checkpoint, public profile and owner-only observer key to the observer machine. The key contains 32 raw bytes and must be readable only by its owner. These files are local runtime inputs. At genesis, the checkpoint's `block_hash` also pins the original Iroha header for the first P2P block. A separately trusted checkpoint above genesis requires an `iroha_block_hash` alongside the Sumeragi core `block_hash` to bind both parent links.

### Follow executed blocks through the signed Torii block stream

An account with `CanReadAllLedgerData` can follow a stock Rust validator’s executed blocks. The native node receives sequential blocks over one authorized WebSocket. Supply the network-bound checkpoint, a writable archive directory and an owner-only file containing the account's 32-byte Ed25519 seed. The node signs the WebSocket upgrade for `/v1/blocks/stream` against the checkpoint’s network and subscribes at the first missing height. It reads consecutive blocks on the same connection and reconnects at the first undelivered height. The validator checks the account’s ledger-read permission before each block. Use HTTPS for remote origins and HTTP for literal loopback. The target is a decimal height or `forever`.

```sh
mkdir wire-archive
"$peer" follow-wire checkpoint.json wire-archive "$TORII_ORIGIN" "$READER_SEED_FILE" 193 "$SECOND_TORII_ORIGIN"
"$peer" replay-wire checkpoint.json wire-archive 193
```

The follower verifies the original Iroha and Sumeragi parents, the BLS CommitQC under the current committee, and the complete executed block commitment before publishing a height. The peer checks each committee member’s proof of possession when it installs a checkpoint or a certified election. It retains the decoded public keys in memory and verifies each later signature against the exact roster, epoch and signer bitmap. On an epoch boundary it verifies the election carried in the certified result and installs the new roster for the next height. Each `H.wire` file is synced and published without replacement before its receipt is printed. Restarting from the same checkpoint rechecks archived files and resumes signed reads at the first missing successor. A corrupt cached block stops the follower. `replay-wire` reads the archive offline. This route verifies finalized execution commitments. SoraNet peer admission, RS16 row acquisition and local re-execution have separate checks.

Supply additional Torii origins after the target to enable failover. The node retries a temporarily unavailable source at the next configured validator. An authorization denial or invalid block stops delivery. An individual validator’s durable wire can carry a different valid exact-quorum signer set for the same certified block and result.

To continue from a shorter archive, export a checkpoint at a height the node has verified. The output directory must exist. It can be transferred through the operator’s trusted channel.

```sh
mkdir cut-128
"$peer" checkpoint-wire checkpoint.json wire-archive 128 cut-128
"$peer" replay-wire cut-128/checkpoint.json wire-archive 193
```

### Derive a later trusted checkpoint

A local operator can advance an existing trust anchor offline from the native observer journal. Create an empty destination directory and run the following command.

```sh
mkdir next-checkpoint
iroha3_peer checkpoint-at checkpoint.json history 128 next-checkpoint
```

The peer verifies every intervening block and stores `next-checkpoint/checkpoint.json` with both header hashes, the execution result and the successor committee's original BLS keys and proofs of possession. At an epoch boundary the journal must also contain the next record with the outgoing committee's certified handoff. If an initial genesis checkpoint omits the chain label, pass its public UTF-8 label after the output directory. The peer checks the label and genesis hash against the existing global instance. An existing destination file is preserved. To restart at the derived height, give the new checkpoint a journal containing just its successors.

### Follow multiple validators

Export a public profile for each trusted validator using the same observer configuration and that validator's BLS public key. Pass one Torii origin per profile when using more than one. All profiles must name the same observer and network, and each must pin a different remote identity. Up to 31 validators can be configured. For example, use the following with a second validator available for failover.

```sh
iroha3_peer follow checkpoint.json history forever primary.profile observer.key "$PRIMARY_TORII" alternate.profile "$ALTERNATE_TORII"
```

The follower moves to the next profile after a retryable connection or availability failure and backs off after trying all profiles. On an epoch transition it fetches the outgoing result from the active validator's Torii origin. Each connection resumes at the last verified, persisted height. Invalid certificates and invalid committee transitions stop the follower.

### Start at a later certified height

On the trusted machine, export height `N` from a validator's canonical Kura store with the exporter built above in the Rust checkout. The exporter verifies the signed genesis against the independently supplied deployment hash and verifies every certificate through `N`. It takes the next committee, its BLS proofs of possession, and its authorized interval from the checkpoint block's certified schedule. This also works at the last block of an epoch.

```sh
target/debug/examples/makoto_peer_checkpoint \
    --genesis "$SIGNED_GENESIS" --genesis-hash "$GENESIS_HASH" --chain-id "$CHAIN_ID" \
    --store "$VALIDATOR_KURA" --anchor "$N" --chain-discriminant "$I105_PREFIX" > late-checkpoint.json
```

Distribute the checkpoint through a trusted channel. It pins both original header hashes, the execution result, the Global instance, the deployment's genesis hash (`genesis_hash`), and the UTF-8 chain label encoded as hex (`chain_id_hex`). Makoto derives the Global instance from the last two fields before signing State reads or evaluating transfers. An existing later checkpoint with only the two header hashes, result, instance and committee supports ordinary P2P sync and replay.

Use an empty history directory for a new observer. For offline replay, use a directory containing the contiguous `.sync` records **after** height `N`. An evidence read at `N` needs no successor records. The peer verifies the executed block's Iroha header, Sumeragi header and result against that checkpoint before using its State root. `follow-evidence` may start at `FROM=N`, `lookup-state` may read height `N`, and the opening parent of `transfer-effects` may be `N` or a later certified height.

The [late checkpoint comparison](../../../iroha/tests/interop/makoto/check_late_checkpoint.py) takes a four-validator transfer capture, a scoped checkpoint at its opening parent and a scoped checkpoint from another deployment. It compares the native successor receipts with Rust and checks that swapping either header hash, the execution result or the deployment prevents an evidence receipt.

## Run

```sh
peer=bins/iroha3_peer/target/debug/iroha3_peer
"$peer" sync checkpoint.json ./observer-history "$TARGET_HEIGHT" peer.profile observer.key "$TORII_ORIGIN"
"$peer" replay checkpoint.json ./observer-history
```

`sync` first reverifies the existing records. It then requests one height at a time and prints `certified`, the height, and the 32 decimal bytes each of the block hash and execution result after durable publication. `follow` takes the same arguments and retries idle or interrupted exchanges with bounded backoff through the specified height. `replay` needs only the checkpoint and history directory. Use `forever` in place of the target height on `follow` to keep the same process waiting for new blocks across idle periods and reconnects. Stop the process to end the watch. A restart rechecks the durable archive and resumes from its last verified height. Both live modes require the pinned source's supported first-release SoraNet profile.

The observer verifies the exact-quorum BLS CommitQC and each signed availability row. It reconstructs proposals up to 16 MiB as soon as each stripe supplies any k distinct verified rows, each up to 256 KiB. The interpolation basis can vary by stripe. Every recovered row must match its signed commitment, and additional received rows must satisfy the same codeword. On a persistent connection, the peer checks remaining rows for the completed height against its original manifest. Rust can also deliver queued rows from an earlier request after a reconnect. During a live download, the observer skips up to 4,096 well-formed rows for another height of the same consensus instance. Only verified rows for the requested height enter its archive. A conflicting block hash or invalid row at that height fails verification. It checks padding, the committed payload hash, the versioned Norito block frame, and the original Iroha header ancestry before publishing the archive. Local history stores the original frames used for acquisition followed by the reconstructed proposal. Replay verifies every recorded frame, the exact body boundary and the final byte count.

When multiple profiles are configured, each verified row is staged with the identity of the pinned peer that delivered it. A later connection first verifies its own CommitQC and complete signed manifest against the active checkpoint authority. It can then reopen rows for that same certified cut. Reopening checks the staged original, its commitment, its source and its scope. Overlap from a different connection contributes one row. The published archive includes a local source map keyed by actual row index, and replay compares it with the received originals. The map records the authenticated transport peer observed by this node. The availability signatures identify the block proposer and commit to the row bytes. A process interrupted below threshold can resume using the same history and configured peers.

At the last height of an NPoS epoch, the outgoing committee's verified CommitQC fixes the execution-result hash. Before requesting its successor, the observer retrieves the original result from the validator's Torii finality bundle and checks it against that hash. It verifies the successor context, interval and BLS proofs of possession, then uses the authorized roster to verify the next block. The first record of the new epoch includes the original boundary result so offline replay can repeat the handoff. Supply a Torii origin such as `https://validator.example` or `http://127.0.0.1:8080` when syncing across epochs. Block and row traffic uses the pinned P2P peer. The observer can independently evaluate the ordinary transfer balance effects described below. Full transaction admission and State execution remain open.

## Capture execution evidence while following the chain

An observer with full-ledger read permission can collect the executed block, certified World snapshot, opening asset and fee definitions, fee balances and governance parameters itself. Provide a separate, owner-only file containing the 32-byte Ed25519 seed for the authorized reader. The observer derives the account address and signs each request for its checkpoint's deployment. The BLS peer identity continues to authenticate P2P traffic. Use HTTPS for a remote Torii origin or HTTP on literal loopback.

```sh
mkdir -p ./evidence
"$peer" follow-evidence checkpoint.json ./observer-history "$THROUGH" peer.profile observer.key \
    "$TORII_ORIGIN" ./evidence reader.seed "$FROM" opening.json
```

Set `THROUGH=forever` to keep collecting each new certified cut until the process stops. Start the command before the first requested cut advances. The native process syncs blocks over P2P, verifies finality, then fetches and checks the originals for each height from `FROM` through `THROUGH`. On restart it verifies existing history and evidence. Each `evidence H` receipt follows durable publication of the verified files for that height. With `opening.json`, `FROM` must be its parent height. At that height the peer also uses signed Norito queries for the asset definition and governance parameters. It checks both originals and the selected opening holdings against the certified World. It also queries the fee asset definition and every selected fee-currency holding, including absent holdings. Omit `opening.json` to collect just blocks and Worlds.

Append a second `PROFILE TORII_ORIGIN` pair after the opening JSON to enable native evidence and P2P failover. Use a literal `-` in place of the opening file when collecting only blocks and Worlds with alternate peers. The node validates every profile against the observer identity and genesis network before acquiring any cut. For each height it tries each paired Torii origin, beginning with the connected validator, and applies the same checkpoint, result and State checks to every answer. A cached original that disagrees with those checks still stops the read. An unavailable World remains at its height for up to eight acquisition rounds. Run `check_transfer_state.py --evidence-failover` to follow a healthy primary P2P validator while its Torii endpoint is unavailable. The same test then starts from an empty journal with both primary endpoints unavailable and compares the final cut obtained from the alternate validator.

For an already-synced height, run `"$peer" fetch-evidence checkpoint.json ./observer-history "$HEIGHT" ./evidence "$TORII_ORIGIN" reader.seed`. This command also accepts the opening JSON as its last argument. The raw block route serves historical heights. The resource-names route serves the current certified World. A late observer can use a previously archived matching World. A missed cut without such an archive stops evidence capture. Ordinary P2P block sync works independently of World acquisition.

## Verify keyed State rows

For a certified Global block whose governed selection uses keyed State commitments, the peer can fetch and verify a batch of 1–32 rows in one signed request. Use an independently authenticated selection and table directory for that height. The selection file contains the raw 32-byte commitment profile ID followed by the raw 32-byte State schema ID. The directory file contains the canonical bytes of the selected State table directory. Supply one table tag and key file per row, in strictly increasing order of (table tag bytes, raw key bytes). Each tag can contain up to 256 bytes and each key up to 4,096. A cell uses an empty key file. The complete signed JSON body must fit within 64 KiB.

```sh
"$peer" lookup-state checkpoint.json ./observer-history "$HEIGHT" ./evidence "$TORII_ORIGIN" \
    reader.seed selection.bin directory.bin world.accounts account-key.bin world.assets asset-key.bin
```

The same native peer can export the selected directory from the canonical Rust deployment bundle. Obtain the raw 32-byte schema pin independently from the deployment authority for the certified height. The command checks the keyed profile and each selected storage definition, then atomically creates `directory.bin` in the supplied directory. Pass a fresh destination. Invalid input leaves the directory unpublished.

```sh
mkdir -p selected-schema
"$peer" keyed-directory schema.pin schema.bundle.nrt selected-schema
```

The peer verifies the P2P history, binds the executed block to its certificate, and checks the signed Torii response against the original Iroha block hash, certified State root, selected directory and each requested position. It publishes one archive and prints receipts in input order after every row authenticates. A verified membership prints `row HEIGHT present OFFSET LENGTH`. The offset and length select the original value bytes in the archived proof, including an empty value. Verified absence prints `row HEIGHT absent`. The archive uses `HEIGHT.DIGEST.row.nrt`. For one row the lowercase BLAKE2b-256 digest covers the two-byte little-endian table length, table bytes and key bytes in order. For a batch the digest covers the exact canonical JSON selector sent to Torii. The same command on a cached cut rechecks the evidence. Stock Torii issues a new proof for its current certified keyed-State tip. A baseline World cut or a proof for a different cut cannot produce a row receipt.

## Replay ordinary transfer effects

The native peer verifies a proposed opening balance table and the subsequent transfer effects against the World roots certified by the validators. Use a trusted checkpoint at or before the opening parent and a contiguous P2P archive from its successor.

With the ordinary Log candidate, the same command can replay ordinary Log instructions alone or alongside asset operations. A Log leaves business balances unchanged and costs eight gas plus one gas per UTF-8 message byte. A later instruction failure rolls back business balance changes. A charged rollback debits the fee from the opening balance. A message beginning with `iroha:retail_fee:assessment:v1:` requires the deferred retail assessment context and stops this replay. [Candidate revisions and Rust comparisons](../../docs/PARITY.md#first-release-interoperability-checks)

```sh
"$peer" transfer-effects checkpoint.json ./observer-history "$THROUGH" opening.json ./evidence
```

The opening JSON identifies the certified parent with `parent_height` (at least 2), `parent_hash` (the Sumeragi core hash) and `parent_result`. It selects one asset definition UUID (32 hex digits), a `max_scale` from 0 through 28 and up to 128 distinct Ed25519 accounts. Each entry contains its public `key` (64 hex digits) and expected `balance`, either a canonical decimal string or `null` for an absent holding.

When the issuer names individual subjects, export the trusted bootstrap with `--chain-discriminant N` using the network's configured I105 prefix. The exporter records this operator-selected address setting alongside the genesis proof. A checkpoint without the setting can evaluate policies with empty binding tables.

The following originals in the evidence directory can come from native capture or an existing archive. The peer accepts up to 64 MiB per local evidence file. The network reader accepts the stock 128 MiB resource-names carrier in two segments and extracts a World of up to 32 MiB and 262,144 rows. Validators running the baseline LtHash16 World profile can produce them. The complete snapshot includes key and value hashes for the whole ledger, so obtaining it requires full-ledger read access.

| File | Contents |
| --- | --- |
| `parameters.bare` | Canonical complete bare Norito Parameters at the opening parent. Each transfer-only successor must preserve the same World cell. |
| `definition.bare` | Canonical bare Norito asset definition at the opening parent. Each selected height preserves its precision and policies. When the asset is also the fee currency, the same definition records business minting, holder burns and direct fees. |
| `fee-definition.bare` | Original fee asset definition. The World stores its primary alias separately. Replay checks the canonical stored definition and updates its total supply after instruction execution and the direct fee burn. |
| `fee-holdings.json` | Array of fee-currency holdings in the selected account order. A decimal string denotes a holding and `null` denotes an absent row. The World authenticates both cases. |
| `H.wire` | Canonical executed Rust `SignedBlockWire`, including the CommitQC result preimage, for each decimal height H from the opening parent through the target. |
| `H.world.nrt` | Complete canonical `WorldStateSnapshotV1` at the same height. The peer requires the frozen baseline schema. |
| `H.contract-keys.bare` | Original compact `Vec<StatePath>` from the signed resource-names response. For ordinary mint and burn replay, the peer authenticates every distinct ordered path and the table's exact size against the World. The archive supports 498 paths in a 1 MiB original. Ordinary mint and burn replay supports 497 paths, the Global root with the recommended RS16 layout, lane zero alone and the baseline runtime selection. |

For each verified height, the peer binds the original executed block to the result digest in its independently verified P2P certificate. It rebuilds the World root from every entry, then checks the definition, account membership and each selected holding, including absence. For the transfer heights it also checks the ordered input root and network transaction outcomes. A receipt is released only after the local debits, credits and rollbacks match those outcomes and the certified closing balances. A failed height leaves earlier verified receipts usable.

The executable supports ordinary public-lane transfers in a transparent global asset with a single Ed25519 source authority. It checks the definition owner's usage policy. For an empty subject table it admits ordinary transfers when bindings are optional and rejects them when bindings are required. For explicit subjects, it checks canonical I105 keys against the trusted checkpoint's `chain_discriminant`; each required participant must have a neutral binding. Restricted bindings and subjects outside the selected account set stop replay. The fee currency can be the transferred asset. When the currencies coincide, the peer requires consistent opening holdings and definition originals, applies the transfers first and burns from the resulting payer balance. If the transfers leave too little to burn, it rolls them back and charges the original balance. It verifies the signer, signed cap, governed currency and rates, metered bytes, instruction count and gas. It debits the fee payer and reduces the fee asset’s total supply for both successful transfers and charged rollbacks. It verifies the resulting fee balances and complete asset-definition row against the next World before reporting the height. For overdrafts, fee-custody shortfalls and missing issuer bindings, the certified rejection must identify the locally computed cause. The transfer projection assumes no other effects on the selected holdings. It stops when a block falls outside this set or its execution disagrees with certified State. Sponsor payments, restriction-aware permissions, triggers and IVM execution remain open. The [four-validator comparison](../../../iroha/tests/interop/makoto/check_transfer_state.py) obtains the originals and compares the peer's receipts with Rust.

### Supply changes for an ordinary Global asset

The same command decodes a signed `Mint<Quantity, Asset>` by the selected definition owner and a signed `Burn<Quantity, Asset>` by the holder or definition owner. It stages all instructions in a transaction together. A full block must match the Rust receipts, the selected closing balances, the complete definition with the computed total supply, and the independently computed fee balances and burn. Supply changes require a transparent asset and an existing selected account. Minting requires infinite mintability. The current burn path accepts a nonzero quantity. When issuing or burning the governed fee currency, the peer applies the business instructions and then deducts the fee from the same holdings and supply. If the fee exceeds the resulting payer balance, it rolls back every business instruction and deducts the fee from the payer's pre-transaction balance.

Set `"capture_permissions": true` in the opening JSON to capture delegated mint and burn authority. The native observer reads original signed blocks from stock Torii, re-encodes direct grant sets and registered roles with their permission epochs, and proves the candidates against the exact certified World. The archive stores `H.roles.bare` and `H.permissions-<keyhex>.bare` for each selected account. A later cut first checks the preceding height for a complete original. When a height is missing, it scans the archive filenames and selects the nearest earlier original for that subject, including a distant trusted checkpoint. If its hash still matches the selected World, it can be reused immediately. Otherwise the observer resumes from that original and streams every subsequent executed block. A cold archive streams from genesis through the selected height. For blocks with a mint or burn, the observer checks each captured operation against the signer’s direct permissions or role assignments in the preceding State. Mint, burn and transfer grants are distinct even for the same signer and holder. Transfer-only blocks skip this supply check in `transfer-effects`. Candidate reconstruction covers Ed25519 direct grants and revocations, role registration and removal, and permission changes on registered roles. The observer reads each block at its declared height and applies changes only for successful network transactions. Surviving role grants retain their original epochs. Each set or role table has a 511-row, 1 MiB limit. The reconstruction reuses a single 64 MiB block buffer and fixed 1 MiB workspaces. Cold reconstruction requires one historical block read per height for each affected subject. A change outside this instruction projection requires the exact typed original for that cut. The native reader authenticates supplied originals under the same rules. Stock JSON roles omit grant epochs, and the public account-permissions collection returns effective permissions. Neither collection is used as a direct State original.

The four-validator late-permission test transfers through H64, changes a direct grant and a registered role at H65 and H66, and submits a grant mutation followed by an oversized burn at H67. The stock fee custody check rejects the transaction. For each selected height it checks cold or resumed native acquisition, restart, exact signed transaction results and the complete State originals. The final sparse-archive check starts from H2 role and permission originals with the first two blocks pruned. The separate `--foreign-role` run verifies that modifying a role held by another account rolls back a preceding revocation. [Late-permission test](../../../iroha/tests/interop/makoto/check_late_grants.py)


For a supply block at height `H`, retain `(H-1).contract-keys.bare` from the signed resource-names response alongside the preceding World. The peer authenticates the native Initial executor, the baseline runtime selection, the Global route, the complete contract key set and the ordinary custody configuration against that root. Each mint destination must have the exact default account value at the predecessor. The output prints `mint`, `burn` or `asset-effects` for mixed transactions, followed by the selected and fee holdings, `asset-supply` and `fee-supply`. Use `check_transfer_state.py --supply-operations` for a distinct asset, or `check_transfer_state.py --fee-asset-supply` for the governed fee currency.

## Execute an ordinary instruction batch

`iroha3_peer execute-instructions INPUT_DIR NETWORK_ID PARENT_WORLD_ROOT PARENT_IROHA_HASH HEIGHT [OUTPUT_DIR]` authenticates the predecessor, checks the signed proposal, executes supported Global asset instructions and direct fees, and prints one decision per transaction and the resulting World root. Supply the network and both parent identities from the trusted parent cut. If an output directory is supplied, the peer durably creates `instruction-world.nrt` before emitting its receipt. An existing file is preserved.

The input directory contains `block.nrt` (the proposal), `opening.nrt` (the complete predecessor World), and the original ledger values in `opening.json`, `definition.bare`, `fee-definition.bare`, `parameters.bare`, `contract-keys.bare` and `fee-holdings.json`. The World root authenticates these ledger claims. The instruction phase covers ordinary Log, asset transfer, mint and burn with a shared or distinct fee currency, including rollback and zero-balance deletion.

Run the signed Rust handler comparison from the node checkout with `python3 tools/check_instruction_world.py --oracle /path/to/makoto_world_execution`. Build the Rust example from the matching review branch with `cargo build -p iroha_core --features dev-tools,iroha-core-tests --example makoto_world_execution`.

Use `execute-scheduled` with the same arguments and the additional predecessor original `consensus-schedule.bare` to include an ordinary three-ready-slot consensus window. With an output directory, this mode publishes `scheduled-world.nrt`. The scheduled and instruction entry points check block-local transaction hash uniqueness, creation times and TTLs against authenticated Parameters. The scheduled result is an intermediate input to validator execution. Additional native effects at election boundaries, execution witness generation, complete transaction admission and vote production require their own checks.

Run `python3 tools/check_certified_world.py --oracle /path/to/makoto_certified_world_execution` for the two consecutive certified Rust blocks. Both Rust examples run entirely in process. Use the [validator build](../../README.md#build) for the comparison.

### Resume from locally executed State

`execute-block INPUT_DIR NETWORK_ID PARENT_WORLD_ROOT PARENT_IROHA_HASH HEIGHT [OUTPUT_DIR [PARENT_STATE PARENT_MEMBERSHIP]]` executes the supported transfer and insufficient-balance burn event paths. It checks both the signed proposal and the authenticated parent Iroha header in `parent.wire`. At height two, the signed genesis supplies the starting transaction-membership inventory. The peer emits the ordered event count/root, World root, transaction decisions and transaction-membership commitment.

With an output directory the peer publishes `ordinary-state.nrt` as one complete local file. It contains the World snapshot, asset and fee holdings, definition originals, live parameters, contract keys, the retained schedule and the transaction-history cursor and node bytes. At the next height pass this file and the independently retained parent membership commitment. The input directory then needs only `block.nrt` and `parent.wire`. Every typed holding and definition is reauthenticated against the trusted World. The local file stages an execution candidate. Finality still requires the remaining native result commitments and a certificate for the actual block.

## Reproduce the comparisons

`../iroha/tests/interop/makoto/check_native_peer.py` provisions four disposable validators, runs the checked-native node and compares the resulting block hash and certified execution result against each validator's Kura. It exercises restart, keyless offline replay and rejection of damaged history. Pass `--failover` to exercise a second pinned validator while the primary endpoint is offline. Pass `--continuous` to keep the same process across the idle tip and the next block. Pass `--npos-epoch-blocks 8` to follow a short signed epoch into its successor. The default workload submits 900,000 bytes of signed transaction metadata. For a near-limit block, build the Rust SDK example `makoto_block_workload` and pass `--wire-load-bytes 16711680`. The comparison checks the payload length reported by all four Kura stores. Use `--help` for the binary paths. Python orchestrates this test. A running observer uses the Makoto executable directly.

The [eight-process Rust comparison](../../../iroha/tests/interop/makoto/README.md#live-four-to-seven-to-four-sync) starts from a four-seat genesis, follows seven seats from height 129 and returns to four at height 193. It compares each of the 192 native P2P receipts with independently verified Rust Kura and replays the history offline. The [later-checkpoint rotation test](../../../iroha/tests/interop/makoto/check_late_rotation.py) verifies the same archive from checkpoints immediately before and at both committee handoffs.

The fixture tests in `../iroha/tests/interop/makoto/check_peer.py` feed deterministic wire messages to the byte-stream verifier via `sync.py` and the Rust transport example. The trusted checkpoint selects the certificate encoding on every exchange, including offline restart. With no `wire_profile`, the original one-byte roster count follows the five layout words. With `"wire_profile": 2`, the adapter inserts `00 02` before that count to select counted BLS signatures. Zero cannot be a committee size. Both the adapter and worker refuse unknown profiles. The profile is local to the bootstrap stream and leaves peer messages and stored records unchanged.

Run `python3 bins/iroha3_peer/tests/check_sync.py --binary "$PEER"` from the repository root for an offline check. It uses the signed H2 certificate and manifest in `fixtures/native-finality`, changes only the signature wrapper for the historical case, checks that each profile requests rows, and verifies rejection of swapped encodings before any rows are requested.

### Reconstructing the genesis World

`genesis-world SIGNED_GENESIS DEPLOYED_HEADER_HASH OUTPUT_DIR` executes the ordinary Global genesis and publishes its canonical `opening.nrt`. The deployed header hash comes from the network's trusted genesis checkpoint. The command verifies the issuer, transaction signatures and BLS committee proofs and prints the 32 root bytes in decimal order.

For ordinary validator commands, pass `genesis` as `GENESIS_WORLD_ROOT` to derive the initial World, schedule and parameters directly from `GENESIS_INPUT/parent.wire`. A hexadecimal root adds an independent equality check. When present, `opening.nrt`, `consensus-schedule.bare` and `parameters.bare` must agree byte for byte. Keep the genesis checkpoint and `genesis-amx.bare` for first-round authorization.

The supported genesis uses one Ed25519 issuer, immediate BLS validator registrations, Global single-key accounts, transparent asset definitions, initial minting, ownership transfers and direct permission grants. Every issuer transaction in this projection carries a strictly increasing numeric `tx_sequence`. The reconstructed World includes the native runtime catalog, initial schedule, SNS policies and ownership records, permission and consensus indexes, and the resolver checkpoint.

### Building and authoring an ordinary proposal

`sign-pulse GENESIS_INPUT GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR HEIGHT CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR` publishes `partial.nrt` for a mandatory Global pulse. Build with the checked Makoto host that supplies `os_bls_partial`. This path covers the retained four-seat, threshold-two session. The zero-based CLI seat selects a validator public key. The signer resolves that key in the authenticated DKG order and checks its indexed participant digest and opening. Rust binds the ordered roster hash, so an election that reorders the same validators cannot reuse the session. The peer restores the certified parent and its execution result, checks the active DKG session and latest cursor against its World, then derives both hash-to-curve statements locally.

Provision the existing private one-key vote store under exclusive ownership. Its `beacon.share` holds the three 32-byte canonical big-endian share scalars in s, r, u order. Its 476-byte `beacon.record` contains a little-endian u64 height, 32-byte statement digest, 32-byte owner, 372-byte public frame and SHA-256 of the first 444 bytes. Initialize height, digest and frame to zero. Compute the owner as SHA-256 of the following concatenation, without lengths.

- ASCII `iroha.makoto.global-share.owner.v3` followed by NUL
- installed store ID (16 original bytes), instance (32), validator public key (48)
- active session ID (32), transcript hash (32), one-based DKG index (one byte)

Use owner-only regular files in the protected directory. Sync both files and the directory at provisioning. The journal must share the vote store's single-writer, durable, rollback-protected lifecycle. Restoring a fresh initial record over an existing one discards signing history. The command refuses a missing record. All local writers must honor `signer.lock`.

The signed message binds the finalized parent’s Core hash, execution result and Iroha header. All proposal views over that cut share one pulse. Changing the parent changes the statement. Two other validators can complete the pulse while a local signer is offline.

Under `signer.lock` the peer checks the vote history and local validator. The host checks the opening and computes the entire proof with masks bound to the canonical statement and fresh salt. The peer verifies both public equations before installation. The pure journal transition admits a new statement only at a strictly greater height. Install the complete frame once by atomic exchange. An interruption before exchange leaves the previous cut authoritative. Recovery after exchange syncs the directory and installed record, then verifies the exact retained frame even with both private files offline. Only a durable result may be published. A staging file never authorizes release.

The checked validator host sets both core dump limits to zero before user code. On macOS the host requires `F_FULLFSYNC` on the directory and installed file and refuses release if either barrier fails. Installation syncs the affected directories and requests a final barrier on the installed file. Power-loss durability depends on filesystem and storage support for cache flushes. Linux requires durable file and directory `fsync`, a storage stack that honors flushes and a filesystem supporting atomic `renameat2(RENAME_EXCHANGE)`. A sync failure after exchange can leave the new cut installed. Recover by reopening the same store.

`form-pulse GENESIS_INPUT GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR HEIGHT OUTPUT_DIR PARTIAL_FILE...` combines public beacon shares for a scheduled pulse under the retained four-seat Global session. Supply canonical framed `GlobalThresholdBeaconPartialSignatureV1` files in any order. The peer verifies every proof against the certified parent and counts each signer once. Two distinct signers suffice. After verifying the reconstructed group signature and the parent World claims, the peer publishes `pulse.nrt`. Use that directory as the target for `build-round`, or place the pulse beside the unsigned application for `author-round`. See the [stock comparisons](../../tools/epoch_execution/README.md).

`build-round GENESIS_INPUT GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR HEIGHT OUTPUT_DIR SIGNED_TX...` reads the trusted parent, validates the original transaction signatures and builds the application with one observation of the local clock. It executes the candidate and saves `block.nrt` and the computed `result.bin`. A retry checks the retained body, transaction order and original timestamp against the same committed parent. The peer derives the paid transaction limit from the authenticated terminal and FASTPQ budgets. The bootstrap profile funds eleven inputs. The authenticated schedule sets the application byte limit. The checked peer supports applications up to 16 MiB and 4,096 inputs.

`author-round GENESIS_INPUT GENESIS_CHECKPOINT GENESIS_WORLD_ROOT COMMITTED_DIR PROPOSAL_DIR CUSTODY_DIR STORE_ID_FILE SEAT OUTPUT_DIR` independently reopens the application, checks its execution and acquires the elected validator's durable signing reservation. It publishes the original `block.nrt` and the complete, signed Sumeragi `proposal-message.nrt`. The output directory can be passed directly to successor round execution.

## Replay signed consensus traffic

`replay-round-relays INPUTS CHECKPOINT GENESIS_WORLD ORIGIN_SEAT RECIPIENT_SEAT PORT` executes an available H2 proposal and connects to one loopback capture endpoint. For a successor, use `replay-next-relays INPUTS CHECKPOINT GENESIS_WORLD COMMITTED NEXT_INPUTS ORIGIN_SEAT RECIPIENT_SEAT PORT`. Both seats must name distinct keys in the authenticated current committee.

The endpoint sends one stock direct origin-signed relay containing the original proposal, a one-byte vote count (1–31), a signed relay for each original vote, and a signed relay containing a quorum certificate. Each record starts with the one-byte receive-credit traffic class and four-byte little-endian length, followed by the original receive-credit payload. The endpoint closes its sending half after the last record. The worker checks the complete available proposal, independently executes it, verifies each signature and quorum against its own epoch, block hash, execution result, phase and view, and returns its canonically encoded `WireMessage::Qc` on the same stream. A refused capture receives no response.

The capture endpoint supplies original signed evidence, and the command has no signing key. Live validator admission still requires the committed host profiles and matching confidential verification. The current release retains its implemented capability declaration. See `tools/consensus_relay/check.py` for the cross-implementation check and the stock Rust `makoto_signed_relay_capture` example for the loopback endpoint.


### Recoverable validator round sessions

`run-round-session INPUTS CHECKPOINT GENESIS_WORLD ORIGIN_SEAT RECIPIENT_SEAT PORT STORE` handles consecutive addressed Sumeragi records on one local stream. Use `run-next-session INPUTS CHECKPOINT GENESIS_WORLD COMMITTED NEXT_INPUTS ORIGIN_SEAT RECIPIENT_SEAT PORT STORE` for later rounds. The input framing matches the relay capture above. Each outbound quorum is a four-byte little-endian length followed by the stock `WireMessage::Qc`. The stream may carry Prepare and Commit votes in either order after supplying the admitted proposal.

The receiver takes a per-height session lock and records each accepted original in arrival order under `HEIGHT.relay-NN`. Reopening the same round authenticates the signatures, endpoint keys, height, view, block and execution result again before processing new messages. Repeated votes count once. The elected proxy tail returns a locally formed quorum on the same stream after synchronizing its inputs. Before releasing a CommitQC, the worker verifies the certificate, reexecutes the candidate and installs its State and Kura wire under the archive writer lock. Between packets it releases that writer lock. A restart repairs an interrupted commit from the retained signed records. Replaying the admitted proposal retrieves the latest locally formed decision from that store. A received valid CommitQC can close the observed round independently. The session runs without a signing key.

Run `tools/consensus_relay/check_session.py` with the same four arguments as the relay check. Its Rust endpoint waits for each expected quorum reply before sending the next turn. The check includes disconnect and recovery before each quorum, an independently received CommitQC, silence from a non-proxy seat, changed journal bytes, a missing journal entry, incorrectly addressed or signed packets, a blocked Kura marker and concurrent access to the same height.

### Receiving a certified round over SoraNet

`observe-round INPUTS CHECKPOINT GENESIS_WORLD PROFILE OBSERVER_KEY STORE` follows a height-two round from one configured SoraNet service. For a successor use `observe-next-round INPUTS CHECKPOINT GENESIS_WORLD COMMITTED NEXT_INPUTS PROFILE OBSERVER_KEY STORE`. Supply the application availability body `block.nrt` and the usual local opening inputs. The worker takes the signed proposal from the network connection. The observer key file must be owned by the operator with mode 0600.

Both endpoints use distinct identities outside the current committee. The profile pins the remote identity, address, capability transcript and network. The node negotiates TLS with ALPN `iroha-p2p/1`, authenticates the SoraNet session and its admission ticket, and processes the encrypted receive-credit stream. The transport identity authenticates its direct relay traffic. The worker separately checks the elected proposal signer, signed availability, cached application body, execution result, votes and CommitQC against its retained committee.

Control and proposal records have independent credit lanes. The service buffers up to 65 early control originals of at most 512 bytes each until it can authenticate them against the offered proposal.

The height-local `<height>.peers-NN` journal stores the original consensus messages. Reconnection reauthenticates the journal under the worker's current authority. The observer publishes the complete local State and certified Kura wire before serving the manifest and CommitQC in a stock `SyncResponse`. A zero-count or future range yields an empty response. A nonempty request for the current certified height includes the first entry even with zero byte budget. A request for older history belongs to the archive service. The command exits after the encrypted Data record for the certified entry has been written. The observer emits no consensus votes.

This release advertises an empty IVM host-profile set, disabled confidential verification with `assume_valid`, and the implemented SM2 verifier. An active required `abi.v1` catalog or a validator policy requiring enabled confidential verification prevents that peer from admitting this observer. The stock interoperability service uses a dedicated observer configuration with both transport identities outside the roster.

Run `tools/consensus_relay/check_observer.py` with `--peer`, `--stock`, `--votes` and `--endpoint` pointing to the checked peer, the certified Rust corpus, the original vote generator and Rust's `makoto_observer_round` example. The check removes local proposal-message files, exercises both first execution and restart, and compares full responses and local certified wires. It also sends a proposal with an invalid signature and a valid quorum certificate for another block over authenticated connections. Run `tools/consensus_relay/prove_service.py --kamotsu PATH` to replay the sixteen Lean obligations governing certified range responses and the handoff to a buffered successor.

## Round driver at any view

`round_driver` binds the library's `round_machine` to `round_custody` and to the transport loop's events and actions. The mapping is in `src/round_driver.spec.mkt`. The machine decides every round step, including view changes, timeout votes and certificates, justifications and pacemaker deadlines. The driver persists each record through the custody, signs each request, and only then returns the sends and timers. `round_custody` holds `signer.lock` across read, check, write and sign. It installs a record only if `round_guard::successor` allows it, and signs only what `round_guard::covers` finds reserved in the durable record. It has no view limit. The participant and authoring paths still use `commit_custody`, and no subcommand runs the driver yet.

`iroha3_peer round-custody DIR ID KEYS SEAT RESERVED SIGNED LOCKED PREPARE COMMIT` drives the custody through a stock Rust installation of the `tools/commit_recovery` H1 fixture, using a scratch copy of the seat's `records` directory. Rust's reserved, signed and locked records must be written byte for byte. The Prepare and Commit signed through the custody must equal Rust's votes, and rewinding, unreserved values or views and early Commits must be refused.
