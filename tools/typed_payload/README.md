# Typed TransactionPayload validator: evidence, table and differential corpus

Makoto refuses a signed transaction exactly when the pinned Rust decoder refuses
it, except for families listed below as not yet ported, which Makoto refuses.
The validator is `iroha_data_model::schema_walk` driven by the generated table
`iroha_data_model::schema_table`; semantic leaves are in `payload_leaf` and
`contract_leaf`. Admission (`transaction::authenticated_payload`) and block
validation (`block_wire::finish_typed` via `block_entries::typed`) both apply it.

Every file under `evidence/` and the table are reproducible with the commands
below. Paths:

```sh
W=<this node tree>                          # e.g. .toolchain/worktrees/typed-payload-decode
T=/Users/mtakemiya/dev/iroha-makoto/.toolchain
RUST=/Users/mtakemiya/.codex/worktrees/makoto-spec-parity/iroha   # pinned Rust tree
ORACLE=$T/rust-ivm/debug/examples/makoto_typed_payload_corpus
C=<scratch directory for the corpus>
export MAKOTO_BLST_PREFIX=$T/host-libs/blst ELAN_HOME=$T/elan
k=$T/target-observer/release/kamotsu
cd $W/tools/typed_payload
```

## 1. Rust oracle

`reference/main.rs` and `reference/instructions.rs` are the Rust example. Copy them
to `$RUST/crates/iroha_data_model/examples/makoto_typed_payload_corpus/` (new files
only) and build that example alone:

```sh
python3 instruction_list.py $RUST reference/instructions.rs   # regenerate the inventory
mkdir -p $RUST/crates/iroha_data_model/examples/makoto_typed_payload_corpus
cp reference/*.rs $RUST/crates/iroha_data_model/examples/makoto_typed_payload_corpus/
(cd $RUST && RUSTUP_TOOLCHAIN=1.99.1 CARGO_TARGET_DIR=$T/rust-ivm \
  cargo --offline build -p iroha_data_model --example makoto_typed_payload_corpus \
    --features test-fixtures,transparent_api)
```

The evidence in this tree was produced from Rust commit `e192fe7567`.

## 2. Evidence

```sh
$ORACLE schema evidence        # schema.tsv, instructions.tsv, roots.tsv
$ORACLE template evidence      # template.payload, template.wire, network.bare
python3 byte_fields.py $RUST evidence/byte_fields.txt
python3 manual_decoders.py $RUST evidence/manual_decoders.tsv
```

`manual_decoders.tsv` lists every hand-written decoder in the schema closure; each
semantic one is either ported (`model.LEAVES`, `model.CHECKED`, the
`ContractArgumentRecord` bound) or refused (`model.REJECT`).

The fixture seeds come from transactions the node already executes:

```sh
python3 fixtures.py scan $C/fixtures.bin $C/fixtures.jsonl \
  $T/world-oracle-build $T/genesis-service $T/genesis-catalog $T/h3-first-physical
$ORACLE decide $C/fixtures.bin $C/fixture-verdicts.bin
python3 fixtures.py seeds $C/fixtures.bin $C/fixture-verdicts.bin evidence
```

## 3. Table

```sh
python3 table.py               # writes libraries/iroha_data_model/src/schema_table.{spec.,}mkt
(cd $W && $k --package libraries/iroha_data_model fmt)
python3 table.py --check       # the table and its SHA-256 pin match the evidence
```

Both accept explicit `<evidence-dir> <rust-tree> <iroha_data_model/src>` arguments.

## 4. Corpus and Rust verdicts

```sh
python3 corpus.py evidence $RUST $C/candidates.bin $C/index.jsonl
$ORACLE decide $C/candidates.bin $C/verdicts.bin
python3 compare.py evidence $RUST $C/candidates.bin $C/index.jsonl $C/verdicts.bin   # Python model
```

The corpus is deterministic: the same evidence gives byte-identical candidates.

## 5. Makoto verdicts

```sh
(cd $W && $k --package tools/typed_payload/checker build)
ck=$W/tools/typed_payload/checker/target/debug/typed_payload_checker
python3 envelopes.py payloads $C/candidates.bin $C/in0.bin
python3 envelopes.py signed $C/verdicts.bin evidence/network.bare $C/in1.bin
python3 envelopes.py block $C/verdicts.bin evidence/network.bare $C/in2.bin
$ck < $C/in0.bin > $C/makoto.txt          # schema_table::payload
$ck < $C/in1.bin > $C/makoto_signed.txt   # transaction::authenticated_payload (admission)
$ck < $C/in2.bin > $C/makoto_block.txt    # block_entries push, root and typed (block validation)
cmp $C/makoto.txt $C/makoto_signed.txt && cmp $C/makoto.txt $C/makoto_block.txt
python3 compare.py evidence $RUST $C/candidates.bin $C/index.jsonl $C/verdicts.bin $C/makoto.txt
```

## 6. Fixture admission test

Every transaction stored in the captured fixtures must be admitted exactly when
Rust decodes it:

```sh
python3 envelopes.py payloads $C/fixtures.bin $C/fixtures-in0.bin
$ck < $C/fixtures-in0.bin > $C/fixtures-makoto.txt
python3 fixtures.py check $C/fixture-verdicts.bin $C/fixtures-makoto.txt
```

## Still refused

Makoto refuses, and Rust admits, values containing: the instruction families whose
types are in `model.REJECT` (settlement, kaigi, zk ballots and proofs, privacy
proofs and ZK-ACE policies, musubi archive, sorafs admission and reputation policy,
asset escrow/fi assertions, triggers); EntrypointValueTypeV1 Error, StateCursor and
Enum nodes and the reserved `kotodama::` structs; public keys other than Ed25519
and BLS-normal; punycode (`xn--`) DomainId labels; non-integer JSON numbers; JSON
nested to within two levels of Rust's shared decode budget.
