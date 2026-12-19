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
RUST=$T/worktrees/rust-reference                  # the makoto-reference Rust tree
ORACLE=$T/rust-reference-target/debug/examples/makoto_typed_payload_corpus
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
(cd $RUST && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$T/rust-reference-target \
  cargo +1.99.1 build --offline -j6 -p iroha_data_model --example makoto_typed_payload_corpus \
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
python3 gost_curves.py $RUST $W/libraries/iroha_data_model/src   # GOST curve constants
(cd $W && $k --package libraries/iroha_data_model fmt)
python3 table.py --check       # the table and its SHA-256 pin match the evidence
python3 gost_curves.py $RUST $W/libraries/iroha_data_model/src --check
```

Both accept explicit `<evidence-dir> <rust-tree> <iroha_data_model/src>` arguments.

Wire forms where the schema dump and the Rust codec differ, each found by the corpus and
recorded in `model.overrides` and `wire.py`:

- `Box<T>` adds one field frame around `T` (norito `core.rs` `DecodeFromSlice for Box<T>`,
  reached from both the derived and the hand-written decoders).
- An event set (`bitmap<u32|u64>` in the dump) is the `event_set` macro's
  `struct Set(u32)` newtype: its integer sits in a field frame, and every bit pattern decodes.
- `CanonicalHistoryError` variants are struct-like; their hand-written schema names
  projection structs (`wire.INLINE_PAYLOADS`), and the fields follow the tag unframed.
- `ValidationFail::InternalError` is a unit variant in the dump, but the Norito derive
  ignores `#[codec(skip)]` and reads its `String`.
- `#[norito(validate = ...)]` rules after the derived decode: `MultisigPolicy`,
  `MultisigMember` (`account/controller.rs`) and the four SCCP byte wrappers
  (`sccp/bounded_bytes.rs`), as CHECKED rules 23 to 27.

## 4. Corpus and Rust verdicts

```sh
python3 corpus.py evidence $RUST $C/candidates.bin $C/index.jsonl
$ORACLE decide $C/candidates.bin $C/verdicts.bin
python3 compare.py evidence $RUST $C/candidates.bin $C/index.jsonl $C/verdicts.bin   # Python model
```

The corpus is deterministic: the same evidence gives byte-identical candidates. Besides
the fixture seeds and their mutations it holds schema-built values (`generate.py`): one
for every instruction and one for every enum variant reachable from TransactionPayload,
each mutated like a seed when its body is at most 4 KiB. `coverage.py` reports which
instructions and variants have a Rust-admitted candidate and a mutation:

```sh
python3 coverage.py evidence $RUST $C/candidates.bin $C/index.jsonl $C/verdicts.bin $C/coverage.tsv
```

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
cmp $C/makoto_signed.txt $C/makoto_block.txt
```

The admission and block modes agree on every candidate. They also agree with the payload
mode, except where Rust decoded the payload and only the oracle's signature failed
(status 2 with a `CryptoError`: the payload names another authority); there the payload
mode admits and both signed modes refuse.

```sh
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

## 7. Timing

Both decoders run on the Rust-admitted payloads, each record decoded `rounds` times in a
row: Rust `bench` decodes the signed envelope (`SignedTransaction::decode_all_versioned`,
no signature check), Makoto mode 3 decodes the bare payload (`schema_table::payload`).

```sh
$T/rust-typed-payload-target/release/examples/makoto_typed_payload_corpus bench $C/admitted.bin 10
(printf '\003'; python3 -c "import struct,sys; sys.stdout.buffer.write(struct.pack('<I', 10))"; \
  cat $C/admitted.bin) | $ck
```

## Still refused

Makoto refuses, and Rust admits, values containing: the types in `model.REJECT`
(`SettleAtomic`, `ActionIntentV1`, `SignedAttachmentsV1` and its occurrences, the PGC
account bootstrap and the ZK X.509 certificate submission, whose rules need canonical
re-encoding digests); EntrypointValueTypeV1 Error, Enum and StateCursor nodes and the
reserved `kotodama::` view structs; punycode (`xn--`) DomainId labels; non-integer JSON
numbers; JSON nested close to Rust's shared decode budget. Rust checks a JSON value of
nesting k as `DECODE_NESTING_DEPTH + k - 1` against every active budget layer (norito
`lib.rs` `ensure_json_value_depth`). Measured against this walk's remaining depth at the
JSON value, Rust's limit is one level more for transaction metadata, the same for a `Json`
field of an instruction and for metadata one record below an instruction root, and one
level less for metadata directly in an instruction root. Makoto admits the walk's remaining
depth minus one at every position, which the depth sweep found never above Rust's limit.
The sweep is `python3 json_depth_sweep.py evidence $RUST $C/depth.bin $C/depth.jsonl`,
decided as in sections 4 and 5.
