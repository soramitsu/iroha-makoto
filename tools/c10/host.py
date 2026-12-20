"""Additional named ABI V1 standalone calls beyond execution and values."""
from struct import iter_unpack, unpack_from

from programs import HALT, HEAP, MAX, OUTPUT, add, literal, load, store, syscall, table, tlv
from values import norito, read_result

# Closed public standalone surface, grouped by the selected header profile.
# These complement execution and values. The account record calls also retain
# their original null, invalid pointer and short gas probes in the host suite.
ORDINARY = {
    0x3: "DEBUG_LOG",
    0x4: "CONTRACT_ABORT",
    0x10: "REGISTER_DOMAIN",
    0x11: "UNREGISTER_DOMAIN",
    0x12: "TRANSFER_DOMAIN",
    0x13: "REGISTER_ACCOUNT",
    0x14: "UNREGISTER_ACCOUNT",
    0x15: "REGISTER_PEER",
    0x16: "UNREGISTER_PEER",
    0x17: "ADD_SIGNATORY",
    0x18: "REMOVE_SIGNATORY",
    0x19: "SET_ACCOUNT_QUORUM",
    0x1a: "SET_ACCOUNT_DETAIL",
    0x20: "REGISTER_ASSET",
    0x21: "UNREGISTER_ASSET",
    0x22: "MINT_ASSET",
    0x23: "BURN_ASSET",
    0x24: "TRANSFER_V1",
    0x25: "NFT_MINT_ASSET",
    0x26: "NFT_TRANSFER_ASSET",
    0x27: "NFT_SET_METADATA",
    0x28: "NFT_BURN_ASSET",
    0x29: "TRANSFER_V1_BATCH_BEGIN",
    0x2a: "TRANSFER_V1_BATCH_END",
    0x2b: "TRANSFER_V1_BATCH_APPLY",
    0x2c: "TRANSFER_ASSET_SCOPED",
    0x30: "CREATE_ROLE",
    0x31: "DELETE_ROLE",
    0x32: "GRANT_ROLE",
    0x33: "REVOKE_ROLE",
    0x34: "GRANT_PERMISSION",
    0x35: "REVOKE_PERMISSION",
    0x40: "CREATE_TRIGGER",
    0x41: "REMOVE_TRIGGER",
    0x42: "SET_TRIGGER_ENABLED",
    0x56: "BUILD_PATH_KEY_NORITO",
    0x59: "SCHEMA_ENCODE",
    0x5a: "SCHEMA_DECODE",
    0x5b: "SCHEMA_INFO",
    0x60: "ZK_VOTE_VERIFY_BALLOT",
    0x61: "ZK_VOTE_VERIFY_TALLY",
    0x62: "ZK_ROOTS_GET",
    0x63: "ZK_VOTE_GET_TALLY",
    0x64: "ZK_VERIFY_BATCH",
    0x66: "VRF_VERIFY",
    0x67: "VRF_VERIFY_BATCH",
    0x7e: "VRF_EPOCH_SEED",
    0x91: "SM2_VERIFY",
    0x92: "SM4_GCM_SEAL",
    0x93: "SM4_GCM_OPEN",
    0x94: "SM4_CCM_SEAL",
    0x95: "SM4_CCM_OPEN",
    0xa1: "SMARTCONTRACT_EXECUTE_QUERY",
    0xa2: "CREATE_NFTS_FOR_ALL_USERS",
    0xa3: "SET_SMARTCONTRACT_EXECUTION_DEPTH",
    0xa4: "GET_AUTHORITY",
    0xa5: "SUBSCRIPTION_BILL",
    0xa6: "SUBSCRIPTION_RECORD_USAGE",
    0xa7: "RESOLVE_ACCOUNT_ALIAS",
    0xb0: "AXT_BEGIN",
    0xb1: "AXT_TOUCH",
    0xb2: "AXT_COMMIT",
    0xb3: "VERIFY_DS_PROOF",
    0xb5: "AXT_STAGE_ANCHORED_SPEND",
    0xb8: "ESCROW_OPEN_OFFER",
    0xb9: "ESCROW_ACCEPT",
    0xba: "ESCROW_MARK_PAYMENT_SENT",
    0xbb: "ESCROW_RELEASE",
    0xbc: "ESCROW_CANCEL",
    0xbd: "ESCROW_OPEN_DISPUTE",
    0xbe: "ESCROW_RESOLVE_DISPUTE",
    0xc0: "SORACLOUD_READ_COMMITTED_STATE",
    0xc1: "SORACLOUD_EMIT_STATE_MUTATION",
    0xc2: "SORACLOUD_EMIT_MAILBOX_MESSAGE",
    0xc3: "SORACLOUD_APPEND_JOURNAL",
    0xc4: "SORACLOUD_PUBLISH_CHECKPOINT",
    0xc8: "SORACLOUD_READ_CONFIG",
    0xc9: "SORACLOUD_READ_SECRET_ENVELOPE",
    0xf1: "GET_PUBLIC_INPUT",
    0xf4: "EXECUTION_SUMMARY",
    0xf6: "VERIFY_PROOF",
    0xf7: "GET_MERKLE_PATH",
    0xf8: "PRIVATE_NUMERIC_VALCOM",
    0xf9: "GET_ACCOUNT_BALANCE",
    0xfa: "GET_MERKLE_COMPACT",
    0xfd: "GET_PRIVATE_INPUT",
    0xff: "GET_REGISTER_MERKLE_COMPACT",
    0x10000: "QUERY_EXECUTE_NORITO",
    0x10001: "CORE_QUERY_GET",
    0x10002: "CORE_QUERY_PAGE",
    0x10006: "QUERY_GET_PARAMETER",
    0x10007: "QUERY_GET_CONTRACT_MANIFEST",
    0x10008: "QUERY_GET_CONTRACT_INSTANCE",
    0x10020: "SYSVAR_CHAIN_ID",
    0x10023: "SYSVAR_AUTHORITY",
    0x10026: "DECODE_ARGUMENT_RECORD",
    0x10034: "STATE_MAP_KEY_AT",
    0x10035: "STATE_VALUE_ENCODE",
    0x10036: "STATE_VALUE_DECODE",
    0x10037: "STATE_PATH_FROM_NAME",
    0x1004e: "JSON_BUILD",
    0x10050: "VALUE_ENCODE",
    0x10053: "VALUE_TO_STRING",
    0x10200: "SET_ASSET_TRANSFER_AVAILABILITY",
    0x10201: "SET_ASSET_TRANSFER_DAILY_LIMIT",
    0x10202: "SET_ASSET_HOLDING_LIMIT",
    0x10210: "ACCOUNT_RECOVERY_PROPOSE",
    0x10211: "ACCOUNT_RECOVERY_APPROVE",
    0x10212: "ACCOUNT_RECOVERY_CANCEL",
    0x10213: "ACCOUNT_RECOVERY_FINALIZE",
}
CARRIER = {0x50: "STATE_GET", 0x51: "STATE_SET", 0x52: "STATE_DEL"}


def check_surface(rust, suites):
    inventory = {}
    for line in rust.decode().splitlines():
        profile, number, name = line.split()
        inventory[int(profile), int(number, 16)] = name
    covered = set()
    for cases, rows in suites:
        for name, frame in cases.items():
            if rows[name] == (1,):
                continue
            profile = unpack_from("<Q", frame, 8)[0]
            code = frame[36 * 8 + 48:]
            if code.startswith(b"LTLB"):
                count, pad, length = unpack_from("<III", code, 4)
                code = code[16 + 8 * count + pad + length:]
            for (word,) in iter_unpack("<I", code):
                if word >> 24 == 0x60:
                    covered.add((profile, word & 0xffffff))
    # Require both account operations in the typed value suite while keeping
    # their host controls. Every other profile/number has a single owner.
    shared = {(0, 0x10050), (0, 0x10053)}
    if not shared.issubset(covered):
        raise SystemExit(f"missing account value probes: {shared - covered}")
    missing = {key: name for key, name in inventory.items() if key not in covered or key in shared}
    listed = {(profile, number): name for profile, calls in enumerate((ORDINARY, CARRIER))
              for number, name in calls.items()}
    if missing != listed or not covered.issubset(inventory):
        raise SystemExit(f"Rust standalone syscall coverage changed: "
                         f"{set(missing.items()) ^ set(listed.items())}, "
                         f"unexpected {covered - inventory.keys()}")


def host(case):
    for profile, calls in enumerate((ORDINARY, CARRIER)):
        for number, tag in calls.items():
            label = "host/" + tag.lower()
            for variant, arg, gas in (("null", 0, 1_000_000), ("high", MAX, 1_000_000),
                                      ("base-gas", 0, 5)):
                case(f"{label}/{variant}", syscall(number), HALT, regs={10: arg},
                     profile=profile, gas=gas)

    def emit(name, number, *args, regs=None, gas=1_000_000, after=(), profile=0):
        prefix = table(*((0, arg) for arg in args)) if args else b""
        loads = (literal(10 + i, i) for i in range(len(args)))
        case("host/" + name, *loads, syscall(number), *after, HALT, prefix=prefix,
             profile=profile, regs=regs, gas=gas)

    name = tlv(norito(b"\x03abc", "b73a6bf4d29e5b67bc7360d7dc5ea5b9", 2), 3)
    obj = tlv(norito(b"\x03\x02{}", "db404a728cd8c93f7e44a888133f6719", 2), 4)
    blob = tlv(b"abc")
    wrapped = tlv(b"abc", 9)
    for label, value in (("blob", blob), ("wrapped", wrapped), ("json", obj), ("name", name)):
        emit("debug_log/" + label, 3, value)
    for gas in (24, 25):
        emit(f"debug_log/gas-{gas}", 3, blob, gas=gas)
    emit("batch/reopen", 0x29, after=(syscall(0x29),))
    emit("batch/complete", 0x29, after=(syscall(0x2a),))
    emit("batch/double-end", 0x29, after=(syscall(0x2a), syscall(0x2a)))
    emit("batch/apply", 0x2b, wrapped)
    for number in (0x50, 0x51, 0x52):
        emit(f"carrier/bad-blob-{number}", number, blob, profile=1)
        emit(f"carrier/no-path-{number}", number, wrapped, profile=1)
    emit("path/name", 0x10037, name, after=read_result(11))
    emit("path/bad-name", 0x10037, tlv(b"abc", 3))
    emit("path/bad-key", 0x56, name, wrapped)
    for number in (0x4, 0x59, 0x5a, 0x5b, 0x60, 0x61, 0x64, 0x66, 0x67, 0xf6,
                   0x10026, 0x10035, 0x10036, 0x1004e, 0x10050, 0x10053):
        emit(f"norito/{number:x}", number, wrapped)
    emit("summary/length", 0xf4, after=(syscall(0x77),))
    for gas in (599, 600):
        emit(f"summary/gas-{gas}", 0xf4, gas=gas)
    for number in (0xf7, 0xfa, 0xff):
        for index in (1, 31, 32):
            emit(f"merkle/{number:x}-{index}", number, regs={10: index})
    # Fixed public test inputs. Observe both the envelope and the decoded round trip.
    emit("sm2/invalid", 0x91, blob, blob, blob)
    for number, label in ((0x92, "gcm"), (0x94, "ccm")):
        inputs = (tlv(bytes(range(16))), tlv(bytes(range(12))), tlv(b"test"), blob)
        emit(f"{label}/seal", number, *inputs, regs={14: 16}, after=read_result(8))
        emit(f"{label}/round-trip", number, *inputs, regs={14: 16},
             after=(add(13, 10, 0), literal(10), syscall(number + 1), *read_result(6)))
        emit(f"{label}/short", number + 1, *inputs, regs={14: 16})
    summaries(case)
    extra_host(case)
    merkle_host(case)


def summaries(case):
    # Read back all 506 bytes of the summary envelope in four windows. Each
    # image includes its own LOAD64 offsets in both the artifact and memory roots.
    def read_page(name, page, *before, regs=None, gas=100_000, **options):
        first = page * 128
        reads = (load(12 + i, 10, first + 8 * i) for i in range(16))
        case(f"host/summary/{name}-{page}", *before, syscall(0xf4), *reads, HALT,
             gas=gas, regs=regs, **options)

    for page in range(4):
        read_page("result", page)
    for page in (0, 1, 3):
        read_page("stores", page, store(2, 1), store(3, 4), store(2, 31, -8),
                  regs={1: HEAP + 256, 2: MAX, 3: 29, 4: OUTPUT}, gas=20_003, cap=7)
        read_page("previous", page, syscall(0xf4), gas=100_001)
        read_page("input", page, literal(10), syscall(0xe0),
                  prefix=table((0, tlv(b"sample"))), gas=1_000_000)


def extra_host(case):
    from values import number

    def emit(label, op, *args, regs=None, gas=1_000_000, setup=(), after=(), profile=0):
        prefix = table(*((0, value) for value in args)) if args else b""
        loads = (literal(10 + i, i) for i in range(len(args)))
        case("host/" + label, *loads, *setup, syscall(op), *after, HALT,
             prefix=prefix, regs=regs, gas=gas, profile=profile)

    # Standalone DefaultHost checks nominal pointer tags for ledger calls.
    account, asset, nft, space = (tlv(b"abc", tag) for tag in (1, 2, 5, 10))
    name = tlv(norito(b"\x03abc", "b73a6bf4d29e5b67bc7360d7dc5ea5b9", 2), 3)
    obj = tlv(norito(b"\x03\x02{}", "db404a728cd8c93f7e44a888133f6719", 2), 4)
    data = tlv(b"abc", 9)
    for op, args in (
        (0x17, (account, obj)), (0x18, (account, obj)), (0x1a, (account, name, obj)),
        (0x25, (nft, account)), (0x26, (account, nft, account)), (0x27, (nft, name, obj)),
        (0x28, (nft,)), (0x2c, (account, account, asset, number(16, 7), space)),
    ):
        emit(f"mutation/{op:x}", op, *args)
        emit(f"mutation/{op:x}-mistag", op, data, *args[1:])
    for quorum in (0, 1, 65535, 65536):
        emit(f"quorum/{quorum}", 0x19, account, regs={11: quorum})
    emit("batch/commit", 0x24, account, account, asset, number(16, 7),
         setup=(syscall(0x29),), after=(syscall(0x2a),))
    emit("batch/open-invalid", 0x24, setup=(syscall(0x29),))
    for op in (0x24, 0x2b, 0xb1):
        for gas in (4100, 4101):
            emit(f"reserve/{op:x}-{gas}", op, gas=gas)
    path = tlv(norito(b"\x03abc", "fe6e03efc4490c1fa46d8100ceef899d", 2), 9)
    emit("carrier/missing", 0x50, path, profile=1)
    emit("carrier/delete", 0x52, path, profile=1)
    emit("carrier/write-read", 0x51, path, data, after=(syscall(0x50),), profile=1)
    emit("carrier/write-delete", 0x51, path, data, after=(syscall(0x52), syscall(0x50)), profile=1)
    emit("carrier/write-invalid", 0x51, data, data, profile=1)
    for op in (0x62, 0x63):
        emit(f"norito/{op:x}", op, data)
    emit("norito/invalid-axt", 0xb0, tlv(b"abc", 11))
    emit("norito/public-input", 0xf1, name)
    emit("norito/bad-public-input", 0xf1, tlv(b"abc", 3))
    emit("norito/bad-page", 0x10034, data, name)
    emit("norito/vrf-batch-funded", 0x67, data, gas=5_000_000)
    for op, args in ((0x59, (name, obj)), (0x5a, (name, data)), (0x5b, (name,))):
        emit(f"schema/{op:x}", op, *args)
        emit(f"schema/{op:x}-short", op, *args, gas=4000)
    # GB/T 32918.2, Annex A, example 1.
    message = tlv(b"message digest")
    point = tlv(bytes.fromhex(
        "0432c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"
        "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0"
    ))
    signature = tlv(bytes.fromhex(
        "f5a03b0648d2c4630eeac513e1bb81a15944da3827d5b74143ac7eaceee720b3"
        "b1b6aa29df212fd8763182bc0d421ca1bb9038fd1f7f42d4840b69c485bbc1aa"
    ))
    emit("sm2/wrong-key", 0x91, message, signature, point)
    emit("sm2/bad-id", 0x91, message, signature, point, tlv(b"\xff"))
    key = tlv(bytes.fromhex(
        "0409f9df311e5421a150dd7d161e4bc5c672179fad1833fc076bb08ff356f35020"
        "ccea490ce26775a52dc6ea718cc1aa600aed05fbf35e084a6632f6072da9ad13"
    ))
    emit("sm2/default-id", 0x91, message, signature, key)
    emit("sm2/explicit-id", 0x91, message, signature, key, tlv(b"1234567812345678"))
    for op in (0xa1, 0xa7, 0xf9):
        for gas in (1004, 1005):
            emit(f"query/{op:x}-{gas}", op, gas=gas)


def merkle_host(case):
    from programs import HEAP, INPUT, OUTPUT, STACK, load, store

    # The root and all five register siblings fit in one register transcript.
    # For larger memory paths, read successive pages with exactly the same code.
    destinations = (*range(1, 10), *range(14, 27))
    read_path = tuple(load(reg, 30, 8 * i) for i, reg in enumerate(destinations))
    for op, index, cap in ((0xff, 7, 0), (0xff, 31, 1), (0xff, 22, 4),
                           (0xf7, HEAP + 31, 0), (0xfa, HEAP + 31, 0),
                           (0xfa, HEAP + 31, 3), (0xfa, 0x310000 - 1, 2),
                           (0xfa, 0x31000f, 2), (0xfa, 0x31000f, 0)):
        root = HEAP + 1024
        path = HEAP + 256
        full = op == 0xf7
        gas = {0x30ffff: 16_000, 0x31000f: 16_388}.get(index, 1_000_000)
        depth = cap or (5 if op == 0xff else 17 if gas <= 262_144 else 18)
        pages = (depth * 32 + (0 if full else 9) + 175) // 176
        for page in range(pages):
            read_root = tuple(load(27 + i, 12 if full else 13, 8 * i) for i in range(4))
            case(f"host/merkle/path-{op:x}-{index:x}-{cap}-{page}", store(9, 8),
                 syscall(op), *read_path, *read_root, HALT,
                 gas=gas, regs={8: HEAP, 9: 0x0807060504030201, 10: index, 11: path,
                                12: root if full else cap, 13: root, 30: path + 176 * page})
    for op in (0xf7, 0xfa, 0xff):
        for label, dest in (("input", INPUT), ("cross", INPUT - 1), ("stack", STACK),
                            ("overflow", MAX), ("output", OUTPUT)):
            case(f"host/merkle/{op:x}-{label}", syscall(op), HALT, gas=100_000,
                 regs={10: 3, 11: dest})
        case(f"host/merkle/{op:x}-bad-root", syscall(op), HALT, gas=100_000,
             regs={10: 3, 11: HEAP, 12 if op == 0xf7 else 13: INPUT})
        for gas in (23, 24):
            case(f"host/merkle/{op:x}-depth-{gas}", syscall(op), HALT,
                 gas=gas, regs={10: 3, 11: HEAP, 12: 3})
