"""Independent replay of C10 supply and transfer queues on two business assets."""

from dataclasses import dataclass
from typing import NamedTuple
import json

import check_current_result as result
from check_current_outputs import additional_asset, amount, u32
from current_routes import PRIMARY, ADDITIONAL, TransferLeg
from tamper_replay import compact


# Operation, definition, account index and quantity in guest order. A supply
# change affects the selected holder. A transfer names its recipient (including self).
MAIN = (
    ("mint", 0, 0, 30), ("transfer", 0, 1, 17), ("mint", 1, 0, 43), ("transfer", 1, 2, 19),
    ("burn", 0, 0, 9), ("transfer", 0, 2, 11), ("transfer", 1, 1, 5), ("burn", 1, 0, 7),
)
FUNDED = (("mint", 0, 0, 21), ("transfer", 0, 2, 13), ("mint", 1, 0, 30), ("burn", 0, 0, 8))
FEE_STEPS = (
    ("mint", 0, 0, 30), ("transfer", 0, 1, 17), ("burn", 2, 0, 3),
    ("mint", 1, 0, 43), ("transfer", 1, 2, 19), ("burn", 0, 0, 9), ("transfer", 0, 2, 11),
)
STEPS = {
    "ledger-owner-debit": (
        ("transfer", 0, 0, 11), ("burn", 0, 1, 9), ("transfer", 1, 2, 17), ("burn", 1, 1, 7),
    ),
    "ledger-owner-drain": (
        ("transfer", 0, 0, 11), ("burn", 0, 1, 9), ("burn", 1, 1, 80), ("transfer", 1, 2, 17),
    ),
    "ledger-owner-empty": (
        ("transfer", 0, 0, 11), ("burn", 0, 1, 9), ("burn", 1, 1, 80),
    ),
    "ledger-cross-fee": (*FEE_STEPS, ("burn", 2, 0, 13), ("burn", 1, 0, 7)),
    "ledger-cross-fee-denied": (*FEE_STEPS, ("burn", 2, 0, 13), ("burn", 1, 0, 7)),
    "ledger-cross-fee-short": (*FEE_STEPS, ("burn", 2, 0, 497500), ("burn", 1, 0, 7)),
    "ledger-cross-fee-primary": (
        ("transfer", 0, 1, 17), ("mint", 0, 0, 30), ("burn", 2, 0, 3),
        ("transfer", 0, 2, 11), ("burn", 0, 0, 9),
    ),
    "ledger-cross": MAIN,
    "ledger-cross-mint-denied": MAIN,
    "ledger-cross-burn-denied": MAIN,
    "ledger-cross-transfer-denied": MAIN,
    "ledger-cross-primary": tuple(op for op in MAIN if op[1] == 0),
    "ledger-cross-reverse": (
        ("burn", 1, 0, 7), ("transfer", 0, 2, 11), ("mint", 1, 0, 43), ("transfer", 1, 1, 19),
        ("burn", 0, 0, 9), ("mint", 0, 0, 30), ("transfer", 1, 2, 17),
    ),
    "ledger-cross-net": (
        ("mint", 0, 0, 30), ("burn", 1, 0, 7), ("transfer", 0, 2, 11), ("transfer", 1, 0, 9),
        ("mint", 1, 0, 7), ("burn", 0, 0, 30), ("transfer", 1, 1, 17),
    ),
    "ledger-cross-recredit": (
        ("transfer", 1, 1, 17), ("mint", 0, 0, 30), ("transfer", 0, 2, 11),
        ("burn", 1, 0, 233), ("mint", 1, 0, 255), ("burn", 0, 0, 9),
        ("transfer", 1, 1, 5), ("transfer", 0, 2, 7),
    ),
    "ledger-cross-depleted": (
        ("mint", 0, 0, 30), ("transfer", 0, 2, 11), ("transfer", 1, 1, 17),
        ("burn", 1, 0, 233), ("burn", 0, 0, 9), ("transfer", 1, 2, 1),
    ),
    "ledger-cross-reopen": (
        ("transfer", 1, 1, 250), ("mint", 0, 0, 30), ("mint", 1, 0, 250),
        ("transfer", 0, 2, 11), ("burn", 0, 0, 9),
    ),
    "ledger-cross-funded": (*FUNDED, ("transfer", 1, 1, 267), ("burn", 1, 0, 9)),
    "ledger-cross-overdraw": (*FUNDED, ("transfer", 1, 1, 281), ("burn", 1, 0, 9)),
    "ledger-cross-short": (*FUNDED, ("transfer", 1, 1, 267), ("burn", 1, 0, 14)),
}
# Both signed items invoke the same guest. Its literals are present
# once, while its authorized movements are executed for each item.
PAIRED = (
    ("mint", 0, 0, 30), ("transfer", 0, 1, 17), ("mint", 1, 0, 43),
    ("transfer", 1, 2, 19), ("burn", 0, 0, 9), ("burn", 1, 0, 7),
)
BATCHES = {
    "ledger-cross-batch": PAIRED,
    "ledger-cross-batch-funded": STEPS["ledger-cross-funded"],
    "ledger-cross-batch-denied": PAIRED,
    "ledger-cross-batch-fee": (*PAIRED[:2], ("burn", 2, 0, 3), *PAIRED[2:]),
    "ledger-cross-batch-missing": (("transfer", 0, 2, 30), ("transfer", 1, 1, 250)),
    "ledger-cross-batch-gas": PAIRED,
}
STEPS.update(BATCHES)
# These programs also run as separately signed calls. Each entry runs
# the guest once and settles independently before the next entry starts.
BLOCKS = {name.replace("-batch", "-block"): name for name in BATCHES}
BLOCKS["ledger-cross-block-reverse"] = "ledger-cross-batch"
BLOCKS["ledger-cross-block-three"] = "ledger-cross-batch"
BLOCKS["ledger-cross-block-gas-first"] = "ledger-cross-batch"
BLOCKS["ledger-cross-block-fee-short"] = "ledger-cross-fee-short"
STEPS.update({name: STEPS[guest] for name, guest in BLOCKS.items()})
# The H4 authority pays for its signature. The guest still names
# account zero as the source for every business instruction.
PAYERS = {
    "ledger-cross-payers": (0, 1),
    "ledger-cross-payers-three": (0, 1, 0),
    "ledger-cross-payers-gas": (0, 1, 0),
    "ledger-cross-payers-reuse": (0, 1, 1),
    "ledger-cross-payers-funded": (0, 1),
    "ledger-cross-payers-denied": (0, 1),
    "ledger-cross-payers-missing": (0, 1),
}


def payer_program(name):
    if name == "ledger-cross-payers-reuse":
        return "ledger-cross-block-gas"
    return name.replace("-payers", "-block")


STEPS.update({name: STEPS[payer_program(name)] for name in PAYERS})
DENIED = {"mint": 137, "burn": 138, "transfer": 142}
ASSETS = PRIMARY, ADDITIONAL


def grants(name):
    if name in ("ledger-owner-debit", "ledger-owner-debit-denied"):
        return tuple((kind, asset) for asset in (0, 1) for kind in ("burn", "transfer")
                     if not (name == "ledger-owner-debit-denied" and asset == 1 and kind == "burn"))
    name = payer_program(name)
    name = BLOCKS.get(name, name)
    if name == "ledger-cross-batch-denied":
        name = "ledger-cross-burn-denied"
    business = tuple((kind, asset) for asset in (0, 1) for kind in DENIED
                     if not asset or name not in ("ledger-cross-primary", f"ledger-cross-{kind}-denied"))
    if name == "ledger-cross-fee-primary":
        return (("burn", 2), *business[:3])
    if name in ("ledger-cross-fee", "ledger-cross-fee-short", "ledger-cross-batch-fee"):
        return (*business, ("burn", 2))
    return business


@dataclass(frozen=True)
class Step:
    kind: str
    asset: int
    to: int
    quantity: int
    balance: int
    supply: int
    credit: int
    source: int = 0


class Outcome(NamedTuple):
    before: list[list[int]]
    after: list[list[int]]
    steps: tuple[Step, ...]
    missing: bytes | None = None
    source: int = 0


def settle(name, height, index, before, fee, payer, *, scopes=None, source=0):
    """Keep each provisional holding through the automatic fee check."""
    if height < 4:
        return 1, Outcome(before, before, ())
    if (payer_program(name) == "ledger-cross-block-gas" and index == 1
            or name == "ledger-cross-block-gas-first" and index == 0):
        # This execution runs out of gas before releasing its queue.
        return 180, Outcome(before, before, ())
    after = [row.copy() for row in before]
    steps = []
    verdict = 1
    missing = None
    repetitions = 2 if name in BATCHES else 1
    if scopes is None:
        scopes = grants(name)
    for kind, asset, to, q in STEPS[name] * repetitions:
        if name == "ledger-cross-batch-gas" and len(steps) == len(PAIRED):
            # The second guest runs out of gas before releasing its queue.
            verdict = 180
            break
        row = after[asset]
        balance, supply = row[source], sum(row)
        if (kind, asset) not in scopes:
            verdict = DENIED[kind]
            break
        if kind == "transfer" and balance == 0:
            verdict = 144
            missing = ASSETS[asset]
            break
        if kind != "mint" and q > balance:
            verdict = 130 if kind == "burn" else 0
            break
        row[source] += q if kind == "mint" else -q
        steps.append(Step(kind, asset, to, q, balance, supply, row[to], source))
        if kind == "transfer":
            row[to] += q
    if name == "ledger-cross-block-fee-short" and index == 1 and (verdict != 1 or after[2][payer] >= fee):
        raise AssertionError("second balance must cover guest burns and fall short once the fee is included")
    if verdict == 1 and after[2][payer] < fee:
        verdict = 130
    if verdict == 1:
        return verdict, Outcome(before, after, tuple(steps), source=source)
    return verdict, Outcome(before, before, (), missing, source)


def replay(name, manifest, business, fees, payers):
    """The next signature opens on committed guest effects and every paid fee."""
    before = [*business, fees]
    height = manifest["height"]
    entries = []
    signed = zip(manifest["fees"], manifest["decisions"], payers, strict=True)
    for i, (charge, decision, payer) in enumerate(signed):
        fee = int(charge)
        verdict, entry = settle(name, height, i, before, fee, payer)
        if decision != verdict or entry.after[2][payer] < fee:
            raise AssertionError(f"{name}/{height}/{i}: expected decision {verdict} and full fee payment")
        entries.append(entry)
        remaining = entry.after[2].copy()
        remaining[payer] -= fee
        before = [*entry.after[:2], remaining]
    return entries


def custody(inputs, owners, replayed, check_asset, originals, *, deployment):
    before, after = replayed[0].before, replayed[-1].after
    if not deployment:
        opening = json.loads(inputs["additional-opening.json"])
        if (additional_asset(inputs) != ADDITIONAL or opening["max_scale"] != 28
                or [row["balance"] for row in opening["accounts"]] != list(map(str, before[1]))):
            raise AssertionError("wrong second business definition or opening balances")
    # Deployment exposes the fee definition only. Its unchanged business
    # rows must already bind the two originals supplied for the grant.
    for index, key in enumerate(("definition.bare", "additional-definition.bare")):
        holders = [compact(owner, ASSETS[index], u32(0)) for owner in owners]
        raw = (originals if deployment else inputs)[key]
        check_asset(raw, holders, before[index], after[index], owned=True)


def events(event, owners, steps, fee_asset):
    for step in steps:
        asset, q = (*ASSETS, fee_asset)[step.asset], step.quantity
        source, target = (compact(owners[i], asset, u32(0)) for i in (step.source, step.to))
        if step.kind == "transfer":
            if not step.credit and step.to != step.source:
                yield event(3, 0, target, amount(0))
            yield event(3, 3, source, amount(q))
            yield event(3, 2, target, amount(q))
            yield event(3, 4, source, target, amount(q))
        else:
            mint = step.kind == "mint"
            if mint and not step.balance:
                yield event(3, 0, source, amount(0))
            yield event(4, 6, asset, amount(step.supply + (q if mint else -q)))
            yield event(3, 2 if mint else 3, source, amount(q))


def journal(label, subjects, owners, files, steps, fee_asset, *, intent=None):
    """Supply changes take effect ordinals but no transfer transcript slots."""
    legs, signers, changes = [], [], {}
    digests = iter(POSEIDON[label] if intent is None else SIGNED_POSEIDON[intent.hex()])
    for i, (step, subject) in enumerate(zip(steps, subjects, strict=True)):
        asset = (*ASSETS, fee_asset)[step.asset]
        key = (result.INCARNATION, result.ADDITIONAL_INCARNATION, result.FEE_INCARNATION)[step.asset]
        epoch = files[f"{label}/{key}"]
        if step.kind == "transfer":
            signers.append(subject)
            legs.append(TransferLeg(asset, epoch, (owners[step.source], owners[step.to]), step.quantity,
                                    step.balance, step.credit, next(digests)))
        else:
            delta = step.quantity if step.kind == "mint" else -step.quantity
            changes[i] = result.supply_effect(subject, owners[step.source], asset, epoch,
                                              step.balance, step.supply, delta, i)
    if next(digests, None) is not None:
        raise AssertionError("unexpected extra transfer transcript")
    return legs, signers, changes


# The payer histories share grant scopes and permission sets but sign
# the same H3 instructions under a different genesis network identifier.
PAYER_ENTRIES = {
    grants("ledger-cross-payers"): "36435f4d3d13c7c9d35aa360ce0df31c027f5a244aaa0ab67d4ce7543ead1251",
    grants("ledger-cross-payers-denied"): "4fa719744eda6b26ebe2e1d5a1781e1f387f03dcc29b8ba6f6b27cdf718f0e4d",
}

# Rust permission-set hash and signed grant entry SHA-256 by scope.
GRANT_PINS = {
    grants("ledger-cross"): (
        "635ffdae910f7333ee1313f68269650dd387e826b42f3165d3c3f1448d9cc355",
        "765b30b18bfa43c9b41ebec23aeedcefe342426c5b2851888475ec865ba96586"),
    grants("ledger-cross-primary"): (
        "00f716417dcd40f8a68ce078d0c991ee2b6e607c2c4def29b2f0b9b2a554ff05",
        "63cc296a7a6542e02eaee5bb17260ad8055c60d0cbb534d5c1ea0e30be6b4ef4"),
    grants("ledger-cross-mint-denied"): (
        "49f705bd9da37e59c0e8af243925ad9cebc1d082c5fbf129b75697f2b64edf51",
        "843e8330e421ed56ae674469f39976764b4b20fbba0b8eeb870c4b47cc4dc2f1"),
    grants("ledger-cross-burn-denied"): (
        "81b8ff8fe2639e6e57c6fa2b90e2d23d827b1fb06d235789d00512fb50f7cee9",
        "3598424d0e6fc228ba856e59098b03371766e290568db4e3058af07fd4734c6d"),
    grants("ledger-cross-transfer-denied"): (
        "6dfe110e2c3cfde530acf8f7f980032b97f2f4013dad644be28288612b5069ed",
        "f77d73fc52dbfe38262d766ba1d78d5284d4b3c38c582415ebc2ca8e3a85e269"),
    grants("ledger-cross-fee"): (
        "83bdc676144cf78fa0f1a6e47630ed9c1d063b566d9a24e5321b9312377b626b",
        "4b0d2f359f975afe25a9a555467f23071b8e8e2add93d82272eabdac7f47bdbc"),
    grants("ledger-cross-fee-primary"): (
        "18ee63918a4086ec5dc182f40d237a2629e4f18998dadbeae3fef908f78e4921",
        "84f160c7278feb28997b47392d1b2aa3c9c2ad736e25a87b2baaca21a8a93b6b"),
}


# Only the transcript Poseidon observations come from the Rust witness.
# A signed intent has identical transfer digests across proposals even
# when another entry changes its position and its opening balances.
SIGNED_POSEIDON = {
    "655304d212731232cdfbf3e982d01a7731a781d4b3e58612d3c423a82c532f8d": (
        "6dd01a08c22f93cdb02da4c899f5a9b62ecfbe9fc0cd2557f5b6e10bd9d08b1d",
        "4a8e4e302a4ef625f2ac0600bfb7e62eee6347b3d71604af14943839b1ffb309",
        "ad9572d8e0e68eeb3c796f0f5d20cd96c05c1a21d1ffd834bfae1fa8ed90c819",
        "031420f4b204f36bc8ca0d193baa57759f11678db2fbf48824c76b5f0254e12f",
    ),
    "f1feb5eb14696c5c45090d0edacfbff1ccfe3f03056484b8e5cd7b938abab4e1": (
        "97602cd4b7227d422ddea4f6dc6609e23e96013fb3a944e548163e54a9e4fd19",
        "0079127a9fa90a9400eba652d3aea47b2c29f7e2a5c75972283d8ce10bb2f11b",
        "a93e086fcc9ac13cc335fe969fc40b3c28245e7522ad1fd4c905416c9cb5812f",
        "672c15323353a1fce54c49048b58a7be95d0bf58d93389d62229f4faede3c023",
    ),
    "14380c73e95612dfbd513ca2a4861751c59ae55d0df22efe936ce9737cd44c73": (
        "24cfa2e8584a6861b12e83e340aba5a54f077040bd0e9ea9ffda0b332bc74b1f",
        "6a2e9269ae0432d7cdd10b6b1a20145f85943ede44f8959e306b44cae07ac02b",
        "de7e2d24ce8be5041038036626e99eb54d3810a72e908222e301e4fe8ab83b15",
        "62700157a4e247693ca309ed895f700605f42a108d3ad19fe5a54f5983bedd15",
    ),
    "a82eb7e60b9d51738e0f1d7bcfca6ca81f8cae5a48b7f900dfe8862280d46525": (
        "9ce1f60d068879a197db4173c5c648c39a28878fe1a396aa651803b051730827",
        "79264641f7d25507f6f6b2622996ab15135a844f3937bba88a5c45f16da3c425",
        "4eb7926df695b2ec003adeee7de3775492df947a20b8aea3954010d9e77c8f17",
        "0639b47bd68c132fa74b003b7bdf1a2d8362cd85c81f60406d39b1e704031b15",
        "9ce1f60d068879a197db4173c5c648c39a28878fe1a396aa651803b051730827",
        "79264641f7d25507f6f6b2622996ab15135a844f3937bba88a5c45f16da3c425",
    ),
    "c146520bf77e28df211c0bbdfe92bce87a636a0cc6fa5fe10f6f3fe4880f85e3": (
        "2556db4f3b24a328f44f047b1c599cce3a68267fafeac335584c07446f1ac221",
        "77a9a6e539e1e8d36edfd2545795b8abbb0440fc07044617b346a8e6c46b2707",
        "751260e86b169d4108676bc62640364225c4ef47d481bc214f3dd44f73bbfe1f",
        "ea4165a9d5c26600cf658edc3b4129987420118ce020551b9e1331946b2bf529",
    ),
    "df551cdb6ec88c7e9878831cd073923e9ae367c3f5209b97226b022c6101ac57": (
        "918667f2bde79d07c1315863d0a80667234da720a4d79c834a5977867ad3612d",
        "edebf58f8e49f58223cfc3347274a4575bdd83804f1a2d756c7db2b8d4e77611",
        "dc27e127bbababffb29979fb0d7a5bfa186295c83bba73188fb0994323563d17",
        "a2ea8d6f15f4564e521874291fc3f8eff2ee11e5f8acd8fb1faefd202b1b9c09",
    ),
    "ac84295172185de9b31e1e89218a5c80420d91507da29948cba4f1c7707642ff": (
        "06ca29b96f6399c13c944fda7528c3ccb46399ff297ebde190075ef9c071a523",
        "9453c78418ee20b3dae3f6debcbaa6b684d1d576ae540a9ac6755b0bbbf61e2d",
        "3ab06f7b23ec89055691096f927caffacd4a152c483c815d46046dbf91332113",
        "d0ee6fcddc46d6161ac7d76ec843c6c243fb606d0841814fd75cf0080420502b",
    ),
    "f23b6a0a44c28b55cee4de32425f33153ea07766c84b63048816241e99ab0b23": (
        "414efe2cbbd456c4dfaa56ae120b18917715ef44ae77d20a1003d2986feb2505",
        "fe80e7f7e1a3dfc647fd9e0ffde0e0c7678d1d81e4590899ea5e15bf21d43e2b",
    ),
    "cdd11ffb22f10ec8b82f0bb4744c00285aac2f20f34844fe6f5d6989ad379dc7": (
        "0b52184f3ce4e16db39c88af509aa3002b1bcd1b5d0820d4abafe80efbb65323",
        "fddf8dfc3e703de633c98f3676dc9c8091151991bfd46734e7ac3579437e1e09",
        "fc10b9b43d611bfb811a7fa7f128452c457f43c67160ebcf538dbb2fe46f951b",
        "b5ace996fc1c3ee60ca8140a0971b67209bed4386cf29a2fa1d1e4800061f01d",
        "0b52184f3ce4e16db39c88af509aa3002b1bcd1b5d0820d4abafe80efbb65323",
        "fddf8dfc3e703de633c98f3676dc9c8091151991bfd46734e7ac3579437e1e09",
    ),
    "4622b258ca6e1b66544b1a11a9841b7f699afc0b293410a4f52d41cee0c5d2f5": (
        "f1688cba2b26ccc3519b066750327b18771f1916381e53788e419bfda78acf1d",
        "2e08cc1ade1229a09dded549d83c6c8d4f82482bc7a89d486e870cfbecd9ff07",
        "418d8c24d74ae00dccb7c7c11785853a4a1bfd6a8ae4d9d590529fb566f14509",
        "ba83a8f703ba4181a6182d323d2545e5c43451ecf18cddc172c73d0236e8101b",
    ),
    "286f2e01f2d29ba0891afc9cccc3ce2e892162a544c1819b9ac116a5c1c12bf9": (
        "34ba3499c7e6f652985af7f88f5c08962dc9ccdfaf3ad21e117a81d10a4ea605",
        "4a1cd7bc776be4e1154c2306b03fa773299a15cd4e250b5775cbb591164d280d",
        "0b2478e07ca5fac48169d0752a8985b567bd0d117c6de7da4f663c8a6ab7180f",
        "bdc42de5fa95213940d86b0a44b51702be3f760c2d9207e4b787daa641485229",
    ),
    "67c029fc0cc28bc534b32647824172241d24392096b1315f32a606f900e94d65": (
        "c4fa610fb5ff15448e99c3c465878bc47f0119ea470ae7364f5df7410b914305",
        "4378c815da7b4068f74230701aff5c546aba6f6526bf3cde5bee32b22709a525",
        "38778e022d2605fd7d9210c6ea8ddcce2876eaeb7694328e4b9adbf44596d227",
        "32b300df5d4c6714a8d9daa24da119ddf78a5d3ed0064e54ffd376c32fcd3415",
    ),
    "5831196e9165d38967cad8c59ee876f5754b0cee3b4ba07303302b6c978cc893": (
        "62c436bb0466fcb2b0c4f40270b30c40885a75513b932d6e75572891b8334b27",
        "13201c54af11aee23fbbbb8fff328a1c248ec04820894332640907c8533fee1b",
        "3d8d9271e65e360c9cebda2ce322810540292b1334bb20e483c86da6d64cdf15",
        "728d46d5f1b3da313d19346c7f91dca6d2a01b1f848fe14bf7a3b2f7ea1c2b03",
    ),
    "69a46f5bb9ce347986e1dde9a62ca8c0ea2f7ce52fcc713e06e6ac3538019077": (
        "3fd8f98aaf79d22e9695a92cecdc77ab5da8853424a62fe56494e4179152f809",
        "3311568bef03c3734e8ad6c4e88e9bbe190364802d1c1de6b6707cffc9f73729",
        "b6a84b3423fbded5daeb34ecda8d3a403952647af4b9e7136b169d12597ecd2f",
        "3b8b482e20b46fa17ceca0d5d43d759092b55e23192ab31b1b7bf0c204db3f09",
    ),
    "8ee820ff32704f1707a42b84e27da218d851e60921b826a19dc51d15b6ca3953": (
        "b98e96d97e1f83bd7f25e1a34e6a14c6901f94be396770f5c2bae29c06274227",
        "02d64ad7be21b23f4e697892531bfcf2ab3d21faf134c1d8918bbfefbb482719",
        "61e7bc3e3d05e6ca102c96592f9eaa37529805550993defc77aaaa0ec7bc9519",
        "792594d66438eb21f0e1250de538d8c4fcef57d28f6131a6fb49fdcc7ed15b1f",
    ),
    "e1ffdf7a9ddae4a8f8baa8d226118811a5b141fdb7f8efba234e63d0314730d7": (
        "d49e818bb63b53958a8f126731129a2fdecf4533e413fe70ae35ff921adb7c1f",
        "39fff04eaca389ac483d951113abd2a5f7c5bb38a4aa6220a49161369770c929",
        "07e2b8283434c5b7885ff2cacf15f23dfae776ca3f63648d2171d64bfaa3a011",
        "c25c473415663c4c76c1a47fd992d3b87dea834bda0c7bc0ad6fb80051440a13",
    ),
    "da652e466b7f9c12d23a0f36b20ce929ca0913a0f501e3cc31791c0cf2c0adeb": (
        "84ef0690008e07d7dc99ff8d95eca5b34b2392c4a2e480e18a9ad1f3507daa11",
        "aaea53e86ce838ccc731c5aa21f06ec7f9da5cd8ffcd3c3ac26f1a48aa155825",
        "66b53f136ae92edf30b7f9091e952e038a8eeb46f45dd69fad713e61fa113417",
        "b49d010bdd2dfe1b3ed432f1b8316a1fe62b1ee9955620d4fdddd74c1c03fd07",
    ),
    "b1ed1402dbb8ce79f484970713d528f38ca3ca2b5138eaa2829292893eea444d": (
        "497f801a5f0bb5399eb7ef5e1763ce254775654fa3031d791432761c5e0bfe25",
        "d8f634455e0d2eb861b26372f28c493d3779fe6b9c87e5f49876dbfbb777b209",
        "01f41308cc1b6cce886c2fc27ed6f564edea3d85690d234f02ff5063b1d28e27",
        "7a8d84210c05dbc2866207cc7257ace2c95aa4fe74ab3a25bdd8ed5863d0a929",
        "497f801a5f0bb5399eb7ef5e1763ce254775654fa3031d791432761c5e0bfe25",
        "d8f634455e0d2eb861b26372f28c493d3779fe6b9c87e5f49876dbfbb777b209",
    ),
    "eb19becae99005af0eb9d476144d8b18943eaf6bde720e0555b682c6b2ddadd3": (
        "b46b4d4e6730b5ad22129481a24d8d3596dc7a1ec794053d0be9386b07946927",
        "682c68ddcd9e7d633acb572ecc8cf1f9611569bb7620569ed00149957dc02109",
        "46b4262d82ec309d04c294727bec3b420dd6c8728e2f807bce2295abb5996409",
        "034b2e449c2040d2e3ac1b28f637e9d83dc08bf799f5bc7be534bd88e0b9e81b",
    ),
    "07ddb78a9c74751ef04901c7717377d511f7674bce78b89fba50717bf277f015": (
        "542945eb5f7fcb69848524f7882c426a5405fc2f4e6be0cf1f54f874d1738703",
        "709fe77c111fd467051c0efe9c8056880b11f8297fe56ac9ce2139ff37457229",
        "f5c560dec343392e9bac52a5781953f6ae0c89132fe74060156e842ae7120c23",
        "d736a45dc9f7a33158bc095098a6e9556813dde56be8e000e1a6427664f36701",
    ),
    "b413045e673683fcbc351686df33d9df66ea48f16f7f731fd4b88d6af20b12c1": (
        "3b124c866385d4313670bb75394b8f146a959f00e2720369c5ba6c500808ac1b",
        "69e54f05f1815260674b2713a723736902e95cc90d0cbccdfa7ad687cfce3c01",
        "01f5d8070c6fda6307fc24cfdcc266dbc5e20973c44c99fbef10fc30c860010d",
        "5032f133c5371d5be5ff7a13b9c56a5a0968e5cb5050045aeb827d99faf3e20f",
    ),
    "ccff4eebf72cb1e59b1224cf8fbafe50a7fb7b869ac8751433c41706da79de09": (
        "56899dfb480cf17586c9a15a79913efaf9c4841ef6747fad0b5de6620c3e0b11",
        "4d21666cb479e6d5f65104cae0fa0ce32969e442e184be51050d60751dee7d07",
        "781d2bafaff1bd0d40e363af684c5c5b8afc6623fc8f12aad7e29c6fd2706507",
        "0e45cebec1236a78f2ccfbba3ab5603b51cb65d6f2c31f8e7b58780d4fa54101",
        "56899dfb480cf17586c9a15a79913efaf9c4841ef6747fad0b5de6620c3e0b11",
        "4d21666cb479e6d5f65104cae0fa0ce32969e442e184be51050d60751dee7d07",
    ),
    "2c7949191cfba54a2450571ae1888cc4f3bbdfd8a818e8f876b046efed3f1f91": (
        "2a4d2150a7299ebfc23c10aa523e35be0720cef22639a01bdcbd66c70233d405",
        "d301ffdecb2a7de4ffa7111bc71154efeb7ee551b9251b65a9567230464d4211",
        "998d331efc60dc58ec7eb7153916841a143ff12f58b2765d5deb2b91ff40561d",
        "950110194dbbd6ad6cec56c587533a2a298fd012d138877cf32d5913cf295207",
    ),
    "503665e7055f3ed9c125d5a2877840fe3f5b413e01494a4fc1ef7d85e6cc41d1": (
        "6fa752017a57a9cb4fa3fb0c2c68ae0d8b05a4fc158e0dbc8d5ad767eb8b4b05",
        "31a4bfb318bb94e7933b6f2ebb2964133c27aa6d15b92b60dd53d6faf921b30f",
        "5f141fcd465e4406aed2777bcce5d6d55cb91e01741abe49ec323ec6ee581b2b",
        "dc5f0ea254f7feeb4a7035ecd9d601f0eb535904c5b2c5e5cc59700311fb3603",
    ),
    "e0721f531a392b474c62297564a549cd0f7007adb6e036a032cda01acdb87e25": (
        "18795ad7553943079abaa41464a0a013d0a259269aac82846048e68a2b3f6b2f",
        "a5a01e12661f60230d0d880165f8ac816ba6a9800f63dbfaaa594b44a214fd2b",
        "4d79c3e5d0609cb6d9ea102bc8f46d89b0b4e61cbd78ba8cff1e764ee1d4f729",
        "fbdee482770b877896fae25c1de744133a5b105c5ad9d480d16ffdfbbb9ea71b",
    ),
    "c719f8ad744a0d90ed8933e62e7fbdac299acb4133aa12251e63aa66c9e82e5d": (
        "f4d8d96d375739028fd67391ebf193745f64a9155492bbeda4d43e56066ddd29",
        "905c4c7e3d6a222e08c09c48385deb006d7b63c13957392f63acecff9a4be303",
        "2759b62ed830c92612fe6840b5a30a63ec94566cd3dd99994118f26e27d38923",
        "01f013374c1e06950593d0e147855c8c825de2d7c770aa35249aa1046e82ea17",
    ),
    "62b636240f82e047578db36640d6e7b314d5254d44ecb6adf978c6fd1d68cdb7": (
        "7da265197647975bd4bb8454f982d3678e4ef22696ef426096e31c708302ca0f",
        "294b5b9c2fca68670fe9ff071e6c8fa0ee8691b5ed431badada60d31e8a80b09",
        "c7bb333c58f7fbab8d5b6a7aced4e0430f9a4e8e5759caf8f947e6e2815d7e27",
        "53d0a56b64deb46dbcea3fc8b2af2342d572ff5ce735c82e1edeb42678250c11",
    ),
    "f04172123327f7878f5a0bdb023e77f6fde92d8dbbf32e7ef7f4a24cb61f0a59": (
        "29ce6be6be5081e65eda699eec971e5aec4504124758764a9b018051355f1c0f",
        "2ea334ab3264415a01f00a6ba2b0c4238d7d7ef1a0f22e02a846e6f08d7c3a07",
        "07a4f4f2b4cf27ac557f1d7d129a37eb393824f356e0f677f12e4c5651d9db03",
        "489a6398145313004d1f307cb4c05a0d967e725f7ff790084d13462ed228010b",
    ),
    "a26d88fd18be12daa13948337805bec8bd89449dda4fc1226622c6b1ddea53f5": (
        "f059d5ea47cd71b7b43ebe46142d26940c9f348a861beb9c7aaf4eca25408c07",
        "cb29b58be6631d0bc9c94b3fa5528b924ecce0ad57bc70891755c86821dacf25",
        "450dd8e8c2140ff3d8f73364200d396cc2f4b0069019f55b903af3c45d03060f",
        "1d8d437e59d619d04cacf84445ce1bbe851a6ea6f2792f2901318e8a5673140d",
    ),
    "31bfba9cc1cc69c01a78e3d1a0976723a5e2cd8fb7df0fa5cb945f053105ecdf": (
        "9ac56bbfc4c95f1c6ba40ff20f177a30e13231f5869c80084320f350e0a6180d",
        "643d38e3ff81d1c3ef3548e2546ff655d6e0d4be2f6e34edfc595547c26b2101",
        "5c5f809ea19e2bd6c87814b888290bff550e8db700e42ec8f8039f87de3e3d2b",
        "b317f3263c95905778eb8bfef5cedd0f0039994b76c1982c1c4b8361e0de9409",
        "9ac56bbfc4c95f1c6ba40ff20f177a30e13231f5869c80084320f350e0a6180d",
        "643d38e3ff81d1c3ef3548e2546ff655d6e0d4be2f6e34edfc595547c26b2101",
    ),
    "96cbdf61b2b3205e88addd8149fdda73d085a87d4881124b7fad1c2bbcadbf5b": (
        "e75bfd95ac18397f25032e767d16a1fd7266b51f30b463b2015941ee8fa8e025",
        "25d9c8c98d27e0a45dad6b406e2dab72bd7b95b875b7a736c7989ef3c5faad0f",
        "5bd89a85e25d3b94d3c9c0aa63aafb4ec4f586982f0d7216c39234f629833d07",
        "a63eae4e753d0f2a7c6448ed4072ab7e671dae6b5b1333baae304be1fe3b141f",
    ),
    "955562ec965543ec172b85a9369a9806fa13edb6dd21b0c9cc41dbfbbc2bbb57": (
        "6ac0e8fd3458ae0bd84f13d1f18ef50d83f1a219eca21db9074d731d215d8e0f",
        "780982b7c217de73f5a1997cf6129e96a5073210a40615cab3a6156f5fa85523",
        "6f5abc576332ba0e2f902ce7b0b16f8ce981437b55bc5749d06e9dca95b77f1f",
        "985dcec4ab9470e6825d1ec2d2fffcc91966c6a9ab699746e28540b7abcd0e23",
    ),
    "75bfcdc889847c60776b3af042ace674e316891dab1219bd97b97f8c50512a0d": (
        "aeb97a8ae476a0e11c72e5e08d1d1fbd0805b738a04c0ea7ee3921b1a3b6942f",
        "7a69c22cf6cf617d78f373c5164e9cad402527739df3d926f8b85014aa8e5817",
        "b84d05ecc38e83660d0fcb52f3d7b17a449350082f32f04983c8b6228b61ed17",
        "2504cc42605e3f4512ac8b0e269a457998265b9ddd90b012f1049978dc79a523",
    ),
    "20a45d604477fb637419b10d4a7098d3cc20153f26396b1e121463dac12abdb1": (
        "4ae3094003e91cff5494ff5b7d928330af08178774ddb837d2bb71eb4f809a2d",
        "47d58010b5a30bb14a53d3080747f2a5b136209598c0f24db5f66dc34bb60d09",
        "4cd0e811dca0eee93322005d03a9d51d030361dd5e77d9ac09bf44fe5d9d0b15",
        "cd99e1e5f9b6a56a59c4d466f5f26d288b9062e4fd91c236a1d9a2593e002b01",
    ),
    "35c87e294107f2e3f66bd35025b0c5360e0b528add6f475d2696047a5850e8ed": (
        "8c6a84bdfc9c0e729598a99a5cb25a6d9f898fc351337f9bfd18b5e11cadcb05",
        "6b978740d520eadad48b252b15d1befb1f02e1b357349c30718fbf0a6acf8b25",
        "56ae73ee05d9a32a3974d5154653cc8e2b69f4d3f860284d36baa27f778c5523",
        "8cedb2334f87460c03e4fce10437438c762af68d52470ef7dc5a60860bb0a91b",
    ),
    "9b5b58c1f9fd900d194a2c5a76e168b69735fa2b4172e990c0718a4b1842c9ef": (
        "706e46183299c348d0aac4eca0037ece0bffacbd95530aaf44fdead9f58e9e17",
        "24faa8a7c8c2d6f816af8ef3d9633c53ca3eabfc1989248c1a36192758290b25",
        "0ffa7f87e734878e204e17ba88a20104ea5e2ac6b1fc8f48807a17536cd2fb23",
        "3bd65c9a2a3a1379037583e71443767f7bed3d3638df32ab14b4a24942af4001",
    ),
    "e61ecf0e372920a967d5c5adc3b3019601d5aeb56c0b3802a886b15563f25ec3": (
        "e6136f6ff148b332ce971f7b7e662eb7e4d83785b4996c35da393196fef6dd19",
        "bf3b7416e1d5614bedd735a8294da19826f39dcc7710868eb3adb2abfc2bec01",
    ),
    "9b4cd77e5cc43a022fc37e4ce5aa67f4a326d9b5c42f0e6b57959230cbefbbcf": (
        "61599bec4914e90188336c76ad3e06f85b198d83d55fe12a5c3c6efd15a7d30b",
        "9decf7fd09a4d402bed04ccb192d46af14949fe6256d07fe9e90de227a3eaa2f",
        "a800537fca25e374020aacde5f3fca6cd37452f03b5c31316653281b1d5d0b27",
        "c08f05ec560ea55fdbcfe9390e1977a7066f0a3978d3df2b492191cdb255f825",
    ),
    "309d7141f7a116bf23a130a9edeab394d339ea46e59119ff2a69a2a4c9a2b255": (
        "536af940fbd0999be58bfd99fd77801f03590d0556b1a2d6e5f8a2b4e725b509",
        "0b14d88d068d3051b6e82e4845cbae1549bfa95795aac6730b5bdae444dcbb1b",
        "2cce0d71de5512312d390d0e0af74e202622a6c48ad8b9e2c7f739a414163d19",
        "d8c5f59d2616d56e29f7943bb82caffb7f510267ef6a1007efb8810cef081119",
    ),
    "56a51cddfa0c9f2daac6f844757afdb067ee023124b99badaf698aa05c298b9d": (
        "ae5c549e5f8d6cfd21c5d5be89f362afcde429951f55ef400d11cc9ee17dd52b",
        "cea71253cfde3300eb4bb9db9fda267796318534c0ae6c8f3f27efe1f867ee11",
        "8c26992c4c240aad5a222f0a92ae5a43c4098ddd0d997792c15f5a2482b2ae0f",
        "d23fea097aa8fbd81e59184d6855c71028a54ebee1f68ac04e8fe50e6a30ac09",
        "ae5c549e5f8d6cfd21c5d5be89f362afcde429951f55ef400d11cc9ee17dd52b",
        "cea71253cfde3300eb4bb9db9fda267796318534c0ae6c8f3f27efe1f867ee11",
    ),
    "ac7bf3511823d171e88d09530b0bdf86661176d2ea54cf49611eb65bd345dd75": (
        "52d58822626110259464d37dcdb33eefa8c7b2cafbe5d6948de981bea771cc2f",
        "f483443b13731d53dc546ca734afde3f20c137a5eb1eff048174e38455877613",
        "7a284e1ea962bb1d1b8a82f608376166c0dfe917371640884871b2a927d24417",
        "06cdd58b8385a0ca606e54e8365dfba94c61a8c349324c68a5ff012d8cdb0217",
    ),
    "892938bac5e84e0c87c6322d76525fb464ba6b2633454ba75e14a297131983e5": (
        "f6cf6024322d88f25fb63483d50384e51c7b02f86394cb0ea395033e13e70a19",
        "59613325b845cc7e3dfc9f52f29934512a2a30377dc82c45dcbe4348569e8d21",
        "4b89fcc3a2495f5bcbc93f3b5426ce9a93ca8889c64aa981cd6e25751994a801",
        "23d94df5e65d1dc8e280c9a0212e6367af5269bb882e69e55a9678afd5857f2b",
    ),
    "1da5d436d0843ddd3701c2c4c33ff6987f6a7e24c0760d66d6468035d213e4ef": (
        "c5026ea5d0fb28c1fa62ee7cd811e4806572e8fd4023faa1b1748c6b227f6d19",
        "f05fb3a2137285a0ab8a5e306205f636c79e2f27ef942f348a2ede8d51c0112b",
        "8dcd382689776cffd16f6a3c3c5eff115661b1e6fa441c517d27be6e5cdf6115",
        "4077a6c3066130b672aae9404116b40cb07f209105ff82ca4c12d8bad08e3f2b",
    ),
    "279d54effed091dfed1b8391333c7fe682e02bb6f0d2b5bb0af316635a1046af": (
        "c7edf6afb89bcbeecc8cb965be156700df095d2cc1a6840649afe0bc8f209015",
        "d9021f1ca5810b786ef5d27e1f4ec14aeb08c14e11ffd63c838c8392feb59a0d",
        "2e00c55879b0af689576fe95acd61d72ae1d94a966e724cc3d6abee9f69d7923",
    ),
    "8492905e724222aae856334b1af188e8ec36f9404437034c54c4106fee934c0f": (
        "0c798bdd55f100669e451b26a7c2272f459ace7bc0562ffc1ef229f761787b0f",
        "928e73dff8c610013ac2822cf28ef76613dee3a0b4dc322e9616f432e2fc6111",
        "ab79cd834327a171aedafbabd8dde2638d2472583ec0cb5df2551dc6fafd8703",
        "c7a44d61075b9d56cbaa85d7c4110f20f3ee29f25b89326ef7783769c7e62a29",
    ),
    "b05d6a1b7adff7c56d6c869a21f9c0b1f41e2679f3cbbf3f026d4c3b0c099e59": (
        "2d40736dd34bf6606ace59e135b92e9151979d524fc3ed1fafb971864c7e6725",
        "eb178bc8000f72cb8c65d134051a5f0cb1ee02ff3b64d8cecec6f25b147ebe0d",
        "25f6fdbd84b3e39b4473e71700e778e6c1ca9c5d61560078e69b0d2d8b1bdb1d",
        "6ebe027911c4ebd7a28fad74a15239b007885d2678fc0574f9fc6b6dd2c1f21b",
    ),
    "7f2c6350aa22e7871c60eea60a8f14e27e98b7a0b0bb213630ce326ed3103c2d": (
        "6c40b3654b484c6da2b389bcc52b43b4863b99ebc0a85008f2e51a408aeeeb07",
        "292085869f9aa317e661410660e0f49534272af855744fda465c9c1eedf22f2b",
    ),
    "9b92d078bd1e14a99c8a67428cc4e890828a9a4e97401f989840d6fd96d4e805": (
        "f2a8c3fbc9b6544a2604692c3257ef9c5945c07ef3be7b84c4cb77c595f6002b",
        "0411cd4f810a5540968186d15bbfb245db49ef822c4388fccc29940037e37d0f",
    ),
    "1ef1fee912968cd4bd28ac9c12902a176606682a6287a06c816924c57e98c1d5": (
        "167ab4fff4e7df9d2399c5c833d43f6e8dbd5f968a1ebfca60663723a2563e03",
        "a4862182a32c59b8487ef8300d5708b1514173a68fb48b9c48282a7e3c2dc315",
        "6180fb169ab84c72c23eaf1634f60b384b0dc4a229b7c609bb0239deed805c03",
        "6d907126ae21f9f2b1e4459f3cb1432814ab0ab21a4b8cf3b14afefa9cfda72b",
    ),
    "0c0d7c8e07a903dfb1fad5cebd79aecab52c4d6da8d533b32e83b4ae35933325": (
        "3ea5a31f4fc4bfffdb1d5bdebdcb7a6ad0c6741de6bdae075cf51358d827e005",
        "4f97516cf070373f297952da0f889ea5fd7cdb3d7fe56e2f31a6fb62338e641f",
        "2e3451bfbe7cef035cddb9eca7247f07e633aa50ea95edbdc799c149d70a1805",
        "c2771b79810ec5685d730672d93e99de6cb739c1eaf6958f491535b44450971f",
        "3ea5a31f4fc4bfffdb1d5bdebdcb7a6ad0c6741de6bdae075cf51358d827e005",
        "4f97516cf070373f297952da0f889ea5fd7cdb3d7fe56e2f31a6fb62338e641f",
    ),
    "9e431d181763570c80fe882631fb2f362019fbc87603e506cb0613685f8c1bb1": (
        "89a8afd1b2236e568d5dd22752c9e6cff8625f1df9e975f20fe483f5efd18027",
        "9ad4fca082416b07abca22612e7d9ec6ce0063018b199d9cd3dabea765ff9d07",
        "7d824e0d40047db8208ae31fd3cc22162c45a91cbc90a2dd8e44aa0b6d7bc625",
        "a4e915634d32e621b985f5c75ac72a04446df30fb3ce402ffd408bd211bda50b",
        "89a8afd1b2236e568d5dd22752c9e6cff8625f1df9e975f20fe483f5efd18027",
        "9ad4fca082416b07abca22612e7d9ec6ce0063018b199d9cd3dabea765ff9d07",
    ),
    "d5b08ab9e4b0c501fa43277b539c3267c03f31a1f8bed6ba9e0fb38365905799": (
        "1bb65561404b33475796a25cdd22b641430a8803cbbbacc1c7798e0129e7c72d",
        "81a59acd399e6b5e03deac38c25c70245d49c3a85c36b0b5662bc8510aae1f07",
        "049098eefd26fdca0ce10f8d5413aab7207316c2525d305329173dca93ebfc23",
        "f4fc6a8ad3d6d50a36fa37845c55ad58efe20dcf77354e7fe31f14a6e794370f",
    ),
    "705506de52a44a98ed99231be0c559147b722c32e90543bd60ce5b98389fbe21": (
        "e8656f064127436598e438431389b79c17b682801adbb2de7199133e3af93101",
        "ba801def2e2c00f9f88a640ad84ecdc1bdefe1551bd11683e46dc6bbf443711d",
        "11c42ea4b168c9f8cd16055109cd8fd3aba7f4efaac55bf23e44b6b32e992b0b",
        "3c28d03160349049e53915aa5002ad0f01f9d52f53d6ffe9e72bcf3272fad701",
    ),
    "c6b93614cb395beab597f629e0a4cef9e6ab28bebea744672df680fd4eac1e07": (
        "4890a39e63dabb1a0403449c664587b558b1293e664174bda6b1b2464ac1bb1d",
        "9eb8f608842411ed688ac2c7930408d9e62f7b090aa6bf0045d3068f5dc57d23",
        "85a5e0bcefb6bebe312cfbda95f66f90b7b590919f8e6c76a9340d66fa672807",
        "c89e530405857bbaab56beff10c8f514b8d73fe5dad7745ecdf84afa1eb0df2b",
        "4890a39e63dabb1a0403449c664587b558b1293e664174bda6b1b2464ac1bb1d",
        "9eb8f608842411ed688ac2c7930408d9e62f7b090aa6bf0045d3068f5dc57d23",
    ),
    "fe103bac6ad51b5d4994199993e269faead63671b6501f83eb7550984f3fba87": (
        "ec9228d4bc566058516ce77764ef31ae309d96e191b59e8befcf425b08883e17",
        "7e682afa0d8eff7bf66bb81328dd404989488a383a1c38e5be74c18d7789750b",
        "b84bb71b7bd1a6134dc461c06bdb4019e71e4ca70a9af45a9d136302ae90a203",
        "5bb386907fe68c6d658638ad873e8ac8aa4fff8107f2bb288046e6b48adccc11",
    ),
    "a690d159434f6baf15036d1a010eb8af828fd25327d8896a2ef31dc02df6d217": (
        "19330a00823a74736a80a4affb1f6d6a2c15626eaebf12c38e116480fc86a903",
        "6f2f37f0478c53a99e54f7ea63a007c58f25d5bf6c4f3c5a6804568451a51427",
        "e9afd782b0b025671bce9013ca9c603508278fe1e739739ee1b1b8e4ff3b8f19",
        "607a75deda367d7de83c269a41f7ffaa61bc98ca455faca59e5e9881cd00a213",
        "19330a00823a74736a80a4affb1f6d6a2c15626eaebf12c38e116480fc86a903",
        "6f2f37f0478c53a99e54f7ea63a007c58f25d5bf6c4f3c5a6804568451a51427",
    ),
    "9f24d37e935cb1ba5bcbf21a072e5819bf6bf48495c384a835db386a9ce27c69": (
        "cc8a4d31bf996db83b206e1f17136401dab5b96b97ad4b21558b9618a977e529",
        "8489deedc4201608dbdf9bf818b56dbf670e49724b8aceccf78a91f3239d9525",
        "c48af925fb53546b4d808a33bb9cadcf1c61607bd8897871a7d4716bba7e8b1b",
        "501f63a71e3b52e56568e252781d9da597646e7556f691f517cd14a5b2186b0b",
    ),
    "9d45f8f18137988eca6bbf950d4b06fdeddc5b478321967c57f978bc60adda3f": (
        "af469a8aafe7b9a9a2bfb1f7361cb0ae09d32a1f2273f52aa03d32337cfd091b",
        "46f9f14ffb25c61d3b4a861411f2c6dacb66cea19d7a25c160aa9e3a51a54621",
    ),
    "77382e4e16b6d9c9200ba9785922d2163829f74d5ec7d52a0f26573bcddc2337": (
        "8603544d55282a701d8dcef80de2c2cfa963243f48896001648423c4b55a341b",
        "0d91bcb140e625023df64cbac7f8db5cf9ffbc48b2b76cf044161db9a98cf72d",
        "9a317de794af542cbef2a8f7cef4a8062b8f227783b1f211a10b615167195223",
        "30b42496a357622947aeda6f74dfcc7484947d883c3de666892151732a67df2d",
    ),
    "b260501c3adec87d89bc54c721e95248cee5b6ec4a74580adf6ef8c12dbca651": (
        "a00e1c375dc3e9f330e6fb45ae0bdc0bd6d3a1da6f24b91a32ba1648c191db2f",
        "2f1f6fa4aba1bdce64d481baf320a5b4a10f9cceda3797d75963150489515921",
        "caf0d50e777dbfdaa170a2449b7976653c47142456e12f31fbd454d1968f251f",
        "eaf42fc68076c18f0216626b4ab55558a122d6a62005b465e1404bca5ca89d19",
        "a00e1c375dc3e9f330e6fb45ae0bdc0bd6d3a1da6f24b91a32ba1648c191db2f",
        "2f1f6fa4aba1bdce64d481baf320a5b4a10f9cceda3797d75963150489515921",
    ),
    "ed3e9f6823e730c88d6c738165c19a6016a56cac98b84c0d4a04789d2cd73385": (
        "c01aea27085d5efcae1910c7a121626cde8096af47c3b7a401508bf174704f15",
        "4e1f01d299d3d6c8be036c59033c854f476e1ffd2f99a553e897fa2cd7b56b23",
        "90783c297799ba036596aed5ece4eae1351eb0bca70d3879a3f04a266cce0a2d",
        "427effd5a2a00b10da2faac9abb045789de58a2c685c986c24e55e5b6886f001",
    ),
    "bc2ab9329b336f3d82ba7fba6e4bcdb8a58e485f7cc9dc9500ee3daa523b7d11": (
        "d2631c7b198fc01d74666085977be3ceea495620fc9c03f2e4191213662f4229",
        "55ccea1995dd4b16b2a02552381385405783037cc0d70dcaa1e324df32011003",
        "d1be7a8c083e6fcd47dc8023b652672ab22eb0488933a58b85d9b1674163b92f",
        "26209f9828a267eb4d2af50046df2dd097f8737c27f6321ed7dfb68f468a862f",
    ),
    "18add84fe379d7eb604ce58bd61d1c4c432cfa836265e4e22bdf3c8b70b8b569": (
        "0cf540f2eb148e34e01190d48ecf92f4e9ed167296af4672e26bcecb753f862d",
        "be96e19ca29aaf4532284077023468f6be9e9440a64450c8a82e9f8637edcd19",
        "f0f24755da59e0a8fe3a9a7b0fa1ce5bd206273e33aacb7cfa10b515afbae103",
        "56ec99a96ecef18e5eec7f0ff9caf414719ca5bf1375ecf3cb5c9020ab807d15",
    ),
    "70412e813eb82bc9bc02669b9872d73079292fe67e910dabda0570c674f1b1ff": (
        "98332b7dbe1a9220077098acb5147fbf6f45cab0044d954995dd4d950cdb2407",
        "48e6a79207874ce34e79919b26b1be660152fe8d89679f2a0508977f67916f2b",
        "e44681f7c356f67196677b1cffac14b0b5aca61c24df24d1d8407d247fa1960d",
        "5a161106a66e9ae19310b9cf560ef6c9060dd58f76eade738d997d174668b12b",
    ),
    "2357b922e737a3a1f6fa33c9eba3ce8dd4eb816d192b9c2419960a3daea5672f": (
        "769fd59cd2093fa51adc11f3cf94124bda7be483f424b9f46d6a53e04bbaba0b",
        "0255354fe306c06d902b41e99c37822352d41a49fdb1159b51b907957799fb11",
        "40eed3ecb0899cb4582faf0e15375fe47e5ebe661699f0e257ea0fdee69b5421",
        "391e33f43aaa687d466f7c582f6aaf9436e4be688725c70c3ba10b950f3ce719",
        "769fd59cd2093fa51adc11f3cf94124bda7be483f424b9f46d6a53e04bbaba0b",
        "0255354fe306c06d902b41e99c37822352d41a49fdb1159b51b907957799fb11",
    ),
    "f305c27b8e0cd3e5773ac9cc96b1d51f6d8d397207b83120efc74707618632a9": (
        "d88199924c9cffaf9dddc942d920361a500a55a615570c376ed6e2bfd26ac70b",
        "088339b430c23461a1c74619c1d47b55e770ad68c3e1b566ce0c2d2ec12f5319",
        "d366c65df1e80d1e608e780b5930c694beec6e5d1759685f067817e89c276f0b",
        "224a24949eea3e73def88bf9ea640d9e0653731f5cf5b266f43bac94e1244d05",
    ),
    "b066a2eb055b79a1d426829e6abd1a405a60f2caca7e6e9e1f9b9c5d1e3426a7": (
        "8a8d4c857c2283924009dcbbedac344ad762e06428813644b167bea8adf26921",
        "b6eabf4ce153859e3201a3c7bc4212e41572d3e187fc1ba754a7b29d79a91705",
    ),
    "bb9c2bf46cb8a01aa0085aee27db49d92d9eac6c46497c4bd8b616a3df045dbb": (
        "20bbc26331e798cab861e4967284fbf35854c8e9ea4949b362e7f70f25afbe23",
        "62b0929d9b3d1d3586d42ebd1829779294ea4b3ffbbb3f48c611937bc5b46a07",
    ),
    "c82913a376bba0f7f76d2da03068c4ba13b81138df5a0e8bb4ac5ca046b543d3": (
        "cce04ca99ac4650c22b60ad592171085b155dc6ee776c8c1d6d8f2d8ce315e25",
        "a2e47c8b07f2e9f4e8c66b2139d64af5428ee6c721183d1a19b3fc6677d1f709",
    ),
    "74aeb7834cebea7df086454fdee70b757b26c649affc41a5b26cb622bb670fdd": (
        "daf137987d8e29c6846ecd4f1507bde12bbef6e54839b44b1e35441b8eb53815",
        "14a91071585f66ee8ddbb7515ec39444e90874086520f8b2487dfc2bfc982903",
    ),
    "55c9a3904319c342fd111e8b9078129b0f7940d8678b435c6ee74de65a0ab927": (
        "6c22615de98c8ec70045ee48a0124df527f1e40218adf9a0eb594d126d0d702d",
        "fb745fe4b3d640bd8010239a7864e84ec1afe9d614b0b8cbe0e28f6697745e19",
    ),
    "93e39122c6cee0fbc260351864df3f8ae0a87a3c2f2d66fc5217405904976a07": (
        "8022cca8062ed5de1f8922451720dbe4d39ca1421f28f2800bb987c10ad0e719",
        "e5007808505c95e60d83cd3b3dd74817ed84b9f0c0839318585659b0d9ae4719",
    ),
    "aaa5fadf29da0f1d78216472d3c29fe068779079d59d3b72b70110190046b3d3": (
        "69fb665a6647f29de2ada7759641a5b2e10e68a65fa433be424fa1e470263f1f",
        "bf09371d8aa1405c9ebdc234ecb361481ce5f71d4ed353252c3f50b0d33b9609",
    ),
    "1c33a0fe36e8a279d82f1f86b8d4e6695b68b3024de384493b9d5d26b8fa1e07": (
        "8788951fbaf3d871b6279dbbfe06ecad815c694b0113b1b6252f1aa7e6d0aa13",
        "0b14634d37abb9e9f212e4bf271b8974da229bd29475b54c394f58e62199fe15",
    ),
    "4d37ff86998e82e77b21fa838a55ec742f456118f8874a3906274b83981e3307": (
        "102e3e7d480e41da87687bd9873003e52a865c3a81190e6cc98e3168c147970d",
        "c65ab50485149f2ad8f5a03c84310f9bf8fae67d0eb2b51d1949e9078038e61b",
    ),
    "86b4bc878f7a23f45a763aca3c174627ce9330bd763d60634056254e63a7b871": (
        "f4b4435908348707a0abde4561f116c435c1d67c589a6d51c6c3724a574ba40f",
        "c5f4b68887aadb2c73d0be2d3f83cab26df21b41e280f92f6409e961a710c12d",
    ),
    "23a7809092ccd594fbef0ce92e9b51416603df4f1cbbf7ae1405e2a2e16147d9": (
        "05c150b1b1d899a486602f9343c5e8e8b7ce5025139baa76447e3f00ef44442f",
        "5395f3c7f946775b2ab454e32286b46dc225ed3219ac112090ab70961ede3b2b",
    ),
    "413180876ed78b218e32b0f1879e2c2ec42e99f003e86c560fc8da6b6a28ce09": (
        "79279877b1b540aaf480a3d3e04b136543519b6c66a9fe99a22b69161a773a21",
        "8a12835a41b6c0e3e6b6878d6d44a2fc430b98a0ce7652a47abd7632e0937905",
    ),
    "b2102d87db6a520a851500d397bc568a94a516c415a3143280cea207fb03cf59": (
        "0413f886d2542a42033fb3cc231d11c21c08d225fa9f4460b54253550a794217",
        "8a5347c23312e92f342c04929db681853abcbcf853b0903db22b2ded47ed7817",
    ),
    "311b3d63056c293d9c69f2f940b2de188643f4131e462d50f8bd13953dd59bbf": (
        "90c43e0e2535b6b9e412c61d754429622e88fa8639976c2703c181bd801bce29",
        "fd815fca4b2b72d570ac1a18f3e7ecc5718110794709d74f156ca9282dfbf805",
        "0fa1758317bff59b606c6ec2ac45a9f52370b5e31d59e6def9e94a00446b6a2d",
    ),
    "41439a606cfbe47b3e27d6cf38c4bcb20f6e685729b1ff18aba2b98bcee7c561": (
        "9ee995c73d29415e600c89727fbe0fb3363fe9361e96752913a4c74fb5364a0d",
        "e14437bd38acf2c562b0f6cf94aedd88034939f982c701ba1080622afeb94d0d",
        "61eb0dc0ff96fd079160975a1b536efc56d943d6baf6033dfc585e244662e40d",
    ),
    "31df1dde86adaaab78b9bdd6809f66de6d1fb23a02874f22f37d40cc4f1ad8a3": (
        "26da55346f68b45e0b6790b2f02889d9890ef6127ff663f9dec89657fff05c13",
        "8ded1821a2cff7f69cf717930ec80c89ba4f71d699436412d6bdfcc01d0fd909",
    ),
    "45f9b5b332977a7aa21f1381c80799287e23377ff55b6cd3a5859dbe59bdf141": (
        "be21df49d5b3ec6a823760f5274f3ecd95f153e38d31dde46123e78593d3dc05",
        "e68a21f0862ada4641b89863deec550043c9de51713253a16282821ce40cbf1d",
        "df3f952362467b114dfe2a7e25fe05ebbb722600bdee8d3ff4e4c1d80111f927",
    ),
    "b1a1872baa05acb1f36ac8dc6b13b5192399a81e420e1765c0c53885085ea86b": (
        "5b92e6a2c026ad4c3f4b8cff19637dc8e0652885a9aaf397ba9e7310b1eef91b",
        "51e7d30f1e6320f3cc2e7221d0e279a23f02605762fe465c08cf9b76dab80a2b",
        "1a2344ec04eaee409e52737e59c385348f97d30ff7317f6942e905e540b3ab03",
    ),
    "8b59d244a0ea8e51fa3a5cf7c75e90fc3c9e93a73ea9bf048af7978d9609ca0f": (
        "9d8b1806f87807c46dd812a73af44a7de3e18dd26fbf5dac65aed2d236a3ac01",
        "fd6f4486e226557cd3f60b0b31dc472175a770dc8a8a7f6f119479fcdc45ed25",
        "23312841781a92b00105cfc8144c71a37260eb89322be2f3e00e4fe24689b813",
    ),
    "2b5b62dcfe338840823a05e9cf0883a0f058f036d35b2ceae9662c7597741baf": (
        "9f7eaa3cec1c0290d4f581c98474cb3d80ba47885067db65583e10787b56f211",
        "f7e5862e4bb07c7f4fa0ae3d093383e53f2f8a6110a9a482b8b219d60174312f",
    ),
    "6c99ee22c2a7cfd9e2ad89d2c22058b3df3df14d337ab00c0e754afb6ab8a113": (
        "571e59ef456c3c275831b6d61fec30c569d50219eb7b79d4a5b778d3b2c18a15",
        "893c21264cfb82b5419434f86c9b559aec1a775cce1cbb3ab7855e5c3fdda711",
    ),
    "e684467a8b294869dcc0a19872a0ccd9a02e0ee8ccdce668815d17ed7b33b5b1": (
        "3179e2cc44bc322b60fb083bf69de214734e13b9b6248ce37fbcc1c855db882d",
        "0878bce731c1fc2ffda3affe7b354ffed5ba4f08500aaf7ad214463837a0c401",
    ),
    "05582ba1900a1e79836327dcf804a80f8248a8a70bcdad39eb2a988a8f754787": (
        "7aa9ac41871f48f5b278802452a3829078aeb3b7d183251047b41a3a087b8c2d",
        "17b8feaa61770a12331203516361b4775b13ef81c82bb227636107d974a2f71b",
    ),
    "353f0ba7c658149db1cde168fe59268daacf30e00691e89f282a72d3dbc48945": (
        "f22958234cb130f76cc306b88e57bd71cd5ca9257063cbdfd5b253814ab24a01",
        "61296082eb6cbb919f095fba7e15bd9509c8a7de9afb3ba0f3148e7fccf69d01",
    ),
    "44467913ff418fd9ae4f86b266e77a93038bbc149d201c62b482320988738a5d": (
        "58a881c24d5003058c532680e880f2e372f65bed6b29a49d60e65326963a3129",
        "edee37f5804abcc2240771404d87a9dfa89a55e40ed89248acf97677e4203a21",
    ),
    "48b5a05b19a79341db20ef388438aeecfcec65e2b160fb7d73e9189cd8da0833": (
        "badcf699fe84c4f540001b3549b6ec78d8bfbf11408b4dfcf215393cbe111413",
        "1d3974b52cb7fade6dea94ea34dd2b62fa5e19266d4d349a76d6ef2bfd4dec1d",
    ),
    "5500857f758c146ca22f8e07b87b1908a3ec5a10a11ba3c00d9fade713e8d721": (
        "134b45a3d74605784c178ff2f09bf27b237fcae07e856da1d2368099c94ae719",
        "b1ca2a73a2c368f59805a3aefbd5567832d6165b55f24d0f2ccbe4f43bbe7907",
        "baab32e3924b8a97faa3d92191cf5f6e1acfeb1ca85e38aa2127a4f570e3e10f",
    ),
    "7450278bb389f82e894250936f8831add1ffe687933e5bd2dac664a3e2c90533": (
        "f9b718b1d7314b766158d75ea3314604252bb5801050f5ae6819c9f45f5bd317",
        "0ae9de5c39da8ac0d461041349e6e3d4618bcf4eecfbf1c2f5dc8b98400dd80f",
    ),
    "77610c8d2cd010f22fd4694a8a8de364f4aa1c0a3ee09bb6e8808c449f553101": (
        "b8fc8dd0e5be38f46c2f4901e64385b8a97b0e63c58c4257f05da87437e9972f",
        "f73853444ecaf0cab41fbb6281c75a11033cfd6b8f2e684145efe1b6e011252f",
    ),
    "8cc7864f0ed3ca2128b5cc29c847a0ccff7bb030ca6df44fb7deaf64746d687b": (
        "9861c93cfbd9dc7abfa71290b16274294a207f18612eda6e1cf98f9064829c05",
        "0981d59e644f12fefbc9122968597a890c7646e5638ae5bd88e484f669aa1703",
    ),
    "8d5974d2bf9d8512b0d7da8ae6e5b4ba28492789d1c9cd3c259578d946e06139": (
        "b60bedb24d2dc7dc93a9fa333ba7d25e99c357be26224d44ff4f9ca5a88c3c03",
        "4c36c5461de8830a67a389c8130996dd145e203eb49f1781caec13ae6fc7f815",
    ),
    "98f2673529e52d93301829910727f29d527149c500b8151eb121931ccc88efe1": (
        "80b376e721f77b4f431addd8f910389c4776a5b744e5bb90cb4ae0b03d150f17",
        "88c153dc412899155dd1bf44eb8a86e091cfee95199846b288be588b2fd84825",
    ),
    "b4db1a4759c5e4f0566fdc08939a312dab27956743bf2195634e918f7ebd68d1": (
        "feaa906663947788b4821a530407ff172aaddbd703fad3997c8ec25783e1b215",
        "a5223ca2f7f33380859a96fc34a73789f0a1d3407bd46ffe133c9c9e97a25e29",
    ),
    "c39917693f264f1181515c6f7a6d6033862f30f9965b0d28350dec639ca9795d": (
        "b76a792159feb20f15c192b2b3af0d8c4f8b01bf212f1e24c0e4052a6215f709",
        "13ec9d3cffe0f7272e69ad8d09c3838c1090f8d7befe22002c55223a1623f10b",
    ),
    "d6f456bc1be8a4874206db1373fa351712e468908bb57669bb3dc8b1f4502e93": (
        "21cce1b17030e485e82c72459df5e8c6915a7d1a9a0c7aebb37f32195e158703",
        "19c674eedd25dbb3ae88598bb83a7ebe356c44ac97a40eae29a5c3f26b996117",
    ),
    "dc6e66d67b163130004a65a7e43f7b948f30f5898267197022262f242fa405eb": (
        "74ec4daebb503817ca0cfe5d351259698f7af9e259eb67d736df6d3b93844c29",
        "78b3aa6876c32a061375d73e7ea043f4babba3e8dc628eab9f708502ec20e91f",
    ),
}

POSEIDON = {
    "ledger-cross-batch-fee/5": (
        "05834765b5924d4811eedce98f9df8dbae6a4b176de696d5f05f5338ca4ab923",
        "7070516c60e6068f3f3c632573c6aed4f1a578ec3c2847a3ee330296f010b309",
        "05834765b5924d4811eedce98f9df8dbae6a4b176de696d5f05f5338ca4ab923",
        "7070516c60e6068f3f3c632573c6aed4f1a578ec3c2847a3ee330296f010b309",
    ),
    "ledger-cross-batch-fee/4": (
        "7cc08d8e412d5749eb56951f763f8642f137d1602f839a219cf16b6a91555619",
        "adea42f5c1085319bb47bb4ef63510f4f0c62ec2fac542fac428f82ba57f2f19",
        "7cc08d8e412d5749eb56951f763f8642f137d1602f839a219cf16b6a91555619",
        "adea42f5c1085319bb47bb4ef63510f4f0c62ec2fac542fac428f82ba57f2f19",
    ),
    "ledger-cross-batch/5": (
        "1ee609a5ee5c27c6827a9287c012cb95a4fb0c319de2bb8500e501557ddcb413",
        "b03aaaac5d692efc1c00389b40c45385a6074d0ed526d78ffbf8e123c0418623",
        "1ee609a5ee5c27c6827a9287c012cb95a4fb0c319de2bb8500e501557ddcb413",
        "b03aaaac5d692efc1c00389b40c45385a6074d0ed526d78ffbf8e123c0418623",
    ),
    "ledger-cross-batch/4": (
        "1316e7cc76b73edcb0b3f5cd9003f7a27e13f4ea1007e004af1e86f575fa771d",
        "406640d4c892f07b57a3a7cc3847427129e55c8f18dd1babf892e9dabefb5615",
        "1316e7cc76b73edcb0b3f5cd9003f7a27e13f4ea1007e004af1e86f575fa771d",
        "406640d4c892f07b57a3a7cc3847427129e55c8f18dd1babf892e9dabefb5615",
    ),
    "ledger-cross-fee-primary/5": (
        "a3ac63e0331c7002d9abdecb0490573842d32b53d870d2321b7ea5f2950f0429",
        "c05d08c5ecebd1ec98063691b8b6880ca75c0e42f85f3420a605c9fe9f1ac80b",
    ),
    "ledger-cross-fee-primary/4": (
        "7f9b685032ad24be12ca5a068d990735f7fd90cd8e207ae1ab16b4c65fe78309",
        "498cde325768748bfbbc58ba84cf0159d7a98cee8c4bf21d1f49594cf638de15",
    ),
    "ledger-cross-fee-short/4": (
        "134b45a3d74605784c178ff2f09bf27b237fcae07e856da1d2368099c94ae719",
        "b1ca2a73a2c368f59805a3aefbd5567832d6165b55f24d0f2ccbe4f43bbe7907",
        "baab32e3924b8a97faa3d92191cf5f6e1acfeb1ca85e38aa2127a4f570e3e10f",
    ),
    "ledger-cross-fee/5": (
        "2f669ba16ff7753b72e697ee6d149388349f22148879639e46404ee2fc40550d",
        "190115fec596d72ea36cfc12389c23c0b5d84da8ebc4249811313fb16a7dfc1f",
        "71eba909e02b1113c3ca70b76cde1e28bd0e8b801a8894857eb5b287a06d8421",
    ),
    "ledger-cross-fee/4": (
        "d1eacece28395c5e7a1ad7b000cb14940daff3f56536544324b405131ccde209",
        "20f577d5ced9b48b9587d69b4e985bcee381002949631ad10fc4166a18e06523",
        "1a8df1f3be864a468cefc68b5423702d6e52a9ffb52294104d64b47acdae7511",
    ),
    "ledger-cross-recredit/5": (
        "72012ce49162a739870ea959a836065848b0ad8fc1954cfe448a204b19456f29",
        "4952954aa4344c10237994483d07b3896cf0d6c6e58e4ba506a82136c2cfc21f",
        "58b955201b3252cea978107d8ccf24d6aee3cbed2f994be096b841dbffc85d29",
        "311fd4c739fcabb33e3b769816e35ccde26bc920a8c41d1bc4c14b84d465480f",
    ),
    "ledger-cross-recredit/4": (
        "a45317b3285ac34cc85eaa48faf2073b75f569794249ca52b039c50243c7530d",
        "95722d8135a0793655b957046be7b987eb46f59238ffd75969f3cf9075934007",
        "0636e94e3e4b6090b921c64c0b5fa73fa407bc849a3562451d540807e6296905",
        "a5df1a3f58eb893c93f8c52258d36d0dacf25ef6733cfe8b9c6e5cdbfcc44911",
    ),
    "ledger-cross-reopen/5": (
        "4257b50b7287ab843d1c18325b2c867f72825d30f27f2b6d5ed3d2045d34f501",
        "ddb401f3607f2cad4b72ee1fbd118749bade58dbd2e5aad5f6366a80b7bb6f09",
    ),
    "ledger-cross-reopen/4": (
        "47c101d6abece32d46a2f20a5b745cdb5ac7b5ff15fb15c9904c6011ee58191f",
        "39e0c254a4e3830fc24c1b2cceae8017cf3bc30512ba8645ecb968883ca2aa01",
    ),
    "ledger-cross-net/5": (
        "8c5e62c104c8ec272c7454b8efa5ba15dcae4ed27e56179413fa20dd12bd0d27",
        "dfd657dc42debfc9eafdc09b16b0eba8b364f65af7674c0e65dd7b6e9160f22b",
        "9285271bb591b52a22daf1f301ac538d48518366ea60de81188327ce0949e403",
    ),
    "ledger-cross-net/4": (
        "61dbed3e161c5088f3f710b9680cfa382acc9d84d91a1d6afc66dac78e3dfb25",
        "2f0731d45ca801dae34c5a569318cd1bde28423be9a995c35325631d1590ea29",
        "153e5a86fe3e95743b5bc73cd5466014f6b0b4f3ecd20ac702d5f8f5f0840819",
    ),
    "ledger-cross-funded/4": (
        "80b376e721f77b4f431addd8f910389c4776a5b744e5bb90cb4ae0b03d150f17",
        "88c153dc412899155dd1bf44eb8a86e091cfee95199846b288be588b2fd84825",
    ),
    "ledger-cross-primary/5": (
        "bc2be582404a74c9fc2999965addb5c5ee479185c2120175282937dfde6e850d",
        "9d240b9b1b940c72e5aef021165aecd0799e04c801b4fd8ac83caf7dddc28e1b",
    ),
    "ledger-cross-primary/4": (
        "ab9597366a754d7bfbf20d6d68392ba43bf762b9a027c903cdcd1a29a3108313",
        "fdf90634908837ee2b2dbdb7f529f1d6c6f6b17fcdec22e688e607f7e66c4e1d",
    ),
    "ledger-cross-reverse/5": (
        "4445b5b34b1a14cfa9f2961d5f2b10afe54bb6f4e11073f5542e32ee83055b0d",
        "8c50554d56bc602a9b1051ba12b89ff3af5470e287aa31f3724fe0c5fcc34f27",
        "6e188f425d7bb58e24598d2e8c3458b777c832cac4f8f97b6bf07b77cf29c50f",
    ),
    "ledger-cross-reverse/4": (
        "6929102a856e6faa728f1117a784c4ac1e7b9b1fcc35c2f6e2b1b53361e62f13",
        "4953291049a0e65169452581ebc3973bca0e5d8d02f3b6dce3865b71bda3a91d",
        "ebbb9073b7e2a27bd003bb85b7a997c701d7a5f8f80204083b6686f09c9b3a07",
    ),
    "ledger-cross/5": (
        "3cc2ee980ec0cefd3ae671f7d3d90f19a23377fb512bfd8c1b647bf8dccb0f2d",
        "0a9a645d0679effef7196041d7da4bcd6cd1e3b10dc2a16651d8a33cbbbd122b",
        "789298e4775b8b76b0650142ce8d3d545ce937958257b28fc920ca4d8b7fe805",
        "a026376ca1dc66dede1c950f899eadf1babb961dfad93d9690b9a58eddaeee17",
    ),
    "ledger-cross/4": (
        "7258488661390299692ab67266dc05f7d96caa492c9f2e11c841eebe59758825",
        "c84e90d2818563ec20c3a8ff7a79ef38c1e7866211346a2fbb4cd5d7b4c66717",
        "b671136c3a11c7a2c5956c5b069959fa29c2c65e67412234526357e04e856d0d",
        "c666f6d51e6affa63784c7f0fa4410f655dceb0f4783c36ac48cb8cad4ddbf05",
    ),
}
