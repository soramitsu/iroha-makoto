"""Rebuild the routed C10 histories exported by Rust's contract_routes.rs."""

from dataclasses import dataclass
import json

from check_current_denied import value_hash
from check_current_outputs import ADDITIONAL_INCARNATION, INCARNATION, additional_asset, amount, asset_ids, u32
from tamper_replay import compact, fields


# Each instruction selects a definition, recipient and quantity. The same
# physical holding may occur more than once, even across intervening assets.
ROUTES = {
    "ledger-routes": ((0, 1, 30), (1, 2, 17), (0, 2, 9), (1, 1, 11), (0, 1, 5)),
    "ledger-recipients": ((0, 1, 30), (0, 2, 17), (0, 1, 9)),
    "ledger-routes-repeat": ((0, 1, 30), (1, 2, 80), (0, 2, 9), (1, 1, 75)),
    "ledger-routes-overdraw": ((0, 1, 30), (1, 2, 140), (0, 2, 9), (1, 1, 111)),
    "ledger-routes-reverse": ((1, 1, 11), (0, 2, 9), (1, 2, 17), (0, 1, 30)),
    "ledger-routes-one": ((0, 1, 30), (1, 1, 17), (0, 1, 9)),
    "ledger-routes-additional": ((1, 1, 30), (1, 2, 17), (1, 1, 9)),
    "ledger-routes-create": ((1, 2, 17), (0, 1, 30), (1, 2, 9)),
    "ledger-routes-create-rollback": ((1, 2, 17), (0, 1, 30), (1, 2, 234)),
    "ledger-routes-self": ((0, 1, 30), (1, 0, 17), (1, 2, 9), (0, 0, 11)),
    "ledger-routes-drain": ((0, 1, 30), (1, 2, 250)),
    "ledger-routes-missing": ((1, 2, 250), (0, 1, 30), (1, 1, 9)),
    "ledger-recipients-overdraw": ((0, 1, 600), (0, 2, 420)),
}
ROUTES["ledger-routes-denied"] = ROUTES["ledger-routes"]


@dataclass(frozen=True)
class TransferLeg:
    asset: bytes
    incarnation: bytes
    owners: tuple[bytes, bytes]
    quantity: int
    debit: int
    credit: int
    poseidon: str


def _definition(identifier):
    return compact(*(bytes([v]) for v in bytes.fromhex(identifier)))


PRIMARY = _definition("05050505050540058005050505050505")
ADDITIONAL = _definition("09090909090940098009090909090909")
# Genesis creates both assets, including in the single-business-asset
# histories. Neither supply changes when the fee asset burns.
DEFINITIONS = (
    (PRIMARY, "ea5c65b6391e70c055f50eb738cca20433405301ad5a17f73fbac57193810bc9"),
    (ADDITIONAL, "d8eac6db24b5148bd6946e984f15b18579bcf706bb93a5aa6567d7936aec34d3"),
)


def _holders(owners, asset):
    return [compact(owner, asset, u32(0)) for owner in owners]


def event_pairs(holders, case, height, movement):
    """Use the exact source and destination of each signed instruction."""
    owners = [fields(key, 0, len(key), 3)[0] for key in holders]
    if len(set(owners)) != 3 or holders != _holders(owners, PRIMARY):
        raise AssertionError("wrong routed event accounts or primary definition")
    keys = holders, _holders(owners, ADDITIONAL)
    pairs = []
    verdict, _, steps, _ = _apply(case, _opening(case, height))
    if verdict != 1:
        raise AssertionError("no transfer events survive a paid refusal")
    for (asset, to, q, _, credit), sent in zip(steps, movement, strict=True):
        if q != sent:
            raise AssertionError("wrong routed event amount")
        pairs.append((keys[asset][0], keys[asset][to], to != 0 and credit == 0))
    return pairs


def _apply(case, opening):
    """Reopen each physical holding at its preceding result. Roll back as a unit."""
    after = [row.copy() for row in opening]
    steps = []
    for asset, to, q in case.routes:
        if asset not in (0, 1) or to not in (0, 1, 2) or q <= 0 or (asset and not case.additional):
            raise AssertionError("invalid transfer route")
        # The first signed grant always covers the primary definition.
        if asset >= len(case.grant_operations):
            return 142, opening, (), asset
        row = after[asset]
        if row[0] == 0:
            return 144, opening, (), asset
        if q > row[0]:
            return 0, opening, (), asset
        # The credit on an aliased holding observes the post-debit quantity.
        debit = row[0]
        row[0] -= q
        steps.append((asset, to, q, debit, row[to]))
        row[to] += q
    return 1, after, steps, None


def _opening(case, height):
    opening = [[1_000, 100, 50], [250, 80, 0 if case.creates_holding else 40]]
    if height == 5:
        verdict, opening, _, _ = _apply(case, opening)
        if verdict != 1:
            raise AssertionError("repeat requires a committed first call")
    return opening


def missing_holding(case, height, owner):
    """Recover the exact Find::Asset payload from the first failing transfer."""
    verdict, _, _, failed_asset = _apply(case, _opening(case, height))
    if verdict != 144:
        raise AssertionError("expected a missing physical source")
    return compact(owner, DEFINITIONS[failed_asset][0], u32(0))


def custody(case, manifest, inputs, owners, balances, movement, check_row):
    """Check the additional opening and all business rows, even while inactive."""
    h = manifest["height"]
    before = _opening(case, h)
    if h >= 4:
        verdict, after, steps, _ = _apply(case, before)
        if manifest["decisions"] != [verdict] or tuple(movement) != tuple(step[2] for step in steps):
            raise AssertionError(f"height {h}: wrong routed verdict or committed quantities")
    else:
        after = before
    if h > 2 and (balances != before[0] or asset_ids(inputs)[0] != PRIMARY):
        raise AssertionError(f"height {h}: wrong primary asset or opening balances")
    selected = case.additional and h > 2
    if additional_asset(inputs) != (ADDITIONAL if selected else None):
        raise AssertionError(f"height {h}: wrong additional asset")
    if selected:
        opening = json.loads(inputs["additional-opening.json"])
        if [a["balance"] for a in opening["accounts"]] != [str(n) if n else None for n in before[1]] or opening["max_scale"] != 28:
            raise AssertionError(f"height {h}: wrong additional balances or scale")
    for index, (asset, digest) in enumerate(DEFINITIONS):
        if index == 1 and case.creates_holding:
            # Genesis omitted the second recipient's 40-unit mint.
            digest = "c2f2c474b594918be8a415a6868425a97f5aa2d59bf10e58a71dcf01f9bf578f"
        check_row("world.asset_definitions", asset, digest, digest)
        # The main ledger checker already covers the active primary rows.
        if index == 0 and h > 2:
            continue
        for key, old, new in zip(_holders(owners, asset), before[index], after[index], strict=True):
            check_row("world.assets", key, value_hash(amount(old)).hex() if old else None,
                      value_hash(amount(new)).hex() if new else None)
    return after[0]


def transfers(case, h, owners, balances, files):
    """Pair the provisional openings with the corresponding signed Rust digests."""
    opening = _opening(case, h)
    verdict, after, steps, _ = _apply(case, opening)
    if h < 4 or verdict != 1 or opening[0] != balances:
        raise AssertionError("routed journal requires an accepted call and exact opening")
    label = f"{case.guest}/{h}"
    legs = []
    for (asset, to, q, debit, credit), digest in zip(steps, POSEIDON[label], strict=True):
        incarnation = ADDITIONAL_INCARNATION if asset else INCARNATION
        legs.append(TransferLeg(DEFINITIONS[asset][0], files[f"{label}/{incarnation}"],
                                (owners[0], owners[to]), q, debit, credit, digest))
    return legs, after[0][0] - opening[0][0]


# Rust Poseidon observations in instruction order. The peer computes these
# independently. All other transcript fields are derived above.
POSEIDON = {
    "ledger-routes-create/5": (
        "417e422f5ab297d24c5cdab7ebca39dc71f514b1c22df3c67d775e45f7e0fa2d",
        "e5a1c1511772b8d415ada41155537386956a1f0a72d4985c5f65945482fc6f03",
        "d5aff97599cf01a5508f112c2fdd227081cf60f685d30db7a58bf5a69da0052d",
    ),
    "ledger-routes-create/4": (
        "8f391d9602a6ea9048c5b131136f56e6d355932daa1334f556cac44b8b80a001",
        "838186a2fbbb1b33bd6230e5d5b4b7d74a96ed7b7941f717112fea39a555121d",
        "3ebc5a04a734b1bb44bac7d6b7c34c5a5b5bacb43ec6226008eed585a0b35a19",
    ),
    "ledger-routes-drain/4": (
        "2becabd844f4dcb44e45a36e419dbb47ee296eac0da74f66233fbd4878344c31",
        "eec7db313d9507297ef4d5d0013e3c5a0db7fa6226f6a0bea90cfab9a475ea2d",
    ),
    "ledger-routes-self/5": (
        "04c7372a90c3994a51ec21375631cfd445cea292e859ee321a2db2a6dd4d3729",
        "376cd6c39d8da23c23b7113cc676f0aba67238dbb2d42d723389882e205ff31b",
        "8639c33bf0626e54607b65c5ebf92de0e249841c30e057181e8fad6f5c60691d",
        "2354d22b2cc0f895a0d85c63bc4af75be69c9337b44ab869d1a4788aa72a0115",
    ),
    "ledger-routes-self/4": (
        "cbe0b5fba644bcb13a1e858a7b1f257c64c2b631ee93562ec857445d21cffe07",
        "e7533bffab7431137215b9ba25f51266db9ff537bd6382a1788e19b2a5a1291b",
        "584190a14285482a21252ee75a00ccfe03de131f2c013f524338dc2da3e7b00d",
        "88e58cd6aa7a2e62d817ed6825bad6694a16e43e2f9a9b50b75fb5024bdc9823",
    ),
    "ledger-routes-additional/5": (
        "7c1165e57fd36b7a863a2d93bf08091b235b5310932f3ac0582d938ce2b88713",
        "db9c1698a56ab9f8b88c0b54f9863ce743ad8c582e6f18fd7ba996462375f103",
        "abdea393f66f0af99b9c8d9bd252ac3d4aec5c6152de699754ceb2625580f01d",
    ),
    "ledger-routes-additional/4": (
        "f1083d3bc669014bd2941645882aadd7a2b5a0811d50d674a0615159bc2ba90b",
        "bf51a5209714ac69d3265834e40ba775cd9bb6b5129dfe5dec5074f52142da1b",
        "ee2507c4310fad2b1df2114e81a5025218170b263cab612126aa3aea7bf12505",
    ),
    "ledger-recipients/4": (
        "c1a71eb4291074eb0875b4e5db9b662c483beaae0d966debd2e6989866bb2423",
        "d195721c1372d9c087b062ff73d7858c4c99d92da2ba119b825d5a9cafd4b517",
        "ff1b0472b6ddcec48cb6e1ca91e81345774d15c0bbc7cabf794d41a80468d02f",
    ),
    "ledger-recipients/5": (
        "115967f18630a3cf4bb932edc96860fe04c05ddfb2bea394b5446f51d8dc7e29",
        "dce7478cf6f58e4714cec4e9738b53b14955b6132fb9c788ed0ccee299689805",
        "c5ce4a5b2776fc9a22bbf0992ca8aa8adc86f5d9a752ee2d57537f5936535509",
    ),
    "ledger-routes/4": (
        "e5633e77149d9720731cda51322cbdc1d74ef676943042709c00ccd03d8b602d",
        "3b7a32bf133fb66c8a8e25a5386dde3e2203bfd22861f75b1785c5bda30e582b",
        "01d082fe7ff5e8fd4346e5a30e0bae41fe61c5792c2c2adb58553d817e807211",
        "01022287aa274446148bc4d5e45d3eb39bfb6695d888cbe8293a11c219755717",
        "b26567cc00460080e3377047bddd73e6cccc5d47e252c17186060f6ba6dba625",
    ),
    "ledger-routes/5": (
        "d81230fe17399f4f63cfbd69a4ee9679b901fc4db38fd29ed221b442951d7907",
        "b3c1d85c48e5f49794e94a3a38cb3ffe9c7462c4327610cd3dc2b93b3f3bab2f",
        "940a9d52cdac8425a185f75624eb65f5f014863ecdbddd19e06a7988d54c6b29",
        "2f90a9c7253356e9e612a2f5f02ed3876d13b17c0326289e19dc275a5c46072b",
        "2e956a5d4c4876c5d5562355d30331eee8aea00f8c7625eeab899473bb810f05",
    ),
    "ledger-routes-one/4": (
        "4ef165f882ca4d65a1f3575b857a8936b9af2aa38055095379f9fc66a1733317",
        "51e4bdaed77bb4f29672e25a63c802c5959c23de1402e6cee3c3addeecdf6919",
        "abf726a3b2c99e615297dee0cd8de6521335735a8530c3d1fba5ef771d41d02b",
    ),
    "ledger-routes-one/5": (
        "6ca9c4e397b812dc007dae745bca0e41a312bdf04868dc89c95e5d1586ce3809",
        "5000866a5e7f3eb8bd5720e9daf82fee81aec320b973ed39a73f4923019b131b",
        "174e5199c7765ad6fb7c45c353a3ecc5158a7b0c32b877d1e196af4b9504f809",
    ),
    "ledger-routes-repeat/4": (
        "5e07590f573ecba9f54df2ecb561d142b9b4b42d31d3d43c139105a8286eb517",
        "2a836158a8c649e750bd242449f71accce715083dc82afb0985b372e54801717",
        "35913fa49366a80d3471b60a6e31fd83724f0f5288d361267870de5104f4b509",
        "132c27a9d67194136da4d74d55dccae4d2d15eddb54ca8f61bf773bc51b71421",
    ),
    "ledger-routes-reverse/4": (
        "b4df9e838f6e38ef805ef77a83024b5fa9a0a6bc71054cc55745e9d7499da61b",
        "ed4831e28c69eafa12a320c9146991868869993e9cdac4e4ca529d39da058227",
        "76642dd3e70ec752c9b9e920bab6a075931715e5d7e728c054c8f8f36f902421",
        "1ca23c1a3e0dd21e4fef7de176e5821f3df6710156de21747533b450a99a5503",
    ),
    "ledger-routes-reverse/5": (
        "7da5505c8c80f8e7173407709e49e0333422691e1267174e60364b5efcef632d",
        "1b1375478d40152320d0a4508d05ad1326a4ac390331a0f74b770a86450ee12d",
        "c56ce3b33689ff15efa23d8777b649ff511d601fbcbb2ab1cd805ee973078621",
        "56ed8a2adcd270e07566113ae17a9a10e34683676ac5a3cb2de228a1b7e08c11",
    ),
}
