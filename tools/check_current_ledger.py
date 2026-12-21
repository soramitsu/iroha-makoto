#!/usr/bin/env python3
"""Compare signed C10 transfers, minting, burning, fees, rollback and direct grants.

    python3 -B tools/check_current_ledger.py --recorded --peer PEER
    python3 -B tools/check_current_ledger.py --case ledger-transfer-ds --fixtures DIR --regenerate --peer PEER

For a grant history the peer executes one or more signed grants
at H3. H4 consumes the published grant and H5 the published State. Each
step checks the full local result against the corresponding Rust certificate.
The ledger-cross-block histories exercise several separately signed
transactions at H4. Each pays its own fee, including on a paid rejection.
The ledger-cross-payers histories also change signing authorities within
one block, keeping the guest's business holdings and grants fixed.
The ledger-cross-batch histories share one signature and rollback point.
"""

from dataclasses import dataclass, replace
import hashlib
import json

import check_current_certified as certified
import check_current_contract as calls
import check_current_deployment as deployment
import check_current_outputs as outputs
import check_current_result as result
import check_current_scalar as scalar
import current_cross
import current_routes
from check_current_context import ACCOUNT, ASSET, check_literals, frame, quantity_frame
from check_current_denied import ed25519_controller, value_hash, world_rows
from check_current_outputs import amount, u32, u64
from check_current_result import account
from current_cross import PAYERS
from current_routes import ROUTES, TransferLeg
from tamper_replay import Block, compact, fields, reframe, vector


PAYER_REVISION = "fa603158ee1c4f6937be9f3f62299f820e88106f"
BLOCK_REVISION = "df52d73d859691862fe06f9854e3e20442750a4c"
ATOMIC_REVISION = "ee78441d0ecc7cefc064327ce800d21f61cdd587"
BURN_ROUTE_REVISION = "791eaf88cd68d74c2b66ac703781625882fbd17b"
CROSS_REVISION = "aa32bfdebfe86bf30bf6778cefb75b977e90b04f"
REVISION = "10f26b14a44110c22fb6f56fb9376b37d0ab6510"
SUPPLY_REVISION = "8bdcfffc2cb081915429bf62f357229eb7a6dd7d"
MIXED_REVISION = "ade996001d9c83255681899d9514b9a8a168dc52"
DUAL_REVISION = "91d9084b1d6d140aa089f205c19c37d56ae213ac"
ROUTE_REVISION = "1623ab78524468957d11cd382fb878502dbc6168"
DEPLETION_REVISION = "7a791a2b90dac8fc8fed2e0c0ff2e4d5b411f5ca"
CREATION_REVISION = "e30b2f1acbcdd626da92350f6239f257f6c7c596"
PERMISSIONS = "subject-permissions.bare"
CONTROLLER_GAS = 64 + len(ed25519_controller(bytes(32)))
# Operation, singleton permission original and signed H3 entry.
GRANTS = {
    "transfer": (b"CanTransferAsset",
                 "0e157d166b1842cbdeb7e1388fb0ba4115087a709968afd72dd737ef5a7f668d",
                 "e096adb8274764e64626abb078f68f7ef7073a279a1efe0f068e19b484517b33"),
    "mint": (b"CanMintAssetToAccount",
             "c6fd72b525b7446ce549d9323d4c79a26db0eba1491e6fa3c9b2181e669dfa57",
             "2ab269618ec0c39a78b5210ee7c619042cab4514b32eb79073df59cc4caa1949"),
    "burn": (b"CanBurnAsset",
             "e66f9ae1606f8e2fbfa2f2c653d838c1a99ec659a31d6b3c84aa4afff6853abd",
             "32fee550d5f18672d083089688f97079077d664354fcf6d1c75566935ac1f7b7"),
}
# Indexed by the business asset and signed order. The on-chain permission
# set is sorted separately and its digest must match the publication.
MIXED_GRANTS = {
    "ledger-dual": (
        "209c6e7977e010a132a8c27a90da62ed5f3ba3e0de12d15e4ce1335f7a3ea0ef",
        "b284433d57efd28b0e257f086de52eac6e7567cfa23a85ab0470e52a74550b7c"),
    "ledger-mixed": (
        "470b681e06666b3e647a770dfbb120e729958ce9479487e92e7b848b1f54c4cd",
        "e9884076c76bfe79456de48167c1662cd85b057fe05b088828e46d65925b6383"),
    "ledger-other": (
        "00f716417dcd40f8a68ce078d0c991ee2b6e607c2c4def29b2f0b9b2a554ff05",
        "759bf217a081c2d48f17a09f1dfb6cfd4700eaa6f02ba78483967c7570dfe98f"),
    "ledger-mixed-denied": (
        "6a682e2794354387915169b280a69e7ffc3e846e4e12cd44adc24c201d4a4595",
        "4b2a6c8cd3f33fa5504cf8f202638a260d5f92d133a20485c068e749d379d1e7"),
    "ledger-other-denied": (
        "0f35e83ce8b09eb946c4a4d8ce269d6674ad53debebfec2288020e46fcdfe207",
        "ebe9b3a1cac4012b01a77ef3fa74a0ad449e3869cf46bec8c88d03fd125f3e75"),
}
DUAL = "91f68bda05c252430b897633a26784c85aea7e3a79086c537a563d9719ed3810"
DUAL_SHORT = "f5e2bbbbed0c3ed43e3e5d92c08efc21618b6a9f47614b547f459faf23b662fa"
DUAL_REVERSE = "136a61e2b707eb1770886470c896cf72110c86c43a24cc37e22bfd39fbd36ba2"
MIXED = "892cd7b3c9915b09a5e4d06f3338056b9a0c144579d0a30fc9fbe02a1708c128"
OTHER = "c0506819f8067e7cabd41f8b166690646d4bc766d63fba217590c35c07c553b3"
MIXED_REVERSE = "aa046248b0727aed94f42bd21fc20eea929f97d204e31fff216841d512fa57c6"
OTHER_REVERSE = "3cbcaf0d45aca574caf8f2d9c27362d2d60390c34e49b60a2bf2a1c823d4f0de"
OTHER_OVERDRAW = "208deee367b8a6b824510243d093db62a936ec43c0eec8a54fba8ee95cc015f3"
OTHER_FUNDED = "deef22b76c46ffc807a3c5e7727ccbd136b5088a2272108e5c9f2665638b224a"
MINT = "e72b6a09b4e378e2ed2c027e9a8461128b5bd359a717055e12b1fb47e8ede4c4"
BURN = "47750e1e4c5992945aa0564c4dd152e1c3d2170343b8597e55b5b9fb67bccae6"
MINT_PAIR = "239f2d9b97adda372c7883c4420b81814377087de7d9d491c9f172acf37d823b"
BURN_PAIR = "32dde2a6d8dbf30489710f43a3eff08c1d5bfa3dd4117a6e06fee187a6fab633"
BURN_READ = "538ade6da21496a23a57823e0e6de3d0598145587b801283b7e7eac78009f9b1"
BURN_SHORT = "19bcd39e0934c7d049162a650e776c17bf988450e29871eae9330aef10258c81"
BURN_OVERDRAW = "0fdc87cc320302aca4f10bd56751eeb2a52ecc2c56e383e939bfebe2eef73958"
IMAGE = "8b97f15d886211a8db21a295197d4c0ff94d9a01ccd54ab807db7655bcbebeee"
SCOPED = "efb2253a4e88e2db3bf833127c9ba87a98c7ea00d5cb6fafeb4e408e8fdeb886"
FAILED = "d22462e631984644be283bbd9e8ffe9e2859cb181cdbba5d2bcdd5dd8fd9f593"
# Original per-instruction Poseidon values. The peer computes these itself. Check
# both Rust transcript encodings against every independently derived delta.
PAIR = "ea68be9a3f26209d6dd0df46bb4fb8385df78808e40c66a342eaf7219016a7cb"
RETURN = "995a6b85efd073f637a209f2d7b93ee7b75af3b0ab0214880bc19eac5d34eeca"
OVERDRAW = "bc7a061d8e1922a17e2f611319adba16d62ce7b9b5f4773ab8a0cbb6b58bcc66"
REPEAT = "9309dd1e95e58249ef57ecf116a6d8fcd46ec53c59de80aa2f9bf62ed95913bf"
SHORT = "23360c0f7a1990eed4889aafbee588d020857074e7e1d3809804742f3d95c73b"
POSEIDON = {
    "ledger-dual-reverse": (
        "9f5ef0094d27e1939cf5d23a8e10c2e0430a391af07cc0d8ed78ca610c44511b",
        "e19d04f14cbd97016ff2a16e23f425cec16896cea58d16e994d0ccfa02d9cb21",
    ),
    "ledger-dual-short": (
        "4496c8273fcff26b1f53b5ea02617890524eeebeca17c33fd4e0530068511211",
    ),
    "ledger-dual": (
        "aa986b91e5305d85059c6b6b8e522fa7f299f97f8019e7d7e05c2ad8aa892923",
        "388df7c3dd483fa77427f21a0a81b129d68b2f08fd1eac2157d178fe358a8427",
    ),
    "ledger-mixed": (
        "50533d50358e75c7c46f9cb7d565e22f00393003b5c387dde6885b40eb94c41f",
        "b6342096d1566674d196ccb1dd4c42729e51f4ede1ef30364c388b1f8d7e4f17",
    ),
    "ledger-other": (
        "300e8028f99e35ccd5d44f7e55bd5a7830dd7632c07566c700121cc2c2a49f0d",
        "ece91a5fd5d3f3217388e7f803ab3e06b5456bda6a0b539aa4a393b13308f51f",
    ),
    "ledger-mixed-reverse": (
        "39b2258f01581fa6cef5c1da99221803b0d96e43e0d94f1c99d13a7312666b0b",
        "eda547467b28974fbd629ad683e2defbc9f168f4b6d10066a22217bcf51a8f0b",
    ),
    "ledger-other-reverse": (
        "122338fb7df5212ba01c9c3b833392f858003bc2342cab42322539d66d737119",
        "77aece0102cf1366aa91e8ac382ff8c887d2fc721bbf05fc3694c4de10b07403",
    ),
    "ledger-other-funded": (
        "f79ee61a7ed307e2b69ec406477d796ee84c0bc5a9a0fa1375789e0369f57907",
    ),
    "ledger-transfer-return": (
        "32b778517eb646b85b230045456c4b40eb9e67b00051f186dad6244b61159f2b",
        "96d0ef6978730accd818b3ad9638b4523c69178f3475a79a57c580ed3584ce09"),
    "ledger-pair": (
        ("7868a7d1204f863851ee1814d5210c5755b0ace51ba27eedfdf106a2a6eb302f",
         "a066c338fe1f552657457b91c9d67fad9df17cd02df4daaad7a983f53775ab25"),
        ("896a04a2b5dcce2dcc5c78373e2804a76662913774b610ee4a7205f72c20b719",
         "5af48af7beb7c773b53592d25b636deca0eab9dec0cb369832141e889f246b1b")),
    "ledger-repeat": (
        ("59ba8e5dc624962986a8bd34010096a7618d852e394a58f7818340bb850ad913",
         "25aee02f3f75ee859bafe8095511ac685bd163aaeae585acbe21683055c46427"),),
    "ledger-transfer": (
        "e660c9b07e0f3708f71b28a40ecb3e4ead4c91dd562f406c4f99dfffe8444d2d",
        "fd004f20e52dd726193bb68c736a5aa3c483aa0c6faea57f79eeaf6970cc8a0d"),
    "ledger-transfer-ds": (
        "b1b4205bf6c6f33fcfec94e4045b4acd7b8c13aecd731f8a2690aed4ced4db0d",
        "5570ea2b02c0e87952344dd781c7fe5e21ea85817fe6c6e7ba4d556f4f802323"),
}


ROUTE_GRANTS = {
    1: ("4371f94cc11e4a44a1c8794cd1793b753295a0f515dae470214dcf27780ef019",
        "b357a04321c7c6c1abc16aa621e1fcc52e50da78bb44e9c9a51db6f579ed045a"),
    2: ("64a5ec6e05aa0ef3251ec69cea75ab77f3f8563d1098ccb1476a76f9a2029c3f",
        "769b98d5ec8ff2d3dbee08feb0b7f0deca0843cf272267a0bdcb983c32810c7d"),
}
ROUTE_IMAGE = "a7ee06fc0c4e61de8d053570d8daf0580fb26b1497c27ac00a31f23d3f43e480"


class Ledger(scalar.Scenario):
    def payers(self, height):
        if height == 4 and self.guest in PAYERS:
            return PAYERS[self.guest]
        return (0,) * self.count(height)

    @property
    def routes(self):
        return ROUTES.get(self.guest, ())

    @property
    def creates_holding(self):
        return self.guest.startswith("ledger-routes-create")

    @property
    def cross(self):
        return self.guest in current_cross.STEPS

    @property
    def multi(self):
        return self.cross or bool(self.routes)

    @property
    def additional(self):
        return self.cross or any(asset for asset, _, _ in self.routes)

    @property
    def has_grant(self):
        return self.invocations[0].name == "grant"

    @property
    def dual(self):
        return self.guest.startswith("ledger-dual")

    @property
    def separate(self):
        return self.multi or self.dual or self.guest.startswith("ledger-other")

    @property
    def mixed(self):
        return self.dual or self.guest.startswith(("ledger-mixed", "ledger-other"))

    @property
    def operation(self):
        if self.mixed:
            return "reverse" if self.guest.endswith("-reverse") else "mixed"
        family = self.guest.split("-")[1]
        return family if family in ("mint", "burn") else "transfer"

    @property
    def grant_operation(self):
        if self.guest.endswith("-wrong-grant"):
            return "transfer" if self.operation == "burn" else "burn"
        return self.operation

    @property
    def grant_operations(self):
        if self.cross:
            return tuple(kind for kind, _ in current_cross.grants(self.guest))
        if not self.has_grant:
            return ()
        if self.additional and not self.guest.endswith("-denied"):
            return ("transfer", "transfer")
        if not self.mixed:
            return (self.grant_operation,)
        if self.guest.endswith("-denied") and not self.dual:
            return ("mint", "transfer")
        return ("mint", "burn", "transfer")

    @property
    def grant_pins(self):
        if self.guest in PAYERS:
            scopes = current_cross.grants(self.guest)
            return current_cross.GRANT_PINS[scopes][0], current_cross.PAYER_ENTRIES[scopes]
        if self.cross:
            return current_cross.GRANT_PINS[current_cross.grants(self.guest)]
        if self.creates_holding:
            # Same two permissions, signed against the reduced genesis supply.
            return ROUTE_GRANTS[2][0], "d1ddd2ee2df90fa7ec3f43481ff8e13af4ffccb04030e82c519d4a9dd432ff91"
        if self.multi:
            return ROUTE_GRANTS[len(self.grant_operations)]
        if not self.mixed:
            return GRANTS[self.grant_operation][1:]
        if self.dual:
            # The denied case has all three rights, but its burn is on
            # the uncharged business holding instead of the fee holding.
            return MIXED_GRANTS["ledger-other" if self.guest.endswith("-denied") else "ledger-dual"]
        name = "ledger-other" if self.separate else "ledger-mixed"
        return MIXED_GRANTS[name + ("-denied" if self.guest.endswith("-denied") else "")]

    @property
    def grant_digest(self):
        return self.grant_pins[0] if self.has_grant else None

    @property
    def quantities(self):
        if self.cross:
            return tuple(q for _, _, _, q in current_cross.STEPS[self.guest])
        if self.multi:
            return tuple(amount for _, _, amount in self.routes)
        if self.mixed:
            transfer = {"ledger-other-overdraw": 1031, "ledger-other-funded": 1017}.get(self.guest, 17)
            burn = 498500 if self.guest == "ledger-dual-short" else 9
            return (burn, transfer, 30) if self.operation == "reverse" else (30, transfer, burn)
        if self.guest == "ledger-repeat":
            return (300000, 200000)
        if self.guest in ("ledger-short", "ledger-burn-short"):
            return (999000,)
        if self.guest in ("ledger-overdraw", "ledger-burn-overdraw"):
            return (600000, 500000)
        if self.guest.endswith(("-pair", "-pair-bytes")):
            return (30, 17)
        return (30,)

    @property
    def files(self):
        return (*super().files, *((PERMISSIONS,) if self.has_grant else ()))

    def observations(self, height):
        extra = (result.FEE_INCARNATION,) if self.separate and height >= 3 else ()
        if self.additional and height >= 3:
            extra += (*outputs.ADDITIONAL_INPUTS, result.ADDITIONAL_INCARNATION)
        return (*super().observations(height), "events.nrt", *extra)


def scenario(name, image=IMAGE, *, failure=None, gas=828, pc=112, reason=None):
    extended = name in ("ledger-routes-additional", "ledger-routes-self", "ledger-routes-drain", "ledger-routes-missing")
    dual = name.startswith("ledger-dual")
    mixed = dual or name.startswith(("ledger-mixed", "ledger-other"))
    if name in current_cross.STEPS or name in ROUTES or mixed and failure != 183:
        if name in current_cross.STEPS:
            grant_gas = 96 * len(current_cross.grants(name))
        elif name in ROUTES:
            grant_gas = 192 if name.startswith("ledger-routes") and failure != 142 else 96
        else:
            gas = 1143
            grant_gas = 192 if failure == 138 and not dual else 288
        invocations = (scalar.Call("grant", 0, 0, grant_gas, 1),)
        if failure is not None:
            limit = 2000 if name == "ledger-cross-batch-gas" else 200000
            invocations += (scalar.Call("rollback", 0, limit, gas, failure),)
        else:
            rollback = {"ledger-other-funded": 0, "ledger-dual-short": 130, "ledger-routes-repeat": 0,
                        "ledger-routes-drain": 144, "ledger-cross-funded": 0,
                        "ledger-cross-fee-short": 130}
            repeat = name in rollback
            # The Boolean writer inserts true and replaces an existing row with false.
            inserted = name not in current_cross.BATCHES
            invocations += (scalar.Call("insert", 0, 200000, gas, 1, inserted),
                            scalar.Call("rollback" if repeat else "replace", 0, 200000, gas + 88,
                                        rollback.get(name, 1), repeat))
    elif name in ("ledger-repeat", "ledger-burn-read"):
        rejection = 183 if name == "ledger-burn-read" else 0
        invocations = (scalar.Call("grant", 0, 0, 96, 1),
                       scalar.Call("insert", 0, 200000, gas, 1, True),
                       scalar.Call("rollback", 0, 200000, gas + 88, rejection, True))
    elif failure is None:
        invocations = (scalar.Call("grant", 0, 0, 96, 1),
                       scalar.Call("insert", 0, 200000, gas, 1, True),
                       scalar.Call("replace", 0, 200000, gas + 88, 1, False))
    elif failure in (0, 130) or name.endswith("-wrong-grant"):
        invocations = (scalar.Call("grant", 0, 0, 96, 1),
                       scalar.Call("rollback", 0, 200000, gas, failure))
    else:
        invocations = (scalar.Call("refused", 0, 200000, gas, failure),)
    supply = name.startswith(("ledger-mint", "ledger-burn")) or name.endswith("-wrong-grant")
    return Ledger(name, calls.BUNDLE.with_name(f"{name}.zip"), None, None, image,
                  invocations, 0, {}, None, fault_pc=pc, fault_kind=reason,
                  state_probe=name, typed_args=(name,),
                  batch_size=2 if name in current_cross.BATCHES else None,
                  exporter_revision=(ATOMIC_REVISION if name in current_cross.BATCHES
                                     else BURN_ROUTE_REVISION if name.startswith("ledger-cross-fee")
                                     or name in ("ledger-cross-recredit", "ledger-cross-depleted")
                                     else CROSS_REVISION if name in current_cross.STEPS
                                     else CREATION_REVISION if name.startswith("ledger-routes-create")
                                     else DEPLETION_REVISION if extended else ROUTE_REVISION if name in ROUTES
                                     else DUAL_REVISION if dual else MIXED_REVISION if mixed
                                     else SUPPLY_REVISION if supply else REVISION))


SCENARIOS = {case.guest: case for case in (
    scenario("ledger-cross-batch", "fb88b9902eeec3e0b315eaebc905596a12e2a05af7714a8f9563520d90af0e05",
             gas=3386),
    scenario("ledger-cross-batch-funded", "6466a17352e777a94007066daedac1e1e7022dd7d5297580552216f3079c7ee3",
             gas=3386, failure=0),
    scenario("ledger-cross-batch-fee", "73eaac3b54d99d495e56506420321811321aeec2ceab8d6515f3286f44219de6",
             gas=3702),
    scenario("ledger-cross-batch-denied", "fb88b9902eeec3e0b315eaebc905596a12e2a05af7714a8f9563520d90af0e05",
             gas=1649, failure=138),
    scenario("ledger-cross-batch-missing", "c9116220701207b9c1fc7d31c1bf3a1873f86864674010032c55b4cd01f519c9",
             gas=2122, failure=144),
    scenario("ledger-cross-batch-gas", "fb88b9902eeec3e0b315eaebc905596a12e2a05af7714a8f9563520d90af0e05",
             gas=1900, failure=180, pc=44),
    scenario("ledger-cross", "db8c946d2db417f21daf914761233687faf805324f44c6012d0569a90969554e",
             gas=2029),
    scenario("ledger-cross-reverse", "8c2578528da5add88f396ddfddda6c15e7438a795a0415306de086efc5f981e5",
             gas=1839),
    scenario("ledger-cross-primary", "6088aeccb8b45e515c89f3d4df0390bee1638e419bc80d08c19649e8000c2052",
             gas=1333),
    scenario("ledger-cross-mint-denied", "db8c946d2db417f21daf914761233687faf805324f44c6012d0569a90969554e",
             gas=2029, failure=137),
    scenario("ledger-cross-burn-denied", "db8c946d2db417f21daf914761233687faf805324f44c6012d0569a90969554e",
             gas=2029, failure=138),
    scenario("ledger-cross-transfer-denied", "db8c946d2db417f21daf914761233687faf805324f44c6012d0569a90969554e",
             gas=2029, failure=142),
    scenario("ledger-cross-overdraw", "043a5e41a327bb202f85d5505bc1c570e4ec3e479dd8ecb82bb22e90a5e9d867",
             gas=1649, failure=0),
    scenario("ledger-cross-funded", "6466a17352e777a94007066daedac1e1e7022dd7d5297580552216f3079c7ee3",
             gas=1649),
    scenario("ledger-cross-short", "900b5a4e9bb2aa7c4c511175bfa998d089facb589e6bcb8f82925532cc6d28cc",
             gas=1649, failure=130),
    scenario("ledger-cross-net", "b6f6b062300057ea764a9a812050b14660cc6db45b4046c86dd22db11cac1010",
             gas=1839),
    scenario("ledger-cross-reopen", "e5bc538d6e8a9e4ee4f3fe9faee063bf771ba517db3dfee0b9bdce5698abb860",
             gas=1491),
    scenario("ledger-cross-recredit", "90f9b3cfa86823a3f66e530d5cf69bf3f663035e98f304a578b6a39a25bec411",
             gas=2029),
    scenario("ledger-cross-depleted", "6f5a20739b4df5d7518ea459e4b24c7bf6174eaa67e63ffd0cc455d143091efb",
             gas=1681, failure=144),
    scenario("ledger-cross-fee", "97302e9c52d0a15081e621c3626668c3ab40812c7c5101e4283f59253fe4c2a4",
             gas=2155),
    scenario("ledger-cross-fee-denied", "97302e9c52d0a15081e621c3626668c3ab40812c7c5101e4283f59253fe4c2a4",
             gas=2155, failure=138),
    scenario("ledger-cross-fee-short", "49251649824be5a898c73715c48eb38ff5e35c150977e5e2efcce4b095c1e2c4",
             gas=2155),
    scenario("ledger-cross-fee-primary", "d102f3d6a4721a6e2d70147327cf0c282d9b3ae011c0dee2b2781e6d7ea5a0ab",
             gas=1491),
    scenario("ledger-transfer"),
    scenario("ledger-dual-denied", DUAL, failure=138),
    scenario("ledger-dual-reverse", DUAL_REVERSE),
    scenario("ledger-dual-short", DUAL_SHORT),
    scenario("ledger-dual", DUAL),
    scenario("ledger-mixed", MIXED),
    scenario("ledger-other", OTHER),
    scenario("ledger-mixed-reverse", MIXED_REVERSE),
    scenario("ledger-other-reverse", OTHER_REVERSE),
    scenario("ledger-mixed-denied", MIXED, failure=138),
    scenario("ledger-other-denied", OTHER, failure=138),
    scenario("ledger-other-overdraw", OTHER_OVERDRAW, failure=0),
    scenario("ledger-other-funded", OTHER_FUNDED),
    scenario("ledger-mixed-bytes", MIXED, failure=183, gas=1126, pc=120, reason="output-bytes"),
    scenario("ledger-mint", MINT, gas=795),
    scenario("ledger-burn", BURN, gas=795),
    scenario("ledger-mint-denied", MINT, gas=795, failure=137),
    scenario("ledger-burn-denied", BURN, gas=795, failure=138),
    scenario("ledger-mint-bytes", MINT, gas=778, failure=183, pc=80, reason="output-bytes"),
    scenario("ledger-burn-bytes", BURN, gas=778, failure=183, pc=80, reason="output-bytes"),
    scenario("ledger-mint-pair", MINT_PAIR, gas=953),
    scenario("ledger-burn-pair", BURN_PAIR, gas=953),
    scenario("ledger-mint-pair-bytes", MINT_PAIR, gas=936, failure=183, pc=96, reason="output-bytes"),
    scenario("ledger-burn-pair-bytes", BURN_PAIR, gas=936, failure=183, pc=96, reason="output-bytes"),
    scenario("ledger-burn-read", BURN_READ, gas=2592, pc=124, reason="decode"),
    scenario("ledger-mint-wrong-grant", MINT, gas=795, failure=137),
    scenario("ledger-burn-wrong-grant", BURN, gas=795, failure=138),
    scenario("ledger-transfer-wrong-grant", failure=142),
    scenario("ledger-burn-short", BURN_SHORT, failure=130, gas=795),
    scenario("ledger-burn-overdraw", BURN_OVERDRAW, failure=130, gas=953),
    scenario("ledger-transfer-ds", SCOPED),
    scenario("ledger-transfer-return", RETURN),
    scenario("ledger-pair", PAIR, gas=1015),
    scenario("ledger-repeat", REPEAT, gas=1015),
    scenario("ledger-overdraw", OVERDRAW, failure=0, gas=1015),
    scenario("ledger-short", SHORT, failure=130),
    scenario("ledger-pair-bytes", PAIR, failure=183, gas=997, pc=100, reason="output-bytes"),
    scenario("ledger-transfer-denied", failure=142),
    scenario("ledger-transfer-fail", FAILED, failure=183, reason="decode"),
    scenario("ledger-transfer-items", failure=183, gas=810, pc=88, reason="output-items"),
    scenario("ledger-transfer-bytes", failure=183, gas=810, pc=88, reason="output-bytes"),
    scenario("ledger-routes", ROUTE_IMAGE, gas=1587),
    scenario("ledger-routes-create", "b643c2af844c6f5059a8197a162cc8d5e56f508a6aca16df53e5bb13ca7725e4", gas=1207),
    scenario("ledger-routes-create-rollback", "1092a7445127c2a62a7a15207ac82a6bae5399f8e0eadc4b48d05e2004e9239b", gas=1207, failure=0),
    scenario("ledger-routes-additional", "a8d0267d5792b77279d65cd20c27db1dc84ac1cc96df3b6287ae55409c250819", gas=1207),
    scenario("ledger-routes-self", "c0101c6a0426300c8b4bd6c03796718e61d8d28b54896bcb7dedad8f9daa9643", gas=1397),
    scenario("ledger-routes-drain", "f081a11434a17091edd2da5d2af306766503ec556d7dc98282a60aae45f9a44d", gas=1017),
    scenario("ledger-routes-missing", "57e989f5f2491f946d1c40eea5ca474d06296d6f71943bf7945969b36c38df5d", gas=1207, failure=144),
    scenario("ledger-routes-denied", ROUTE_IMAGE, gas=1587, failure=142),
    scenario("ledger-routes-repeat", "0ebab6f49ef62374dcf743ba0923036fbd728930fffbbd52429cc35676b015ef", gas=1397),
    scenario("ledger-routes-overdraw", "7a7e81a4f2328c48cbb2f24f9018f012cf5c0fbb2283b12f8b6ceced7a7c4ee8",
             gas=1397, failure=0),
    scenario("ledger-routes-reverse", "6acd7848702c806eb6854a275d9fd8f9b1686e955cc91182687cf18a50a4c969", gas=1397),
    scenario("ledger-routes-one", "1b3d4765de3c8d0beebe1a38129911e909a81f61eaa692845fea770d5afab4c5", gas=1207),
    scenario("ledger-recipients", "2ca139db2eef140802de882f38fcb13b81ac4fc75ebadac5917c87d23d2bd821", gas=1207),
    scenario("ledger-recipients-overdraw", "eeec43d79ca50fe487da123e2b7478f54c12867e90e6034da4ff66e63211086e", gas=1017, failure=0),
)}


def signed_block(name, gas, decisions, *, limits=(200_000, 199_999), pc=36):
    # Reuse the pinned deployments and grants of the individual guests.
    # Only the H4 proposal separates the calls into signatures.
    guest = SCENARIOS[current_cross.BLOCKS[name]]
    successes = decisions.count(1)
    # Rust contract_typed selects the replacement literal on presence.
    # A third successful SET still writes false. Paid refusals preserve prior State.
    closed = (successes == 1) if successes else None
    block = scalar.Call("signed", 0, limits, gas, decisions, closed, fault_pc=pc)
    return Ledger(name, calls.BUNDLE.with_name(f"{name}.zip"), None, None, guest.image_hash,
                  (guest.invocations[0], block), 0, {}, None, fault_pc=pc,
                  state_probe=name, typed_args=(name,), exporter_revision=BLOCK_REVISION)


SCENARIOS.update({case.guest: case for case in (
    signed_block("ledger-cross-block", (1649, 1737), (1, 1)),
    signed_block("ledger-cross-block-reverse", (1649, 1737), (1, 1), limits=(199_999, 200_000)),
    signed_block("ledger-cross-block-three", (1649, 1737, 1737), (1, 1, 1),
                 limits=(200_000, 199_999, 199_998)),
    signed_block("ledger-cross-block-gas", (1649, 876, 1737), (1, 180, 1),
                 limits=(200_000, 1_000, 199_999), pc=104),
    signed_block("ledger-cross-block-gas-first", (976, 1649), (180, 1),
                 limits=(1_000, 199_999), pc=120),
    signed_block("ledger-cross-block-fee", (1807, 1895), (1, 1)),
    signed_block("ledger-cross-block-fee-short", (2155, 2243), (1, 130)),
    signed_block("ledger-cross-block-funded", (1649, 1737), (1, 0)),
    signed_block("ledger-cross-block-denied", (1649, 1649), (138, 138)),
    signed_block("ledger-cross-block-missing", (1017, 1105), (1, 144)),
)})


def controller_charges(payers, recorded):
    """Account ID commitment §7.1 adds first-use gas even on a paid refusal."""
    seen = set(recorded)
    charges = []
    for payer in payers:
        charges.append(0 if payer in seen else CONTROLLER_GAS)
        seen.add(payer)
    return tuple(charges)


def payer_block(name, payers):
    source = SCENARIOS[current_cross.payer_program(name)]
    grant_call, block_call = source.invocations
    # Only VM gas counts against the signed limit. The receipt and
    # block include any controller record absent after deployment.
    records = controller_charges(payers, (0,))
    charges = []
    for gas, limit, record in zip(block_call.gas, block_call.limit, records, strict=True):
        if gas > limit:
            raise AssertionError(f"{name}: VM exceeded its signed limit")
        charges.append(gas + record)
    return replace(source, guest=name, bundle=calls.BUNDLE.with_name(f"{name}.zip"),
                   invocations=(grant_call, replace(block_call, gas=tuple(charges))),
                   state_probe=name, typed_args=(name,), exporter_revision=PAYER_REVISION)


SCENARIOS.update({name: payer_block(name, payers) for name, payers in PAYERS.items()})


def authorization(subject, source, destination, quantity):
    """Bind the debit principal, policy and scoped holdings into the Rust journal."""
    account = b"iroha_data_model::account::model::AccountId"
    asset = b"iroha_data_model::asset::id::model::AssetId"
    string = b"alloc::string::String"
    blob = b"alloc::vec::Vec<u8>"

    def part(name, data, flags=2):
        schema = hashlib.sha256(b"norito:v1:type-name\0" + name).digest()[:16]
        return vector(frame(schema, data, flags))

    return calls.iroha_hash(
        b"iroha:fastpq:quantity-authorization:v1\0"
        + part(b"(" + string + b", core::option::Option<" + account + b">)",
               compact(compact(b"user"), b"\1" + compact(subject)))
        + part(b"(" + string + b", " + string + b", " + blob + b")",
               compact(compact(b"transaction"), compact(b"asset transfer"), u64(0)))
        + part(b"(" + string + b", " + blob + b")", compact(compact(b"User"), u64(0)))
        + part(b"(" + string + b", " + string + b")", compact(compact(b"Enforce"), compact(b"implicit-receive")))
        + part(account, subject, flags=0)
        + part(b"alloc::vec::Vec<(" + asset + b", " + asset + b", iroha_primitives::numeric::Quantity)>",
               u64(1) + compact(compact(source, destination, amount(quantity))))
    )


@dataclass(frozen=True)
class LedgerEffects:
    balance_delta: int
    supply_delta: int
    effects: tuple[bytes, ...]
    executed: bytes
    witness: bytes
    secondary_burn: int = 0

    @property
    def transactions(self):
        return (self,)


@dataclass(frozen=True)
class BlockEffects:
    # Statement order is signed order. The transcript map omits failed
    # calls and sorts successful transfer groups by the transaction hash.
    transactions: tuple[LedgerEffects | None, ...]
    executed: bytes
    witness: bytes
    missing: tuple[bytes | None, ...]


def cross_effects(label, bodies, subjects, owners, files, replayed, fee_asset, *, batch=False):
    entries, groups = [], {}
    grouped = len(bodies) > 1 or batch
    for body, outcome, subject in zip(bodies, replayed, subjects, strict=True):
        if not outcome.steps:
            entries.append(None)
            continue
        intent = calls.iroha_hash(u32(0) + compact(compact(*body)))
        before, after, steps = outcome.before, outcome.after, outcome.steps
        # A batch has one intent and ordinal sequence. Each step still
        # belongs to the subject of the guest which produced it.
        signers = subject if batch else (subject,) * len(steps)
        legs, authorities, changes = current_cross.journal(label, signers, owners, files, steps, fee_asset,
                                                           intent=intent if grouped else None)
        source = outcome.source
        entry = transfer_journal(intent, authorities, legs, after[0][source] - before[0][source], changes=changes,
                                 supply_delta=sum(after[0]) - sum(before[0]),
                                 secondary_burn=before[2][source] - after[2][source])
        entries.append(entry)
        if not legs or intent in groups:
            raise AssertionError(f"{label}: expected one transfer group per successful source")
        groups[intent] = entry.executed[8:]
    if not grouped:
        return entries[0]
    if label.startswith("ledger-cross-block-reverse/") and list(groups) == sorted(groups):
        raise AssertionError("reverse fixture must distinguish proposal and transcript order")
    ordered = [groups[intent] for intent in sorted(groups)]
    count = u64(len(ordered))
    missing = tuple(compact(owners[entry.source], entry.missing, u32(0)) if entry.missing else None
                    for entry in replayed)
    return BlockEffects(tuple(entries), count + b"".join(ordered), count + compact(*ordered), missing)


def transfer_journal(intent, subjects, legs, balance_delta, offset=0, *, changes=None, supply_delta=0, secondary_burn=0):
    """Encode the ordered effects and the single transcript group for this transaction."""
    if isinstance(subjects, bytes):
        subjects = (subjects,) * len(legs)
    effects, transcripts = [], []
    empty = compact(bytes(32), bytes(32), u64(0), u64(0))
    changes = dict(changes or {})

    def append_changes():
        while offset + len(effects) in changes:
            effects.append(changes.pop(offset + len(effects)))

    for leg, subject in zip(legs, subjects, strict=True):
        append_changes()
        authority = calls.iroha_hash(b"iroha:fastpq:v1:authority|" + subject)
        index = offset + len(effects)
        q, debit, credit = leg.quantity, leg.debit, leg.credit
        if not 0 < q <= debit:
            raise AssertionError("invalid successful debit")
        source, destination = (compact(owner, leg.asset, u32(0)) for owner in leg.owners)
        binding = authorization(subject, source, destination, q)
        accounts = [compact(compact(leg.asset, leg.incarnation), owner, u32(0)) for owner in leg.owners]
        amounts = [amount(x) for x in (q, debit, debit - q, credit, credit + q)]
        payload = compact(*accounts, *amounts)
        effects.append(compact(u32(index), authority, binding, u32(0) + compact(payload)))
        delta = compact(*leg.owners, leg.asset, *amounts, empty, empty)
        digest = b"\1" + compact(bytes.fromhex(leg.poseidon))
        transcripts.append(compact(intent, u64(1) + compact(delta), authority, digest))
    append_changes()
    if changes:
        raise AssertionError("non-contiguous supply effect ordinals")
    entry = compact(intent, u64(len(transcripts)) + compact(*transcripts))
    return LedgerEffects(balance_delta, supply_delta, tuple(effects), u64(1) + entry, u64(1) + compact(entry),
                         secondary_burn)


def transfer(intent, subject, asset, incarnation, owners, balances, quantities, poseidon, *, offset=0):
    debit, credit = balances
    digests = (poseidon,) if isinstance(poseidon, str) else poseidon
    legs = []
    for q, digest in zip(quantities, digests, strict=True):
        legs.append(TransferLeg(asset, incarnation, tuple(owners), q, debit, credit, digest))
        debit -= q
        credit += q
    return transfer_journal(intent, subject, legs, -sum(quantities), offset)


def captures(files, case):
    originals = dict(files)
    cases = {2: (deployment.verify(originals, **case.profile), originals)}
    for h, (gas, verdict) in case.expected.items():
        charges = calls.per_transaction(gas)
        extra = tuple(f"gas-{i}.txt" for i in range(1, len(charges)))
        data = {name: files[f"fresh-height-{h}/{name}"] for name in (*calls.PROPOSAL, *calls.REFERENCE, *extra)
                if name != "opening.nrt"}
        prior, previous = cases[h - 1]
        data["opening.nrt"] = previous["closing.nrt"]
        data.update({name: files[name] for name in calls.DEPLOYMENT})
        if case.additional:
            data.update({name: files[f"{case.guest}/{h}/{name}"] for name in outputs.ADDITIONAL_INPUTS})
        if h == 3 and case.has_grant:
            data["closing-" + PERMISSIONS] = files[PERMISSIONS]
        if h >= 4:
            data[PERMISSIONS] = files[PERMISSIONS]
        m = json.loads(data["manifest.json"])
        _, signed, parent = calls.block_parts(data["parent.wire"])
        _, proposal, header = calls.block_parts(data["block.nrt"])
        bodies = calls.transaction_bodies(proposal, len(charges))
        parent_hash = calls.application_hash(parent)
        if (signed != calls.block_parts(previous["block.nrt"])[1] or parent[0] != u64(h - 1)
                or header[0] != u64(h) or header[1] != b"\1" + compact(parent_hash)
                or parent[7] != u64(m["parent_time_ms"]) or header[7] != u64(m["block_time_ms"])
                or prior["block_time_ms"] != m["parent_time_ms"] or m["parent_time_ms"] >= m["block_time_ms"]
                or prior["network_id"] != m["network_id"] or parent_hash.hex() != m["parent_iroha_hash"]
                or any(body[0] != u32(0) + compact(bytes.fromhex(m["network_id"])) for body in bodies)
                or prior["closing_root"] != m["opening_root"] or m["closing_root"] != m["applied_root"]):
            raise AssertionError(f"height {h} does not extend the exact signed Rust parent")
        grants = len(case.grant_operations) if h == 3 else 0
        if (m["height"] != h or m["decisions"] != list(calls.per_transaction(verdict))
                or len(m["decisions"]) != len(charges)
                or any(data[f"gas-{i}.txt"] != str(g).encode() for i, g in enumerate(charges))
                or m["fees"] != [str(g + 2 + grants) for g in charges]):
            raise AssertionError(f"height {h} has the wrong charge or verdict")
        cases[h] = m, data
    scalar.state_inputs(files, cases, case)
    return cases


def carry(directory, inputs, previous):
    if (directory / "instruction-world.nrt").read_bytes() != inputs["opening.nrt"]:
        raise AssertionError("wrong prior Makoto World")
    if "closing-" + PERMISSIONS in previous:
        granted = (directory / PERMISSIONS).read_bytes()
        if granted != inputs[PERMISSIONS]:
            raise AssertionError("published grant differs from the contract opening")
        return {**inputs, PERMISSIONS: granted}
    return deployment.from_publication(directory, inputs, previous)


def ordinary(peer, work, files, case, cases):
    deployment.check(peer, files, work, **case.profile)
    active = {}
    for h in case.expected:
        manifest, inputs = cases[h]
        inputs = carry(work / f"published-{h - 1}", inputs, cases[h - 1][1])
        names = (*calls.PROPOSAL, *outputs.ADDITIONAL_INPUTS) if case.additional else calls.PROPOSAL
        if h != 3 or not case.has_grant:
            active[h] = manifest, inputs
            names = (*names, *calls.DEPLOYMENT, *(n for n in ("state.bare", PERMISSIONS) if n in inputs))
        calls.compare_call(peer, work, calls.MODE, manifest, inputs, names, case.expected[h][0])
        if h in active and "closing-state.bare" not in inputs:
            # The World attests absence. Never accept an orphaned State
            # original left at the publication path, even on a paid refusal.
            calls.check_conflict(work / f"published-{h}", lambda directory:
                                 calls.run(peer, work / f"call-{h}", manifest, directory, mode=calls.MODE))
    refuse = calls.call_refusals(peer, active, work)
    scalar.state_refusals(files, case, cases, refuse, heights=active)
    if case.has_grant:
        reject = calls.refusal_checks(peer, work, cases, calls.MODE, 3)
        grant_inputs = cases[3][1]
        if case.additional:
            additional_refusals(reject, grant_inputs, 3)
        for name in calls.PROPOSAL:
            reject(f"truncated grant {name}", changes={name: grant_inputs[name][:-1]}, expected=(12, 19))
        for field, damaged in outputs.damaged_transactions(grant_inputs["block.nrt"]):
            reject(f"changed grant {field}", changes={"block.nrt": damaged})
        refuse.count += reject.count
    return refuse


def grant(files, subject, proposal, case):
    _, signed_hash = case.grant_pins
    entry, signed = calls.signed_transactions(proposal, 1)[0]
    if hashlib.sha256(entry).hexdigest() != signed_hash or signed[2] != b"\0":
        raise AssertionError("unexpected grant signature or payload")
    return grant_body(files[PERMISSIONS], subject, case)


def grant_body(permissions, subject, case):
    original = case.grant_digest
    names = [GRANTS[op][0] for op in case.grant_operations]
    count = len(names)
    if permissions[:8] != u64(count) or value_hash(permissions).hex() != original:
        raise AssertionError("unexpected direct grants")
    # World stores a sorted set. Both events and the signed transaction
    # preserve instruction order, which differs for a mint before a burn.
    tokens = fields(permissions, 8, len(permissions), count)
    if case.cross:
        scopes = [(GRANTS[kind][0], asset) for kind, asset in current_cross.grants(case.guest)]
        by_scope = dict(zip(sorted(scopes), tokens, strict=True))
        ordered = tuple(by_scope[key] for key in scopes)
        for (_, asset), token in zip(scopes, ordered, strict=True):
            expected = (b"4duzSgjwqUaRgefhy4TQdnpTCMkF", b"4hAC2zJjJ4tYEMd8horLmLxRfxh9",
                        b"6TEAJqbb8oEPmLncoNiMRbLEK6tw")[asset]
            if expected not in token:
                raise AssertionError("mixed permission has wrong definition")
    elif case.multi:
        # Both tokens have the same class. Their two canonical payloads
        # order by asset ID here, which also matches the signed grant order.
        for token, asset in zip(tokens, (b"4duzSgjwqUaRgefhy4TQdnpTCMkF", b"4hAC2zJjJ4tYEMd8horLmLxRfxh9")):
            if b'{"asset":"' + asset + b'#' not in token:
                raise AssertionError("wrong asset scope or permission set order")
        ordered = tuple(tokens)
    else:
        by_name = dict(zip(sorted(names), tokens, strict=True))
        ordered = tuple(by_name[name] for name in names)
    schema = bytes.fromhex("0ff2ef6b29cba22cc60985135bec47de")
    instructions = []
    for name, permission in zip(names, ordered, strict=True):
        if fields(permission, 0, len(permission), 2)[0] != compact(name):
            raise AssertionError("unexpected grant class or set order")
        body = frame(schema, u32(0) + compact(compact(permission, subject)), flags=2)
        instructions.append(compact(compact(b"iroha.grant"), vector(body)))
    return ordered, u32(0) + compact(u64(count) + compact(*instructions))


def ordered_movements(operation, movement):
    """Pair each committed quantity with its instruction in guest order."""
    if not movement:
        return
    if operation == "mixed":
        kinds = ("mint", "transfer", "burn")
    elif operation == "reverse":
        kinds = ("burn", "transfer", "mint")
    elif operation in ("mint", "burn", "transfer"):
        kinds = (operation,) * len(movement)
    else:
        raise AssertionError(f"unknown ledger operation {operation}")
    yield from zip(kinds, movement, strict=True)


def check_events(raw, manifest, holders, supply, movement, permission, subject, operation,
                 *, fee_holders, fee_supply, payers, dual, routed_case=None, replayed=None,
                 other_grants=(), deployment_events=()):
    def event(category, variant, *values):
        payload = u32(category) + compact(u32(variant) + compact(compact(*values)))
        return u32(2) + compact(compact(compact(payload)))

    h = manifest["height"]
    count = manifest["event_count"]
    rows = fields(raw, 48, len(raw), count)
    if (raw[:4] != b"NRT0" or raw != reframe(raw, u64(count) + compact(*rows))
            or outputs.merkle_root([calls.iroha_hash(row) for row in rows]).hex() != manifest["event_root"]):
        raise AssertionError(f"height {h}: wrong ordered event commitment")
    expected = [event(*args) for args in deployment_events]
    asset = fields(holders[0], 0, len(holders[0]), 3)[1]
    fee_asset = fields(fee_holders[0], 0, len(fee_holders[0]), 3)[1]
    if routed_case is not None:
        pairs = current_routes.event_pairs(holders, routed_case, h, movement)
    for index, (kind, q) in enumerate(ordered_movements(operation, movement)):
        if dual and kind == "burn":
            fee_supply -= q
            expected.extend((event(4, 6, fee_asset, amount(fee_supply)), event(3, 3, fee_holders[0], amount(q))))
            continue
        if kind in ("mint", "burn"):
            supply += q if kind == "mint" else -q
            expected.extend((event(4, 6, asset, amount(supply)),
                             event(3, 2 if kind == "mint" else 3, holders[0], amount(q))))
            continue
        if routed_case is not None:
            source, destination, created = pairs[index]
            if created:
                expected.append(event(3, 0, destination, amount(0)))
        else:
            source, destination = holders
        expected.extend((event(3, 3, source, amount(q)),
                         event(3, 2, destination, amount(q)),
                         event(3, 4, source, destination, amount(q))))
    # Grant events follow the signed instructions, even when the permission
    # set stored in the World sorts them into a different order.
    for recipient, tokens in ((subject, permission or ()), *other_grants):
        for grant in tokens:
            expected.append(event(2, 3, recipient, grant))
    prior = manifest["parent_time_ms"]
    interval = compact(u64(prior), u64(manifest["block_time_ms"] - prior))
    if holders == fee_holders:
        fee_supply = supply
    for i, fee in enumerate(map(int, manifest["fees"])):
        if replayed:
            owners = [fields(key, 0, len(key), 3)[0] for key in holders]
            steps = replayed[i].steps
            expected.extend(current_cross.events(event, owners, steps, fee_asset))
            fee_supply -= sum(step.quantity for step in steps if step.asset == 2)
        fee_supply -= fee
        expected.extend((event(4, 6, fee_asset, amount(fee_supply)),
                         event(3, 3, fee_holders[payers[i]], amount(fee))))
    expected.append(u32(3) + compact(compact(interval)))
    if h == 2 and not deployment_events:  # The single-deployment profile checks the first four separately.
        rows = rows[4:]
    if rows != expected:
        raise AssertionError(f"height {h}: wrong asset, permission or fee events")


def check_custody(manifest, inputs, holders, balances, movement, subject, case,
                  *, fee_holders, fee_balances, replayed=None, originals=None, other_grants=(),
                  controllers=None, permission_rows=None):
    """Check each holding and definition, fee burn and grants in both World snapshots."""
    h = manifest["height"]
    asset = fields(holders[0], 0, len(holders[0]), 3)[1]
    opening = json.loads(inputs["opening.json"])
    accounts = opening["accounts"]
    owners = [account(a["key"]) for a in accounts]
    if (json.loads(inputs["fee-holdings.json"]) != list(map(str, fee_balances))
            or [a["balance"] for a in accounts] != list(map(str, balances))
            or compact(*(bytes([v]) for v in bytes.fromhex(opening["definition"]))) != asset):
        raise AssertionError(f"height {h}: wrong custody or fee-asset inputs")
    same_asset = holders == fee_holders
    deploy = outputs.is_deployment(h, inputs)
    if same_asset != (deploy or not case.separate):
        raise AssertionError(f"height {h}: unexpected fee currency")
    if same_asset and (balances != fee_balances or inputs["definition.bare"] != inputs["fee-definition.bare"]):
        raise AssertionError(f"height {h}: inconsistent shared fee asset")
    closing = list(balances)
    fee_closing = closing if same_asset else list(fee_balances)
    for kind, q in ordered_movements(case.operation, () if case.multi else movement):
        if case.dual and kind == "burn":
            if not 0 < q <= fee_closing[0]:
                raise AssertionError(f"height {h}: invalid secondary burn")
            fee_closing[0] -= q
            continue
        if q <= 0 or (kind != "mint" and q > closing[0]):
            raise AssertionError(f"height {h}: invalid successful {kind}")
        closing[0] += q if kind == "mint" else -q
        if kind == "transfer":
            closing[1] += q
    # A shared holding pays the fee from the post-instruction balance.
    # Replay has already charged preceding transactions and applied
    # the final successful queue. Its own automatic charge closes the block.
    fee = int(manifest["fees"][-1])
    payer = case.payers(h)[-1]
    if case.cross and not same_asset:
        fee_closing = list(replayed[-1].after[2])
    if fee > fee_closing[payer]:
        raise AssertionError(f"height {h}: insufficient fee balance")
    fee_closing[payer] -= fee
    opening_world, closing_world = (world_rows(inputs[name]) for name in ("opening.nrt", "closing.nrt"))
    changes = []

    def check_row(table, key, old, new):
        key = value_hash(key).hex()
        if opening_world.get((table, key)) != old or closing_world.get((table, key)) != new:
            raise AssertionError(f"height {h}: {table} differs from asset or fee effects")
        if old != new:
            changes.append({"field": table, "key": key, "before": old, "after": new})

    def check_asset(raw, keys, before, after, *, owned=False):
        definition = fields(raw, 0, len(raw), 13)
        if (definition[11] != amount(sum(before))
                or [compact(owner, definition[0], u32(0)) for owner in owners] != keys):
            raise AssertionError(f"height {h}: wrong holdings or definition supply")
        mint_grant = h == 3 and not deploy and keys == holders and "mint" in case.grant_operations
        if (owned or mint_grant) and definition[10] != owners[0]:
            raise AssertionError("mint grantor does not own this definition")
        changed = compact(*definition[:11], amount(sum(after)), definition[12])
        check_row("world.asset_definitions", definition[0], value_hash(raw).hex(), value_hash(changed).hex())
        for holder, old, new in zip(keys, before, after, strict=True):
            check_row("world.assets", holder, value_hash(amount(old)).hex() if old else None,
                      value_hash(amount(new)).hex() if new else None)

    # First use persists even if the guest's writes roll back.
    if controllers is None:
        controllers = (0,) if h > 2 else ()
    for index, row in enumerate(accounts):
        controller = value_hash(ed25519_controller(bytes.fromhex(row["key"]))).hex()
        before = controller if index in controllers else None
        after = controller if index in case.payers(h) else before
        check_row("world.account_controllers", owners[index], before, after)
    if permission_rows is None:
        permission_rows = [(recipient, digest if h >= 4 else None, digest if h >= 3 else None)
                           for recipient, digest in ((subject, case.grant_digest), *other_grants)]
    for recipient, before, after in permission_rows:
        check_row("world.account_permissions", recipient, before, after)
    if case.cross:
        current_cross.custody(inputs, owners, replayed, check_asset, originals, deployment=deploy)
        if not deploy:
            if balances != replayed[0].before[0] or asset != current_routes.PRIMARY:
                raise AssertionError("wrong primary business opening")
            closing = replayed[-1].after[0]
    elif case.multi:
        projected = current_routes.custody(case, manifest, inputs, owners, balances, movement, check_row)
        if h > 2:
            closing = projected
    if not case.cross or deploy:
        check_asset(inputs["definition.bare"], holders, balances, closing)
    if not same_asset:
        check_asset(inputs["fee-definition.bare"], fee_holders, fee_balances, fee_closing)
    tables = {"world.assets", "world.asset_definitions", "world.account_permissions", "world.account_controllers"}
    if ([row for row in manifest["execution_changes"] if row["field"] in tables]
            != sorted(changes, key=lambda row: (row["field"], row["key"]))):
        raise AssertionError(f"height {h}: wrong ledger changes")
    return closing, fee_closing


def validate(files, case):
    cases = captures(files, case)
    target, code, owner, derived = deployment.deployment_inputs(files, files["signing.nrt"], guest=case.guest)
    if any(files[name] != data for name, data in derived.items()):
        raise AssertionError("inconsistent signed deployment originals")
    binding = derived["subject-binding.bare"]
    subject = fields(binding, 0, len(binding), 2)[0]
    opening = json.loads(files["opening.json"])
    keys = [bytes.fromhex(row["key"]) for row in opening["accounts"]]
    owners = [account(a["key"]) for a in opening["accounts"]]
    if owners[0] != owner or len(set(owners)) != len(owners) or len(owners) != (3 if case.multi else 2):
        raise AssertionError("expected the signer and the selected registered recipients")
    fee_asset = compact(*(bytes([x]) for x in bytes.fromhex(opening["definition"])))
    fee_holders = [compact(a, fee_asset, u32(0)) for a in owners]
    asset = (compact(*(bytes([x]) for x in bytes.fromhex("05050505050540058005050505050505")))
             if case.separate else fee_asset)
    holders = [compact(a, asset, u32(0)) for a in owners]
    quantities = case.quantities[::-1] if case.operation == "reverse" else case.quantities
    literals = [(1, frame(ACCOUNT, owner)), (1, frame(ACCOUNT, owners[1])),
                (2, frame(ASSET, asset, flags=2)), *((16, quantity_frame(q)) for q in quantities)]
    if case.multi:
        literals.insert(2, (1, frame(ACCOUNT, owners[2])))
        if case.additional:
            literals.insert(4, (2, frame(ASSET, current_routes.ADDITIONAL, flags=2)))
        if case.cross and any(asset == 2 for _, asset, _, _ in current_cross.STEPS[case.guest]):
            literals.insert(5, (2, frame(ASSET, fee_asset, flags=2)))
    if not case.mixed and case.operation != "transfer":
        del literals[1]
    if case.dual:
        literals.append((2, frame(ASSET, fee_asset, flags=2)))
    if case.guest == "ledger-burn-read":
        literals.append((16, quantity_frame(999177)))
    if case.guest == "ledger-transfer-ds":
        schema = bytes.fromhex("3d41714fe9a3947921daca6132402f7a")
        literals.append((10, frame(schema, compact(u64(7)), flags=2)))
    check_literals(files[f"{case.guest}.to"], literals)
    evidence = dict(files)
    rows = []
    prior = None
    fee_balances = [1_000_000, 1_000_000 if case.guest in PAYERS else 1_000]
    balances = [1_000, 100] if case.separate else fee_balances
    if case.multi:
        fee_balances.append(50)
        balances.append(50)
    business = [balances, [250, 80, 40]]
    for h, (manifest, inputs) in cases.items():
        label = f"{case.guest}/{h}"
        _, proposal, _ = calls.block_parts(inputs["block.nrt"])
        payers = case.payers(h)
        bodies = []
        for i, (_, signed) in enumerate(calls.signed_transactions(proposal, case.count(h))):
            key = keys[payers[i]]
            if signed[2] != b"\0" or signed[3] != u32(0) + compact(u32(0), vector(key)):
                raise AssertionError(f"{label}/{i}: wrong signed controller")
            bodies.append(fields(signed[1], 0, len(signed[1]), 9))
        policy = inputs["parameters.bare"]
        contracts = fields(policy, 0, len(policy), 6)[4]
        if fields(contracts, 0, len(contracts), 5)[3] != u64(1 if case.fault_kind == "output-items" else 4096):
            raise AssertionError(f"{label}: wrong item limit")
        permission = None
        if h == 3 and case.has_grant:
            permission, executable = grant(files, subject, proposal, case)
        elif h > 2:
            executable = deployment.signed_call(target, code, b"\0", case.batch_size)
            limits = calls.per_transaction(case.invocations[h - 3].limit)
            for i, (body, limit) in enumerate(zip(bodies, limits, strict=True)):
                if not body[6].endswith(b"\1\x08" + u64(limit)):
                    raise AssertionError(f"{label}/{i}: wrong signed gas limit")
        if h > 2 and any(body[1] != owners[payer] or body[3] != executable or body[7:] != [u64(0), b"\0"]
                         for body, payer in zip(bodies, payers, strict=True)):
            raise AssertionError(f"{label}: wrong authority, selector or argument")
        if case.guest == "ledger-burn-read" and h >= 4:
            if (balances[0] == 999177) != (manifest["decisions"] == [1]):
                raise AssertionError("balance query must see the holding before this burn and fee")
        movement = case.quantities if not case.cross and h >= 4 and manifest["decisions"] == [1] else ()
        if case.mixed and h >= 4:
            first, send, last = case.quantities
            provisional = balances[0] + (first if case.operation == "mixed" else 0 if case.dual else -first)
            if (send > provisional) != (manifest["decisions"] == [0]):
                raise AssertionError("transfer must spend from the provisional business balance")
            if case.guest == "ledger-other-funded" and h == 4 and not balances[0] < send <= provisional - last:
                raise AssertionError("transfer must require the prior mint and leave enough for the burn")
        overdraw = case.guest in ("ledger-overdraw", "ledger-burn-overdraw") or case.guest == "ledger-repeat" and h == 5
        if h >= 4 and overdraw and not (0 < case.quantities[0] < balances[0] < sum(case.quantities)):
            raise AssertionError("only the second debit should exhaust the source")
        if case.guest == "ledger-dual-short" and h >= 4:
            remainder = fee_balances[0] - case.quantities[-1]
            if (0 <= remainder < int(manifest["fees"][0])) != (h == 5):
                raise AssertionError("expected a fee shortfall only after the second explicit burn")
        if case.guest in ("ledger-short", "ledger-burn-short") and h == 4 and not (0 <= balances[0] - sum(case.quantities) < int(manifest["fees"][0])):
            raise AssertionError("the debit should succeed before the fee fails")
        journal = None
        replayed = None
        if case.cross:
            replayed = current_cross.replay(case.guest, manifest, business, fee_balances, payers)
        if case.cross and h >= 4:
            journal = cross_effects(label, bodies, (subject,) * len(bodies), owners, files, replayed, fee_asset)
        elif movement:
            intent = calls.iroha_hash(u32(0) + compact(compact(*bodies[0])))
            incarnation = files[f"{label}/{result.INCARNATION}"]
            if case.multi:
                legs, delta = current_routes.transfers(case, h, owners, balances, files)
                journal = transfer_journal(intent, subject, legs, delta)
            elif case.operation == "transfer":
                journal = transfer(intent, subject, asset, incarnation, owners, balances, movement,
                                   POSEIDON[case.guest][h - 4])
            else:
                effects = []
                executed = witness = u64(0)
                debit = supply = secondary = 0
                for index, (kind, q) in enumerate(ordered_movements(case.operation, movement)):
                    if kind == "transfer":
                        sent = transfer(intent, subject, asset, incarnation, owners,
                                        [balances[0] + debit, balances[1]], (q,),
                                        POSEIDON[case.guest][h - 4], offset=index)
                        executed, witness = sent.executed, sent.witness
                        effects.extend(sent.effects)
                        debit -= q
                    elif kind == "burn" and case.dual:
                        secondary = q
                        fee_epoch = files[f"{label}/{result.FEE_INCARNATION}"]
                        effects.append(result.supply_effect(subject, owner, fee_asset, fee_epoch,
                                                            fee_balances[0], sum(fee_balances), -q, index))
                    else:
                        step = q if kind == "mint" else -q
                        effects.append(result.supply_effect(subject, owner, asset, incarnation, balances[0] + debit,
                                                            sum(balances) + supply, step, index))
                        supply += step
                        debit += step
                journal = LedgerEffects(debit, supply, tuple(effects), executed, witness, secondary)
        # Deployment exposes only the fee asset. Subsequent openings can
        # attest a second definition, with a separately authenticated supply.
        active = fee_holders if h == 2 else holders
        before = fee_balances if h == 2 else balances
        check_events(files[f"{label}/events.nrt"], manifest, active, sum(before), movement, permission, subject,
                     case.operation, fee_holders=fee_holders, fee_supply=sum(fee_balances), payers=payers,
                     dual=case.dual,
                     routed_case=case if case.routes and movement else None, replayed=replayed)
        after, fee_balances = check_custody(
            manifest, inputs, active, before, movement, subject, case,
            fee_holders=fee_holders, fee_balances=fee_balances, replayed=replayed, originals=cases[3][1])
        if h > 2 or not case.separate:
            balances = after
        if case.cross:
            business = replayed[-1].after[:2]
        raw = {name: files[f"{label}/{name}"] for name in outputs.output_files(case.count(h))}
        missing = None
        if 144 in manifest["decisions"]:
            if isinstance(journal, BlockEffects):
                missing = journal.missing
            elif case.cross:
                missing = compact(owner, replayed[0].missing, u32(0))
            else:
                missing = current_routes.missing_holding(case, h, owner)
        tip, execution = outputs.verify(manifest, inputs, raw, fault_pc=case.fault_pc, missing_holding=missing,
                                        fault_kind=case.fault_kind, transcripts=journal.executed if journal else u64(0))
        opening = json.loads(inputs["opening.json"])
        if prior and prior != (opening["parent_hash"], opening["parent_result"]):
            raise AssertionError(f"{label}: wrong previous certificate")
        prior = tip, manifest["result"]
        wire = files[f"{h}.wire"] if h == case.heights[-1] else cases[h + 1][1]["parent.wire"]
        evidence[f"{label}/preimage.bin"] = Block(wire).preimage
        row = label, manifest, inputs, raw, execution
        result.controls(row, evidence, transfer=journal)
        rows.append((row, journal))
    return cases, rows, evidence


def additional_refusals(refuse, inputs, h):
    opening, definition = outputs.ADDITIONAL_INPUTS
    for name in (opening, definition):
        refuse(f"missing {name}", source_height=h, changes={name: None}, expected=(12,))
        refuse(f"truncated {name}", source_height=h, changes={name: inputs[name][:-1]})
    for name in ("definition.bare", "fee-definition.bare"):
        refuse(f"additional definition replaced with {name}", source_height=h, changes={definition: inputs[name]})
    refuse("duplicate primary selection", source_height=h,
           changes={opening: inputs["opening.json"], definition: inputs["definition.bare"]})
    for index in range(3):
        data = json.loads(inputs[opening])
        data["accounts"][index]["balance"] = "999"
        refuse(f"wrong additional holding {index}", source_height=h,
               changes={opening: json.dumps(data, separators=(",", ":")).encode()})
    data = json.loads(inputs[opening])
    data["accounts"].reverse()
    refuse("reordered additional accounts", source_height=h,
           changes={opening: json.dumps(data, separators=(",", ":")).encode()})
    data = json.loads(inputs[opening])
    data["parent_height"] -= 1
    refuse("stale additional opening", source_height=h,
           changes={opening: json.dumps(data, separators=(",", ":")).encode()})


def ledger_refusals(peer, work, case, cases, refuse):
    for h in case.expected:
        if h == 3 and case.has_grant:
            continue
        inputs = cases[h][1]
        if case.additional:
            additional_refusals(refuse, inputs, h)
        if case.guest in PAYERS and h == 4:
            # A correct supply alone cannot establish which party paid.
            amounts = json.loads(inputs["fee-holdings.json"])
            amounts[0], amounts[1] = amounts[1], amounts[0]
            refuse("exchanged fee payer balances", source_height=h,
                   changes={"fee-holdings.json": json.dumps(amounts, separators=(",", ":")).encode()})
        if case.batch_size is not None:
            for label, damaged in scalar.damaged_batch(inputs["block.nrt"], case.batch_size):
                refuse(label, source_height=h, changes={"block.nrt": damaged})
        if case.cross and h == 5:
            prior = cases[4][1]
            key = "additional-definition.bare"
            if inputs[key] != prior[key]:
                refuse("stale second supply", source_height=h, changes={key: prior[key]})
            key = "additional-opening.json"
            opening = json.loads(inputs[key])
            previous = json.loads(prior[key])
            if opening["accounts"] != previous["accounts"]:
                opening["accounts"] = previous["accounts"]
                refuse("stale second balances", source_height=h,
                       changes={key: json.dumps(opening, separators=(",", ":")).encode()})
        if h >= 4:
            value = inputs[PERMISSIONS]
            target = b"4duzS" if case.separate else b"6TEAJ"
            changes = [("missing", None), ("empty", u64(0)), ("truncated", value[:-1]),
                       ("wrong asset", value.replace(target, b"7TEAJ"))]
            if (case.dual or case.cross) and b"6TEAJ" in value:
                changes.append(("wrong burn scope", value.replace(b"6TEAJ", b"7TEAJ")))
            if case.multi and b"4hAC2" in value:
                changes.append(("wrong second asset scope", value.replace(b"4hAC2", b"7TEAJ")))
            if case.mixed or case.multi and len(case.grant_operations) > 1:
                tokens = fields(value, 8, len(value), len(case.grant_operations))
                changes.extend((("missing right", u64(len(tokens) - 1) + compact(*tokens[1:])),
                                ("unsorted rights", value[:8] + compact(*reversed(tokens)))))
            for reason, replacement in changes:
                if case.expected[h][1] == 183:
                    # A protected return fault destroys the entire queue before
                    # authorization. No permission original may affect settlement.
                    path = work / f"call-{h}" / PERMISSIONS
                    out = work / f"trapped-{h}-{reason}"
                    out.mkdir()
                    try:
                        if replacement is None:
                            path.unlink()
                        else:
                            path.write_bytes(replacement)
                        manifest = cases[h][0]
                        response = calls.run(peer, path.parent, manifest, out, mode=calls.MODE)
                        calls.compare(response, manifest, case.expected[h][0])
                        if ((out / "instruction-world.nrt").read_bytes() != inputs["closing.nrt"]
                                or (out / "state.bare").read_bytes() != inputs["state.bare"]
                                or (out / PERMISSIONS).exists()):
                            raise AssertionError("unused grant changed a trapped publication")
                    finally:
                        path.write_bytes(value)
                else:
                    refuse(f"{reason} permission", source_height=h, changes={PERMISSIONS: replacement},
                           expected=(12,) if replacement is None else (19,))
        # Change both supplied descriptions of each amount, leaving the
        # signed World fixed. Even a recipient introduced by a literal
        # must have its own authenticated holding.
        for index in range(3 if case.multi else 2):
            for value in (None, "1234"):
                amounts = json.loads(inputs["fee-holdings.json"])
                opening = json.loads(inputs["opening.json"])
                amounts[index] = opening["accounts"][index]["balance"] = value
                changed = {"fee-holdings.json": json.dumps(amounts, separators=(",", ":")).encode(),
                           "opening.json": json.dumps(opening, separators=(",", ":")).encode()}
                if case.separate:
                    for name, data in changed.items():
                        refuse(f"wrong holding {index} in {name}", source_height=h, changes={name: data})
                else:
                    refuse(f"wrong holding {index}", source_height=h, changes=changed)
        if case.separate:
            for name, substitute in (("fee-definition.bare", "definition.bare"),
                                     ("definition.bare", "fee-definition.bare")):
                refuse(f"substituted {name}", source_height=h, changes={name: inputs[substitute]})


def evidence_refusals(row, journal, evidence, case, *, fault_item=None):
    label, manifest, inputs, raw, execution = row
    decisions = manifest["decisions"]
    original = dict(transcripts=journal.executed if journal else u64(0),
                    fault_pc=case.fault_pc, fault_kind=case.fault_kind, fault_item=fault_item)
    if isinstance(journal, BlockEffects):
        original["missing_holding"] = journal.missing
    payers = case.payers(manifest["height"])
    if len(set(payers)) > 1:
        # Change only the payer. The signed intent and charged amount
        # remain exact. Both the receipt and fee effect must disagree.
        other = next(i for i, payer in enumerate(payers) if payer != payers[0])
        key = f"receipt-{other}.bare"
        first, second = (fields(data, 0, len(data), 12) for data in (raw["receipt-0.bare"], raw[key]))
        second[5] = first[5]
        altered = {**raw, key: compact(*second)}
        try:
            outputs.verify(manifest, inputs, altered, **original)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"{label} accepted another signer's receipt")
        try:
            result.controls((label, manifest, inputs, altered, execution), evidence, transfer=journal)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"{label} accepted another signer's fee effect")
    alternatives = []
    if journal and journal.witness != u64(0):
        alternatives.append(("missing transfer transcript", dict(transcripts=u64(0))))
        if isinstance(journal, BlockEffects):
            groups = [entry.executed[8:] for entry in journal.transactions if entry]
            if len(groups) > 1:
                # The first field of each entry is a fixed-width intent.
                reversed_map = u64(len(groups)) + b"".join(sorted(groups, reverse=True))
                alternatives.append(("reversed transfer map", dict(transcripts=reversed_map)))
    if 180 in decisions or 182 in decisions:
        alternatives.append(("wrong VM fault offset", dict(fault_pc=case.fault_pc ^ 4)))
        if fault_item is not None:
            alternatives.append(("wrong VM fault target", dict(fault_item=fault_item - 1)))
    if decisions == [183]:
        alternatives.extend((
            ("wrong trap offset", dict(fault_pc=case.fault_pc ^ 4)),
            ("wrong trap kind", dict(fault_kind="assertion")),
        ))
    if 144 in decisions:
        wrong = tuple(bytes(97) if code == 144 else None for code in decisions)
        alternatives.append(("missing source without an AssetId", dict(missing_holding=None)))
        alternatives.append(("wrong missing source", dict(missing_holding=wrong)))
        if isinstance(journal, BlockEffects):
            # The first transfer of the failing call spent the primary.
            # A stale leg index must not identify it as the depleted asset.
            owners = [account(row["key"]) for row in json.loads(inputs["opening.json"])["accounts"]]
            stale = tuple(compact(fields(key, 0, len(key), 3)[0], current_routes.PRIMARY, u32(0))
                          if key else None for key in journal.missing)
            alternatives.append(("wrong missing definition", dict(missing_holding=stale)))
            stale = tuple(compact(owners[payer], current_cross.ADDITIONAL, u32(0)) if key else None
                          for payer, key in zip(payers, journal.missing, strict=True))
            if stale != journal.missing:
                alternatives.append(("missing payer instead of guest source", dict(missing_holding=stale)))
    for i, decision in enumerate(decisions):
        if decision == 1:
            continue
        changed = list(decisions)
        changed[i] = 1
        options = dict(original)
        if "missing_holding" in options:
            options["missing_holding"] = tuple(None if j == i else value
                                               for j, value in enumerate(options["missing_holding"]))
        try:
            outputs.verify({**manifest, "decisions": changed}, inputs, raw, **options)
        except AssertionError:
            continue
        raise AssertionError(f"{label} accepted a missing paid rejection at position {i}")
    for reason, options in alternatives:
        try:
            outputs.verify(manifest, inputs, raw, **{**original, **options})
        except AssertionError:
            continue
        raise AssertionError(f"{label} accepted {reason}")
    if journal:
        # Check each signed source, including fee-only statements for
        # paid refusals between two successful ledger transactions.
        names = [(name, entry) for i, entry in enumerate(journal.transactions)
                 for name in result.fast_files(i)]
        if journal.witness != u64(0):
            names.append(("witness.nrt", None))
        for name, entry in names:
            key = f"{label}/{name}"
            data = evidence[key]
            payload = data[40:]
            if name == "witness.nrt":
                if payload.count(journal.witness) != 1:
                    raise AssertionError(f"{label} missing original transcript")
                bad = journal.witness[:-1] + bytes([journal.witness[-1] ^ 1])
                payload = payload.replace(journal.witness, bad)
            elif name.startswith("fastpq-effects-") and entry:
                # Keep the fee effect and ordinal intact. Alter the
                # explicit secondary burn even when it executes first.
                last = entry.effects[0 if case.dual and case.operation == "reverse" else -1]
                if payload.count(last) != 1:
                    raise AssertionError(f"{label} missing original ledger effect")
                bad = last[:-1] + bytes([last[-1] ^ 1])
                payload = payload.replace(last, bad)
            else:
                payload = payload[:-1] + bytes([payload[-1] ^ 1])
            changed = reframe(data, payload)
            try:
                result.controls(row, {**evidence, key: changed}, transfer=journal)
            except AssertionError:
                continue
            raise AssertionError(f"{label} accepted a changed {name}")


def payer_refusals(files, case):
    """Check first-use record retention and its fee independently of the guest verdict."""
    if case.guest not in PAYERS:
        return
    key = "fresh-height-4/manifest.json"
    manifest = json.loads(files[key])
    changes = manifest["execution_changes"]
    record, = [row for row in changes if row["field"] == "world.account_controllers"]
    for label, changed in (("dropped", [row for row in changes if row != record]),
                           ("duplicated", [*changes, record])):
        altered = {**manifest, "execution_changes": changed}
        try:
            validate({**files, key: json.dumps(altered).encode()}, case)
        except AssertionError as exc:
            if "wrong ledger changes" not in str(exc):
                raise
        else:
            raise AssertionError(f"{case.guest} accepted a {label} controller insert")

    # Change the gas and fee together. Both errors leave VM execution
    # unchanged. A charged rejection still records the first controller.
    cost = CONTROLLER_GAS
    adjustments = [(1, -cost)]
    if case.guest == "ledger-cross-payers-reuse":
        adjustments.append((2, cost))
    for i, delta in adjustments:
        gas_key = f"fresh-height-4/gas-{i}.txt"
        fees = list(manifest["fees"])
        fees[i] = str(int(fees[i]) + delta)
        altered = {**files, key: json.dumps({**manifest, "fees": fees}).encode(),
                   gas_key: str(int(files[gas_key]) + delta).encode()}
        try:
            captures(altered, case)
        except AssertionError as exc:
            if "wrong charge or verdict" not in str(exc):
                raise
        else:
            raise AssertionError(f"{case.guest} accepted incorrect controller gas on call {i}")


def check(peer, verifier, files, work, case):
    cases, rows, evidence = validate(files, case)
    payer_refusals(files, case)
    # Authenticate the entire signed sequence before executing each entry locally.
    tip = f"{case.heights[-1]}.wire"
    saved = {"unit/genesis.wire": files["genesis.wire"], f"{case.guest}/{tip}": files[tip]}
    histories = certified.certified_history(peer, verifier, work / "chain", case.guest,
                                            {case.guest: cases}, saved, files, evidence, heights=case.heights)
    refuse = ordinary(peer, work, files, case, cases)
    ledger_refusals(peer, work, case, cases, refuse)
    unit = calls.unpack(calls.BUNDLE.read_bytes())
    for row, journal in rows:
        label, manifest, inputs, raw, execution = row
        h = manifest["height"]
        if h > 2:
            prior = work / case.guest / str(h - 1) / "published"
            row = label, manifest, carry(prior, inputs, cases[h - 1][1]), raw, execution
        evidence_refusals(row, journal, evidence, case)
        if h > 2:
            outputs.check(peer, work / "outputs", *row)
            extra, lines = result.controls(row, evidence, transfer=journal)
            outputs.check(peer, work / "result", *row, extra_inputs=extra, result_lines=lines)
        if h == 5:
            from check_current_state_write import SCENARIOS as writers
            writer = writers["write"]
            other = writer.unpack(writer.bundle.read_bytes())["5.wire"]
        elif h == 4:
            other = certified.unpack(certified.BUNDLE.read_bytes())["unit/4.wire"]
        else:
            other = unit[f"fresh-height-{h + 1}/parent.wire"]
        certified.check(peer, work, row, evidence, histories, other_wire=other, transfer=journal)
    print(f"Matched {case.guest} through H{case.heights[-1]}, including holdings, fees, "
          f"ordered effects and certified results. Refused {refuse.count} altered calls.")


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS["ledger-transfer"], scenarios=SCENARIOS, checker=check)
