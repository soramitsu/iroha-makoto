r"""Compare a single signed batch mixing parameterized and parameterless ledger writers.

    python3 -B tools/check_current_owner_optional.py --case ledger-cross-owners-optional --recorded --peer PEER
    python3 -B tools/check_current_owner_optional.py --case ledger-cross-owners-optional --fixtures DIR \
        --peer PEER --rust-verifier VERIFIER --regenerate

A requires its Bool and Int record. B accepts no record, including on its
return after A. Supplying A's valid record to B rejects the entire batch
after charging for A. A late trap on B also drops both writers' effects.
"""

from dataclasses import replace

import check_current_owner_typed as typed
import check_current_owners as owners
import check_current_scalar as scalar
import check_current_targets as targets

REVISION = "4a3543bc0f59cd76eb3fa4f59f033e46755279ee"
BASE = "ledger-cross-owners-optional"
EXTRA = replace(typed.A, layout=0)
IMAGE_HASHES = {
    targets.PROGRAM_A: typed.IMAGE_HASHES[targets.PROGRAM_A],
    owners.DEBIT: owners.IMAGE_HASHES[owners.DEBIT],
}


class Writers(typed.TypedBatch):
    typed_targets = (0,)


class History(typed.History):
    revision = REVISION
    image_hashes = IMAGE_HASHES


def returning(*, trap=False):
    # B is the original Unit writer. Its last call sees the provisional
    # record and gets the remaining portion of the signed gas budget.
    return typed.transaction((1333, typed.FIRST_GAS, 906 if trap else 1421), (None, typed.A, None),
                             order=(1, 0, 1), decision=180 if trap else 1, limit=4868 if trap else 200000,
                             pc=104 if trap else 0, kind=Writers)


SCENARIOS = {case.guest: case for case in (
    History(BASE, typed.transaction((typed.FIRST_GAS, 1333), (typed.A, None), kind=Writers)),
    History(BASE + "-reverse", returning()),
    History(BASE + "-return", returning(trap=True)),
    History(BASE + "-extra", typed.transaction((typed.FIRST_GAS, 0), (typed.A, EXTRA), decision=198, kind=Writers)),
    History(BASE + "-late", typed.transaction((1333, typed.FIRST_GAS, 0), (None, typed.A, EXTRA),
                                              order=(1, 0, 1), decision=198, kind=Writers)),
)}


if __name__ == "__main__":
    scalar.run(__doc__, SCENARIOS[BASE], scenarios=SCENARIOS,
               checker=typed.check, loader=lambda root, _program, case: typed.load_rust(root, case))
