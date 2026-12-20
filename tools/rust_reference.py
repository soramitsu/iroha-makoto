"""Verify one complete source profile before running a Rust fixture adapter."""

import hashlib
import json
from pathlib import Path

PIN = Path(__file__).resolve().parents[1] / "fixtures/rust-reference.json"


def check_pin(root, *, model_comparison=False):
    """Only read-only model comparisons may additionally use the second Rust build."""
    pin = json.loads(PIN.read_bytes())
    expected = pin["files"]
    actual = {path: hashlib.sha256((root / path).read_bytes()).hexdigest() for path in expected}
    if actual == expected:
        return pin["revision"]
    candidate = pin.get("model_comparison")
    if model_comparison and candidate and actual == expected | candidate["changed_files"]:
        print(f"Checking Rust model {candidate['revision']} against fixtures from {pin['revision']}.")
        return candidate["revision"]
    changed = sorted(path for path in expected if actual[path] != expected[path])
    raise ValueError(f"{', '.join(changed)} differs from Rust {pin['revision']}")
