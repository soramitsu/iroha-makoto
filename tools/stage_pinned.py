#!/usr/bin/env python3
"""Verify every library pin and stage the pinned sources next to copies of the node packages.

For each library in `libraries/sources.toml` this checks that the checkout's origin is the pinned
repository, makes a shared clone of it under `STAGE/libraries/<name>`, checks out the pinned
revision there and compares the source SHA-256 (the digest `libraries/checkout.py` defines) with
the pin. The checkouts under `libraries/` are only read: their working trees, branches and
indexes are left as they are, so other work in progress cannot leak into the staged build.

The node packages under `bins/` are copied from the working tree without their `target/`
directories, so `STAGE/bins/<package>` resolves `../../libraries` to the staged pins.

`--revision NAME=REV` stages one library at another committed revision of its checkout, for
example an integration candidate on an `agents/*` branch, instead of its pin. Such a library is
reported as an override and its source digest is not compared.

`--live` instead reports whether each checkout is at its pin with no local changes, which is
the condition `libraries/checkout.py --check` enforces.
"""

import argparse
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def checkout_module():
    spec = importlib.util.spec_from_file_location("checkout", ROOT / "libraries" / "checkout.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*args, cwd=None):
    result = subprocess.run(["git", "--no-optional-locks", *args], cwd=cwd, capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"git {' '.join(args[:2])} failed: {result.stderr.strip()}")
    return result.stdout


def stage_library(checkout, name, pin, stage, override=None):
    source = ROOT / "libraries" / name
    if source.is_symlink() or not (source / ".git").exists():
        raise ValueError("expected an independent Git checkout")
    origin = run("config", "--local", "--get", "remote.origin.url", cwd=source).strip()
    if origin.removesuffix(".git") != pin["url"].removesuffix(".git"):
        raise ValueError("origin differs from the pinned repository")
    revision = pin["revision"] if override is None else run("rev-parse", "--verify", override + "^{commit}", cwd=source).strip()
    run("cat-file", "-e", revision + "^{commit}", cwd=source)
    destination = stage / "libraries" / name
    if destination.exists():
        shutil.rmtree(destination)
    run("clone", "--quiet", "--shared", "--no-checkout", str(source), str(destination))
    run("-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", revision, cwd=destination)
    if override is not None:
        return revision
    if checkout.source_digest(destination) != pin["sha256"]:
        raise ValueError("source SHA-256 of the pinned revision differs from sources.toml")
    return None


def live_status(checkout, name, pin):
    try:
        checkout.verify(ROOT / "libraries" / name, name, pin)
    except (OSError, ValueError) as exc:
        return str(exc)
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path, nargs="?", help="staging directory (created)")
    parser.add_argument("--live", action="store_true", help="only report the live checkouts")
    parser.add_argument("--revision", action="append", default=[], metavar="NAME=REV",
                        help="stage library NAME at committed revision REV instead of its pin")
    args = parser.parse_args()
    checkout = checkout_module()
    pins = checkout.load_sources(ROOT / "libraries")
    overrides = {}
    for item in args.revision:
        name, _, revision = item.partition("=")
        if name not in pins or not revision:
            parser.error(f"--revision {item}: expected NAME=REV for a library in sources.toml")
        overrides[name] = revision
    if args.live:
        differing = 0
        for name, pin in pins.items():
            problem = live_status(checkout, name, pin)
            if problem:
                differing += 1
                print(f"live  {name}: {problem}")
        print(f"live  {len(pins) - differing} of {len(pins)} checkouts are at their pins with no local changes")
        return 0
    if args.stage is None:
        parser.error("a staging directory is required")
    stage = args.stage.resolve()
    if ROOT not in stage.parents or not str(stage.relative_to(ROOT)).startswith("target"):
        parser.error("stage under target/ in this repository so that it stays untracked")
    (stage / "libraries").mkdir(parents=True, exist_ok=True)
    failed = []
    for name, pin in pins.items():
        try:
            staged = stage_library(checkout, name, pin, stage, overrides.get(name))
        except (OSError, ValueError) as exc:
            failed.append(name)
            print(f"pin   {name}: {exc}")
            continue
        if staged:
            print(f"over  {name}: staged at {staged} instead of the pin {pin['revision'][:12]}")
    for extra in sorted(p.name for p in (stage / "libraries").iterdir() if p.name not in pins):
        shutil.rmtree(stage / "libraries" / extra)
    if failed:
        print(f"pin   {len(failed)} of {len(pins)} pins failed")
        return 1
    print(f"pin   {len(pins) - len(overrides)} libraries staged at their pinned revisions and source digests"
          + (f", {len(overrides)} at overriding revisions" if overrides else ""))
    for package in sorted((ROOT / "bins").iterdir()):
        if not (package / "Kamotsu.toml").is_file():
            continue
        destination = stage / "bins" / package.name
        if destination.exists():
            target = destination / "target"
            keep = target.exists()
            if keep:
                held = stage / f".{package.name}-target"
                if held.exists():
                    shutil.rmtree(held)
                target.rename(held)
            shutil.rmtree(destination)
        shutil.copytree(package, destination, ignore=shutil.ignore_patterns("target", "__pycache__"))
        held = stage / f".{package.name}-target"
        if held.exists():
            held.rename(destination / "target")
        print(f"copy  bins/{package.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
