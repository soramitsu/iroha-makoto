"""Populate the independent library repositories pinned in sources.toml."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib


def git(directory, *args):
    """Keep inspection read-only, including Git's optional index refresh."""
    result = subprocess.run(
        ["git", "--no-optional-locks", *args], cwd=directory, capture_output=True
    )
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise ValueError(f"git {args[0]} failed {detail}")
    return result.stdout


def regular_file(root, name):
    """Refuse symlinks anywhere between the checkout root and the file."""
    path = root / name
    if path.resolve() != path or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    return path


def source_digest(directory: Path) -> str:
    """Hash tracked files in Git index order, independently of Git's object IDs.

    Each record contains the ASCII index mode, a space, the raw path, a NUL
    byte and the 32 binary bytes of the file's SHA-256 digest.
    """
    if directory.is_symlink():
        raise ValueError(f"refusing symlink {directory}")
    root = directory.resolve()
    digest = hashlib.sha256()
    for entry in git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, _, stage = metadata.split()
        if mode not in (b"100644", b"100755") or stage != b"0":
            raise ValueError(f"expected a tracked regular file at {os.fsdecode(name)}")
        path = regular_file(root, os.fsdecode(name))
        digest.update(mode + b" " + name + b"\0")
        with path.open("rb") as stream:
            digest.update(hashlib.file_digest(stream, "sha256").digest())
    return digest.hexdigest()


def load_sources(root):
    sources = tomllib.loads(regular_file(root, "sources.toml").read_text(encoding="utf-8"))
    packages = sources.get("libraries")
    if not isinstance(packages, dict) or not packages:
        raise ValueError("expected library pins in sources.toml")
    for name, pin in packages.items():
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name):
            raise ValueError(f"invalid package name {name!r}")
        if not isinstance(pin, dict) or set(pin) != {"url", "revision", "sha256"}:
            raise ValueError(f"{name} needs url, revision and sha256")
        if not re.fullmatch(r"https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*", pin["url"]):
            raise ValueError(f"invalid GitHub URL for {name}")
        for key, size in (("revision", 40), ("sha256", 64)):
            if not re.fullmatch(f"[0-9a-f]{{{size}}}", pin[key]):
                raise ValueError(f"invalid {key} for {name}")
    return packages


def verify(directory, name, pin):
    metadata = directory / ".git"
    if directory.is_symlink() or metadata.is_symlink() or not metadata.exists():
        raise ValueError(f"expected an independent Git checkout at {directory}")
    origin = git(directory, "config", "--local", "--get", "remote.origin.url").decode().strip()
    if origin.removesuffix(".git") != pin["url"].removesuffix(".git"):
        raise ValueError("origin differs from the pinned repository")
    if git(directory, "rev-parse", "HEAD").decode().strip() != pin["revision"]:
        raise ValueError(f"expected revision {pin['revision']}, existing checkout preserved")
    if git(directory, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("local changes present, existing checkout preserved")
    if source_digest(directory) != pin["sha256"]:
        raise ValueError("source SHA-256 mismatch")
    manifest = regular_file(directory, "Kamotsu.toml")
    package = tomllib.loads(manifest.read_text(encoding="utf-8")).get("package")
    if not isinstance(package, dict) or package.get("name") != name:
        raise ValueError("Kamotsu package name mismatch")


def checkout(root, name, pin, check):
    destination = root / name
    if destination.exists() or destination.is_symlink():
        verify(destination, name, pin)
        return
    if check:
        raise ValueError("checkout missing")
    with tempfile.TemporaryDirectory(prefix=f".{name}-", dir=root) as temporary:
        staged = Path(temporary) / name
        staged.mkdir()
        git(staged, "init", "--object-format=sha1")
        git(staged, "remote", "add", "origin", pin["url"])
        git(staged, "fetch", "--depth=1", "--no-tags", "origin", pin["revision"])
        git(staged, "checkout", "--detach", pin["revision"])
        verify(staged, name, pin)
        if destination.exists() or destination.is_symlink():
            raise ValueError(f"checkout appeared during download at {destination}")
        staged.rename(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify local checkouts offline")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    try:
        packages = load_sources(root)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    failed = False
    for name, pin in packages.items():
        try:
            checkout(root, name, pin, args.check)
        except (OSError, ValueError) as exc:
            print(f"{name} failed — {exc}")
            failed = True
        else:
            print(f"{name} {pin['revision']} verified")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
