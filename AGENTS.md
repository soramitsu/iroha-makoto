# Working on the Makoto Iroha 3 node

This repository holds the Makoto implementation of the Iroha 3 node. The Rust implementation in `../iroha` is the reference for behaviour that the specifications leave open, and it is never a dependency of the Makoto production path.

## Where things live

- **Node packages** are under `bins/` here.
- **Libraries** are independent Git repositories checked out at `libraries/<name>`, one per Kamotsu library, published as `soramitsu/makoto-<name>`. `libraries/sources.toml` pins the revision and source digest of each. Run Git inside the library directory. A checkout starts detached at its pin, so create a branch before committing.
- **Cross-implementation checks** that start Rust validators are in `../iroha/tests/interop/makoto`. Protocol specifications are in `../iroha/specs`, `../iroha/norito.md` and `../iroha/ivm.md`.
- **The compiler checkout `../makoto` is shared with other sessions**, and so are its `libraries/` checkouts. Do not edit, commit, stash, reset or build there, and do not use `../makoto/target/debug/kamotsu`: other sessions rebuild it. Use `.toolchain/target-observer/release/kamotsu` and set `MAKOTO_BLST_PREFIX=/Users/takemiyamakoto/dev/makoto/target/host-libs/blst`.

## Rules

1. Implement from the specification and the wire evidence. Read the Rust code to settle an ambiguity, then record the rule in the library's specification file. Do not translate Rust line by line and do not link Rust into the node.
2. Every behaviour gets a differential test against the pinned Rust implementation, with accepted and rejected cases. A port without a Rust comparison is not finished.
3. Run `kamotsu --package <dir> fmt --check` and `kamotsu --package <dir> test --native` for each package you change and for `bins/iroha3_peer` when it consumes the change.
4. Commit in the repository you changed with a signed commit. Never bypass signing. If signing fails, leave the change uncommitted and say so.
5. Do not push, create repositories, or change `libraries/sources.toml`. The coordinator reviews and publishes, and updates the pins.
6. Do not start a multi-validator Rust network unless your brief says so. Use the captured evidence under `../iroha/dist/makoto-*` first. The host is shared and heavily loaded.
7. Never stop another session's processes, including `cargo`, `rustc`, `codex` and test validators.
8. A language or compiler change goes on a branch of the private clone `.toolchain/makoto`, based on `node/observer-toolchain`, with its own tests and its own Cargo target directory under `.toolchain/`. Describe it in your report so that it can be offered to the compiler maintainers.

## Performance

The target is a Makoto node that is faster than the Rust node on the same hardware. Report a speed claim only with a measurement.

- Compare the same inputs on the same host in the same session: Makoto `build --release` or a checked build, stated explicitly, against Rust `--release`.
- Alternate the two implementations, take at least 30 samples each, and report median CPU time and elapsed time. Record the host load.
- Add the result to `docs/PARITY.md`, including results where Makoto is slower.
- Prefer improvements the compiler can apply to every program, such as bounds checks removed by proof, automatic parallel loops and target-specific kernels with a portable fallback that produces identical output.
