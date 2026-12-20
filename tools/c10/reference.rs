//! Test-only adapter for comparing `iroha3_peer run-c10` with Rust's standalone IVM.
//! All program admission, metering, execution and host calls belong to the reference.
use std::io::{self, Read, Write};

use ivm::{IVM, IvmProfileId, ProgramMetadata, VMError};

mod state;

const PROFILES: [IvmProfileId; 2] = [IvmProfileId::C10_ABI_V1, IvmProfileId::C10_GENERIC_CARRIER];

fn word(input: &mut &[u8]) -> u64 {
    let mut bytes = [0; 8];
    input.read_exact(&mut bytes).expect("missing word");
    u64::from_le_bytes(bytes)
}

fn run(mut input: &[u8], out: &mut impl Write) -> io::Result<()> {
    let profile = PROFILES[word(&mut input) as usize];
    let gas = word(&mut input);
    let cap = word(&mut input);
    let regs: [u64; 32] = std::array::from_fn(|_| word(&mut input));
    assert_eq!((regs[0], regs[31]), (0, 0));
    let mut vm = IVM::deterministic_builder(gas)
        .suppress_startup_banner()
        .build();
    match vm.load_program_for_profile(input, profile) {
        Err(VMError::Trap(_)) => return writeln!(out, "1"),
        Err(err) => panic!("Rust load deferred {err:?}"),
        Ok(()) => {}
    }
    if cap != 0 {
        vm.set_max_cycles(cap);
    }
    for (i, &value) in regs.iter().enumerate().take(31).skip(1) {
        vm.set_register(i, value);
    }
    state::execute(&mut vm, out)?;
    writeln!(out)
}

fn main() -> io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--syscalls") {
        use ivm::{SyscallPolicy, syscalls};
        for (index, policy) in [SyscallPolicy::AbiV1, SyscallPolicy::AbiV1GenericCarrier]
            .into_iter()
            .enumerate()
        {
            for &number in syscalls::syscalls_for_policy(policy) {
                if syscalls::is_generic_program_syscall_allowed(policy, number) {
                    println!(
                        "{index} {number:06x} {}",
                        syscalls::syscall_name(number).unwrap()
                    );
                }
            }
        }
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--headers") {
        for profile in PROFILES {
            for byte in ProgramMetadata::default().encode_for_profile(profile) {
                print!("{byte:02x}");
            }
            println!();
        }
        return Ok(());
    }
    let mut stream = Vec::new();
    io::stdin().read_to_end(&mut stream)?;
    let mut input = stream.as_slice();
    let mut out = io::stdout().lock();
    while !input.is_empty() {
        let size = word(&mut input) as usize;
        let (case, rest) = input.split_at(size);
        run(case, &mut out)?;
        input = rest;
    }
    Ok(())
}
