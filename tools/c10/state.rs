//! Common C10 status and architectural state for the Rust fixture runners.
use ivm::{IVM, VMError, error::VmTrap, numeric::NumericFaultV1};
use std::io::{self, Write};

fn status(trap: &VmTrap) -> u8 {
    use VmTrap::*;
    match trap {
        Metered { trap, .. } => status(trap),
        OutOfGas | SyscallOutOfGas { .. } => 2,
        ExceededMaxCycles => 3,
        MemoryAccessViolation { .. } | MisalignedAccess { .. } | MemoryOutOfBounds => 4,
        ControlFlowViolation => 5,
        CallDepthExceeded => 6,
        AssertionFailed => 7,
        UnknownSyscall(_) => 8,
        InvalidOpcode(_) => 9,
        MissingHalt => 10,
        NumericFault(NumericFaultV1::DivisionByZero) => 11,
        // Diagnostic statuses 23–34 cover the remaining ABI numeric tags.
        // Preserve the original division-by-zero observation (11).
        NumericFault(other) => {
            let tag = u8::try_from(other.tag()).expect("numeric tag");
            assert!((1..=13).contains(&tag));
            22 + tag - u8::from(tag > 3)
        }
        RegisterIntegerOverflow => 12,
        OutOfMemory => 13,
        NoritoInvalid => 14,
        DecodeError => 15,
        PermissionDenied => 16,
        AbiTypeNotAllowed { .. } => 17,
        PointerAbiFault(_) => 18,
        ContractAbort { .. } => 19,
        PrivacyViolation => 20,
        NotImplemented { .. } => 21,
        RegisterOutOfBounds => 22,
        unexpected => panic!("unclassified Rust trap {unexpected:?}"),
    }
}

pub fn execute(vm: &mut IVM, out: &mut impl Write) -> io::Result<u8> {
    let code = match vm.run() {
        Ok(()) => 0,
        Err(VMError::Trap(trap)) => status(&trap),
        Err(err) => panic!("Rust execution deferred {err:?}"),
    };
    write!(
        out,
        "{code} {} {} {}",
        vm.pc(),
        vm.remaining_gas(),
        vm.get_cycle_count()
    )?;
    for i in 0..32 {
        write!(out, " {}", vm.register(i))?;
    }
    Ok(code)
}
