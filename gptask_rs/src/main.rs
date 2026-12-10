// gptask: deliberately executes a privileged instruction (cli) from ring 3,
// which raises #GP. The kernel must contain the fault (kill/delegate this task)
// rather than halting the whole kernel — before the fix, a user #GP halted the
// system.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

// This whole file is unsafe-free except the deliberate fault: we use inline asm
// in a tight, documented block (not the server runtime) to trigger the exception.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack)); // privileged -> #GP at CPL3
    }
    // Unreachable if contained correctly.
    loop {}
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
