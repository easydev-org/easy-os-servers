// fault-child (safe Rust): deliberately touches an unmapped page to trigger a
// delegated fault. After the supervisor maps the page and resumes us, the same
// instruction re-executes and succeeds. We then touch a *different* address the
// supervisor will NOT fix, to show the supervisor can also choose to kill us.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

/// A page the supervisor is expected to map for us before resuming.
const FIXED_ADDR: usize = 0x81_2000_0000;
/// A page the supervisor will refuse to map (second fault -> killed).
const BAD_ADDR: usize = 0x81_4000_0000;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xF501); // CHILD_START
    // First fault: this page is unmapped. The supervisor will map it and resume.
    unsafe {
        let p = FIXED_ADDR as *mut u64;
        *p = 0x1234_5678;
        if *p == 0x1234_5678 {
            e::log(0xF502); // CHILD_FIXED_OK (resumed successfully)
        } else {
            e::log(0xF5BAD);
        }
    }
    // Second fault: an address the supervisor deliberately leaves unmapped, so it
    // kills us. The exit code should never be reached.
    unsafe {
        let p = BAD_ADDR as *mut u64;
        *p = 0xDEAD_BEEF;
    }
    e::log(0xF5BAD); // unreachable: supervisor should have killed us at the 2nd fault
    e::exit(1)
}
