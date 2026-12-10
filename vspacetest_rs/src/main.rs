// vspacetest (safe Rust): proves VSpace is a first-class retypeable kernel object
// (seL4 VSpace), and that frames are mapped into / unmapped from it THROUGH the
// VSpace capability (SYS_VSPACE_MAP / SYS_VSPACE_UNMAP).
//   1. create untyped;
//   2. retype a VSpace object (type 3) and a Frame object from it;
//   3. map the Frame into the VSpace at a vaddr;
//   4. unmap it — the cleared-mapping count >= 1 proves the map actually took.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const VADDR: u64 = 0x90_0000_0000;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let untyped = match e::untyped_create(4) {
        Some(s) => s,
        None => { e::log(0xEDB0); e::exit(1) }
    };
    // Retype a VSpace (type 3) at page 0 and a Frame (type 0) at page 1.
    let vspace = match e::untyped_retype_vspace(untyped, 0) {
        Some(s) => s,
        None => { e::log(0xEDB1); e::exit(1) }
    };
    let frame = match e::untyped_retype_frame(untyped, 0x1000) {
        Some(s) => s,
        None => { e::log(0xEDB2); e::exit(1) }
    };
    // Map the frame into the VSpace through the VSpace cap.
    if !e::vspace_map(vspace, frame, VADDR) {
        e::log(0xEDB3); e::exit(1)
    }
    // Unmap through the VSpace cap: cleared>=1 proves the mapping existed.
    let cleared = e::vspace_unmap(vspace, frame);
    if cleared >= 1 {
        e::log(0xED01); // VSPACE_OK: first-class VSpace maps+unmaps a frame
    } else {
        e::log(0xEDB4);
    }
    e::exit(0)
}
