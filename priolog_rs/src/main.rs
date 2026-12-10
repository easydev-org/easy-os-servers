// priolog (safe Rust): deterministic priority-ordering test. It logs its id once
// (from the shared config page) then blocks forever on a receive that never comes.
// The kernel spawns three instances, sets distinct priorities, and starts them
// all RUNNABLE. Because the run-queue is priority-ordered, their single log lines
// appear in priority order (highest first) regardless of spawn order.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let cfg_slot = match e::cap_find(e::CAP_SHAREDPAGE, u64::MAX) {
        Some(s) => s as usize,
        None => { e::log(0xEDB0); e::exit(1) }
    };
    let page = match e::SharedPage::map(cfg_slot, 4096) {
        Some(p) => p,
        None => { e::log(0xEDB1); e::exit(1) }
    };
    let id = u64::from_ne_bytes(page.as_slice()[0..8].try_into().unwrap());
    // Log id 1/2/3 as 0xED10 + id. The order of these lines is the run order.
    e::log(0xED10 + id);
    // Block forever (never receives) so the round ends deterministically.
    e::recv(200);
    e::exit(0)
}
