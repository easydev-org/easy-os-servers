// mcsrun (safe Rust): cooperative worker for the end-to-end MCS test. Runs until the
// shared clock advances by a WINDOW of ticks, counting the fixed-size work steps it
// completes. A worker under a retyped TCB+SchedContext with a small budget is skipped
// while its budget is exhausted, so over the SAME wall window it completes far FEWER
// steps than an unbudgeted peer — a live, end-to-end proof of budget enforcement.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const CLOCK_VA: usize = 0x8020_0000_00;
const WINDOW: u64 = 40;
const STEP_WORK: u64 = 30_000;
const MAX_STEPS: u64 = 100_000_000; // effectively unbounded; window ends it

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let cfg_slot = match e::cap_find(e::CAP_SHAREDPAGE, u64::MAX) {
        Some(s) => s as usize,
        None => { e::log(0xEBB0); e::exit(1) }
    };
    let mut cfg = match e::SharedPage::map(cfg_slot, 4096) {
        Some(p) => p,
        None => { e::log(0xEBB1); e::exit(1) }
    };
    let ticks = (CLOCK_VA as *const u64).wrapping_add(1);
    let start = unsafe { *ticks };
    let mut acc: u64 = 0;
    let mut steps: u64 = 0;
    while steps < MAX_STEPS && unsafe { *ticks }.wrapping_sub(start) < WINDOW {
        let mut k = 0u64;
        while k < STEP_WORK { acc = acc.wrapping_add(k ^ acc); k += 1; }
        steps += 1;
        e::yield_now();
    }
    let s = cfg.as_mut_slice();
    s[8..16].copy_from_slice(&steps.to_ne_bytes());
    s[16..24].copy_from_slice(&acc.to_ne_bytes());
    e::log(0xEE01);
    e::exit(0)
}
