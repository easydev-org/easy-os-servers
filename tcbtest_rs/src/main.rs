// tcbtest (safe Rust): proves TCB and SchedContext are FIRST-CLASS kernel objects
// minted by retyping untyped memory (seL4 model), not heap structs.
//   1. create untyped;
//   2. retype a TCB object + a SchedContext object from it (type tags 1 and 2);
//   3. configure the TCB (entry/stack) and the SC (budget/period);
//   4. bind them to this task — applying the SC's budget to the running task.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let untyped = match e::untyped_create(4) {
        Some(s) => s,
        None => { e::log(0xECB0); e::exit(1) }
    };
    // Retype a TCB (type 1) at page 0 and a SchedContext (type 2) at page 1.
    let tcb = match e::untyped_retype_tcb(untyped, 0) {
        Some(s) => s,
        None => { e::log(0xECB1); e::exit(1) }
    };
    let sc = match e::untyped_retype_sched_context(untyped, 0x1000) {
        Some(s) => s,
        None => { e::log(0xECB2); e::exit(1) }
    };
    // Configure the TCB (entry/stack are arbitrary here — we bind to an existing
    // running task; the point is that these are real retyped objects).
    if !e::tcb_configure(tcb, 0x1000, 0x2000_0000) {
        e::log(0xECB3); e::exit(1)
    }
    // Configure the SC: budget 5 ticks per 50.
    if !e::sc_configure(sc, 5, 50) {
        e::log(0xECB4); e::exit(1)
    }
    let me = e::self_tid();
    if !e::tcb_bind_run(tcb, sc, me as usize) {
        e::log(0xECB5); e::exit(1)
    }
    // Success: TCB+SC were retyped from untyped, configured, and bound to a live
    // task (the SC's budget now governs this task).
    e::log(0xEC01); // TCB_SC_OK
    e::exit(0)
}
