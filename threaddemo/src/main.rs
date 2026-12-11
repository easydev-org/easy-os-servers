//! threaddemo — proves REAL threads sharing one address space on easyos
//! (seL4-style VSpace sharing via SYS_THREAD_CREATE). Two worker threads run on
//! separate stacks but mutate the SAME static counter (shared memory), which is
//! impossible with the old new-address-space spawn.
#![no_std]
#![no_main]

use libeasyrt as e;
use core::sync::atomic::{AtomicU64, Ordering};

// The shared counter lives in the shared address space both threads see.
static COUNTER: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicU64 = AtomicU64::new(0);

// A worker: runs on the SHARED address space, bumps COUNTER its own way.
extern "C" fn worker(arg: u64) -> ! {
    STARTED.fetch_add(1, Ordering::SeqCst);
    let n = arg; // e.g. 1000
    let mut i = 0u64;
    while i < n {
        COUNTER.fetch_add(1, Ordering::SeqCst);
        i += 1;
    }
    e::exit(0);
}

// Static thread stacks (top addresses). Each thread needs its own stack.
#[repr(align(16))]
struct Stack([u8; 16384]);
static mut STACK_A: Stack = Stack([0; 16384]);
static mut STACK_B: Stack = Stack([0; 16384]);

fn stack_top(s: *const Stack) -> u64 {
    (s as u64) + core::mem::size_of::<Stack>() as u64
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::console_write(b"[threaddemo] spawning 2 shared-vspace threads\n");

    let ta = e::thread_create(
        worker as usize as u64,
        stack_top(core::ptr::addr_of!(STACK_A)),
        1000,
    );
    let tb = e::thread_create(
        worker as usize as u64,
        stack_top(core::ptr::addr_of!(STACK_B)),
        2000,
    );

    if ta.is_none() || tb.is_none() {
        e::console_write(b"[threaddemo] thread_create FAILED\n");
        e::exit(1);
    }

    // Wait for both to finish (they share our memory, so COUNTER is visible).
    // Busy-yield until both bumped their full share (1000 + 2000 = 3000).
    let mut spins = 0u64;
    while COUNTER.load(Ordering::SeqCst) < 3000 && spins < 50_000_000 {
        e::yield_now();
        spins += 1;
    }
    let total = COUNTER.load(Ordering::SeqCst);
    let started = STARTED.load(Ordering::SeqCst);

    e::log(0xA4_0000 | ((started & 0xffff) << 16)); // expect 2
    e::log(0xA5_0000 | ((total & 0xffff) << 16));   // expect 3000 (low 16 bits)

    if total == 3000 && started == 2 {
        e::console_write(b"[threaddemo] OK: 2 threads shared one address space, COUNTER=3000\n");
        e::exit(0);
    } else {
        e::console_write(b"[threaddemo] FAILED (bad counter/wrong isolation)\n");
        e::exit(1);
    }
}
