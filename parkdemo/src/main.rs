//! parkdemo — proves thread::park/unpark on easyos (shared-vspace threads):
//!  * A worker parks itself; the main thread unparks it -> it resumes and sets a flag.
//!  * Lost-wakeup safety: unpark(BEFORE the thread parks) is latched, so the
//!    thread's later park() returns immediately instead of blocking forever.
#![no_std]
#![no_main]

use libeasyrt as e;
use core::sync::atomic::{AtomicU64, Ordering};

static WORKER_TID: AtomicU64 = AtomicU64::new(0);
static WORKER_RESUMED: AtomicU64 = AtomicU64::new(0);
static LATE_TID: AtomicU64 = AtomicU64::new(0);
static LATE_RESUMED: AtomicU64 = AtomicU64::new(0);

// Worker A: records its tid, announces it is about to park, parks, then marks resumed.
extern "C" fn worker_park(_arg: u64) -> ! {
    WORKER_TID.store(e::self_tid(), Ordering::SeqCst);
    // Give main a chance to see our tid, then park (should block until unparked).
    let mut i = 0; while i < 100000 { e::yield_now(); i += 1; }
    e::thread_park();          // <-- block here
    WORKER_RESUMED.store(1, Ordering::SeqCst);
    e::exit(0);
}

// Worker B: gets unparked BEFORE it parks; its park() must return immediately.
extern "C" fn worker_late(_arg: u64) -> ! {
    LATE_TID.store(e::self_tid(), Ordering::SeqCst);
    // Do some work so main can unpark us first.
    let mut i = 0; while i < 200000 { e::yield_now(); i += 1; }
    e::thread_park();          // <-- pending unpark already latched -> returns at once
    LATE_RESUMED.store(1, Ordering::SeqCst);
    e::exit(0);
}

#[repr(align(16))]
struct Stack([u8; 16384]);
static mut STACK_A: Stack = Stack([0; 16384]);
static mut STACK_B: Stack = Stack([0; 16384]);
fn top(s: *const Stack) -> u64 { (s as u64) + core::mem::size_of::<Stack>() as u64 }

#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::console_write(b"[parkdemo] starting park/unpark test\n");

    let ta = e::thread_create(worker_park as usize as u64, top(core::ptr::addr_of!(STACK_A)), 0);
    let tb = e::thread_create(worker_late as usize as u64, top(core::ptr::addr_of!(STACK_B)), 0);
    if ta.is_none() || tb.is_none() {
        e::console_write(b"[parkdemo] thread_create failed\n");
        e::exit(1);
    }

    // Unpark worker B EARLY (before it parks) to exercise lost-wakeup safety.
    let mut guard = 0;
    while LATE_TID.load(Ordering::SeqCst) == 0 && guard < 10_000_000 { e::yield_now(); guard += 1; }
    let tb_tid = LATE_TID.load(Ordering::SeqCst) as usize;
    e::thread_unpark(tb_tid); // latched pending

    // Wait for worker A to park, then unpark it (normal wake).
    guard = 0;
    while WORKER_TID.load(Ordering::SeqCst) == 0 && guard < 10_000_000 { e::yield_now(); guard += 1; }
    let ta_tid = WORKER_TID.load(Ordering::SeqCst) as usize;
    // Let A actually reach park() before we unpark.
    let mut i = 0; while i < 300000 { e::yield_now(); i += 1; }
    e::thread_unpark(ta_tid);

    // Wait for both to resume.
    guard = 0;
    while (WORKER_RESUMED.load(Ordering::SeqCst) == 0 || LATE_RESUMED.load(Ordering::SeqCst) == 0) && guard < 20_000_000 {
        e::yield_now(); guard += 1;
    }
    let ra = WORKER_RESUMED.load(Ordering::SeqCst);
    let rb = LATE_RESUMED.load(Ordering::SeqCst);

    e::log(0xA6_0000 | ((ra & 0xffff) << 16));
    e::log(0xA7_0000 | ((rb & 0xffff) << 16));
    if ra == 1 && rb == 1 {
        e::console_write(b"[parkdemo] OK: park/unpark (incl. lost-wakeup latch) works\n");
        e::exit(0);
    } else {
        e::console_write(b"[parkdemo] FAILED\n");
        e::exit(1);
    }
}
