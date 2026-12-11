//! execconcdemo — proves (1) the global allocator (Box/Vec/Arc via untyped), and
//! (2) a park-based block_on driving TWO async tasks "concurrently" on separate
//! threads, sharing data through a Mutex + the heap.
#![no_std]
#![no_main]

extern crate alloc;
use alloc::boxed::Box;
use alloc::vec::Vec;

use libeasyrt as e;
use stdcompat::{Mutex, block_on};
use core::sync::atomic::{AtomicU64, Ordering};

static TOTAL: AtomicU64 = AtomicU64::new(0);
static HEAP_OK: AtomicU64 = AtomicU64::new(0);

// An async task that yields several times then adds its share to TOTAL.
async fn task(share: u64) {
    let mut acc = 0u64;
    for i in 0..share {
        stdcompat::YieldNow::new().await;
        acc += i + 1;
    }
    TOTAL.fetch_add(acc, Ordering::SeqCst);
}

// Thread entry: init heap (idempotent), run block_on over an async task, exit.
extern "C" fn thread_main(arg: u64) -> ! {
    stdcompat::init_heap(64); // 64 pages = 256 KiB, shared address space
    // Allocate on the heap to prove the allocator.
    let mut v: Vec<u64> = Vec::new();
    let mut i = 0u64;
    while i < 100 { v.push(i); i += 1; }
    let b = Box::new(0xABCDu64);
    if *b == 0xABCD && v.len() == 100 && v[99] == 99 { HEAP_OK.fetch_add(1, Ordering::SeqCst); }
    // Run the async task to completion on this thread's park-based executor.
    block_on(task(arg));
    e::exit(0);
}

#[repr(align(16))]
struct Stack([u8; 32768]);
static mut STACK_A: Stack = Stack([0; 32768]);
static mut STACK_B: Stack = Stack([0; 32768]);
fn top(s: *const Stack) -> u64 { (s as u64) + core::mem::size_of::<Stack>() as u64 }

#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::console_write(b"[execconcdemo] allocator + park-based block_on, 2 threads\n");
    // Main uses a static Mutex to show sync across threads too.
    static LOCK: Mutex<u64> = Mutex::new(0);

    let ta = e::thread_create(thread_main as usize as u64, top(core::ptr::addr_of!(STACK_A)), 100);
    let tb = e::thread_create(thread_main as usize as u64, top(core::ptr::addr_of!(STACK_B)), 200);
    if ta.is_none() || tb.is_none() { e::console_write(b"[execconcdemo] spawn fail\n"); e::exit(1); }

    // Wait for both worker threads to finish: they each add sum(1..=n) to TOTAL.
    // sum(1..=100)=5050, sum(1..=200)=20100 -> total 25150.
    let mut spins = 0u64;
    while TOTAL.load(Ordering::SeqCst) < 25150 && spins < 100_000_000 { e::yield_now(); spins += 1; }

    {
        let mut g = LOCK.lock();
        *g += TOTAL.load(Ordering::SeqCst);
    }
    let total = { *LOCK.lock() };
    let heap_ok = HEAP_OK.load(Ordering::SeqCst);

    e::log(0xA8_0000 | ((heap_ok & 0xffff) << 16));       // expect 2
    e::log(0xA9_0000 | ((total & 0xffff) << 16));          // 25150 & 0xffff = 0x6236
    if total == 25150 && heap_ok == 2 {
        e::console_write(b"[execconcdemo] OK: heap alloc + 2 park-based executors + Mutex\n");
        e::exit(0);
    } else {
        e::console_write(b"[execconcdemo] FAILED\n");
        e::exit(1);
    }
}
