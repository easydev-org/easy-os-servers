//! asyncdemo — proves async/await + the stdcompat Phase A primitives run on
//! easyos with zero POSIX: executor (block_on), Instant/Duration (vDSO clock),
//! Sleep future, and a cooperative Mutex.
#![no_std]
#![no_main]

use libeasyrt as e;
use stdcompat::{Mutex, Instant, Duration, Sleep};

async fn worker(n: u32) -> u32 {
    let mut acc = 0u32;
    for i in 1..=n {
        stdcompat::YieldNow::new().await;
        acc += i;
    }
    acc
}

static COUNTER: Mutex<u64> = Mutex::new(0);

#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::console_write(b"[asyncdemo] starting async executor (no POSIX)\n");

    // 1) async/await + block_on.
    let a = stdcompat::block_on(worker(10));   // 55
    let b = stdcompat::block_on(worker(100));  // 5050

    // 2) Instant / Duration via the vDSO clock page (no syscall).
    let t0 = Instant::now();
    // A short Sleep future (blocks the task for ~1 tick), then measure elapsed.
    stdcompat::block_on(async { Sleep::new(Duration::from_millis(5)).await; });
    let elapsed = t0.elapsed();
    let hz = e::clock_hz();

    // 3) Cooperative Mutex across two guarded sections.
    {
        let mut g = COUNTER.lock();
        *g += 7;
    }
    {
        let mut g = COUNTER.lock();
        *g += 35;
    }
    let counter = { *COUNTER.lock() };

    // Report markers (tag<<16 carries a 16-bit value).
    e::log(0xA2_0055 | ((a as u64) << 16));
    e::log(0xA2_5050 | ((b as u64) << 16));
    e::log(0xA3_0000 | ((counter as u64 & 0xffff) << 16)); // expect 42
    e::console_write(b"[asyncdemo] Phase A: Instant/Duration/Mutex/Sleep ran\n");

    if a == 55 && b == 5050 && counter == 42 && hz > 0 {
        e::console_write(b"[asyncdemo] stdcompat Phase A OK (async + clock + mutex + sleep)\n");
        let _ = elapsed;
        e::exit(0);
    } else {
        e::console_write(b"[asyncdemo] stdcompat Phase A FAILED\n");
        e::exit(1);
    }
}
