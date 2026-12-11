//! asyncdemo — proves async/await + a no_std executor run on easyos with zero
//! POSIX. Uses stdcompat::block_on to drive an async future that yields and
//! produces a value; prints proof markers over the console.
#![no_std]
#![no_main]

use libeasyrt as e;

async fn worker(n: u32) -> u32 {
    // Yield a few times through the scheduler to prove Pending->wake->repoll.
    let mut acc = 0u32;
    for i in 1..=n {
        stdcompat::YieldNow::new().await;
        acc += i;
    }
    acc
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::console_write(b"[asyncdemo] starting async executor (no POSIX)\n");
    // Drive two async futures to completion on the single-threaded executor.
    let a = stdcompat::block_on(worker(10));   // sum 1..=10 = 55
    let b = stdcompat::block_on(worker(100));  // sum 1..=100 = 5050
    e::log(0xA2_0055 | ((a as u64) << 16));
    e::log(0xA2_5050 | ((b as u64) << 16));
    if a == 55 && b == 5050 {
        e::console_write(b"[asyncdemo] async/await + block_on OK (55, 5050)\n");
    } else {
        e::console_write(b"[asyncdemo] async FAILED\n");
    }
    e::exit(0);
}
