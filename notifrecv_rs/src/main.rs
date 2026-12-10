// notifbits (safe Rust): notification bitmap test (seL4-style). A single waiter
// shares one Notification with two signallers; each signaller signals a distinct
// bit then exits. The waiter collects bits across waits and verifies both bits
// (0b11) were delivered — proving multi-source signals merge into a bitmap.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let nslot = match e::cap_find(e::CAP_NOTIFICATION, u64::MAX) {
        Some(s) => s as usize,
        None => { e::log(0xEEB0); e::exit(1) }
    };
    // The kernel tells us how many signallers via word on slot? Use fixed 2.
    let mut seen: u64 = 0;
    // Collect until both bits arrive (bounded loop to avoid hanging on a bug).
    for _ in 0..4 {
        seen |= e::wait_notify(nslot);
        if seen & 0b11 == 0b11 {
            break;
        }
    }
    if seen & 0b11 == 0b11 {
        e::log(0xEE02); // NOTIF_OK
    } else {
        e::log(0xEEB1);
    }
    e::exit(0)
}
