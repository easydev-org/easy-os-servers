// notifsig (safe Rust): signals a specific bit on a shared Notification, then
// exits. The kernel spawns two instances with different bit values (via config);
// the waiter collects both bits from the notification bitmap.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let nslot = match e::cap_find(e::CAP_NOTIFICATION, u64::MAX) {
        Some(s) => s as usize,
        None => { e::log(0xEEB2); e::exit(1) }
    };
    // Our bit value comes from a shared config page word 0.
    let cfg = match e::cap_find(e::CAP_SHAREDPAGE, u64::MAX).and_then(|s| e::SharedPage::map(s as usize, 4096)) {
        Some(p) => p,
        None => { e::log(0xEEB3); e::exit(1) }
    };
    let bits = u64::from_ne_bytes(cfg.as_slice()[0..8].try_into().unwrap());
    e::notify_bits(nslot, bits);
    e::log(0xEE10 + bits); // NOTIF_SIG (bits 1 -> 0xEE11, bits 2 -> 0xEE12)
    e::exit(0)
}
