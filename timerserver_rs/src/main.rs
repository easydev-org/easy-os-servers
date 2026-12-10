//! Timer server (ring 3) in safe Rust. Creates a Notification, binds IRQ0 to it,
//! counts ticks in user space, publishes the count in a zero-copy shared page,
//! and answers one client query over IPC. No `unsafe` here — all syscalls go
//! through libeasyrt's typed API.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const SHM_SLOT: usize = 1;
const QUERY_EP: u64 = 93;
const REPLY_EP: u64 = 94;
const TICKS: usize = 5;

#[no_mangle]
#[allow(unsafe_code)] // entry symbol only
pub extern "C" fn _start() -> ! {
    e::log(0x9401); // TIMER_UP

    let mut page = match e::SharedPage::map(SHM_SLOT, 4096) {
        Some(p) => p,
        None => {
            e::log(0x94BAD);
            e::exit(1)
        }
    };

    let notif = match e::create_notification(0x08 /*WRITE*/) {
        Some(s) => s,
        None => {
            e::log(0x94BAD);
            e::exit(1)
        }
    };
    if !e::irq_bind(notif, 0) {
        e::log(0x94BAD);
        e::exit(1);
    }
    e::log(0x9402); // TIMER_IRQ_BOUND

    // Count TICKS timer interrupts in user space.
    for _ in 0..TICKS {
        e::wait_notify(notif);
        let b = page.as_mut_slice();
        let cur = u64::from_ne_bytes(b[0..8].try_into().unwrap());
        b[0..8].copy_from_slice(&(cur + 1).to_ne_bytes());
    }
    e::log(0x9403); // TIMER_GOT_TICKS

    // Serve one client query with the current count.
    let _q = e::recv(QUERY_EP);
    let b = page.as_slice();
    let ticks = u64::from_ne_bytes(b[0..8].try_into().unwrap());
    e::send(REPLY_EP, ticks);
    e::log(0x9404); // TIMER_DONE
    e::exit(0)
}