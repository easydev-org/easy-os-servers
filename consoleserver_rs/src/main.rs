//! Console server (ring 3) in safe Rust. Owns console *policy*: clients send a
//! length (and put the string bytes in the shared page); this server emits them
//! via the one-byte console primitive. No `unsafe` in this file — all low-level
//! work is behind libeasyrt's typed API.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const CON_EP: u64 = 92;
const SHM_SLOT: usize = 1;

// The entry symbol must be exported with C linkage; allow only this attribute.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(0x9201); // CONSOLE_UP

    let page = match e::SharedPage::map(SHM_SLOT, 4096) {
        Some(p) => p,
        None => {
            e::log(0x92BAD);
            e::exit(1);
        }
    };

    loop {
        let len = e::recv(CON_EP); // blocks for a client string
        if len == 0 {
            break; // STOP
        }
        if len > 4096 {
            continue;
        }
        let n = len as usize;
        // Safe slice access into the shared page (libeasyrt guarantees validity).
        e::console_write(&page.as_slice()[..n]);
    }

    e::log(0x9202); // CONSOLE_DONE
    e::exit(0);
}