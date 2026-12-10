//! Vec-server (safe Rust): receives a request word, replies with a 3-word message
//! via SYS_SENDV. Used to prove SYS_CALLV carries multi-word replies end to end.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 97;
const REPLY_EP: u64 = 98;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0x9800); // VECSRV_UP
    loop {
        let req = e::recv(REQ_EP);
        if req == 0 {
            break;
        }
        // Reply with three words derived from the request.
        let words = [req, req.wrapping_add(1), req.wrapping_add(2)];
        e::sendv(REPLY_EP, &words);
    }
    e::exit(0)
}