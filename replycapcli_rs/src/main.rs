// replycap-cli (safe Rust): issues a Call and checks it got the server's reply
// (req+1) through the kernel's reply mechanism, not a direct endpoint.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 160;
const MY_REPLY_EP: u64 = 161;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let req = 0x41u64;
    // Call: send on REQ_EP, wait for reply on MY_REPLY_EP (the server replies via
    // the one-shot binding the kernel derived from this call).
    let rep = e::call(REQ_EP, MY_REPLY_EP, req);
    if rep == req + 1 {
        e::log(0xF111); // REPLYCLI_OK
    } else {
        e::log(0xF1B1);
    }
    e::exit(0)
}
