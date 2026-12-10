//! Cap-server (safe Rust): on request, creates a fresh Endpoint and transfers a
//! capability to it back to the caller (capability-as-RPC-result). Proves the
//! kernel cap-transfer over IPC works through the safe libeasyrt API.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 121;
const REPLY_EP: u64 = 122;
const GRANTED_EP: u64 = 123; // endpoint the server mints + hands out

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xC001); // CAPSRV_UP
    loop {
        let req = e::recv(REQ_EP);
        if req == 0 {
            break;
        }
        // Create the endpoint and transfer a SEND cap to it back to the caller.
        if let Some(slot) = e::create_endpoint(0x08 /*WRITE-ish*/) {
            let _ = GRANTED_EP;
            e::send_cap(REPLY_EP, 1, slot);
        } else {
            e::send(REPLY_EP, 0);
        }
    }
    e::exit(0)
}