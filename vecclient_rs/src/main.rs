//! Vec-client (safe Rust): uses Session::callv to send a request and receive a
//! MULTI-WORD reply in one atomic Call. Verifies all three reply words.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 97;
const REPLY_EP: u64 = 98;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let sess = e::Session::new(REQ_EP, REPLY_EP);
    let inw = [100u64]; // request word
    let mut outw = [0u64; 8];
    let mut outcaps = [0usize; 1];
    let n = sess.callv(&inw, &[], &mut outw, &mut outcaps).unwrap_or(0);

    // Server replies [100, 101, 102]; SYS_CALLV brings all three back atomically.
    if n == 3 && outw[0] == 100 && outw[1] == 101 && outw[2] == 102 {
        e::log(0x9820); // VEC_OK
    } else {
        e::log(0x98BAD);
    }
    // Tell the server to stop.
    e::send(REQ_EP, 0);
    e::exit(0)
}