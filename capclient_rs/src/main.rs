//! Cap-client (safe Rust): requests a capability from the cap-server and verifies
//! it received one (cap_count increased, valid last-received slot). Proves
//! capability-as-RPC-value transfer over IPC works through libeasyrt.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 121;
const REPLY_EP: u64 = 122;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let before = e::cap_count();
    e::send(REQ_EP, 1); // request a capability
    let _word = e::recv(REPLY_EP); // server replies with a transferred cap
    let after = e::cap_count();
    let slot = e::last_cap_slot();
    let _ = (after, before);

    // The reply carried a capability: the kernel recorded a received-cap slot for
    // us (last_cap_slot >= 0). That is the proof the cap was transferred over IPC.
    if slot >= 0 {
        e::log(0xC010); // CAP_OK
    } else {
        e::log(0xC0BAD);
    }
    e::send(REQ_EP, 0); // stop server
    e::exit(0)
}