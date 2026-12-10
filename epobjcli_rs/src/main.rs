// epobj-cli (safe Rust): receives a capability to a *dynamic* endpoint from the
// server, then sends to it using the object id. Proves IPC to a capability-
// created endpoint works end to end (the EPS-slot resolution path).
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const CTRL_EP: u64 = 130;
const REPLY_EP: u64 = 131;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    // Receive the dynamic endpoint's object id (word); the capability to it is
    // transferred into our table and recorded as the last-received slot.
    let objid = e::recv(REPLY_EP);
    if objid == u64::MAX || e::last_cap_slot() < 0 {
        e::log(0xE8B2);
        e::exit(1)
    }
    // Send the request to the dynamic endpoint (authorized by the received cap,
    // addressed by the object id).
    e::send(objid, 0x1234);
    let reply = e::recv(REPLY_EP);
    if reply == 0x5678 {
        e::log(0xE803); // EPOBJ_CLI_OK
    } else {
        e::log(0xE8B3);
    }
    e::exit(0)
}
