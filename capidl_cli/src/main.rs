//! capd client (safe Rust): uses the IDL-generated Client trait; `getcap`
//! returns a CapSlot (capability transferred over RPC) and `ping` a scalar.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

mod capd_rpc {
    include!("../../build/capd_rpc.rs");
}
use capd_rpc::Client;
e::impl_client_for_session!(capd_rpc::Client);

const REQ_EP: u64 = 124;
const REPLY_EP: u64 = 125;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    let sess = e::Session::new(REQ_EP, REPLY_EP);
    let pong = sess.ping(41);            // scalar RPC -> 42
    let cap = sess.getcap(1);            // capability-returning RPC
    // Capability-as-parameter: hand the received cap back to the server.
    let used = sess.usecap(cap, 10);     // server returns x+1 if it got a valid cap
    if pong == 42 && cap.0 != u64::MAX && used == 11 {
        e::log(0xD010); // CAPD_OK
    } else {
        e::log(0xD0BAD);
    }
    sess.stop();
    e::exit(0)
}