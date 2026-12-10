// replycap-srv (safe Rust): receives a Call and replies ONLY via the kernel's
// one-shot reply capability (e::reply), which takes no endpoint argument. This
// proves the server cannot reply to an arbitrary client endpoint (no confused
// deputy): its only reply path is the capability the kernel installed for the
// actual caller. A second reply (no pending call) must fail.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 160;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xF101); // REPLYSRV_UP
    // Receive a Call (client blocks awaiting the reply).
    let req = e::recv(REQ_EP);
    // Reply through the one-shot binding — no endpoint argument.
    let ok1 = e::reply(req + 1);
    // A second reply must fail: the binding was single-use, and the server holds
    // no endpoint cap to reply directly. This is the security property.
    let ok2 = e::reply(req + 2);

    if ok1 && !ok2 {
        e::log(0xF102); // REPLYSrv_OK: first reply delivered, second denied
    } else {
        e::log(0xF1B0);
    }
    e::exit(0)
}
