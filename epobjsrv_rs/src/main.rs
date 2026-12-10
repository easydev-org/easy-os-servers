// epobj-srv (safe Rust): creates a *dynamic* Endpoint object (SYS_OBJ_CREATE) and
// hands its capability to the client. This exercises the object-endpoint ->
// EPS-slot resolution path: before the fix, sending to a high object id
// (0x1000....) indexed EPS[] out of bounds and aborted the kernel.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const CTRL_EP: u64 = 130;   // client->server control endpoint (static)
const REPLY_EP: u64 = 131;  // server->client replies (static)

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xE801); // EPOBJ_SRV_UP
    let ep_slot = match e::create_endpoint(0x18 /* SEND|RECV */) {
        Some(s) => s,
        None => { e::log(0xE8B0); e::exit(1) }
    };
    let objid = e::cap_objid(ep_slot).unwrap_or(u64::MAX);
    let _ = CTRL_EP;    // Hand the client a capability to the dynamic endpoint (transfer the cap).
    e::send_cap(REPLY_EP, objid, ep_slot);
    // Receive the client's request on the dynamic endpoint (resolved to EPS slot).
    let got = e::recv(objid);
    if got == 0x1234 {
        e::log(0xE802); // EPOBJ_SRV_GOT
        e::send(REPLY_EP, 0x5678);
    } else {
        e::log(0xE8B1);
    }
    e::exit(0)
}
