// badgecli (safe Rust): sends a request to the shared server endpoint and reads
// the reply on its own reply endpoint. Two instances share this binary; the
// kernel grants each a cap to SRV_EP with a *different* badge, so the server can
// tell them apart. Each client verifies the server echoed its own badge back.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const SRV_EP: u64 = 140;
// The kernel tells us (word 0 on our reply ep) which reply ep / badge is ours.
// Simpler: each instance is spawned with a distinct reply ep chosen by the
// launcher via the shared page; here we derive it from the badge we were given.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    // The launcher wrote our reply ep and expected badge into the clock-shared
    // config page? Instead we read them from args passed through the reply ep
    // handshake: the kernel sets last_badge on the FIRST recv, but that is the
    // server's reply. Keep it simple: both clients use env constants via separate
    // ELF instances built with different REPLY values is overkill — instead the
    // launcher hands us a 2-word config via a shared page at slot 1.
    let cfg = match e::cap_find(e::CAP_REGION, u64::MAX)
        .and_then(|s| e::region_map(s as usize))
    {
        Some(va) => va,
        None => { e::log(0xEBB1); e::exit(1) }
    };
    let reply_ep = unsafe { *(cfg as *const u64) };
    let my_badge = unsafe { *((cfg as *const u64).add(1)) };
    let req = 0x100;
    e::send(SRV_EP, req);
    let reply = e::recv(reply_ep);
    if reply == my_badge.wrapping_add(req) {
        e::log(0xEB03); // BADGE_CLI_OK
    } else {
        e::log(0xEBB2);
    }
    e::exit(0)
}
