// badged-srv (safe Rust): ONE server endpoint serving TWO clients distinguished
// only by the delivery badge of the capability they hold (seL4-style badge
// demultiplexing). The server reads `msg_badge()` after each recv and replies to
// the matching client's reply endpoint, echoing the badge it saw.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const SRV_EP: u64 = 140;     // both clients send here (distinct badges)
const REPLY_A: u64 = 141;    // client A's reply endpoint
const REPLY_B: u64 = 142;    // client B's reply endpoint
const BADGE_A: u64 = 0xA11CE;
const BADGE_B: u64 = 0xB0B;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xEB01); // BADGED_SRV_UP
    for _ in 0..2 {
        let req = e::recv(SRV_EP);
        let badge = e::msg_badge();
        // Demultiplex purely on the badge — the request word is identical.
        let reply_ep = if badge == BADGE_A {
            REPLY_A
        } else if badge == BADGE_B {
            REPLY_B
        } else {
            e::log(0xEBB0);
            e::exit(1)
        };
        e::send(reply_ep, badge.wrapping_add(req));
    }
    e::log(0xEB02); // BADGED_SRV_DONE
    e::exit(0)
}
