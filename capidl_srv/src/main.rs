//! capd server (safe Rust): IDL-generated interface where `getcap` returns a
//! capability. On request it creates an Endpoint and returns CapSlot for it; the
//! generated dispatch_cap + libeasyrt serve_caps transfer the cap in the reply.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

mod capd_rpc {
    include!("../../build/capd_rpc.rs");
}
use capd_rpc::CapSlot;

const REQ_EP: u64 = 124;
const REPLY_EP: u64 = 125;

struct Capd;
impl capd_rpc::Server for Capd {
    fn ping(&mut self, x: u16) -> u32 {
        x as u32 + 1
    }
    fn getcap(&mut self, _id: u8) -> CapSlot {
        match e::create_endpoint(0x08) {
            Some(slot) => CapSlot(slot as u64),
            None => CapSlot(u64::MAX),
        }
    }
    fn usecap(&mut self, c: CapSlot, x: u16) -> u32 {
        // Prove the server received a valid, usable capability (slot != MAX).
        if c.0 != u64::MAX {
            x as u32 + 1
        } else {
            0xFFFF_FFFF
        }
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xD001); // CAPD_UP
    let svc = core::cell::RefCell::new(Capd);
    e::serve_caps(
        REQ_EP,
        REPLY_EP,
        |op, arg| capd_rpc::dispatch(&mut *svc.borrow_mut(), op, arg),
        |op, inw, out, incap| {
            // Try the capability-aware dispatch first; fall back to wide dispatch.
            if let Some((n, cap)) = capd_rpc::dispatch_cap(&mut *svc.borrow_mut(), op, inw, out, incap) {
                return Some((n, cap));
            }
            capd_rpc::dispatch_v(&mut *svc.borrow_mut(), op, inw, out).map(|n| (n, -1))
        },
    )
}