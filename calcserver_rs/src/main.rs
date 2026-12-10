//! Calc service (ring 3, safe Rust) using IDL-generated RPC (see idl/calc.idl).
//! The whole wire interface (opcodes, codecs, traits, dispatch) is generated from
//! the one IDL definition and included here; the server only implements the typed
//! handlers in the generated `Server` trait.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

// Shared interface generated from idl/calc.idl (client includes the same file).
mod calc_rpc {
    include!("../../build/calc_rpc.rs");
}

const REQ_EP: u64 = 95;
const REPLY_EP: u64 = 96;

struct Calc;
impl calc_rpc::Server for Calc {
    fn add(&mut self, a: u16, b: u16) -> u32 {
        a as u32 + b as u32
    }
    fn mul(&mut self, a: u16, b: u16) -> u32 {
        a as u32 * b as u32
    }
    fn div(&mut self, a: u16, b: u16) -> Result<u16, calc_rpc::Error> {
        if b == 0 {
            Err(calc_rpc::Error::DivByZero)
        } else {
            Ok(a / b)
        }
    }
    fn norm(&mut self, p: calc_rpc::Point) -> u32 {
        p.x as u32 * p.x as u32 + p.y as u32 * p.y as u32
    }
    fn make(&mut self, x: u16, y: u16) -> calc_rpc::Point {
        calc_rpc::Point { x, y }
    }
    fn seg_len2(&mut self, s: calc_rpc::Seg) -> u32 {
        let dx = s.b.x as i32 - s.a.x as i32;
        let dy = s.b.y as i32 - s.a.y as i32;
        (dx * dx + dy * dy) as u32
    }
    fn count_bytes(&mut self, data: ::libeasyrt::Buffer) -> u32 {
        data.len() as u32
    }
    fn next_color(&mut self, c: calc_rpc::Color) -> calc_rpc::Color {
        match c {
            calc_rpc::Color::Red => calc_rpc::Color::Green,
            calc_rpc::Color::Green => calc_rpc::Color::Blue,
            calc_rpc::Color::Blue => calc_rpc::Color::Red,
        }
    }
    fn dist2(&mut self, p: calc_rpc::Point, q: calc_rpc::Point) -> u32 {
        let dx = p.x as i32 - q.x as i32; let dy = p.y as i32 - q.y as i32;
        (dx*dx + dy*dy) as u32
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0x9700); // CALC_UP
    let svc = core::cell::RefCell::new(Calc);
    e::serve_mixed(REQ_EP, REPLY_EP,
        |op, arg| calc_rpc::dispatch(&mut *svc.borrow_mut(), op, arg),
        |op, inw, out| calc_rpc::dispatch_v(&mut *svc.borrow_mut(), op, inw, out))
}