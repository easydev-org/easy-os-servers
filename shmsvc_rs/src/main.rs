//! shm-server (safe Rust): receives a shared page transferred by capability plus
//! a length, maps the SAME frame (zero-copy), and returns the byte-sum of the
//! payload. Proves arbitrary-size (page-sized) data can move between tasks via a
//! shared memory capability — the "variable-length across messages" channel.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 126;
const REPLY_EP: u64 = 127;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xE001); // SHMSRV_UP
    e::serve_caps(
        REQ_EP,
        REPLY_EP,
        |_op, _arg| Some(0), // no narrow ops
        |_op, inw, out, in_cap| {
            let len = if inw.is_empty() { 0 } else { inw[0] as usize };
            let mut sum: u64 = 0;
            if in_cap >= 0 {
                if let Some(page) = e::SharedPage::map(in_cap as usize, 4096) {
                    let s = page.as_slice();
                    let n = len.min(s.len());
                    for i in 0..n {
                        sum += s[i] as u64;
                    }
                }
            }
            out[0] = sum;
            Some((1usize, -1))
        },
    )
}