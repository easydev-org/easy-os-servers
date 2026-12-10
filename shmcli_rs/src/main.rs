//! shm-client (safe Rust): creates a shared page, fills it with >56 bytes of
//! data (larger than one IPC message), transfers it by capability via
//! Session::call_shared, and verifies the server computed the correct byte-sum —
//! proving arbitrary-size data crossed between tasks zero-copy.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 126;
const REPLY_EP: u64 = 127;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    // Create + map a shared page.
    let slot = match e::create_shared_page(0x07 /* READ|WRITE|GRANT */) {
        Some(s) => s,
        None => {
            e::log(0xE0BAD);
            e::exit(1)
        }
    };
    let mut page = match e::SharedPage::map(slot, 4096) {
        Some(p) => p,
        None => {
            e::log(0xE0BAD);
            e::exit(1)
        }
    };
    // Fill 200 bytes with a known pattern (way more than the 56-byte message cap).
    let len = 200usize;
    let mut expected: u64 = 0;
    {
        let buf = page.as_mut_slice();
        for i in 0..len {
            let v = (i as u8).wrapping_mul(3).wrapping_add(1);
            buf[i] = v;
            expected += v as u64;
        }
    }
    // Send the page cap + length; server maps the same frame and sums bytes.
    let sess = e::Session::new(REQ_EP, REPLY_EP);
    let got = sess.call_shared(1, slot, len);
    if got == expected {
        e::log(0xE010); // SHM_OK
    } else {
        e::log(0xE0BAD);
    }
    e::exit(0)
}