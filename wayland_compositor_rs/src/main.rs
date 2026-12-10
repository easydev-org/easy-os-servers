//! Wayland compositor server (ring 3, no_std, safe Rust).
//!
//! A real Wayland server process: it accepts a client on a capability endpoint,
//! decodes the standard Wayland wire protocol, and composites committed surfaces
//! into a scanout framebuffer. On easyos the "socket" is an Endpoint capability,
//! the "fd" passed for wl_shm memory is a shared Region capability, and the
//! framebuffer is a shared Region the display driver (or test) maps.
//!
//! ALL protocol/composition logic lives in the host-tested `wayland` crate
//! (`wayland::session::Session`). This file is only IPC glue; the sole `unsafe`
//! is mapping the granted framebuffer region into a pixel slice and `main`'s C
//! entry attribute.

#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;
use wayland::compositor::Framebuffer;
use wayland::session::{OutEvent, Session};
use wayland::wire::Stream;

// Capability layout granted by the kernel:
//   EP 100      client connection (RECV)
//   FB_SLOT     shared region: scanout framebuffer (READ|WRITE), FB_W*FB_H*4 bytes
const CLIENT_EP: u64 = 100;
const FB_SLOT: usize = 1;
const FB_W: i32 = 32;
const FB_H: i32 = 32;

// Status tags written to the kernel log so the boot test can assert the pipeline.
const UP: u64 = 0xA000;
const COMMITTED: u64 = 0xA001; // high bits carry the frame counter
const FRAME_HASH: u64 = 0xA002; // high bits carry fnv1a of the framebuffer
const ERR: u64 = 0xA0FF;

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);
    let fbmem = match e::SharedPage::map(FB_SLOT, (FB_W * FB_H * 4) as usize) {
        Some(p) => p,
        None => { e::log(ERR); e::exit(1); }
    };
    // SAFETY: the kernel guarantees FB_SLOT maps a region of at least
    // FB_W*FB_H*4 bytes (the scanout framebuffer granted to the compositor).
    let px: &mut [u32] = unsafe {
        core::slice::from_raw_parts_mut(fbmem.base() as *mut u32, (FB_W * FB_H) as usize)
    };
    let fb = match Framebuffer::new(FB_W, FB_H, FB_W, px) {
        Some(fb) => fb,
        None => { e::log(ERR); e::exit(1); }
    };
    let mut sess = Session::new(fb);

    // Receive client request bytes from the connection endpoint and feed them to
    // the session one wire message at a time. A single Wayland message may exceed
    // the IPC word limit (MSG_WORDS=8), and a `sendv` may carry several messages,
    // so we accumulate bytes across reads and pull whole frames out of the buffer.
    let mut words = [0u64; 8];
    let mut acc = [0u8; 256];
    let mut acc_len = 0usize;
    loop {
        let n = e::recvv(CLIENT_EP, &mut words);
        if n == 0 {
            e::exit(0);
        }
        // append incoming words' bytes to the accumulator
        for w in &words[..n] {
            for b in w.to_ne_bytes() {
                if acc_len < acc.len() { acc[acc_len] = b; acc_len += 1; }
            }
        }
        // pull every complete frame currently buffered
        loop {
            let mut s = Stream::new(&acc[..acc_len]);
            let frame_len = match s.next_frame() {
                Some(f) => {
                    let len = f.len();
                    match sess.handle(f) {
                        Some(OutEvent::Frame { counter, hash }) => {
                            e::log(COMMITTED | (counter << 16));
                            e::log(FRAME_HASH | (hash << 16));
                        }
                        Some(OutEvent::ProtocolError) => e::log(ERR),
                        None => {}
                    }
                    len
                }
                None => break,
            };
            // shift consumed bytes down
            let mut i = frame_len;
            while i < acc_len {
                acc[i - frame_len] = acc[i];
                i += 1;
            }
            acc_len -= frame_len;
        }
    }
}
