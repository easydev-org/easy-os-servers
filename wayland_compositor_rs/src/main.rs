//! Wayland compositor server (ring 3, no_std, safe Rust).
//!
//! A real Wayland server process that runs the transport-agnostic compositor
//! core (`wayland::session::Session`) over easyos's capability IPC. The generic
//! serve loop and the protocol/composition logic are shared with the Linux host
//! compositor (see `wayland::transport::serve_step` and
//! `wayland/examples/linux_compositor.rs`); only the `EasyTransport` below is
//! easyos-specific: it reads request words from an Endpoint capability.

#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;
use wayland::compositor::Framebuffer;
use wayland::session::{OutEvent, Session};
use wayland::transport::{serve_step, ServeStep, Transport};

// Capability layout granted by the kernel:
//   EP 100      client connection (RECV)
//   FB_SLOT     shared REGION: scanout framebuffer (READ|WRITE), FB_W*FB_H*4
//               bytes — the SAME region the virtio-gpu driver scans out.
const CLIENT_EP: u64 = 100;
const FB_SLOT: usize = 1;
// Notification (SEND) to signal the GPU/display driver that a new frame is ready.
const FB_NOTIF_SLOT: usize = 2;
const INPUT_EVENT_SLOT: usize = 4; // shared input-event ring from the input driver
const INPUT_NOTIF_SLOT: usize = 5; // Notification (RECV): "input event ready"
const FB_W: i32 = 1920;
const FB_H: i32 = 1080;

const UP: u64 = 0xA000;
const COMMITTED: u64 = 0xA001;
const ERR: u64 = 0xA0FF;

/// easyos transport: each IPC message carries up to 8 u64 words (64 bytes) of the
/// client's wire stream. `read` blocks on the connection endpoint and flattens
/// the words into bytes for the generic serve loop.
struct EasyTransport;

impl Transport for EasyTransport {
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let mut words = [0u64; 8];
        let n = e::recvv(CLIENT_EP, &mut words);
        if n == 0 {
            return 0; // connection closed
        }
        let mut len = 0usize;
        for w in &words[..n] {
            for b in w.to_ne_bytes() {
                if len < buf.len() {
                    buf[len] = b;
                    len += 1;
                }
            }
        }
        len
    }
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);
    let fbslot = e::find_region().unwrap_or(FB_SLOT);
    let fbbase = match e::region_map(fbslot) {
        Some(v) => v,
        None => { e::log(ERR); e::exit(1); }
    };
    // SAFETY: the kernel guarantees FB_SLOT maps a region of >= FB_W*FB_H*4 bytes.
    let px: &mut [u32] = unsafe {
        core::slice::from_raw_parts_mut(fbbase as *mut u32, (FB_W * FB_H) as usize)
    };
    let fb = match Framebuffer::new(FB_W, FB_H, FB_W, px) {
        Some(fb) => fb,
        None => { e::log(ERR); e::exit(1); }
    };
    let mut sess = Session::new(fb);
    // Stand-in for the client's wl_shm buffer contents: a gradient. A full impl
    // would read these bytes from the client's mapped shm region capability.
    sess.paint_test_pattern(FB_W as usize, FB_H as usize);
    let mut t = EasyTransport;
    let mut acc = [0u8; 256];
    let mut acc_len = 0usize;
    let mut on_event = |ev: &OutEvent| match ev {
        OutEvent::Frame { counter, hash } => {
            e::log(COMMITTED | (counter << 16));
            e::log(0xA002 | (hash << 16));
            // Wake the display driver: a new frame is ready to scan out.
            e::notify_bits(e::find_cap_nth(e::CAP_NOTIFICATION, 1).unwrap_or(FB_NOTIF_SLOT), 1);
        }
        OutEvent::ProtocolError => e::log(ERR),
    };
    // Phase 1: serve the client until it disconnects (bring-up + first frames).
    loop {
        match serve_step(&mut t, &mut acc, &mut acc_len, &mut sess, &mut on_event) {
            ServeStep::Closed => break,
            _ => {}
        }
    }

    // Phase 2: live input loop. Block until the input driver signals an event,
    // read it from the shared ring, drive the session (click/move/key), re-render
    // and hand the new frame to the GPU. Fully event-driven.
    let evslot = e::find_cap_kind(e::CAP_SHAREDPAGE);
    let ev = match evslot.and_then(|s| e::map_shared(s)) { Some(p) => p, None => e::exit(0) };
    let mut last_seq = unsafe { core::ptr::read_volatile(ev as *const u64) };
    loop {
        let in_notif = e::find_cap_nth(e::CAP_NOTIFICATION, 0).unwrap_or(INPUT_NOTIF_SLOT);
        let _bits = e::wait_notify(in_notif);
        let p = ev as *const u64;
        let seq = unsafe { core::ptr::read_volatile(p) };
        if seq == last_seq {
            continue;
        }
        last_seq = seq;
        let etype = unsafe { core::ptr::read_volatile(p.add(1)) };
        let ecode = unsafe { core::ptr::read_volatile(p.add(2)) };
        let eval = unsafe { core::ptr::read_volatile(p.add(3)) };
        // Linux input: EV_KEY=1 (btn high=press), EV_REL=2, EV_ABS=3 (x=0,y=1)
        match etype {
            1 => {
                // button press (BTN_LEFT=0x110, or any key) -> click at pointer
                if ecode == 0x110 && eval == 1 {
                    let (px, py) = sess.pointer_pos();
                    let hit = sess.pointer_click(px, py);
                    e::log(0xA100 | (hit.unwrap_or(0) as u64 & 0xffff));
                } else {
                    sess.keyboard_key(ecode as u32, eval != 0);
                }
            }
            2 | 3 => {
                // relative/absolute pointer movement (accumulate)
                let (cx, cy) = sess.pointer_pos();
                let (nx, ny) = if ecode == 0 { (eval as i32, cy >> 8) } else { (cx >> 8, eval as i32) };
                sess.pointer_motion(nx << 8, ny << 8);
            }
            _ => {}
        }
        // Re-render and present the new frame to the GPU.
        let _h = sess.render_frame();
        e::notify_bits(e::find_cap_nth(e::CAP_NOTIFICATION, 1).unwrap_or(FB_NOTIF_SLOT), 1);
    }
}
