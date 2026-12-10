//! Wayland test client (ring 3, no_std, safe Rust).
//!
//! Drives the ring-3 Wayland compositor end to end over capability IPC using the
//! REAL Wayland wire protocol via `wayland::client::Connection`. The client opens
//! a connection, gets the registry, binds wl_compositor + wl_shm, creates a
//! surface, a shm pool, a buffer, attaches + damages + commits it. The compositor
//! composites the frame and logs COMMITTED / FRAME_HASH, which the boot test
//! asserts. No libwayland, no C, no hand-rolled byte packing.

#![no_std]
#![no_main]
#![deny(unsafe_code)]

use libeasyrt as e;
use wayland::client::Connection;

const COMP_EP: u64 = 100;
const DONE: u64 = 0xC0DE;

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let mut c = Connection::new();

    // Standard bring-up sequence.
    c.get_registry();
    c.bind(1, b"wl_compositor\0", 4);
    c.bind(2, b"wl_shm\0", 1);
    c.bind(5, b"xdg_wm_base\0", 5);
    let surf = c.create_surface();
    // Desktop-window role: xdg_surface + xdg_toplevel with a title/app_id.
    c.get_xdg_surface(surf);
    c.get_toplevel();
    c.set_title(b"easy-demo\0");
    c.set_app_id(b"org.easy.demo\0");
    c.create_pool(0, 32 * 32 * 4);
    let _buf = c.create_buffer(0, 32, 32, 128, 1 /* XRGB8888 */);
    c.attach(c.buffer, 0, 0);
    c.damage(0, 0, 32, 32);
    c.commit();

    // Ship the whole message stream to the compositor in <=8-word IPC chunks.
    c.flush(|words| {
        e::sendv(COMP_EP, words);
    });

    e::log(DONE);
    e::exit(0);
}
