//! hello_rs — a minimal Rust user program using libeasyrt (safe API only above the
//! entry shim). Proves Rust `no_std` user programs build and load on easyos.
#![no_std]
#![no_main]

use libeasyrt as e;

/// Entry shim: the kernel jumps here with a normal (SysV) stack. Set up nothing
/// special; call `main`. Marked `#[no_mangle]` so it is the ELF entry.
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::console_write(b"[rust-server] hello from a safe Rust user program\n");
    e::log(0xA0_0001); // RUST_USER_OK
    e::exit(0);
}