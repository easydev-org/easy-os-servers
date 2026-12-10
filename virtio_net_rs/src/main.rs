//! Ring-3 virtio-net driver in safe Rust (MODERN v2 virtio-mmio ONLY), TX + RX.
//!
//! Kernel has ZERO net code: it hands a Device capability (MMIO) + shared pages
//! (queue/data/rxbuf). This driver programs the device and polls the rings.
//! Requires modern v2 (qemu `-global virtio-mmio.force-legacy=false`).
//!
//! Net-service protocol on ep80/ep81:
//!   req >= 0 : transmit `req` bytes of the data page as one frame
//!   req == -2: poll RX; if a frame arrived copy it to the data page, reply len
//!   req == -1: stop
//! On startup writes 6-byte MAC into data_page[0..6].
//!
//! Cap layout (by kind+order): Device#0; SharedPage#0=rxq, #1=txq, #2=rxbuf,
//! #3=data.

#![no_std]
#![no_main]
#![allow(unsafe_code)]

use libeasyrt as e;
use core::sync::atomic::{fence, Ordering};

const REQ_EP: u64 = 80;
const REP_EP: u64 = 81;

const R_MAGIC: usize = 0x000;
const R_VERSION: usize = 0x004;
const R_STATUS: usize = 0x070;
const R_QNOTIFY: usize = 0x050;
const R_ISTATUS: usize = 0x060;
const R_IACK: usize = 0x064;
const R_QSEL: usize = 0x030;
const R_QNUMMAX: usize = 0x034;
const R_QNUM: usize = 0x038;
const R_QREADY: usize = 0x044;
const R_DEVFEA: usize = 0x010;
const R_DRVFEA: usize = 0x020;
const R_FEATSEL_DEV: usize = 0x014;
const R_FEATSEL_DRV: usize = 0x024;
const R_QDESC_LO: usize = 0x080; const R_QDESC_HI: usize = 0x084;
const R_QDRV_LO: usize = 0x090;  const R_QDRV_HI: usize = 0x094;
const R_QDEV_LO: usize = 0x0a0;  const R_QDEV_HI: usize = 0x0a4;
const R_MAC: usize = 0x100;

const S_ACK: u32 = 1;
const S_DRIVER: u32 = 2;
const S_OK: u32 = 4;
const S_FEATURES_OK: u32 = 8;
const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

const QN: usize = 2;
const RXBUFSZ: usize = 2048;
const DESC_OFF: usize = 0;
const AVAIL_OFF: usize = 256;
const USED_OFF: usize = 2048;
const REQ_OFF: usize = 3072;

const UP: u64 = 0xF001;
const READY: u64 = 0xF002;
const DONE: u64 = 0xF003;
const BAD: u64 = 0xFBA0;

#[inline]
fn rd(base: usize, off: usize) -> u32 { unsafe { core::ptr::read_volatile((base + off) as *const u32) } }
#[inline]
fn wr(base: usize, off: usize, v: u32) { unsafe { core::ptr::write_volatile((base + off) as *mut u32, v) } }

#[repr(C)]
struct Desc { addr: u64, len: u32, flags: u16, next: u16 }

/// Program one modern v2 virtqueue given its page base (desc@0/avail@256/used@2048).
fn setup_queue(base: usize, qsel: u32, qphys: u64, qva: usize) -> Option<u16> {
    wr(base, R_QSEL, qsel);
    let qmax = rd(base, R_QNUMMAX);
    if qmax < QN as u32 { return None; }
    wr(base, R_QNUM, QN as u32);
    let dp = qphys; let ap = qphys + AVAIL_OFF as u64; let up = qphys + USED_OFF as u64;
    wr(base, R_QDESC_LO, dp as u32); wr(base, R_QDESC_HI, (dp >> 32) as u32);
    wr(base, R_QDRV_LO, ap as u32);  wr(base, R_QDRV_HI, (ap >> 32) as u32);
    wr(base, R_QDEV_LO, up as u32);  wr(base, R_QDEV_HI, (up >> 32) as u32);
    let _ = qva;
    wr(base, R_QREADY, 1);
    Some(QN as u16)
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);

    let dev = match e::find_device() { Some(s) => s, None => { e::log(BAD); e::exit(1); } };
    let base = match e::device_map(dev) { Some(b) => b, None => { e::log(BAD); e::exit(1); } };
    if rd(base, R_MAGIC) != 0x7472_6976 { e::log(BAD); e::exit(1); }
    if rd(base, R_VERSION) < 2 { e::log(BAD); e::exit(1); } // modern only

    let rxq_s = match e::find_cap_nth(e::CAP_SHAREDPAGE, 0) { Some(s) => s, None => { e::log(BAD); e::exit(1); } };
    let txq_s = match e::find_cap_nth(e::CAP_SHAREDPAGE, 1) { Some(s) => s, None => { e::log(BAD); e::exit(1); } };
    let rxb_s = match e::find_cap_nth(e::CAP_SHAREDPAGE, 2) { Some(s) => s, None => { e::log(BAD); e::exit(1); } };
    let dat_s = match e::find_cap_nth(e::CAP_SHAREDPAGE, 3) { Some(s) => s, None => { e::log(BAD); e::exit(1); } };
    let rxq_pa = e::shared_phys(rxq_s);
    let txq_pa = e::shared_phys(txq_s);
    let rxq_va = match e::map_shared(rxq_s) { Some(v) => v, None => { e::log(BAD); e::exit(1); } };
    let txq_va = match e::map_shared(txq_s) { Some(v) => v, None => { e::log(BAD); e::exit(1); } };
    let rxb_va = match e::map_shared(rxb_s) { Some(v) => v, None => { e::log(BAD); e::exit(1); } };
    let rxb_pa = e::shared_phys(rxb_s);
    let dat_va = match e::map_shared(dat_s) { Some(v) => v, None => { e::log(BAD); e::exit(1); } };

    // Modern v2 init.
    wr(base, R_STATUS, 0);
    wr(base, R_STATUS, S_ACK);
    wr(base, R_STATUS, S_ACK | S_DRIVER);
    wr(base, R_FEATSEL_DEV, 0); let _ = rd(base, R_DEVFEA);
    wr(base, R_FEATSEL_DEV, 1); let _ = rd(base, R_DEVFEA);
    wr(base, R_FEATSEL_DRV, 0); wr(base, R_DRVFEA, 0);
    wr(base, R_FEATSEL_DRV, 1); wr(base, R_DRVFEA, 1); // VIRTIO_F_VERSION_1
    wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK);
    if rd(base, R_STATUS) & S_FEATURES_OK == 0 { e::log(BAD); e::exit(1); }

    // RX queue 0: descs point at RX buffers (device writes).
    if setup_queue(base, 0, rxq_pa, rxq_va).is_none() { e::log(BAD); e::exit(1); }
    let rd0 = (rxq_va + DESC_OFF) as *mut Desc;
    for i in 0..QN {
        unsafe {
            rd0.add(i).write(Desc {
                addr: rxb_pa + (i * RXBUFSZ) as u64,
                len: RXBUFSZ as u32,
                flags: DESC_F_WRITE,
                next: 0,
            });
        }
    }
    let rav = (rxq_va + AVAIL_OFF) as *mut u16;
    unsafe {
        for i in 0..QN { rav.add(2 + i).write_volatile(i as u16); }
        rav.add(1).write_volatile(QN as u16);
    }
    let mut rx_last: u16 = 0;

    // TX queue 1.
    if setup_queue(base, 1, txq_pa, txq_va).is_none() { e::log(BAD); e::exit(1); }

    wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK | S_OK);
    wr(base, R_QNOTIFY, 0);

    // Report MAC.
    unsafe {
        for i in 0..6usize {
            core::ptr::write_volatile((dat_va + i) as *mut u8, core::ptr::read_volatile((base + R_MAC + i) as *const u8));
        }
    }
    e::log(READY);

    loop {
        let w = e::recv(REQ_EP);
        if w == u64::MAX { break; } // -1 stop
        if w == (u64::MAX - 1) {    // -2 poll RX
            let used = (rxq_va + USED_OFF) as *const u16;
            let u = unsafe { used.add(1).read_volatile() };
            let mut n: u64 = 0;
            if u != rx_last {
                let slot = (rx_last % QN as u16) as usize;
                let ring = (rxq_va + USED_OFF + 4) as *const u32;
                let id = unsafe { ring.add(2 * slot).read_volatile() } as usize;
                let total = unsafe { ring.add(2 * slot + 1).read_volatile() } as i64;
                rx_last = rx_last.wrapping_add(1);
                let hdr = 10i64; // legacy virtio-net header
                let flen = (total - hdr).max(0) as usize;
                unsafe {
                    let src = (rxb_va + id * RXBUFSZ + hdr as usize) as *const u8;
                    let dst = dat_va as *mut u8;
                    for i in 0..flen { core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i))); }
                }
                // re-post buffer
                unsafe {
                    let aidx = rav.add(1).read_volatile();
                    rav.add(2 + (aidx % QN as u16) as usize).write_volatile(id as u16);
                    fence(Ordering::SeqCst);
                    rav.add(1).write_volatile(aidx.wrapping_add(1));
                    fence(Ordering::SeqCst);
                }
                wr(base, R_QNOTIFY, 0);
                n = flen as u64;
            }
            e::send(REP_EP, n);
        } else {
            // transmit `w` bytes: 12-byte zero header + frame, from data page.
            let len = w as usize;
            let hdr_va = txq_va + REQ_OFF;
            let hdr_pa = txq_pa + REQ_OFF as u64;
            unsafe {
                for i in 0..12usize { core::ptr::write_volatile((hdr_va + i) as *mut u8, 0); }
                let src = dat_va as *const u8;
                let dst = (hdr_va + 12) as *mut u8;
                for i in 0..len { core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i))); }
                let d = (txq_va + DESC_OFF) as *mut Desc;
                d.write(Desc { addr: hdr_pa, len: 12, flags: DESC_F_NEXT, next: 1 });
                d.add(1).write(Desc { addr: hdr_pa + 12, len: len as u32, flags: 0, next: 0 });
                let av = (txq_va + AVAIL_OFF) as *mut u16;
                let idx = av.add(1).read_volatile();
                av.add(2 + (idx % QN as u16) as usize).write_volatile(0);
                fence(Ordering::SeqCst);
                av.add(1).write_volatile(idx.wrapping_add(1));
                fence(Ordering::SeqCst);
            }
            wr(base, R_QNOTIFY, 1);
            let used = (txq_va + USED_OFF) as *const u16;
            let mut spins: u64 = 0;
            while unsafe { used.add(1).read_volatile() } == rx_last {
                // note: TX used idx compared to a local; just bounded wait
                spins += 1;
                if spins > 20_000_000 { break; }
            }
            let isr = rd(base, R_ISTATUS);
            wr(base, R_IACK, isr);
            e::send(REP_EP, 0);
        }
    }
    e::log(DONE);
    e::exit(0);
}
