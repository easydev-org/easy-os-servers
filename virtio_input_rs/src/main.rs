//! virtio-input driver (ring 3, no_std) for easyos — PERSISTENT.
//!
//! Reads input events from a virtio-input device (keyboard/tablet/mouse) via its
//! event virtqueue and forwards them to the compositor through a shared event
//! ring + notification. This is the input half of "qemu + a display you can
//! actually operate": the GPU driver scans out pixels, this driver delivers the
//! keystrokes/pointer motion that drive the desktop.
//!
//! MODERN virtio-mmio v2 ONLY (the device is rejected if VERSION < 2; run qemu
//! with `-global virtio-mmio.force-legacy=false`).
//!
//! Design note (why we poll instead of blocking on the IRQ): the event queue is a
//! classic used-ring; the device fills it and (optionally) raises an interrupt.
//! We drain the used ring directly in a persistent loop and re-post each consumed
//! buffer, yielding the CPU (sleep) only when the ring is empty. This keeps the
//! driver alive for the whole life of the desktop and never stalls if an IRQ is
//! missed or coalesced — the queue is the source of truth.
//!
//! Decoded events are published to a shared ring the compositor reads:
//!   [0]=seq (monotonic, written LAST), [1]=type, [2]=code, [3]=value
//! and the "input ready" Notification is signalled.

#![no_std]
#![no_main]
#![allow(unsafe_code)]

use libeasyrt as e;
use core::sync::atomic::{fence, Ordering};

// virtio-mmio register offsets (modern v2)
const R_MAGIC: usize = 0x000;
const R_VERSION: usize = 0x004;
const R_DEVICE_ID: usize = 0x008;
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
const R_QDESC_LO: usize = 0x080;
const R_QDESC_HI: usize = 0x084;
const R_QDRV_LO: usize = 0x090;
const R_QDRV_HI: usize = 0x094;
const R_QDEV_LO: usize = 0x0a0;
const R_QDEV_HI: usize = 0x0a4;

const S_ACK: u32 = 1;
const S_DRIVER: u32 = 2;
const S_OK: u32 = 4;
const S_FEATURES_OK: u32 = 8;

const DESC_F_WRITE: u16 = 2;

// Ring layout inside the queue page (modern split virtqueue).
const QNUM_MAX: usize = 32; // we post this many event buffers (<= device max)
const AVAIL_OFF: usize = QNUM_MAX * 16; // avail ring follows the desc table
const USED_OFF: usize = 2048; // used ring (page-relative, deterministic)

// Linux input event types we care about.
const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_ABS: u16 = 3;

// Log tags.
const UP: u64 = 0xC000;
const SETUP_OK: u64 = 0xC0D0;
const EVENT: u64 = 0xC001;
const NO_EVENT: u64 = 0xC0FE;
const BAD: u64 = 0xC0EE;

#[inline]
fn rd(base: usize, off: usize) -> u32 {
    unsafe { core::ptr::read_volatile((base + off) as *const u32) }
}
#[inline]
fn wr(base: usize, off: usize, v: u32) {
    unsafe { core::ptr::write_volatile((base + off) as *mut u32, v) }
}

#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

const EVDESC: usize = 16; // bytes per virtio_input_event (type:u16,code:u16,value:u32 + pad)

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);

    // Discover caps by kind+order (no hard-coded slots). init/kernel grants, in
    // order: SharedPage#0=queue, #1=event pool, #2=cfg, #3=event ring;
    // Notification#0=irq-wait (RECV), #1=signal-to-compositor (SEND); Device#0=MMIO.
    let dev_slot = match e::find_device() {
        Some(s) => s,
        None => { e::log(BAD); e::exit(1); }
    };
    let base = match e::device_map(dev_slot) {
        Some(b) => b,
        None => { e::log(BAD); e::exit(1); }
    };
    if rd(base, R_MAGIC) != 0x7472_6976 {
        e::log(BAD);
        e::exit(1);
    }
    // MODERN v2 ONLY.
    if rd(base, R_VERSION) < 2 {
        e::log(BAD | (7 << 16)); // legacy not supported
        e::exit(1);
    }

    let qslot = match e::find_cap_nth(e::CAP_SHAREDPAGE, 0) {
        Some(s) => s, None => { e::log(BAD); e::exit(1); }
    };
    let evslot = match e::find_cap_nth(e::CAP_SHAREDPAGE, 1) {
        Some(s) => s, None => { e::log(BAD); e::exit(1); }
    };
    let cfgslot = e::find_cap_nth(e::CAP_SHAREDPAGE, 2);
    let ringslot = e::find_cap_nth(e::CAP_SHAREDPAGE, 3);
    let notif_sig = e::find_cap_nth(e::CAP_NOTIFICATION, 1);

    let qphys = e::shared_phys(qslot);
    let qva = match e::map_shared(qslot) {
        Some(v) => v, None => { e::log(BAD); e::exit(1); }
    };
    let evphys = e::shared_phys(evslot);
    let evva = match e::map_shared(evslot) {
        Some(v) => v, None => { e::log(BAD); e::exit(1); }
    };

    // Common init: reset, ACK, DRIVER.
    wr(base, R_STATUS, 0);
    wr(base, R_STATUS, S_ACK);
    wr(base, R_STATUS, S_ACK | S_DRIVER);

    // 64-bit feature negotiation; accept VIRTIO_F_VERSION_1 (bit 32).
    wr(base, R_FEATSEL_DEV, 0); let _ = rd(base, R_DEVFEA);
    wr(base, R_FEATSEL_DEV, 1); let _ = rd(base, R_DEVFEA);
    wr(base, R_FEATSEL_DRV, 0); wr(base, R_DRVFEA, 0);
    wr(base, R_FEATSEL_DRV, 1); wr(base, R_DRVFEA, 1); // VIRTIO_F_VERSION_1
    wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK);
    if rd(base, R_STATUS) & S_FEATURES_OK == 0 {
        e::log(BAD | (6 << 16));
        e::exit(1);
    }

    // Configure event queue (queue 0).
    wr(base, R_QSEL, 0);
    let qmax = rd(base, R_QNUMMAX) as usize;
    if qmax == 0 {
        e::log(BAD | (5 << 16));
        e::exit(1);
    }
    let qnum = if qmax < QNUM_MAX { qmax } else { QNUM_MAX };
    wr(base, R_QNUM, qnum as u32);
    let desc_p = qphys;
    let drv_p = qphys + AVAIL_OFF as u64;
    let dev_p = qphys + USED_OFF as u64;
    wr(base, R_QDESC_LO, desc_p as u32); wr(base, R_QDESC_HI, (desc_p >> 32) as u32);
    wr(base, R_QDRV_LO, drv_p as u32);   wr(base, R_QDRV_HI, (drv_p >> 32) as u32);
    wr(base, R_QDEV_LO, dev_p as u32);   wr(base, R_QDEV_HI, (dev_p >> 32) as u32);
    wr(base, R_QREADY, 1);
    wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK | S_OK);

    let desc = qva as *mut Desc;
    let avail = (qva + AVAIL_OFF) as *mut u16;
    let used = (qva + USED_OFF) as *mut u16;

    // Post all event buffers as device-writable descriptors and publish them.
    for i in 0..qnum {
        unsafe {
            desc.add(i).write(Desc {
                addr: evphys + (i * EVDESC) as u64,
                len: EVDESC as u32,
                flags: DESC_F_WRITE,
                next: 0,
            });
            avail.add(2 + i).write_volatile(i as u16);
        }
    }
    unsafe {
        fence(Ordering::SeqCst);
        avail.add(1).write_volatile(qnum as u16);
        fence(Ordering::SeqCst);
    }
    wr(base, R_QNOTIFY, 0);
    e::log(SETUP_OK);

    // Optional: report the device GSI binding (event-driven mode is a bonus; the
    // poll loop below is the source of truth). We do NOT block on the IRQ.
    if let Some(cfg) = cfgslot.and_then(e::map_shared) {
        let gsi = unsafe { core::ptr::read_volatile(cfg as *const u64) } as u8;
        if gsi != 0xff {
            if let Some(slot) = e::find_cap_nth(e::CAP_NOTIFICATION, 0) {
                let _ = e::irq_bind(slot, gsi);
            }
        }
    }

    let evpage: Option<usize> = ringslot.and_then(e::map_shared);

    // Persistence mode comes from the config page (offset 8): 1 = run forever as a
    // desktop service; 0 = bounded drain then exit (the M29c boot test path, which
    // must return control to the kernel). Absent config page => bounded.
    let persistent = match cfgslot.and_then(e::map_shared) {
        Some(cfg) => unsafe { core::ptr::read_volatile((cfg + 8) as *const u64) != 0 },
        None => false,
    };
    // This device's slot index in the shared multi-device input ring (cfg+16).
    // Each driver owns one 64-byte slot: [seq, type, code, value, ...]. Single
    // writer per slot => no cross-process race; the compositor scans all slots.
    let ring_slot = match cfgslot.and_then(e::map_shared) {
        Some(cfg) => (unsafe { core::ptr::read_volatile((cfg + 16) as *const u64) }) as usize,
        None => 0,
    };
    let ring_base = evpage.map(|ev| ev + ring_slot * 64);
    let mut idle_rounds: u32 = 0;

    // Drain loop. The used ring is the source of truth: read it, decode every
    // delivered event, forward it, and re-post the consumed buffer. In persistent
    // mode we sleep when idle and run forever; in bounded mode we exit after a
    // short idle period so the boot test can continue.
    let mut last_used: u16 = 0;
    let mut total: u64 = 0;
    loop {
        let u = unsafe { used.add(1).read_volatile() };
        if u == last_used {
            idle_rounds = idle_rounds.saturating_add(1);
            if !persistent && idle_rounds > 200 {
                break; // bounded test mode: nothing arrived, hand back to the kernel
            }
            // Nothing delivered yet: yield the CPU for a tick and re-check.
            e::sleep(1);
            continue;
        }
        idle_rounds = 0;
        // used.ring[i] = { id: u32, len: u32 } at offset 4 + i*8.
        let ring = (used as usize + 4) as *const u32;
        while last_used != u {
            let slot = (last_used as usize) % qnum;
            let id = unsafe { ring.add(2 * slot).read_volatile() } as usize;
            let len = unsafe { ring.add(2 * slot + 1).read_volatile() } as usize;
            last_used = last_used.wrapping_add(1);
            if len >= 8 && id < qnum {
                let p = (evva + id * EVDESC) as *const u8;
                let etype = unsafe { u16::from_le_bytes([*p, *p.add(1)]) };
                let ecode = unsafe { u16::from_le_bytes([*p.add(2), *p.add(3)]) };
                let eval = unsafe { u32::from_le_bytes([*p.add(4), *p.add(5), *p.add(6), *p.add(7)]) };
                if etype != EV_SYN {
                    total += 1;
                    match etype {
                        EV_KEY | EV_REL | EV_ABS => {
                            e::log(EVENT | ((etype as u64) << 16) | ((ecode as u64) << 32)
                                | (((eval as u64) & 0xffff) << 48));
                        }
                        _ => {}
                    }
                    if let Some(ev) = ring_base {
                        unsafe {
                            let q = ev as *mut u64;
                            let seq = core::ptr::read_volatile(q);
                            core::ptr::write_volatile(q.add(1), etype as u64);
                            core::ptr::write_volatile(q.add(2), ecode as u64);
                            core::ptr::write_volatile(q.add(3), eval as u64);
                            fence(Ordering::SeqCst);
                            core::ptr::write_volatile(q, seq.wrapping_add(1)); // publish seq last
                        }
                        if let Some(ns) = notif_sig {
                            e::notify_bits(ns, 1);
                        }
                    }
                }
            }
            // Re-post the consumed descriptor (the device owns it again).
            unsafe {
                let aidx = avail.add(1).read_volatile();
                avail.add(2 + (aidx as usize % qnum)).write_volatile(id as u16);
                fence(Ordering::SeqCst);
                avail.add(1).write_volatile(aidx.wrapping_add(1));
                fence(Ordering::SeqCst);
            }
        }
        wr(base, R_QNOTIFY, 0);
        // Ack any interrupt that fired (harmless; we polled the ring anyway).
        let isr = rd(base, R_ISTATUS);
        if isr != 0 {
            wr(base, R_IACK, isr);
        }
        let _ = total;
    }
    // Bounded (test) mode exit. In persistent mode the loop above never returns.
    if total >= 1 {
        e::log(0xC0FF | (total.min(0xffff) << 16)); // INPUT_READY with the event count
    } else {
        e::log(NO_EVENT);
    }
    e::exit(0);
}
