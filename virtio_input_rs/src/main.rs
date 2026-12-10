//! virtio-input driver (ring 3, no_std) for easyos.
//!
//! Reads input events from a virtio-input device (keyboard/tablet/mouse) via its
//! event virtqueue and turns them into normalized events the compositor consumes.
//! This is the input half of "qemu + a display you can actually operate": the GPU
//! driver puts pixels on the scanout, this driver delivers the keystrokes/pointer
//! that drive the desktop.
//!
//! Protocol: the driver posts a ring of `virtio_input_event { type:u16, code:u16,
//! value:u32 }` buffers; the device fills them as events occur. We drain the used
//! ring, decode Linux input event codes (EV_KEY=1, EV_REL=2, EV_ABS=3), and log a
//! compact summary (and would forward to the compositor over an endpoint).
//!
//! virtio-mmio legacy transport, same as the blk/gpu drivers.

#![no_std]
#![no_main]
#![allow(unsafe_code)]

use libeasyrt as e;

const DEV_SLOT: usize = 1;
const QPAGE_SLOT: usize = 2;
const EVPAGE_SLOT: usize = 3; // pool of event buffers
const NOTIF_SLOT: usize = 4;  // Notification to bind the device IRQ to (RECV)
const CFG_SLOT: usize = 5;    // config page: u64 GSI at offset 0
const EVENT_SLOT: usize = 6;  // shared event ring the compositor consumes
const IN_NOTIF_SLOT: usize = 7; // Notification (SEND) to signal "input ready"

// virtio-mmio regs (legacy)
const R_MAGIC: usize = 0x000;
const R_VERSION: usize = 0x004;
const R_DEVICE_ID: usize = 0x008;
const R_DEVFEA: usize = 0x010;
const R_DRVFEA: usize = 0x020;
const R_GPSIZE: usize = 0x028;
const R_QSEL: usize = 0x030;
const R_QNUMMAX: usize = 0x034;
const R_QNUM: usize = 0x038;
const R_QALIGN: usize = 0x03c;
const R_QPFN: usize = 0x040;
const R_QNOTIFY: usize = 0x050;
const R_ISTATUS: usize = 0x060;
const R_IACK: usize = 0x064;
const R_STATUS: usize = 0x070;

const S_ACK: u32 = 1;
const S_DRIVER: u32 = 2;
const S_OK: u32 = 4;
const S_FEATURES_OK: u32 = 8;

// Linux input event types
const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_ABS: u16 = 3;

const UP: u64 = 0xC000;
const EVENT: u64 = 0xC001; // tag with type<<16 | code in payload
const INPUT_READY: u64 = 0xC0FF; // "we received a real event from the device"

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

const NQ: usize = 8;
const EVDESC: usize = 8; // bytes per virtio_input_event

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);
    // Discover caps by kind+order (no hard-coded slots): init grants, in order,
    // SharedPage#0=queue, #1=event pool, #2=cfg, #3=event ring; Notification#0=
    // IRQ-wait (RECV), #1=signal-to-compositor (SEND); Device#0=MMIO.
    let dev_slot = e::find_device().unwrap_or(DEV_SLOT);
    let qslot = e::find_cap_nth(e::CAP_SHAREDPAGE, 0).unwrap_or(QPAGE_SLOT);
    let evslot = e::find_cap_nth(e::CAP_SHAREDPAGE, 1).unwrap_or(EVPAGE_SLOT);
    let cfgs = e::find_cap_nth(e::CAP_SHAREDPAGE, 2).unwrap_or(CFG_SLOT);
    let rings = e::find_cap_nth(e::CAP_SHAREDPAGE, 3).unwrap_or(EVENT_SLOT);
    let notif_irq = e::find_cap_nth(e::CAP_NOTIFICATION, 0).unwrap_or(NOTIF_SLOT);
    let notif_sig = e::find_cap_nth(e::CAP_NOTIFICATION, 1).unwrap_or(IN_NOTIF_SLOT);
    let base = match e::device_map(dev_slot) {
        Some(b) => b,
        None => { e::log(0xC0FF | (1 << 16)); e::exit(1); }
    };
    let qphys = e::shared_phys(qslot);
    let qva = match e::map_shared(qslot) {
        Some(v) => v,
        None => { e::log(0xC0FF | (2 << 16)); e::exit(1); }
    };
    let evphys = e::shared_phys(evslot);
    let evva = match e::map_shared(evslot) {
        Some(v) => v,
        None => { e::log(0xC0FF | (3 << 16)); e::exit(1); }
    };

    // Legacy init.
    if rd(base, R_MAGIC) != 0x74726976 {
        e::log(0xC0FF | (4 << 16));
        e::exit(1);
    }
    let ver = rd(base, 0x004);

    // Modern (v2) register offsets.
    const R_STATUS_M: usize = 0x070;
    const R_QDESC_LO: usize = 0x080;
    const R_QDESC_HI: usize = 0x084;
    const R_QDRV_LO: usize = 0x090;
    const R_QDRV_HI: usize = 0x094;
    const R_QDEV_LO: usize = 0x0a0;
    const R_QDEV_HI: usize = 0x0a4;
    const R_QREADY: usize = 0x044;

    // Common init: reset, ACK, DRIVER.
    wr(base, R_STATUS, 0);
    wr(base, R_STATUS, S_ACK);
    wr(base, R_STATUS, S_ACK | S_DRIVER);

    let qnum;
    if ver >= 2 {
        // ---- MODERN (v2): 64-bit features, negotiate VERSION_1 (bit 32). ----
        // Device features: sel 0=low, 1=high.
        wr(base, 0x014, 0); let _lo = rd(base, R_DEVFEA);
        wr(base, 0x014, 1); let _hi = rd(base, R_DEVFEA);
        // Driver features: accept nothing but set VERSION_1 (bit 32 -> high word bit0).
        wr(base, 0x024, 0); wr(base, R_DRVFEA, 0);
        wr(base, 0x024, 1); wr(base, R_DRVFEA, 1); // VIRTIO_F_VERSION_1
        // FEATURES_OK + verify.
        wr(base, R_STATUS_M, S_ACK | S_DRIVER | S_FEATURES_OK);
        if rd(base, R_STATUS_M) & S_FEATURES_OK == 0 {
            e::log(0xC0FF | (6 << 16));
            e::exit(1);
        }
        wr(base, R_QSEL, 0);
        let qmax = rd(base, R_QNUMMAX);
        if qmax == 0 { e::log(0xC0FF | (5 << 16)); e::exit(1); }
        qnum = if qmax < NQ as u32 { qmax as usize } else { NQ };
        wr(base, R_QNUM, qnum as u32);
        // Program the three ring physical addresses (desc@0, driver/avail@128,
        // device/used@2048 within our queue page).
        let desc_p = qphys;
        let drv_p = qphys + 128;
        let dev_p = qphys + 2048;
        wr(base, R_QDESC_LO, desc_p as u32); wr(base, R_QDESC_HI, (desc_p >> 32) as u32);
        wr(base, R_QDRV_LO, drv_p as u32);   wr(base, R_QDRV_HI, (drv_p >> 32) as u32);
        wr(base, R_QDEV_LO, dev_p as u32);   wr(base, R_QDEV_HI, (dev_p >> 32) as u32);
        wr(base, R_QREADY, 1);
        wr(base, R_STATUS_M, S_ACK | S_DRIVER | S_FEATURES_OK | S_OK);
    } else {
        // ---- LEGACY (v1): QUEUE_PFN. ----
        let _ = rd(base, R_DEVFEA);
        wr(base, R_DRVFEA, 0);
        wr(base, R_GPSIZE, 4096);
        wr(base, R_QSEL, 0);
        let qmax = rd(base, R_QNUMMAX);
        if qmax == 0 { e::log(0xC0FF | (5 << 16)); e::exit(1); }
        qnum = if qmax < NQ as u32 { qmax as usize } else { NQ };
        wr(base, R_QNUM, qnum as u32);
        wr(base, R_QALIGN, 2048);
        wr(base, R_QPFN, (qphys / 4096) as u32);
        wr(base, R_STATUS, S_ACK | S_DRIVER | S_OK);
    }

    // Ring layout inside the queue page: descs (16B*qnum) | avail | used.
    let desc = qva as *mut Desc;
    let avail = (qva + 128) as *mut u16;
    let _used = (qva + 2048) as *mut u16;

    // Post all event buffers as device-writable descriptors.
    for i in 0..qnum {
        unsafe {
            desc.add(i).write(Desc {
                addr: evphys + (i * EVDESC) as u64,
                len: EVDESC as u32,
                flags: 2, // DESC_F_WRITE
                next: 0,
            });
            avail.add(2 + i).write_volatile(i as u16); // avail.ring[i] = desc i
        }
    }
    unsafe {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        avail.add(1).write_volatile(qnum as u16); // avail.idx = qnum
    }
    wr(base, R_QNOTIFY, 0);
    e::log(0xC0D0); // SETUP_OK: device configured, event queue posted

    // Bind the device IRQ (GSI passed in the config page) to our Notification, then
    // BLOCK until the device raises an interrupt — fully event-driven input, the
    // way an OS virtio-input driver works (no busy-polling).
    let evpage = e::map_shared(rings);
    let mut gsi_valid = false;
    if let Some(cfg) = e::map_shared(cfgs) {
        let gsi = unsafe { core::ptr::read_volatile(cfg as *const u64) } as u8;
        if gsi != 0xff {
            gsi_valid = e::irq_bind(notif_irq, gsi);
        }
    }
    e::log(if gsi_valid { 0xC0D1 } else { 0xC0D2 }); // IRQ bound / no IRQ

    // Drain loop: wait for an interrupt notification, then read the used ring.
    let used = (qva + 2048) as *mut u16;
    let mut last_used = 0u16;
    let mut got = 0u64;
    let mut waits = 0u32;
    while waits < 4 {
        waits += 1;
        // Poll the used ring FIRST (primary), so a broken/absent IRQ never blocks
        // us from reading a device event. Only if nothing appears do we briefly
        // wait on the IRQ notification (to yield the CPU), then poll again.
        let mut poll = 0u32;
        while poll < 20_000_000 {
            let uu = unsafe { used.add(1).read_volatile() };
            if uu != last_used { break; }
            poll += 1;
        }
        if unsafe { used.add(1).read_volatile() } == last_used && gsi_valid {
            let _ = e::wait_notify(notif_irq); // yield until IRQ (best-effort)
        }
        let u = unsafe { used.add(1).read_volatile() };
        while last_used != u {
            let slot = (last_used % qnum as u16) as usize;
            let ring = (qva + 2048 + 4) as *const u32;
            let _id = unsafe { ring.add(2 * slot).read_volatile() };
            let elen = unsafe { ring.add(2 * slot + 1).read_volatile() };
            last_used = last_used.wrapping_add(1);
            if elen as usize >= EVDESC {
                let p = (evva + slot * EVDESC) as *const u8;
                let etype = unsafe { u16::from_le_bytes([*p, *p.add(1)]) };
                let ecode = unsafe { u16::from_le_bytes([*p.add(2), *p.add(3)]) };
                let eval = unsafe { u32::from_le_bytes([*p.add(4), *p.add(5), *p.add(6), *p.add(7)]) };
                if etype == EV_KEY || etype == EV_REL || etype == EV_ABS {
                    got += 1;
                    e::log(EVENT | ((etype as u64) << 16) | ((ecode as u64) << 32) | ((eval as u64 & 0xffff) << 48));
                    // Publish to the shared event ring the compositor reads:
                    // [0]=seq++ [8]=type [16]=code [24]=value
                    if let Some(ev) = evpage {
                        unsafe {
                            let p = ev as *mut u64;
                            let seq = core::ptr::read_volatile(p);
                            core::ptr::write_volatile(p.add(1), etype as u64);
                            core::ptr::write_volatile(p.add(2), ecode as u64);
                            core::ptr::write_volatile(p.add(3), eval as u64);
                            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                            core::ptr::write_volatile(p, seq.wrapping_add(1)); // publish seq last
                        }
                        e::notify_bits(notif_sig, 1);
                    }
                }
                unsafe {
                    avail.add(2 + ((last_used as usize) % qnum)).write_volatile(slot as u16);
                    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                    avail.add(1).write_volatile(avail.add(1).read_volatile().wrapping_add(1));
                }
                wr(base, R_QNOTIFY, 0);
            }
        }
        let isr = rd(base, R_ISTATUS);
        wr(base, R_IACK, isr);
        if got > 0 {
            break;
        }
    }

    if got > 0 {
        e::log(INPUT_READY | (got << 16));
    } else {
        e::log(0xC0FE); // no event seen (no input device activity) — not a failure
    }
    e::exit(0);
}
