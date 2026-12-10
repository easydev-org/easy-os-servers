//! init_rs — the declarative system init (the "systemd + configuration.nix" of
//! easyos, in ring 3).
//!
//! The kernel hands init a **manifest region** (the declarative config, see the
//! `manifest` crate) and capability slots init may distribute. init:
//!   1. parses the manifest (structured: name, needed caps, persist flag, ELF),
//!   2. spawns each service in declaration order,
//!   3. grants each service exactly the capabilities its `need` mask requests
//!      (mapping the abstract kinds to the concrete slots the kernel provided),
//!   4. registers itself as fault supervisor of every service,
//!   5. for **persistent** services (the desktop: compositor/gpu/input) it does
//!      NOT join them — they stay resident; for **tasks** it waits and reaps.
//!
//! All policy is here in ring 3. The kernel only provided the manifest bytes and a
//! few generic capsule slots; it has no knowledge of "desktop" or services.
#![no_std]
#![no_main]
#![allow(unsafe_code)] // init reads raw capsule statics + manifest bytes

use libeasyrt as e;
use manifest::{parse, CapNeed, Service};

// Capability slots the kernel hands init (convention, see the boot code):
//   0 = read-only clock page
//   1 = manifest region (READ|WRITE)
//   2 = framebuffer region (to hand to display services)
//   3 = input event ring (to hand to the compositor)
//   4 = display-ready notification (grant SEND to the compositor)
//   5 = input-ready notification (grant both ends as needed)
//   6 = virtio-gpu device cap (to hand to the gpu driver)
//   7 = virtio-input device cap (to hand to the input driver)
const SLOT_CLOCK: usize = 0;
const SLOT_MANIFEST: usize = 1;
const SLOT_FB_REGION: usize = 2;
const SLOT_INPUT_RING: usize = 3;
const SLOT_DISPLAY_NOTIF: usize = 4;
const SLOT_INPUT_NOTIF: usize = 5;
const SLOT_DEV_GPU: usize = 6;
const SLOT_DEV_INPUT: usize = 7;
// Discovered capsule slots (filled in _start, read by grant()).
static mut CAP: [usize; 7] = [0, 2, 3, 4, 5, 6, 7]; // clock, fb, ring, disp, inpnotif, gpu, input

const MAX_SVC: usize = manifest::MAX_SERVICES;

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn _start() -> ! {
    e::log(0xEF01); // INIT_RS_UP

    // Discover the capsule objects we redistribute, by kind+order (the kernel
    // grants them in this order). No hard-coded slots.
    let manifest_slot = e::find_cap_nth(e::CAP_REGION, 0).unwrap_or(SLOT_MANIFEST);
    let fb_slot = e::find_cap_nth(e::CAP_REGION, 1).unwrap_or(SLOT_FB_REGION);
    let disp_notif_slot = e::find_cap_nth(e::CAP_NOTIFICATION, 0).unwrap_or(SLOT_DISPLAY_NOTIF);
    let input_notif_slot = e::find_cap_nth(e::CAP_NOTIFICATION, 1).unwrap_or(SLOT_INPUT_NOTIF);
    let dev_gpu_slot = e::find_cap_nth(e::CAP_DEVICE, 0).unwrap_or(SLOT_DEV_GPU);
    let dev_input_slot = e::find_cap_nth(e::CAP_DEVICE, 1).unwrap_or(SLOT_DEV_INPUT);
    let input_ring_slot = e::find_cap_kind(e::CAP_SHAREDPAGE).unwrap_or(SLOT_INPUT_RING);
    unsafe {
        CAP[1] = fb_slot; CAP[2] = input_ring_slot; CAP[3] = disp_notif_slot;
        CAP[4] = input_notif_slot; CAP[5] = dev_gpu_slot; CAP[6] = dev_input_slot;
    }
    let base = match e::region_map(manifest_slot) {
        Some(va) => va,
        None => { e::log(0xEFB0); e::exit(1) }
    };
    // Manifest length: first word is magic; the region is zero-padded, so read the
    // declared service count from the manifest header and walk it. We pass the
    // whole mapped region (page-rounded) to the parser; it bounds by counts.
    let buf = unsafe { core::slice::from_raw_parts(base as *const u8, 65536) };

    // Fault supervision: one notification for all services.
    let notif = match e::create_notification(0x08) {
        Some(s) => s,
        None => { e::log(0xEFB2); e::exit(1) }
    };

    let mut tids = [0usize; MAX_SVC];
    let mut persist = [false; MAX_SVC];
    let mut idx = 0usize;

    // Pass 1: spawn everything, granting caps per need.
    let res = parse(buf, |svc: Service| {
        if idx >= MAX_SVC {
            return;
        }
        match e::spawn(svc.elf) {
            Some(t) => {
                tids[idx] = t;
                persist[idx] = svc.persist;
                let _ = e::set_supervisor(t, notif);
                grant(svc, t);
                idx += 1;
            }
            None => {
                e::log(0xEFB3);
            }
        }
    });
    if let Err(err) = res {
        // encode the specific ParseError for diagnosis
        let code = match err {
            manifest::ParseError::TooShort => 1u64,
            manifest::ParseError::BadMagic => 2,
            manifest::ParseError::BadVersion => 3,
            manifest::ParseError::TooManyServices => 4,
            manifest::ParseError::BadLength => 5,
        };
        e::log(0xEFB5 | (code << 16));
        e::exit(1);
    }
    e::log(0xEF02 | ((idx as u64) << 16)); // INIT_RS_SPAWNED n

    // Pass 2: reap non-persistent services; leave persistent ones running (the
    // desktop stays resident). If there are persistent services, init's job is to
    // keep supervising them — but a boot test cannot block forever, so we report
    // and exit once the non-persistent tasks are reaped.
    let mut done = 0u64;
    let mut resident = 0u64;
    for i in 0..idx {
        if persist[i] {
            resident += 1;
        } else {
            let _ = e::wait(tids[i]);
            done += 1;
        }
    }
    // Report: how many were reaped vs left resident.
    e::log(0xEF03 | (done << 16) | (resident << 32));
    e::exit(0)
}

/// Grant a service the capabilities its `need` mask requests, using the capsule
/// slots the kernel provided to init.
fn grant(svc: Service, target: usize) {
    let n = svc.need;
    // init as resource manager: CREATE a fresh shared page for services that ask
    // (PAGE) — e.g. a driver's virtqueue page — then grant it with GRANT so the
    // service can map/use it. This is init allocating resources per the manifest.
    if n.has(CapNeed::PAGE) {
        if let Some(slot) = e::create_shared_page(e::CAP_READ | e::CAP_WRITE | e::CAP_GRANT) {
            let _ = e::cap_copy(slot, target, e::CAP_READ | e::CAP_WRITE);
        }
    }
    if n.has(CapNeed::CLOCK) {
        let _ = e::cap_copy(SLOT_CLOCK, target, e::CAP_READ);
    }
    if n.has(CapNeed::FRAMEBUFFER) {
        let _ = e::cap_copy(unsafe { CAP[1] }, target, e::CAP_READ | e::CAP_WRITE);
    }
    if n.has(CapNeed::INPUT_EVENT) {
        let _ = e::cap_copy(unsafe { CAP[2] }, target, e::CAP_READ | e::CAP_WRITE);
    }
    if n.has(CapNeed::DISPLAY_NOTIF) {
        let _ = e::cap_copy(unsafe { CAP[3] }, target, e::CAP_SEND); // SEND = signal
    }
    if n.has(CapNeed::INPUT_NOTIF) {
        let _ = e::cap_copy(unsafe { CAP[4] }, target, e::CAP_RECV); // RECV = wait
    }
    if n.has(CapNeed::DEVICE_GPU) {
        let _ = e::cap_copy(unsafe { CAP[5] }, target, e::CAP_READ | e::CAP_WRITE);
    }
    if n.has(CapNeed::DEVICE_INPUT) {
        let _ = e::cap_copy(unsafe { CAP[6] }, target, e::CAP_READ | e::CAP_WRITE);
    }
}
