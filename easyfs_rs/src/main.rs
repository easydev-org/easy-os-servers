//! Disk-backed filesystem server, ring 3, safe Rust — `easyfs`.
//!
//! This is the Rust re-implementation of the C `fsdisk.c` server: it reads the
//! tiny "easyfs" on-disk layout from a virtio-blk disk (via the ring-3 blk
//! driver, over its ep60/ep61 block protocol) and serves files over the same
//! capability IPC protocol. File data and the directory listing live in a shared
//! page (zero-copy); only small scalars cross IPC.
//!
//! On-disk layout (built by mkdisk.py):
//!   sector 0: superblock + file table
//!     [0:8]   magic "EASYFS01"
//!     [8:16]  file count (u64 LE)
//!     [16:]   entries, 64 bytes each: name[32], data_sector(u64)@32, length(u64)@40
//!   file data laid out sequentially from sector 1, ceil(len/512) sectors each.
//!
//! fs IPC protocol on ep50 (req) / ep51 (reply), shared page (cap by kind):
//!   req >= 0   = cat file <req>:
//!                  reply = length (>0) or 0 on error
//!                  page[0..len]      = file contents
//!                  page[1024..1056]  = file name (NUL-padded)
//!   req == -2  = ls: reply = file count; page[i*40..] = name[32] + length(u64)
//!   req == -3  = mount: reply = 1; page[0..] = fs type name, page[16..24] = count
//!   req == -1  = stop the server
//!
//! Cap discovery by kind+order (no hard-coded slots): SharedPage#0 = fs data
//! page. Endpoints are addressed by id (50/51 for the fs protocol, 60/61 to talk
//! to the blk driver).

#![no_std]
#![no_main]
#![allow(unsafe_code)]

use libeasyrt as e;

const REQ_EP: u64 = 50; // fs request (RECV)
const REP_EP: u64 = 51; // fs reply  (SEND)
const DRV_REQ: u64 = 60; // blk driver request (SEND)
const DRV_REP: u64 = 61; // blk driver reply  (RECV)

const DIR_ENTRY: usize = 40; // name[32] + length(u64)
const NAME_OFF: usize = 1024;
const MAX_FILES: usize = 8;

const UP: u64 = 0x7001;
const PARSED: u64 = 0x7002;
const DONE: u64 = 0x7003;
const BAD: u64 = 0x7BAD;

#[inline]
fn rd64(p: *const u8) -> u64 {
    let mut v = 0u64;
    let mut i = 7i32;
    while i >= 0 {
        v = (v << 8) | unsafe { *p.add(i as usize) } as u64;
        i -= 1;
    }
    v
}
#[inline]
fn wr64(p: *mut u8, v: u64) {
    let mut x = v;
    for i in 0..8usize {
        unsafe { *p.add(i) = (x & 0xff) as u8; }
        x >>= 8;
    }
}

#[derive(Clone, Copy)]
struct Entry {
    data_sector: u64,
    length: u64,
    name: [u8; 32],
}

/// Ask the ring-3 blk driver to read `sector` into page slot `slot` (0..7).
/// Returns the driver status (0 = ok).
fn drv_read(sector: u64, slot: u64) -> u64 {
    e::send(DRV_REQ, sector * 8 + slot);
    e::recv(DRV_REP)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);

    let page_slot = match e::find_cap_nth(e::CAP_SHAREDPAGE, 0) {
        Some(s) => s,
        None => { e::log(BAD); e::exit(1); }
    };
    let page = match e::map_shared(page_slot) {
        Some(p) => p,
        None => { e::log(BAD); e::exit(1); }
    };
    let pg = page as *mut u8;

    // Read + verify the superblock (sector 0) via the blk driver.
    let rc = drv_read(0, 0);
    if rc != 0 {
        e::log(0x7B00 | (rc & 0xf));
        e::exit(1);
    }
    let magic = unsafe { core::slice::from_raw_parts(pg, 8) };
    if magic != b"EASYFS01" {
        e::log(BAD);
        e::exit(1);
    }
    let mut count = rd64(unsafe { pg.add(8) }) as usize;
    if count > MAX_FILES {
        count = MAX_FILES;
    }
    let mut ents = [Entry { data_sector: 0, length: 0, name: [0u8; 32] }; MAX_FILES];
    for i in 0..count {
        let ep = unsafe { pg.add(16 + i * 64) };
        let mut name = [0u8; 32];
        for k in 0..32 {
            name[k] = unsafe { *ep.add(k) };
        }
        ents[i] = Entry {
            data_sector: rd64(unsafe { ep.add(32) }),
            length: rd64(unsafe { ep.add(40) }),
            name,
        };
    }
    e::log(PARSED);
    e::log(0x7100 + count as u64);

    // Serve requests. Directory listing is rebuilt on demand from the parsed
    // on-disk table, so a prior cat (which overwrites the page) never corrupts it.
    loop {
        let req = e::recv(REQ_EP) as i64;
        if req == -1 {
            break;
        }
        if req == -2 {
            // ls
            for i in 0..count {
                let d = unsafe { pg.add(i * DIR_ENTRY) };
                for k in 0..32 {
                    unsafe { *d.add(k) = ents[i].name[k]; }
                }
                wr64(unsafe { d.add(32) }, ents[i].length);
            }
            e::send(REP_EP, count as u64);
            continue;
        }
        if req == -3 {
            // mount: report fs type name + file count.
            let nm = b"easyfs";
            for (k, &b) in nm.iter().enumerate() {
                unsafe { *pg.add(k) = b; }
            }
            unsafe { *pg.add(nm.len()) = 0; }
            wr64(unsafe { pg.add(16) }, count as u64);
            e::send(REP_EP, 1);
            continue;
        }
        if req < 0 || (req as usize) >= count {
            e::send(REP_EP, 0);
            continue;
        }
        // cat file <req>: read its data sector into page slot 0, name at NAME_OFF.
        let ent = ents[req as usize];
        let r = drv_read(ent.data_sector, 0);
        if r != 0 {
            e::send(REP_EP, 0);
            continue;
        }
        for k in 0..32 {
            unsafe { *pg.add(NAME_OFF + k) = ent.name[k]; }
        }
        e::send(REP_EP, ent.length);
    }

    e::send(DRV_REQ, u64::MAX); // stop the blk driver (-1)
    e::log(DONE);
    e::exit(0);
}
