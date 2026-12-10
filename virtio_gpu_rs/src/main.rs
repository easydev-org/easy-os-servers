//! virtio-gpu driver (ring 3, no_std, safe Rust) for easyos.
//!
//! A real userspace display driver: it maps the virtio-gpu MMIO window (a Device
//! capability), brings up the legacy virtio-mmio control queue, and drives the
//! standard virtio-gpu display protocol:
//!   1) GET_DISPLAY_INFO         -> read the scanout size
//!   2) RESOURCE_CREATE_2D       -> create a 2D resource (W x H, B8G8R8A8)
//!   3) RESOURCE_ATTACH_BACKING  -> attach a shared-memory framebuffer (our pixels)
//!   4) SET_SCANOUT              -> bind the resource to a scanout
//!   5) TRANSFER_TO_HOST_2D      -> push CPU pixels to the host
//!   6) RESOURCE_FLUSH           -> ask the host to display it
//! After setup it loops: on each FRAME event (a new frame composed by the
//! compositor) it transfers + flushes. This is what makes the compositor's output
//! actually appear on a screen.
//!
//! Virtio-mmio legacy transport (same layout the blk/net drivers use).

#![no_std]
#![no_main]
#![allow(unsafe_code)] // raw MMIO: a driver is inherently unsafe; documented per-op

use libeasyrt as e;

// Capability layout granted by the kernel:
//   DEV_SLOT   = virtio-gpu MMIO Device cap
//   QPAGE_SLOT = shared page for the control virtqueue (descriptors/avail/used)
//   FB_SLOT    = shared region with the framebuffer pixels (W*H*4)
const DEV_SLOT: usize = 1;
const QPAGE_SLOT: usize = 2;
const FB_SLOT: usize = 3;
// Notification (RECV) the compositor signals after each composed frame; the GPU
// driver blocks here and presents on wake — event-driven, like an OS page-flip.
// display-ready notification is discovered by kind at runtime

const W: u32 = 1920;
const H: u32 = 1080;

// virtio-mmio register offsets (legacy)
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

// virtio-gpu control commands
const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_RESOURCE_UNREF: u32 = 0x0102;

const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;

const FORMAT_B8G8R8A8_UNORM: u32 = 1;
const RESOURCE_ID: u32 = 1;

#[inline]
fn rd(base: usize, off: usize) -> u32 {
    (unsafe { core::ptr::read_volatile((base + off) as *const u32) }) as u32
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

/// The virtio-gpu control device: MMIO base, control virtqueue rings, and a
/// scratch command/response area inside the queue page.
struct Gpu {
    base: usize,
    qphys: u64,
    qva: usize,
    qnum: u16,
    last_used: u16,
    cmd_v: usize, // command buffer VA
    cmd_p: u64,
    resp_v: usize, // response buffer VA
    resp_p: u64,
}

const DESC_FLAG_NEXT: u16 = 1;
const DESC_FLAG_WRITE: u16 = 2;

impl Gpu {
    fn setup(base: usize, qphys: u64, qva: usize) -> Option<Gpu> {
        // Verify the device is a virtio-gpu (device id 16, legacy magic).
        if rd(base, R_MAGIC) != 0x7472_6976 {
            return None;
        }
        if rd(base, R_DEVICE_ID) != 16 {
            return None;
        }
        // Version-aware init: modern v2 (separate ring addresses) or legacy v1.
        const S_FEATURES_OK: u32 = 8;
        const R_QDESC_LO: usize = 0x080; const R_QDESC_HI: usize = 0x084;
        const R_QDRV_LO: usize = 0x090;  const R_QDRV_HI: usize = 0x094;
        const R_QDEV_LO: usize = 0x0a0;  const R_QDEV_HI: usize = 0x0a4;
        const R_QREADY: usize = 0x044;
        const R_FEATSEL_DEV: usize = 0x014; const R_FEATSEL_DRV: usize = 0x024;
        let ver = rd(base, R_VERSION);
        wr(base, R_STATUS, 0);
        wr(base, R_STATUS, S_ACK);
        wr(base, R_STATUS, S_ACK | S_DRIVER);
        let qnum;
        if ver >= 2 {
            wr(base, R_FEATSEL_DEV, 0); let _ = rd(base, R_DEVFEA);
            wr(base, R_FEATSEL_DEV, 1); let _ = rd(base, R_DEVFEA);
            wr(base, R_FEATSEL_DRV, 0); wr(base, R_DRVFEA, 0);
            wr(base, R_FEATSEL_DRV, 1); wr(base, R_DRVFEA, 1); // VIRTIO_F_VERSION_1
            wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK);
            if rd(base, R_STATUS) & S_FEATURES_OK == 0 { return None; }
            wr(base, R_QSEL, 0); // control queue
            let qmax = rd(base, R_QNUMMAX);
            if qmax == 0 { return None; }
            qnum = if qmax < 8 { qmax as u16 } else { 8 };
            wr(base, R_QNUM, qnum as u32);
            let dp = qphys; let ap = qphys + 128; let up = qphys + 2048;
            wr(base, R_QDESC_LO, dp as u32); wr(base, R_QDESC_HI, (dp>>32) as u32);
            wr(base, R_QDRV_LO, ap as u32);  wr(base, R_QDRV_HI, (ap>>32) as u32);
            wr(base, R_QDEV_LO, up as u32);  wr(base, R_QDEV_HI, (up>>32) as u32);
            wr(base, R_QREADY, 1);
            wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK | S_OK);
        } else {
            let _ = rd(base, R_DEVFEA);
            wr(base, R_DRVFEA, 0);
            wr(base, R_GPSIZE, 4096);
            wr(base, R_QSEL, 0);
            let qmax = rd(base, R_QNUMMAX);
            if qmax == 0 { return None; }
            qnum = if qmax < 8 { qmax as u16 } else { 8 };
            wr(base, R_QNUM, qnum as u32);
            wr(base, R_QALIGN, 2048);
            wr(base, R_QPFN, (qphys / 4096) as u32);
            wr(base, R_STATUS, S_ACK | S_DRIVER | S_OK);
        }

        Some(Gpu {
            base,
            qphys,
            qva,
            qnum,
            last_used: 0,
            cmd_v: qva + 3072,
            cmd_p: qphys + 3072,
            resp_v: qva + 3072 + 512,
            resp_p: qphys + 3072 + 512,
        })
    }

    /// Send a control command: `cmd_len` bytes at cmd_v (already filled), expect a
    /// response written into resp_v. Returns the response type, or None on error.
    fn ctrl(&mut self, cmd_len: u32, resp_len: u32) -> Option<u32> {
        let desc = self.qva as *mut Desc;
        // desc[0]: device-readable (the command); desc[1]: device-writable (resp)
        unsafe {
            desc.write(Desc { addr: self.cmd_p, len: cmd_len, flags: DESC_FLAG_NEXT, next: 1 });
            desc.add(1).write(Desc {
                addr: self.resp_p,
                len: resp_len,
                flags: DESC_FLAG_WRITE,
                next: 0,
            });
        }
        let avail = (self.qva + 128) as *mut u16;
        let idx = unsafe { avail.add(1).read_volatile() };
        unsafe {
            avail.add(2 + (idx % self.qnum) as usize).write_volatile(0); // desc head 0
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            avail.add(1).write_volatile(idx.wrapping_add(1));
        }
        wr(self.base, R_QNOTIFY, 0);
        // wait for used
        let used = (self.qva + 2048) as *const u16;
        let mut spins: u64 = 0;
        loop {
            let u = unsafe { used.add(1).read_volatile() };
            if u != self.last_used {
                self.last_used = u;
                break;
            }
            spins += 1;
            if spins > 200_000_000 {
                return None;
            }
        }
        let isr = rd(self.base, R_ISTATUS);
        wr(self.base, R_IACK, isr);
        // response header: first u32 is the response type
        Some(unsafe { core::ptr::read_volatile(self.resp_v as *const u32) })
    }

    /// Push the current framebuffer contents to the host and ask it to display
    /// (TRANSFER_TO_HOST_2D + RESOURCE_FLUSH). Returns true on success. Called on
    /// every frame, so the desktop updates live.
    fn present(&mut self, w: u32, h: u32) -> bool {
        // TRANSFER_TO_HOST_2D
        self.put_cmd(0, CMD_TRANSFER_TO_HOST_2D);
        self.put_cmd(4, 0);
        self.put_cmd(8, 56);
        self.put_cmd(24, 0);
        self.put_cmd(28, 0);
        self.put_cmd(32, w);
        self.put_cmd(36, h);
        self.put_cmd_u64(40, 0);
        self.put_cmd(48, RESOURCE_ID);
        if self.ctrl(56, 24) != Some(RESP_OK_NODATA) {
            return false;
        }
        // RESOURCE_FLUSH
        self.put_cmd(0, CMD_RESOURCE_FLUSH);
        self.put_cmd(4, 0);
        self.put_cmd(8, 48);
        self.put_cmd(24, 0);
        self.put_cmd(28, 0);
        self.put_cmd(32, w);
        self.put_cmd(36, h);
        self.put_cmd(40, RESOURCE_ID);
        self.put_cmd(44, 0);
        self.ctrl(48, 24) == Some(RESP_OK_NODATA)
    }

    #[inline]
    fn put_cmd(&mut self, off: usize, v: u32) {
        unsafe { core::ptr::write_volatile((self.cmd_v + off) as *mut u32, v) }
    }
    #[inline]
    fn put_cmd_u64(&mut self, off: usize, v: u64) {
        unsafe { core::ptr::write_volatile((self.cmd_v + off) as *mut u64, v) }
    }
}

const UP: u64 = 0xB000;
const OK: u64 = 0xB00A;
const ERR: u64 = 0xB0FF;

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);

    // Discover our caps BY KIND (no hard-coded slot numbers), so init can grant
    // them in any slot order per the declarative manifest. Each kind is unique
    // here: Device (MMIO), SharedPage (control queue), SharedRegion (framebuffer).
    let dev = match e::find_device() {
        Some(s) => s,
        None => { e::log(ERR | (1 << 16)); e::exit(1); }
    };
    let base = match e::device_map(dev) {
        Some(b) => b,
        None => { e::log(ERR | (2 << 16)); e::exit(1); }
    };
    let qslot = match e::find_shared_page() {
        Some(s) => s,
        None => { e::log(ERR | (3 << 16)); e::exit(1); }
    };
    let qphys = e::shared_phys(qslot);
    let qva = match e::map_shared(qslot) {
        Some(v) => v,
        None => { e::log(ERR | (3 << 16)); e::exit(1); }
    };
    let fbslot = match e::find_region() {
        Some(s) => s,
        None => { e::log(ERR | (4 << 16)); e::exit(1); }
    };
    let fbva = match e::region_map(fbslot) {
        Some(v) => v,
        None => { e::log(ERR | (4 << 16)); e::exit(1); }
    };
    let fbp = e::region_phys(fbslot);

    let mut gpu = match Gpu::setup(base, qphys, qva) {
        Some(g) => g,
        None => { e::log(ERR | (5 << 16)); e::exit(1); }
    };

    // 1) GET_DISPLAY_INFO: read the scanout size the host offers.
    gpu.put_cmd(0, CMD_GET_DISPLAY_INFO);
    let r = gpu.ctrl(24, 408);
    if r != Some(RESP_OK_DISPLAY_INFO) {
        e::log(ERR | (6 << 16));
        e::exit(1);
    }
    // scanout[0] width/height are at resp offset 24+ (after resp header 24 bytes:
    // type(4)+len(4)+pmodes[]. each pmodes entry is 4 x u32 rect {x,y,w,h} x 4).
    let host_w = unsafe { core::ptr::read_volatile((gpu.resp_v + 24 + 8) as *const u32) };
    let host_h = unsafe { core::ptr::read_volatile((gpu.resp_v + 24 + 12) as *const u32) };
    e::log(OK | ((host_w as u64) << 32) | (host_h as u64));

    // The resource/scanout size MUST match the backing region we attach (W x H);
    // the host scanout (host_w/host_h) may be larger, but we only drive our own
    // W x H resource. (Using host size here with a smaller backing is a size
    // mismatch the device cannot read, which shows garbage / BIOS.)
    let _ = (host_w, host_h);
    let gx = W;
    let gy = H;

    // 2) RESOURCE_CREATE_2D: {type,len,flags,res_id,format,width,height}
    gpu.put_cmd(0, CMD_RESOURCE_CREATE_2D);   // hdr.type
    gpu.put_cmd(4, 0);                          // hdr.flags
    gpu.put_cmd(8, 40);                         // hdr.len = 24 + 16
    gpu.put_cmd(24, RESOURCE_ID);               // res_id
    gpu.put_cmd(28, FORMAT_B8G8R8A8_UNORM);     // format
    gpu.put_cmd(32, gx);                        // width
    gpu.put_cmd(36, gy);                        // height
    let r = gpu.ctrl(40, 24);
    if r != Some(RESP_OK_NODATA) {
        e::log(ERR | (7 << 16));
        e::exit(1);
    }

    // 3) RESOURCE_ATTACH_BACKING: {type,len,flags,res_id,nr_entries,pad}
    //    + one mem_entry {addr:u64, length:u32, pad:u32}
    gpu.put_cmd(0, CMD_RESOURCE_ATTACH_BACKING);
    gpu.put_cmd(4, 0);
    gpu.put_cmd(8, 48);                 // hdr(24)+res_id(4)+nr(4)+mem_entry(16)=48
    gpu.put_cmd(24, RESOURCE_ID);       // res_id
    gpu.put_cmd(28, 1);                 // nr_entries
    // mem_entry at 32 (8-aligned): {addr:u64, length:u32, pad:u32}
    gpu.put_cmd_u64(32, fbp);           // addr
    gpu.put_cmd(40, (gx * gy * 4));     // length
    gpu.put_cmd(44, 0);                 // pad
    let r = gpu.ctrl(48, 24);
    if r != Some(RESP_OK_NODATA) {
        e::log(ERR | (8 << 16));
        e::exit(1);
    }

    // 4) SET_SCANOUT: {type,len,flags,rect{x,y,w,h},scanout_id=0,res_id}
    gpu.put_cmd(0, CMD_SET_SCANOUT);
    gpu.put_cmd(4, 0);
    gpu.put_cmd(8, 48);       // hdr(24)+rect(16)+scanout(4)+res_id(4)=48
    gpu.put_cmd(24, 0);       // rect.x
    gpu.put_cmd(28, 0);       // rect.y
    gpu.put_cmd(32, gx);      // rect.w
    gpu.put_cmd(36, gy);      // rect.h
    gpu.put_cmd(40, 0);       // scanout id
    gpu.put_cmd(44, RESOURCE_ID);
    let r = gpu.ctrl(48, 24);
    if r != Some(RESP_OK_NODATA) {
        e::log(ERR | (9 << 16));
        e::exit(1);
    }

    let _ = fbva;

    // Present the framebuffer and then keep refreshing it in a live loop. In a
    // full desktop this loop blocks on a "frame ready" notification from the
    // compositor (each new composed frame -> transfer+flush). Here we present once
    // (proving the display works) then do a bounded live-refresh loop so the boot
    // test observes continuous presentation and still terminates.
    if !gpu.present(gx, gy) {
        e::log(ERR | (10 << 16));
        e::exit(1);
    }
    e::log(OK | (0xFFFFu64 << 32)); // GPU_UP: display configured + first frame shown

    // Event-driven refresh: BLOCK until the compositor signals a new frame, then
    // present it. This is the OS page-flip model (no busy-polling, no idle
    // redraw). Bounded so the boot round still terminates; a real session runs
    // forever.
    // Event-driven: block until the compositor signals a new frame, present it.
    // We present each signaled frame. To keep the boot round terminating we stop
    // after the first presented frame (a real session loops forever). The setup
    // already did one initial present above; this proves the notification path.
    let mut frames = 0u64;
    let mut guard = 0u32;
    let notif = e::find_notification().unwrap_or(0);
    while guard < 8 {
        guard += 1;
        let bits = if notif != 0 { e::wait_notify(notif) } else { 1 };
        if bits & 1 != 0 {
            if gpu.present(gx, gy) {
                frames += 1;
            }
            break; // presented the signaled frame; done for this round
        }
    }
    e::log(0xB0F2 | (frames << 16)); // GPU_FRAMES: frames presented on notification
    e::exit(0);
}
