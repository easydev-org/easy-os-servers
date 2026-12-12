//! Minimal userland VMM — modern-KVM-aligned: 64-bit long mode + EPT.
//!
//! The kernel exposes ONLY ring-0 VT-x mechanism (vcpu_create / vmwrite / vmread
//! / run / exitinfo / capmsr). **Every policy decision** is made here in ring 3:
//! the EPT, the guest page tables, execution controls, guest state, and exit
//! handling. The kernel has no notion of "a guest".
//!
//! Guest path: build a 4-level EPT (identity [0,2MiB)) inside a granted region,
//! build guest PML4/PDPT/PD/PT (also in the region) mapping a code page + stack,
//! run a 64-bit long-mode guest that executes `hlt`. With EPT on, the guest's
//! CR3/PDPTEs are read from guest physical memory (translated by EPT) — exactly
//! modern KVM, no PDPTE-shadow VMCS fields.
//!
//! Region layout (offsets, each 4 KiB):
//!   0x0000 EPT PML4
//!   0x1000 EPT PDPT
//!   0x2000 EPT PD
//!   0x3000 EPT PT   (identity 0..2MiB)
//!   0x4000 guest PML4
//!   0x5000 guest PDPT
//!   0x6000 guest PD
//!   0x7000 guest PT   (maps GPA 0..2MiB identity)
//!   0x8000 guest code (hlt)
//!   0x9000 guest stack top

#![no_std]
#![no_main]
#![allow(unsafe_code)]

use libeasyrt as e;

// VMCS field encodings (Intel SDM).
const GUEST_ES_SEL: u32 = 0x0800;
const GUEST_FS_SEL: u32 = 0x0808;
const GUEST_GS_SEL: u32 = 0x080a;
const GUEST_CS_SEL: u32 = 0x0802;
const GUEST_SS_SEL: u32 = 0x0804;
const GUEST_DS_SEL: u32 = 0x0806;
const GUEST_TR_SEL: u32 = 0x080e;
const CTL_PIN: u32 = 0x4000;
const CTL_PRIMARY: u32 = 0x4002;
const CTL_EXIT: u32 = 0x400c;
const CTL_ENTRY: u32 = 0x4012;
const CTL_SECONDARY: u32 = 0x401e;
const CTL_EPTP: u32 = 0x201a;
const GUEST_CR0: u32 = 0x6800;
const GUEST_CR3: u32 = 0x6802;
const GUEST_CR4: u32 = 0x6804;
const GUEST_CS_BASE: u32 = 0x6808;
const GUEST_DS_BASE: u32 = 0x680c;
const GUEST_RSP: u32 = 0x681c;
const GUEST_RIP: u32 = 0x681e;
const GUEST_RFLAGS: u32 = 0x6820;
const GUEST_CS_LIMIT: u32 = 0x4802;
const GUEST_DS_LIMIT: u32 = 0x4806;
const GUEST_ES_LIMIT: u32 = 0x4800;
const GUEST_SS_LIMIT: u32 = 0x4804;
const GUEST_FS_LIMIT: u32 = 0x4808;
const GUEST_GS_LIMIT: u32 = 0x480a;
const GUEST_TR_LIMIT: u32 = 0x480e;
const GUEST_CS_AR: u32 = 0x4816;
const GUEST_DS_AR: u32 = 0x481a;
const GUEST_ES_AR: u32 = 0x4814;
const GUEST_SS_AR: u32 = 0x4818;
const GUEST_FS_AR: u32 = 0x481c;
const GUEST_GS_AR: u32 = 0x481e;
const GUEST_TR_AR: u32 = 0x4822;
const GUEST_INTR: u32 = 0x4824;
const GUEST_ACTIVITY: u32 = 0x4826;
const CTL_CR0_MASK: u32 = 0x6000;
const CTL_CR4_MASK: u32 = 0x6002;
const CTL_CR0_SHADOW: u32 = 0x6004;

const EXIT_HLT: u64 = 12;
const UP: u64 = 0xDE00;
const FAIL: u64 = 0xDEFF;
const ENTERED: u64 = 0xDE01;

// Guest page-table walk: translate a guest virtual address to guest physical using
// the guest's current CR3, reading memory through the EPT-mapped region buffer.
unsafe fn gva_to_gpa(rgn_va: usize, cr3: u64, va: u64) -> u64 {
    let r = |pa: u64| -> u64 { core::ptr::read_volatile((rgn_va + (pa as usize & 0x0fff_ffff)) as *const u64) };
    let mut table = cr3 & !0xfff;
    let idx = [(va>>39)&0x1ff, (va>>30)&0x1ff, (va>>21)&0x1ff, (va>>12)&0x1ff];
    for lvl in 0..4 {
        let e = r(table + (idx[lvl] as u64)*8);
        if e & 1 == 0 { return u64::MAX; }
        if lvl==1 && (e & (1<<7))!=0 { // 1GB page (PDPT)
            return (e & !0x3fff_ffff) | (va & 0x3fff_ffff);
        }
        if lvl==2 && (e & (1<<7))!=0 { // 2MB page (PD)
            return (e & !0x1f_ffff) | (va & 0x1f_ffff);
        }
        table = e & !0xfff;
    }
    table | (va & 0xfff)
}

static mut MSR_LIST_VA: u64 = 0;
static mut KVMCLOCK_GPA: u64 = 0;
static mut KVMCLOCK_ON: bool = false;
static mut PVH_MODE: bool = false;
static mut TSC_DEADLINE: u64 = 0;
// Guest-owned MSR shadow for MSRs that have NO VMCS guest field (KERNEL_GS_BASE, the four
// SYSCALL MSRs). EFER/GS_BASE/FS_BASE are read back from the VMCS guest fields. RDMSR must
// return the GUEST's value (FreeBSD read-modify-writes these); returning easyos's host MSR
// (the old fallthrough to e::msr_read) corrupted the guest's state.
static mut G_KGS: u64 = 0;
static mut G_STAR: u64 = 0;
static mut G_LSTAR: u64 = 0;
static mut G_CSTAR: u64 = 0;
static mut G_FMASK: u64 = 0;
static mut MSR_LIST_PA: u64 = 0;
// ---- Minimal virtio-mmio block device (for a rootfs disk) ----
// State: MMIO GPA base, disk region VA/len, feature/status, and the negotiated queue
// descriptor/avail/used GPAs. We service reads to the MMIO window ourselves (the window is
// left UNMAPPED in EPT -> every access is a reason-48 exit we decode).
static mut VIRT_BASE: u64 = 0;         // MMIO GPA base (e.g. 0x0A000000)
static mut DISK_VA: usize = 0;         // host VA of the disk backing region
static mut DISK_SECTORS: u64 = 0;      // capacity in 512-byte sectors
static mut VIRT_DEVFEAT: u64 = (1u64<<32) | (1u64<<0) | (1u64<<2) | (1u64<<6) | (1u64<<9);  // VERSION_1 + NOTIFY + SEG_MAX + BLK_SIZE + FLUSH
static mut VIRT_STATUS: u32 = 0;
static mut VIRT_FSEL: u32 = 0;
static mut cnt48v: u32 = 0; // device features select (0=low,1=high)
static mut VIRT_QNUM_MAX: u32 = 0;
static mut VIRT_QSEL: u32 = 0;   // QueueSel (register 0x030)
static mut VIRT_QNUM: u32 = 0;   // QueueNum (register 0x038)
static mut VIRT_QDESC: u64 = 0;        // guest physical addr of descriptor table
static mut VIRT_QAVAIL: u64 = 0;       // guest physical addr of avail ring
static mut VIRT_QUED: u64 = 0;         // guest physical addr of used ring
static mut VIRT_QREADY: u32 = 0;
static mut VIRT_LAST_AVAIL: u16 = 0;   // last consumed avail idx
static mut VIRT_REQ_COUNT: u32 = 0;    // total block requests serviced (diagnostic)
static mut VIRT_POLL_COUNT: u32 = 0;   // total virtio_process_queue calls (diagnostic)
static mut DISK_PA: u64 = 0;           // phys base of the disk region (for EPT mapping)
// ---- IOAPIC emulation ----
// The IOAPIC MMIO page (0xFEC00000) is left UNMAPPED in EPT so guest accesses trap (reason 48).
// We model the IOREGSEL/IOWIN window and the redirection table so we can (a) answer reads with
// sane defaults and (b) learn the vector the guest programmed for the virtio GSI (10), which we
// then inject to signal block-request completion. Without the completion IRQ, FreeBSD's virtio
// driver submits its initial reads and then idles forever waiting for the interrupt.
static mut IOAPIC_SEL: u32 = 0;
static mut IOAPIC_REG: [u32; 0x40] = [0; 0x40];
static mut VIRT_IRQ_PENDING: u32 = 0;  // number of completed requests awaiting an IRQ injection
static mut VIRT_GSI: u32 = 10;         // GSI the virtio-mmio device is wired to (matches DSDT)
static mut VIRT_IRQ_VECTOR: u32 = 0;   // vector the guest programmed in IOAPIC for VIRT_GSI
static mut VIRT_INJ_OK: u32 = 0;       // virtio completion IRQs actually injected (diag)
static mut VIRT_INJ_BLOCK: u32 = 0;    // virtio completion IRQs deferred/blocked (diag)

/// Handle a virtio-mmio register access at offset `off` within the MMIO page. `is_write` +
/// `size`/`val` for writes. Returns the value for reads. Mirrors the virtio-mmio v2 spec.
unsafe fn virtio_mmio_access(rgn_va: usize, off: u64, is_write: bool, size: usize, val: u64) -> u64 {
    let mut rdval = 0u64;
    const L_SCRATCH_V: usize = 0x0FE07000;
    let mirror = |o: u64, v: u32| { core::ptr::write_volatile((rgn_va + L_SCRATCH_V + o as usize) as *mut u32, v); };
    match off {
        0x000 => { // MagicValue "virt"
            rdval = 0x74726976; // 'v','i','r','t'
        }
        0x004 => { rdval = 2; } // Version = 2 (modern)
        0x008 => { rdval = 2; } // DeviceID = 2 (block)
        0x00c => { rdval = 0x45415359; } // VendorID "EASY"
        0x010 => { rdval = if size >= 8 { VIRT_DEVFEAT } else if VIRT_FSEL == 0 { VIRT_DEVFEAT & 0xffff_ffff } else { (VIRT_DEVFEAT >> 32) & 0xffff_ffff }; } // DeviceFeatures (sel-dependent)
        0x014 => { if is_write { VIRT_FSEL = (val & 0xffff_ffff) as u32; let w = if VIRT_FSEL==0 { VIRT_DEVFEAT & 0xffff_ffff } else { (VIRT_DEVFEAT>>32)&0xffff_ffff }; mirror(0x010, w as u32); } } // DeviceFeaturesSel + mirror selected word to backing 0x010
        0x020 => { // DriverFeatures (low)
            if is_write { /* accept any */ }
        }
        0x024 => { if is_write { /* sel */ } }
        // --- virtio-mmio v2 register map (SDM: virtio spec 1.x §4.2.2) ---
        0x030 => { if is_write { VIRT_QSEL = (val & 0xffff_ffff) as u32; } else { rdval = VIRT_QSEL as u64; } } // QueueSel
        0x034 => { // QueueNumMax (RO)
            rdval = if VIRT_QSEL == 0 { VIRT_QNUM_MAX as u64 } else { 0 };
        }
        0x038 => { // QueueNum (RW)
            if is_write { VIRT_QNUM = (val & 0xffff_ffff) as u32; } else { rdval = VIRT_QNUM as u64; }
        }
        0x03c => { /* QueueAlign (legacy) / reserved */ }
        0x040 => { /* QueuePFN (legacy) / reserved */ }
        0x044 => { if is_write { VIRT_QREADY = (val & 1) as u32; } else { rdval = VIRT_QREADY as u64; } } // QueueReady
        0x050 => { if is_write { virtio_process_queue(rgn_va); } } // QueueNotify
        0x060 => { rdval = 1; } // InterruptStatus
        0x064 => { if is_write {} } // InterruptACK
        0x070 => { if is_write { VIRT_STATUS = val as u32; } else { rdval = VIRT_STATUS as u64; } } // Status
        0x080 => { if is_write { VIRT_QDESC = val; } else { rdval = VIRT_QDESC; } } // QueueDescLow
        0x084 => { if is_write { VIRT_QDESC = (VIRT_QDESC & 0xffff_ffff) | (val<<32); } } // QueueDescHigh
        0x090 => { if is_write { VIRT_QAVAIL = val; } else { rdval = VIRT_QAVAIL; } } // QueueDriver (avail) Low
        0x094 => { if is_write { VIRT_QAVAIL = (VIRT_QAVAIL & 0xffff_ffff) | (val<<32); } } // QueueDriver High
        0x0a0 => { if is_write { VIRT_QUED = val; } else { rdval = VIRT_QUED; } } // QueueDevice (used) Low
        0x0a4 => { if is_write { VIRT_QUED = (VIRT_QUED & 0xffff_ffff) | (val<<32); } } // QueueDevice High
        0x0fc => { rdval = 0; } // ConfigGeneration
        0x100 => { rdval = (DISK_SECTORS >= 1) as u64; } // Config: capacity low (sectors)
        0x104 => { rdval = (DISK_SECTORS >> 32) & 0xffff_ffff; }
        _ => { if is_write { } else { rdval = 0; } }
    }
    rdval
}

/// Decode a simple `mov`/`movzx` access to an absolute MMIO address and perform it, then advance
/// RIP. Handles the forms Linux's virtio-mmio driver uses: MOV r8/16/32/64 <-> moffs/mem, plus
/// imm->mem. We re-read the instruction bytes from guest memory at RIP.
// Total length of `opcode + ModRM [ +SIB] [ +disp]` given the ModRM byte (excludes prefixes).
fn modrm_len(b1: u8) -> usize {
    let md = (b1 >> 6) & 3;
    let rm = b1 & 7;
    let mut len = 2usize; // opcode + modrm
    if md != 3 && rm == 4 { len += 1; } // SIB
    if md == 1 { len += 1; } // disp8
    else if md == 2 { len += 4; } // disp32
    else if md == 0 && rm == 5 { len += 4; } // disp32 (rip-relative / absolute)
    len
}

unsafe fn handle_mmio_mov(rgn_va: usize, slot: usize, cr3: u64, rip: u64, gpa: u64) -> bool {
    let mut ipa = gva_to_gpa(rgn_va, cr3, rip);
    if ipa == u64::MAX {
        // Fallback: nokaslr kernel VA <-> phys is (va - KERNBASE); KERNBASE=0xffffffff80000000.
        ipa = rip.wrapping_sub(0xffff_ffff_8000_0000);
    }
    let base = rgn_va + (ipa as usize & 0x0fff_ffff);
    let mut b0 = core::ptr::read_volatile(base as *const u8);
    let mut pfx = 0usize;
    let mut rexw = false;
    // Skip REX prefix (0x40..0x4F); REX.W => 64-bit operand.
    if b0 & 0xf0 == 0x40 { rexw = (b0 & 0x08) != 0; pfx = 1; b0 = core::ptr::read_volatile((base+1) as *const u8); }
    let b1 = core::ptr::read_volatile((base+pfx+1) as *const u8);
    // Determine operand size + direction from common opcodes:
    //  88/r  mov r8, r/m8    8a/r  mov r/m8, r8
    //  89/r  mov r32/64, r/m  8b/r  mov r/m, r32/64
    //  c6/r  mov r/m8, imm8   c7/r  mov r/m32, imm32
    //  a2/a3 mov moffs, al/eax   a0/a1 mov al/eax, moffs
    let (is_write, size, reg_field, is_imm) = match b0 {
        0x88 => (true, 1usize, (b1>>3)&7, false),
        0x8a => (false, 1usize, (b1>>3)&7, false),
        0x89 => (true, if rexw {8} else {4}, (b1>>3)&7, false),
        0x8b => (false, if rexw {8} else {4}, (b1>>3)&7, false),
        0xc6 => (true, 1usize, 0u8, true),
        0xc7 => (true, if rexw {4} else {4}, 0u8, true),
        0xa0 => (false, 1usize, 0u8, false),
        0xa1 => (false, 4usize, 0u8, false),
        0xa2 => (true, 1usize, 0u8, false),
        0xa3 => (true, 4usize, 0u8, false),
        _ => return false,
    };
    // REX.W present? (0x48 prefix). We only look at the simple non-REX path here; Linux uses
    // 32-bit MMIO accesses for virtio-mmio, so size=4 is the common case.
    let off = gpa - VIRT_BASE;
    if is_write {
        let v = if is_imm {
            let imm_off = modrm_len(b1); // opcode+modrm[+sib+disp]
            if size == 1 { gread(rgn_va, rip + imm_off as u64, 1) } else { gread(rgn_va, rip + imm_off as u64, 4) }
        } else {
            e::vcpu_getgpr(slot, reg_field as u64) & (if size==1 {0xff} else if size==8 {!0u64} else {0xffff_ffff})
        };
        virtio_mmio_access(rgn_va, off, true, size, v);
        let ilen = (if is_imm { 2 + if size==1 {1} else {4} } else { modrm_len(b1) }) + pfx;
        e::vcpu_vmwrite(slot, 0x681e, rip + ilen as u64);
    } else {
        let v = virtio_mmio_access(rgn_va, off, false, size, 0);
        if size == 1 { let old = e::vcpu_getgpr(slot, reg_field as u64) & !0xffu64; e::vcpu_setgpr(slot, reg_field as u64, old | (v & 0xff)); }
        else if size==8 { e::vcpu_setgpr(slot, reg_field as u64, v); }
        else {
            e::vcpu_setgpr(slot, 0, v & 0xffff_ffff); // ioread32 -> EAX
            if reg_field != 0 { e::vcpu_setgpr(slot, reg_field as u64, v & 0xffff_ffff); }
        }
        let ilen = modrm_len(b1) + pfx;
        e::vcpu_vmwrite(slot, 0x681e, rip + ilen as u64);
    }
    true
}

const IOAPIC_BASE: u64 = 0xFEC0_0000;

/// Model one IOAPIC MMIO access (IOREGSEL @ +0x00, IOWIN @ +0x10). We keep a register file and
/// answer the IOAPIC ID/VER and the redirection table so FreeBSD's ioapic driver programs GSI 10
/// for virtio. When the guest writes a redirection-table low word, we record the VECTOR it chose
/// for that pin; virtio_completion then injects exactly that vector to signal block completion.
unsafe fn ioapic_access(rgn_va: usize, off: u64, is_write: bool, val: u32) -> u32 {
    let _ = rgn_va;
    if off < 0x10 {
        // IOREGSEL: only 8-bit index matters.
        if is_write { IOAPIC_SEL = val & 0xff; }
        return IOAPIC_SEL;
    }
    // IOWIN (offset 0x10).
    let idx = (IOAPIC_SEL & 0xff) as usize;
    if is_write {
        if idx < IOAPIC_REG.len() { IOAPIC_REG[idx] = val; }
        // DIAG (tag 0xBE, shown by the kernel log filter): log redirection-table writes.
        if idx >= 0x10 {
            e::log(0xBE20u64 | (((idx as u64) & 0xffff) << 16));
            e::log(0xBE21u64 | ((val as u64 & 0xffff) << 16));
        }
        // Redirection-table LOW word for pin n is index 0x10 + 2*n. Bits 0..7 = vector.
        if idx >= 0x10 && (idx & 1) == 0 {
            let pin = ((idx - 0x10) / 2) as u32;
            let vec = val & 0xff;
            // Remember the vector programmed for our virtio GSI so completion can inject it.
            if pin == VIRT_GSI && vec >= 0x20 && vec < 0xff {
                VIRT_IRQ_VECTOR = vec;
            }
        }
        val
    } else {
        match idx {
            0x00 => 0x00,        // IOAPIC ID
            0x01 => 0x0017_0011, // VER = v1.1, 24 pins (max redir 23)
            _ => if idx < IOAPIC_REG.len() { IOAPIC_REG[idx] } else { 0 },
        }
    }
}

/// Decode a MOV to the IOAPIC window at `gpa`, service it through ioapic_access, advance RIP.
unsafe fn handle_ioapic_mov(rgn_va: usize, slot: usize, cr3: u64, rip: u64, gpa: u64) -> bool {
    let mut ipa = gva_to_gpa(rgn_va, cr3, rip);
    if ipa == u64::MAX { ipa = rip.wrapping_sub(0xffff_ffff_8000_0000); }
    let base = rgn_va + (ipa as usize & 0x0fff_ffff);
    let b0r = core::ptr::read_volatile(base as *const u8);
    let (pfx, b0) = if b0r & 0xf0 == 0x40 { (1usize, core::ptr::read_volatile((base+1) as *const u8)) } else { (0usize, b0r) };
    let b1 = core::ptr::read_volatile((base+pfx+1) as *const u8);
    let (is_write, reg_field, is_imm, size) = match b0 {
        0x89 => (true, (b1>>3)&7, false, 4usize),
        0x8b => (false, (b1>>3)&7, false, 4usize),
        0xc7 => (true, 0u8, true, 4usize),
        _ => return false,
    };
    let off = gpa - IOAPIC_BASE;
    if is_write {
        let v = if is_imm {
            let imm_off = modrm_len(b1);
            gread(rgn_va, rip + imm_off as u64, 4) as u32
        } else {
            e::vcpu_getgpr(slot, reg_field as u64) as u32
        };
        ioapic_access(rgn_va, off, true, v);
        let ilen = (if is_imm { 2 + 4 } else { modrm_len(b1) }) + pfx;
        e::vcpu_vmwrite(slot, 0x681e, rip + ilen as u64);
    } else {
        let v = ioapic_access(rgn_va, off, false, 0);
        e::vcpu_setgpr(slot, 0, v as u64);
        if reg_field != 0 { e::vcpu_setgpr(slot, reg_field as u64, v as u64); }
        let ilen = modrm_len(b1) + pfx;
        e::vcpu_vmwrite(slot, 0x681e, rip + ilen as u64);
    }
    let _ = size;
    true
}


/// Read `n` bytes from guest physical `gpa` via the EPT identity region buffer.
unsafe fn gread(rgn_va: usize, gpa: u64, n: usize) -> u64 {
    let mut v = 0u64;
    for i in 0..n { v |= (core::ptr::read_volatile((rgn_va + ((gpa as usize) & 0x0fff_ffff) + i) as *const u8) as u64) << (i*8); }
    v
}
unsafe fn gwrite(rgn_va: usize, gpa: u64, n: usize, val: u64) {
    for i in 0..n { core::ptr::write_volatile((rgn_va + ((gpa as usize) & 0x0fff_ffff) + i) as *mut u8, ((val >> (i*8)) & 0xff) as u8); }
}

/// Process the virtqueue: for each newly-available descriptor chain, assume the first buffer is
/// a 16-byte virtio_blk_req header (type@0, sector@8), the second is the data buffer, the third
/// is a 1-byte status. Servicing READ and WRITE is enough to mount a rootfs.
unsafe fn virtio_process_queue(rgn_va: usize) {
    // Queue state is written by the guest directly into the RW backing page (L_SCRATCH_V); read it
    // from there (the globals are not updated because writes don't trap). Layout (virtio-mmio v2):
    //   0x038 QueueNum   0x044 QueueReady   0x080/0x084 QueueDesc   0x090/0x094 QueueDriver(avail)
    //   0x0a0/0x0a4 QueueDevice(used)
    const L_SCRATCH_V: usize = 0x0FE07000;
    let b = rgn_va + L_SCRATCH_V;
    let r32 = |off: usize| core::ptr::read_volatile((b + off) as *const u32) as u64;
    let qnum = r32(0x038) as u32;
    // Periodic state snapshot (cheap; every ~4096 polls) to see queue setup progress.
    VIRT_POLL_COUNT = VIRT_POLL_COUNT.wrapping_add(1);
    if VIRT_POLL_COUNT % 4096 == 0 {
        let dl = r32(0x080) | (r32(0x084) << 32);
        let av = r32(0x090) | (r32(0x094) << 32);
        let avidx = if av != 0 && av < 0x0fff_0000 { gread(rgn_va, av + 2, 2) } else { 0xffff };
        e::log(0xBE00u64 | ((((VIRT_POLL_COUNT as u64) & 0xffff) << 16)));
        e::log(0xBE01u64 | ((qnum as u64 & 0xffff) << 16));          // QueueNum
        e::log(0xBE02u64 | ((r32(0x044) as u64 & 0xffff) << 16));    // QueueReady
        e::log(0xBE03u64 | ((r32(0x070) as u64 & 0xffff) << 16));    // Status (0x070!)
        e::log(0xBE04u64 | ((dl & 0xffff) << 16));                   // desc lo
        e::log(0xBE05u64 | ((av & 0xffff) << 16));                   // avail lo
        e::log(0xBE06u64 | ((avidx & 0xffff) << 16));                // avail->idx
        e::log(0xBE07u64 | (((VIRT_LAST_AVAIL as u64) & 0xffff) << 16)); // our last avail
    }
    if qnum == 0 || (r32(0x044) & 1) == 0 { return; }
    let qdesc = r32(0x080) | (r32(0x084) << 32);
    let avail = r32(0x090) | (r32(0x094) << 32);
    let used  = r32(0x0a0) | (r32(0x0a4) << 32);
    if qdesc == 0 || avail == 0 || used == 0 { return; }
    let avail_idx = gread(rgn_va, avail + 2, 2) as u16;
    while (VIRT_LAST_AVAIL as u16) != avail_idx {
        let slot = (VIRT_LAST_AVAIL as u64) % (qnum as u64);
        let head = gread(rgn_va, avail + 4 + slot*2, 2) as u16;
        let mut statusp: u64 = 0;
        let mut total_len: u32 = 0;
        // STREAM the descriptor chain — no fixed array (a 2 MiB busybox read spans hundreds of
        // 4 KiB descriptors; a bounded array truncated it -> ENOEXEC). The virtio-blk request is:
        //   desc[0]            = header (type@0, sector@8)         -- device reads it
        //   desc[1..n-2]       = data buffers (F_NEXT set)         -- device writes (READ) / reads (WRITE)
        //   desc[n-1]          = 1-byte status (F_NEXT clear)      -- device writes 0
        // The terminal descriptor is exactly the one WITHOUT F_NEXT.
        let head_de = qdesc + head as u64 * 16;
        let hdr    = gread(rgn_va, head_de, 8);
        let hflags = gread(rgn_va, head_de+12, 2) as u16;
        let hnext  = gread(rgn_va, head_de+14, 2) as u16;
        let req_type = gread(rgn_va, hdr, 4) as u32;
        let sector   = gread(rgn_va, hdr+8, 8);
        const VIRTIO_BLK_T_IN: u32 = 0;
        const VIRTIO_BLK_T_OUT: u32 = 1;
        VIRT_REQ_COUNT = VIRT_REQ_COUNT.wrapping_add(1);
        if VIRT_REQ_COUNT <= 200 {
            e::log(0xBE40u64 | (((VIRT_REQ_COUNT as u64) & 0xffff) << 16));
            e::log(0xBE41u64 | ((req_type as u64 & 0xffff) << 16));
            e::log(0xBE42u64 | ((sector & 0xffff) << 16));
            e::log(0xBE43u64 | (((hflags as u64) & 0xffff) << 16));
            // DIAG: dump the FULL descriptor chain (addr/len/flags) for the first reads so we
            // can see INDIRECT descriptors (flags bit2 = 0x4) and multi-data-desc requests.
            if req_type == 0 && VIRT_REQ_COUNT <= 40 {
                let mut c2 = head as u64; let mut k = 0u32;
                loop {
                    if k > 12 { break; }
                    let de = qdesc + c2*16;
                    let a = gread(rgn_va, de, 8);
                    let l = gread(rgn_va, de+8, 4) as u32;
                    let fl= gread(rgn_va, de+12, 2) as u16;
                    let nx= gread(rgn_va, de+14, 2) as u16;
                    e::log(0xBE44u64 | (((k as u64) & 0xffff) << 16));
                    e::log(0xBE45u64 | ((a & 0xffff) << 16));
                    e::log(0xBE46u64 | ((l as u64 & 0xffff) << 16));
                    e::log(0xBE47u64 | (((fl as u64) & 0xffff) << 16)); // flags incl F_INDIRECT=0x4
                    if fl & 1 == 0 { break; }
                    c2 = nx as u64; k += 1;
                }
                e::log(0xBE4Fu64 | (((VIRT_REQ_COUNT as u64) & 0xffff) << 16)); // chain-end marker
            }
        }
        let src_base = DISK_VA + (sector as usize)*512;
        let dst_base = DISK_VA + (sector as usize)*512;
        // DIAG: detect reads that go past the end of the disk image (would read 0xCC poison from
        // adjacent memory). Disk byte length = DISK_SECTORS*512. Log the first out-of-range req.
        {
            let disk_bytes = (unsafe { DISK_SECTORS } as usize) * 512;
            if sector as usize * 512 >= disk_bytes || (sector as usize)*512 + 0x400 > disk_bytes {
                if VIRT_REQ_COUNT <= 400 {
                    e::log(0xBE50u64 | (((VIRT_REQ_COUNT as u64) & 0xffff) << 16));
                    e::log(0xBE51u64 | ((sector & 0xffff) << 16));
                    e::log(0xBE52u64 | (((sector>>16)&0xffff) << 16));
                }
            }
        }
        let mut off = 0usize;          // running byte offset into the disk image / payload
        statusp = 0;
        if hflags & 1 != 0 {
            let mut cur = hnext as u64;
            let mut guard = 0u32;
            loop {
                guard += 1; if guard > 65536 { break; }
                let de = qdesc + cur*16;
                let addr = gread(rgn_va, de, 8);
                let len  = gread(rgn_va, de+8, 4) as u32;
                let flags= gread(rgn_va, de+12, 2) as u16;
                let next = gread(rgn_va, de+14, 2) as u16;
                if flags & 1 == 0 {
                    // Terminal descriptor = status byte.
                    statusp = addr;
                    break;
                }
                let buf = rgn_va + ((addr as usize) & 0x0fff_ffff);
                let n = len as usize;
                if req_type == VIRTIO_BLK_T_IN {
                    // BOUNDS-SAFE read: bytes within the disk image come from the backing region;
                    // bytes past the end are ZERO. (Exec/readahead can read the last partial block
                    // or a tail sector past the image; copying raw adjacent memory leaked 0xCC
                    // poison into the page cache, which is why exec of /init failed ENOEXEC
                    // while an in-bounds userspace pread succeeded.)
                    let disk_bytes = (unsafe { DISK_SECTORS } as usize) * 512;
                    for i in 0..n {
                        let gpos = off + i;                 // byte offset into the disk from sector*512
                        let by = if gpos < disk_bytes {
                            core::ptr::read_volatile((src_base + gpos) as *const u8)
                        } else { 0u8 };
                        core::ptr::write_volatile((buf + i) as *mut u8, by);
                    }
                    // DIAG: full byte-for-byte compare disk payload vs what landed in the guest
                    // buffer for THIS descriptor. If any bytes differ, the scatter address is
                    // wrong. Log sector + first differing offset for any read with a mismatch
                    // (up to the first 40 requests). Tags: BE98=req,BE99=sector,BE9A=first_diff.
                    if VIRT_REQ_COUNT <= 40 {
                        let mut first = 0xffff_ffffu32;
                        for i in 0..n {
                            let dv = core::ptr::read_volatile((src_base + off + i) as *const u8);
                            let gv = core::ptr::read_volatile((buf + i) as *const u8);
                            if dv != gv { first = i as u32; break; }
                        }
                        if first != 0xffff_ffff {
                            e::log(0xBE98u64 | (((VIRT_REQ_COUNT as u64) & 0xffff) << 16));
                            e::log(0xBE99u64 | ((sector & 0xffff) << 16));
                            e::log(0xBE9Au64 | ((first as u64 & 0xffff) << 16));
                            e::log(0xBE9Bu64 | ((off as u64 & 0xffff) << 16));
                        }
                    }
                } else if req_type == VIRTIO_BLK_T_OUT {
                    for i in 0..n {
                        let by = core::ptr::read_volatile((buf + i) as *const u8);
                        core::ptr::write_volatile((dst_base + off + i) as *mut u8, by);
                    }
                } else if req_type == 11 {
                    // VIRTIO_BLK_T_GET_ID (FreeBSD calls this; "error getting device identifier:
                    // 5" = EIO because we never filled it). Copy a 20-byte serial into the data
                    // buffer (device writes here, F_WRITE set) so the ioctl succeeds.
                    let id = b"easyos-vda-0000000001"; // 21 bytes incl implicit; pad to n
                    for i in 0..n {
                        let by = if i < id.len() { id[i] } else { 0u8 };
                        core::ptr::write_volatile((buf + i) as *mut u8, by);
                    }
                }
                off += n;
                cur = next as u64;
            }
        }
        total_len = off as u32;
        // DIAG: log EVERY read request's sector and bytes-per-request, plus how many data
        // descriptors were seen. A read that copied 0 bytes (or fewer than expected) when the
        // guest expected data would explain 0xCC poison in the inode table.
        if VIRT_REQ_COUNT <= 64 {
            e::log(0xBE90u64 | (((VIRT_REQ_COUNT as u64) & 0xffff) << 16));
            e::log(0xBE91u64 | ((sector & 0xffff) << 16));
            e::log(0xBE92u64 | ((total_len as u64 & 0xffff) << 16));
            // RAW (unmasked) first-data-descriptor GPA, to detect >256MiB buffers that the
            // & 0x0fff_ffff mask would corrupt. Tags BE9C lo16, BE9D bits16-31, BE9E bits32-47.
            {
                let de = qdesc + hnext as u64 * 16;
                let rawaddr = gread(rgn_va, de, 8);
                e::log(0xBE9Cu64 | ((rawaddr & 0xffff) << 16));
                e::log(0xBE9Du64 | (((rawaddr>>16) & 0xffff) << 16));
                e::log(0xBE9Eu64 | (((rawaddr>>32) & 0xffff) << 16));
            }
            // POST-COPY: relocate the first data buffer's GPA is no longer in scope here, so
            // re-derive it from the header chain, then read inode2 mode (buf+0x80) + file_acl
            // (buf+0xE8) for the inode-table read (sector 0x88). This is what the GUEST sees.
            if sector == 0x968 {
                // /init's first data block: dump ELF header fields the kernel validates.
                let de = qdesc + hnext as u64*16;
                let a = gread(rgn_va, de, 8);
                let db = rgn_va + ((a as usize) & 0x0fff_ffff);
                let g32 = |o: usize| core::ptr::read_volatile((db+o) as *const u32);
                let g16 = |o: usize| core::ptr::read_volatile((db+o) as *const u16);
                e::log(0xBE95u64 | (((g32(0) as u64) & 0xffff)<<16));     // magic
                e::log(0xBE96u64 | (((g16(0x10) as u64) & 0xffff)<<16));  // e_type
                e::log(0xBE97u64 | (((g16(0x12) as u64) & 0xffff)<<16));  // e_machine
                e::log(0xBE98u64 | (((g16(0x36) as u64) & 0xffff)<<16));  // e_phentsize
                e::log(0xBE99u64 | (((g16(0x38) as u64) & 0xffff)<<16));  // e_phnum
            }
        }
        // DIAG: for GET_ID, log statusp (should be nonzero) and the status byte we write.
        if VIRT_REQ_COUNT <= 8 && req_type == 11 {
            e::log(0xBE48u64 | ((statusp & 0xffff) << 16));
            e::log(0xBE49u64 | ((((statusp>>32) & 0xffff)) << 16));
        }
        if statusp != 0 { core::ptr::write_volatile((rgn_va + ((statusp as usize) & 0x0fff_ffff)) as *mut u8, 0); }
        // DIAG: for GET_ID log the used->len we report (FreeBSD may validate it) and verify the
        // status byte we just wrote reads back 0.
        if VIRT_REQ_COUNT <= 8 && req_type == 11 {
            let sb = if statusp != 0 { core::ptr::read_volatile((rgn_va + ((statusp as usize) & 0x0fff_ffff)) as *const u8) } else { 0xee };
            e::log(0xBE4Au64 | ((total_len as u64 & 0xffff) << 16)); // used len
            e::log(0xBE4Bu64 | ((sb as u64 & 0xffff) << 16));        // status byte readback
            e::log(0xBE4Cu64 | ((head as u64 & 0xffff) << 16));      // head id
        }
        let used_slot = (gread(rgn_va, used+2, 2) as u16) as u64;
        gwrite(rgn_va, used + 4 + (used_slot % qnum as u64)*8, 4, head as u64);
        gwrite(rgn_va, used + 4 + (used_slot % qnum as u64)*8 + 4, 4, total_len as u64);
        // A request completed: bump the used-ring index.
        gwrite(rgn_va, used + 2, 2, used_slot.wrapping_add(1) as u64);
        // Set InterruptStatus (0x60) bit0 "used ring updated" IN THE BACKING PAGE. The virtio-mmio
        // page is EPT-mapped RW, so the guest's ISR reads 0x60 NATIVELY (no trap) — if we leave it
        // 0 the driver's vm_interrupt() returns IRQ_NONE and NEVER drains the used ring, so the
        // block request's wait_for_completion sleeps forever (the exact stall: one read, then idle).
        // The guest ACKs by writing InterruptACK (0x64) natively; we re-assert bit0 on each
        // completion, which is harmless (a stuck set bit just means the ISR always re-checks).
        core::ptr::write_volatile((b + 0x60) as *mut u32, 1u32);
        // Signal the completion interrupt; the main loop injects the learned vector.
        VIRT_IRQ_PENDING = VIRT_IRQ_PENDING.wrapping_add(1);
        VIRT_LAST_AVAIL = VIRT_LAST_AVAIL.wrapping_add(1);
    }
}

fn must_be_set(v: u64) -> u32 { v as u32 }
fn may_be_set(v: u64) -> u32 { (v >> 32) as u32 }
fn ctl(desired: u32, msr: u64) -> u32 { (desired | must_be_set(msr)) & may_be_set(msr) }

// ---- EPT entry flags (Intel SDM 28.2.3) ----
const EPT_R: u64 = 1 << 0;
const EPT_W: u64 = 1 << 1;
const EPT_X: u64 = 1 << 2;
const EPT_PS: u64 = 1 << 7; // page size (2MiB at PD level)

// x86 paging entry flags.
const P_PRESENT: u64 = 1 << 0;
const P_WRITE: u64 = 1 << 1;
const P_HUGE: u64 = 1 << 7;

#[inline]
unsafe fn wr(dst: usize, v: u64) { core::ptr::write_volatile(dst as *mut u64, v); }

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);
    // (diagnostic set later after rgn_pa known)

    let slot = match e::vcpu_create() {
        Some(s) => s,
        None => { e::log(FAIL | (1 << 16)); e::exit(1); }
    };

    // Region with physical base known (for EPT + guest tables + code).
    let rgn_slot = match e::find_region() {
        Some(s) => s,
        None => { e::log(FAIL | (2 << 16)); e::exit(1); }
    };
    let rgn_va = match e::region_map(rgn_slot) {
        Some(v) => v,
        None => { e::log(FAIL | (2 << 16)); e::exit(1); }
    };
    let rgn_pa = e::region_phys(rgn_slot);
    if rgn_pa == 0 || rgn_pa == u64::MAX { e::log(FAIL | (2 << 16)); e::exit(1); }
    // ---- virtio-mmio block device init ----
    // The kernel stashed the MMIO base @0x20 and disk capacity (512B sectors) @0x28 in the RAM
    // region, and granted the raw disk image as the 2nd SharedRegion cap (RAM is the 1st).
    unsafe {
        let vb = core::ptr::read_volatile((rgn_va + 0x1020usize) as *const u64);
        let sec = core::ptr::read_volatile((rgn_va + 0x1028usize) as *const u64);
        if vb != 0 && sec != 0 {
            VIRT_BASE = vb;
            DISK_SECTORS = sec;
            let dslot = e::find_cap_nth(e::CAP_REGION, 1);
            e::log(0xDEA4u64 | ((dslot.map(|s| s as u64).unwrap_or(0xffff)) & 0xffff) << 16);
            if let Some(dslot) = dslot {
                if let Some(dva) = e::region_map(dslot) { DISK_VA = dva; }
                DISK_PA = e::region_phys(dslot);
                e::log(0xDEA5u64 | (((DISK_PA) & 0xffff) << 16));
            }
            e::log(0xDEA0u64 | ((vb & 0xffff) << 16));
            e::log(0xDEA1u64 | (((vb>>16) & 0xffff) << 16));
            e::log(0xDEA2u64 | ((sec & 0xffff) << 16));
            // Seed the virtio config capacity (offsets 0x100/0x104) in the RW backing page so
            // virtio_blk_probe's capacity read succeeds (else probe fails -2/ENOENT).
            const L_SCRATCH_V: usize = 0x0FE07000;
            unsafe {
                let c = rgn_va + L_SCRATCH_V + 0x100;
                // virtio_blk_config: capacity(u64)@0, size_max(u32)@8, seg_max(u32)@12,
                // geometry@16(4 u8+pad), blk_size(u32)@20, ... Fill a full, sane config so probe
                // (which validates several fields) succeeds.
                core::ptr::write_volatile(c as *mut u32, (sec & 0xffff_ffff) as u32);
                core::ptr::write_volatile((c+4) as *mut u32, ((sec >> 32) & 0xffff_ffff) as u32);
                core::ptr::write_volatile((c+8) as *mut u32, 0);        // size_max (0 = no max)
                core::ptr::write_volatile((c+12) as *mut u32, 128);     // seg_max
                core::ptr::write_volatile((c+20) as *mut u32, 512);     // blk_size
                core::ptr::write_volatile((c+24) as *mut u32, 1);       // physical_block_exp =0? keep 0
                core::ptr::write_volatile((c+28) as *mut u32, 1);       // alignment_offset
                core::ptr::write_volatile((c+32) as *mut u32, 0);       // min_io_size
                core::ptr::write_volatile((c+36) as *mut u32, 1);       // opt_io_size
            }
            e::log(0xDEA3u64 | (((DISK_VA as u64) & 0xffff) << 16));
                e::log(0xDEA6u64 | ((((DISK_VA as u64)>>16) & 0xffff) << 16));
                e::log(0xDEA7u64 | ((((DISK_VA as u64)>>32) & 0xffff) << 16));
        }
    }


    // Fixed-offset layout within the region.
    // EPT structures live at the TOP of the region (0x7F00000 = 127 MiB), far
    // from Linux-usable RAM (~1..127 MiB) so Linux writes never corrupt them.
    // EPT structures live LOW (0x10000..), below the 1 MiB boot area, so the entire
    // Linux-usable RAM (1 MiB..128 MiB) is free for the decompressor's in-place
    // relocation of the compressed input above the 72 MiB output. (64 PTs = 256 KiB
    // fit in 0x10000..0x50000, clear of guest page tables at 0x4000-0x9000.)
    const EPT_PML4: usize = 0x0FF00000;
    const EPT_PDPT: usize = 0x0FF01000;
    const EPT_PD:   usize = 0x0FF02000;
    const EPT_PT:   usize = 0x0FF03000;
    const G_PML4:   usize = 0x4000;
    const G_PDPT:   usize = 0x5000;
    const G_PD:     usize = 0x6000;
    const G_PT:     usize = 0x7000;
    const G_CODE:   usize = 0x8000;
    const G_STACK:  usize = 0x9000;

    unsafe {
        // --- EPT: map guest-physical [0, 16 MiB) -> host physical rgn_pa.. using
        // 4 KiB pages. rgn_pa is only 4K-aligned (a 2MiB leaf would require 2MiB
        // alignment -> invalid), so use 4K leaves. One PT covers 2 MiB (512*4K),
        // so the PD needs 8 entries -> 8 PTs to span 16 MiB. PTs are 8 consecutive
        // pages at EPT_PT.. (the guest is 32-bit PG=0 here, so guest page tables
        // aren't used and this region space is free). ---
        const REGION_PAGES: usize = 65536; // 256 MiB guest RAM
        wr(rgn_va + EPT_PML4, (rgn_pa + EPT_PDPT as u64) | EPT_R | EPT_W | EPT_X);
        wr(rgn_va + EPT_PDPT, (rgn_pa + EPT_PD as u64) | EPT_R | EPT_W | EPT_X);
        let pt_base_off = EPT_PT; // 0x3000
        for pdi in 0..128usize {
            let pt_off = pt_base_off + pdi * 0x1000;
            wr(rgn_va + EPT_PD + pdi * 8, (rgn_pa + pt_off as u64) | EPT_R | EPT_W | EPT_X);
        }
        for i in 0..REGION_PAGES {
            let gpa = (i * 0x1000) as u64;
            let hpa = rgn_pa + gpa;
            let pdi = i / 512;
            let pti = i % 512;
            let pt_off = pt_base_off + pdi * 0x1000;
            wr(rgn_va + pt_off + pti * 8, hpa | EPT_R | EPT_W | EPT_X);
        }
        // Map the LAPIC MMIO page 0xFEE00000 (gpa) to a scratch page so the kernel's
        // early APIC base read/write doesn't EPT-fault (no real LAPIC in our guest).
        {
            let pm_i = 0usize; // PML4 idx 0 (all these MMIO bases are < 512GB)
            // Carve private tables at fixed free pages in the top area (above 254MiB RAM).
            const L_PDPT: usize = 0x0FE00000;
            const L_PD: usize = 0x0FE01000;
            const L_PT: usize = 0x0FE02000;     // LAPIC PT (PD idx for 0xFEE00000)
            const L_SCRATCH: usize = 0x0FE03000; // LAPIC backing
            const L_PT_IO: usize = 0x0FE04000;   // IOAPIC PT (PD idx for 0xFEC00000)
            const L_SCRATCH_IO: usize = 0x0FE05000; // IOAPIC backing
            // LAPIC 0xFEE00000 and IOAPIC 0xFEC00000 both live in PDPT idx 3 ([3G,4G)); they differ
            // in PD index by 1 (0x1F7 vs 0x1F6). One PD page holds both PT pointers.
            let base_l = 0xFEE00000u64;
            let base_i = 0xFEC00000u64;
            let pdpt_i = ((base_l >> 30) & 0x1ff) as usize;
            let pd_l = ((base_l >> 21) & 0x1ff) as usize;
            let pd_i = ((base_i >> 21) & 0x1ff) as usize;
            wr(rgn_va + EPT_PDPT + pdpt_i*8, (rgn_pa + L_PD as u64) | EPT_R | EPT_W | EPT_X);
            wr(rgn_va + L_PD + pd_l*8, (rgn_pa + L_PT as u64) | EPT_R | EPT_W | EPT_X);
            // IOAPIC (0xFEC00000) is left UNMAPPED in EPT (pd_i slot stays 0) so every access traps
            // to reason 48, where handle_ioapic_mov() models IOREGSEL/IOWIN + the redirection table.
            // This lets us LEARN the vector the guest programs for the virtio GSI so we can inject
            // the block-completion interrupt. (The LAPIC page stays mapped RW — the guest reads AND
            // writes it natively for its timer/EOI.)
            // IOAPIC mapped RW at 0xFEC00000 (identity). Trapping it broke FreeBSD's ioapic
            // version probe (reported v0.0). Keep it mapped so ioapic0 reads v1.1; we harvest the
            // guest's GSI->vector redirection from the RW backing page (see vector poll below).
            wr(rgn_va + L_PD + pd_i*8, (rgn_pa + L_PT_IO as u64) | EPT_R | EPT_W | EPT_X);
            // REAL LAPIC / IOAPIC device model. 1:1 physical backing pages the guest reads; writes
            // are serviced by our userspace model (see reason 48). Start RW so APIC init reads work;
            // the timer path injects interrupts on real TSC deadlines.
            let lapic_pte = (rgn_pa + L_SCRATCH as u64) | EPT_R | EPT_W | EPT_X;
            for k in 0..512usize { wr(rgn_va + L_PT + k*8, lapic_pte); }
            let ioapic_pte = (rgn_pa + L_SCRATCH_IO as u64) | EPT_R | EPT_W | EPT_X;
            for k in 0..512usize { wr(rgn_va + L_PT_IO + k*8, ioapic_pte); }
            // virtio-mmio: map gpa 0xF0000000 -> a RW backing page so the CPU performs guest reads
            // NATIVELY (no MOV decode / setgpr, which lost the value under nested VMX). Reads see
            // the seeded register file; writes land in the backing and the queue is polled each
            // preemption tick. Feature-select is emulated by always returning VIRTIO_F_VERSION_1 in
            // both feature words (0x010 low and high) so Linux's sel=0/1 reads both see bit32 set.
            {
                const L_PT_V: usize = 0x0FE06000;
                const L_SCRATCH_V: usize = 0x0FE07000;
                let base_v = 0xF0000000u64;
                let pd_v = ((base_v >> 21) & 0x1ff) as usize;
                wr(rgn_va + L_PD + pd_v*8, (rgn_pa + L_PT_V as u64) | EPT_R | EPT_W | EPT_X);
                let vpte = (rgn_pa + L_SCRATCH_V as u64) | EPT_R | EPT_W | EPT_X;
                for k in 0..512usize { wr(rgn_va + L_PT_V + k*8, vpte); }
                let vb2 = rgn_va + L_SCRATCH_V;
                let ws = |off: usize, v: u32| unsafe { core::ptr::write_volatile((vb2+off) as *mut u32, v) };
                ws(0x000, 0x74726976); // magic 'virt'
                ws(0x004, 2);          // version 2
                ws(0x008, 2);          // device id 2 (block)
                ws(0x00c, 0x45415359); // vendor 'EASY'
                ws(0x034, 256);        // QueueNumMax = 256 (virtio-mmio v2; guest then writes QueueNum @0x038)
                // DeviceFeatures low AND high both report VERSION_1 so either sel read sees it:
                // low word bit31? can't hold bit32. Instead report high word = 1 (VERSION_1) and ALSO
                // make low word = 1. Linux combines hi<<32|lo; but it reads a SINGLE 0x010 dword per
                // sel. Both reads return the same backing word here (no sel emulation), so make it
                // 0x1 -> lo=1, hi=1 -> combined 0x100000001 (VERSION_1 set). 
                ws(0x010, 1);          // features: both sel reads return 0x1 (bit0); hi<<32|lo keeps bit32? no...
                // Feature sel register and driver features ignored (backing). To guarantee bit32 we
                // ALSO need the high read to yield 1 at bit0 of the high word => value 1. Combined
                // (1<<32)|1 = VERSION_1. 
            }
            // Seed LAPIC registers: ID@0x20=0, VERSION@0x30=0x00170014, SVR@0xF0=0x1FF,
            // current-count@0x390. LVT timer@0x320, init-count@0x380, divide@0x3E0 are guest-written.
            let sb = rgn_va + L_SCRATCH;
            let seed = |off: usize, v: u32| unsafe { core::ptr::write_volatile((sb + off) as *mut u32, v) };
            seed(0x20, 0);           // APIC ID 0
            seed(0x30, 0x00170014);  // version
            seed(0xF0, 0x1FF);       // SVR: enabled, spurious 0xFF
            seed(0x390, 1);          // current count (nonzero so guest sees it running)
            // Seed IOAPIC: ID@0x00=0, VER@0x01=0x11 (v1.1, 24 pins), arbitration@0x02=0.
            let sbi = rgn_va + L_SCRATCH_IO;
            unsafe { core::ptr::write_volatile((sbi+0x00) as *mut u32, 0); }
            unsafe { core::ptr::write_volatile((sbi+0x10) as *mut u32, 0x0017_0011); }
            let _ = pm_i;
        }
        // Guest page tables live in the same region and are addressed by GPA =
        // region offset (they are within [0, 256KiB), covered by the EPT above).

        // --- Guest page tables: these are walked by the CPU as GUEST PHYSICAL
        // addresses through EPT. Their entries must therefore contain GPAs (region
        // OFFSETS like 0x5000), NOT host-physical (rgn_pa+...). Map guest-VA
        // [0,2MiB) -> GPA [0,2MiB) identity via a 2MiB huge page (GPA 0 is 2MiB
        // aligned). ---
        wr(rgn_va + G_PML4, (G_PDPT as u64) | P_PRESENT | P_WRITE);
        wr(rgn_va + G_PDPT, (G_PD as u64) | P_PRESENT | P_WRITE);
        // Identity-map the low 1 GiB with 2 MiB huge pages (512 PD entries) so the
        // direct-boot startup_64 and its early data/stack are all accessible before it
        // installs its own page tables.
        for i in 0..512usize {
            let pa = (i as u64) * 0x20_0000;
            wr(rgn_va + G_PD + i * 8, pa | P_PRESENT | P_WRITE | P_HUGE);
        }
        // HIGH-HALF map: kernel link VAs 0xffffffff80000000.. map to phys 0..1GiB so the
        // kernel's indirect calls to 0xffffffff8... resolve. PML4[511] -> a second PDPT
        // whose entry [510] points at the SAME G_PD (its PA=i*2MiB matches the high VA's
        // low 30 bits). Extra tables live at G_PDPT2 (0x5000+0x1000 unused area? use fixed
        // offsets below the guest page tables are at 0x4000-0x9000; carve new pages).
        const G_PDPT_HI: usize = 0xA000; // a free page after G_STACK(0x9000)
        wr(rgn_va + G_PML4 + 511*8, (G_PDPT_HI as u64) | P_PRESENT | P_WRITE);
        wr(rgn_va + G_PDPT_HI + 510*8, (G_PD as u64) | P_PRESENT | P_WRITE);
        let _ = G_PT;

        // --- "Kernel" payload loaded by the VMM at GPA 0x100000 (1 MiB), the place
        // a Linux bzImage would be loaded. This is a real mini-kernel image that
        // sets up its OWN stack (mov rsp,0x200000), calls a function (call/ret),
        // which computes sum 1..100 = 5050, stores it at 0x9000, then CPUID-exits.
        // Demonstrates the guest establishing its own runtime environment and using
        // function calls — the shape a real kernel entry uses. ---
{
            // pushf;push 0;popf;mov eax,0;cpuid;hlt  (no call) — entered at HIGH-HALF VA
            let probe = [0x9C,0x6A,0x00,0x9D,0xB8,0,0,0,0,0x0F,0xA2,0xF4];
            for (i,b) in probe.iter().enumerate() { core::ptr::write_volatile((rgn_va + G_CODE + i) as *mut u8, *b); }
        }
        const KERNEL_ENTRY: u32 = 0x100000;
        // If the kernel staged a Linux bzImage (its codestart begins with 0xFC =
        // CLD, the Linux decompressor), do NOT overwrite it with the test payload.
        let staged_first = unsafe { core::ptr::read_volatile((rgn_va + KERNEL_ENTRY as usize) as *const u8) };
        if staged_first != 0xFC {
            let code = [0xC7,0x05,0x00,0x00,0xC0,0x03,0x78,0x56,0x34,0x12,0x66,0xBA,0xF8,0x03,0xB0,0x36,0xEE,0xF4];
            for (i, b) in code.iter().enumerate() {
                core::ptr::write_volatile((rgn_va + KERNEL_ENTRY as usize + i) as *mut u8, *b);
            }
        }
        // VMM-provided input region: count=10 at 0xA000, data 10,20,...,100 at 0xA008..
        core::ptr::write_volatile((rgn_va + 0xA000) as *mut u32, 10);
        for i in 0..10u32 {

            core::ptr::write_volatile((rgn_va + 0xA008 + (i as usize) * 4) as *mut u32, (i + 1) * 10);
        }
    }

    // Capability MSRs.
    // Use the TRUE_* control MSRs (0x48D-0x490): the "allowed" low/high bits for a
    // real VMX driver, excluding the "must-be-1 when control is 0" default-1 bits.
    // These match what nested KVM expects more closely than the plain 0x481-0x484.
    // Detect PVH/BSD boot mode early (byte at guest GPA 0x1008 == 1). PVH needs the
    // 32->64-bit long-mode transition without the preemption timer disturbing it.
    let pvh_early = unsafe { core::ptr::read_volatile((rgn_va + 0x1008usize) as *const u8) } == 1;
    let pin_msr = e::vcpu_capmsr(slot, 0x48D);
    let pri_msr = e::vcpu_capmsr(slot, 0x48E);
    let exit_msr = e::vcpu_capmsr(slot, 0x48F);
    let entry_msr = e::vcpu_capmsr(slot, 0x490);
    let sec_msr = e::vcpu_capmsr(slot, 0x48b);

    // Execution controls WITHOUT EPT (nested KVM shadow-pages). HLT exiting +
    // ext-int exiting, 64-bit host & guest.
    let mut pri = ctl((1 << 31) | (1 << 7), pri_msr); // 2nd + HLT (NO CR3-load exiting: native CR3 stays in sync)
    let sec = ctl((1 << 1) | (1 << 7), sec_msr);        // enable EPT + unrestricted guest (32-bit prot, PG=0)
    let sec = (sec | must_be_set(sec_msr)) & may_be_set(sec_msr);
    pri = (pri | must_be_set(pri_msr)) & may_be_set(pri_msr);
    // Preemption timer: Linux needs it (idle driver ticks); PVH must NOT use it during the
    // 32->64-bit transition (it livelocks the stub: every exit is the timer at the same RIP).
    let pin = ctl(1 << 6, pin_msr); // preempt timer ON (needed to drive timer/MSR progress)
    let exi = ctl((1 << 9) | (1 << 20) | (1 << 21), exit_msr); // 64-bit host + save/load EFER
    let ent = ctl((1 << 9) | (1 << 15), entry_msr); // IA-32e

    let mut ok = true;
    ok &= e::vcpu_vmwrite(slot, CTL_PIN, pin as u64);
    ok &= e::vcpu_vmwrite(slot, 0x482e, 0x4000); // preempt timer
    ok &= e::vcpu_vmwrite(slot, CTL_PRIMARY, pri as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_SECONDARY, sec as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_EXIT, exi as u64);
    // ---- VMCS entry-MSR-load list for guest syscall MSRs (STAR/LSTAR/CSTAR/FMASK) ----
    // Placed in a DEDICATED untyped frame (NOT in the EPT-mapped region, so the
    // guest cannot touch it and it never overlaps EPT tables). Hardware loads the
    // guest's values on VM-entry -> the guest's `syscall` jumps to its OWN entry
    // with ZERO per-exit software cost and no contamination of easyos's host MSRs.
    ok &= e::vcpu_vmwrite(slot, CTL_ENTRY, ent as u64);
    // EPTP: EPT PML4 physical | (WB memory type 6) | (walk length 3) = bits 3-5=3.
    let eptp = (rgn_pa + EPT_PML4 as u64) | (3 << 3) | (6 << 0);
    ok &= e::vcpu_vmwrite(slot, CTL_EPTP, eptp);

    // Guest 64-bit long mode, flat segments.
    let ar_data: u64 = 0xC093;
    let ar_code: u64 = 0xA09B; // 64-bit L
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_LIMIT, 0xFFFF_FFFF);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_LIMIT, 0xFFFF_FFFF);
    ok &= e::vcpu_vmwrite(slot, GUEST_ES_LIMIT, 0xFFFF_FFFF);
    ok &= e::vcpu_vmwrite(slot, GUEST_SS_LIMIT, 0xFFFF_FFFF);
    ok &= e::vcpu_vmwrite(slot, GUEST_FS_LIMIT, 0xFFFF_FFFF);
    ok &= e::vcpu_vmwrite(slot, GUEST_GS_LIMIT, 0xFFFF_FFFF);
    ok &= e::vcpu_vmwrite(slot, GUEST_TR_LIMIT, 0x67);
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_AR, ar_code);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_ES_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_SS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_FS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_GS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_TR_AR, 0x8B); // present, 32-bit busy TSS (usable)
    ok &= e::vcpu_vmwrite(slot, 0x4820, 0x0001_0002); // GUEST_LDTR_AR unusable (bit16)
    // GUEST_VMCS_LINK_POINTER is a single 64-bit field (0x2800). Write ~0 (=
    // INVALID_GPA, "no linked VMCS"). Do NOT also write 0x2801 (its high 32 bits
    // as a separate field) — that split would leave the pointer as 0x00000000_ffffffff
    // instead of ~0, which KVM rejects as an invalid link pointer -> reason 33.
    ok &= e::vcpu_vmwrite(slot, 0x2800, 0xffff_ffff_ffff_ffff);
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_SEL, 0x8);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_SEL, 0x10);
    ok &= e::vcpu_vmwrite(slot, GUEST_ES_SEL, 0x10);
    ok &= e::vcpu_vmwrite(slot, GUEST_SS_SEL, 0x10);
    ok &= e::vcpu_vmwrite(slot, GUEST_FS_SEL, 0x10);
    ok &= e::vcpu_vmwrite(slot, GUEST_GS_SEL, 0x10);
    ok &= e::vcpu_vmwrite(slot, GUEST_TR_SEL, 0x18);
    ok &= e::vcpu_vmwrite(slot, 0x6814, 0); // GUEST_TR_BASE (KVM uses 0 for the dummy TSS)
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_BASE, 0);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_BASE, 0);
    // All other segment bases = 0 (VMCS default is 0, but be explicit).
    ok &= e::vcpu_vmwrite(slot, 0x6806, 0); // ES_BASE
    ok &= e::vcpu_vmwrite(slot, 0x680a, 0); // SS_BASE
    ok &= e::vcpu_vmwrite(slot, 0x680e, 0); // FS_BASE
    ok &= e::vcpu_vmwrite(slot, 0x6810, 0); // GS_BASE
    // LDTR: unusable, base 0, limit 0xffff (match working-KVM dump).
    ok &= e::vcpu_vmwrite(slot, 0x6812, 0);            // LDTR_BASE = 0
    ok &= e::vcpu_vmwrite(slot, 0x480c, 0xFFFF);        // LDTR_LIMIT
    ok &= e::vcpu_vmwrite(slot, 0x080c, 0);             // LDTR_SEL = 0
    // GUEST_IA32_DEBUGCTL = 0.
    ok &= e::vcpu_vmwrite(slot, 0x2802, 0);
    // Guest SYSENTER state — KVM's vmx_vcpu_reset always sets these; leaving them
    // as VMCS defaults is fine but be explicit. SYSENTER_CS=0, EIP=0, ESP=0.
    ok &= e::vcpu_vmwrite(slot, 0x482a, 0); // GUEST_SYSENTER_CS
    ok &= e::vcpu_vmwrite(slot, 0x6826, 0); // GUEST_SYSENTER_EIP
    ok &= e::vcpu_vmwrite(slot, 0x6824, 0); // GUEST_SYSENTER_ESP
    ok &= e::vcpu_vmwrite(slot, 0x6822, 0); // GUEST_PENDING_DBG_EXCEPTIONS
    ok &= e::vcpu_vmwrite(slot, 0x4828, 0); // GUEST_SMBASE
    // CR0: PE=1, PG=1 (long mode). Apply the SDM fixed bits correctly:
    //   cr0 = (desired | FIXED0) & FIXED1
    // where FIXED0 = bits that must be 1, FIXED1 = bits allowed to be 1 (all others
    // must be 0). NOTE: ANDing with FIXED1 (not "FIXED1 | ~0") is what clears
    // reserved bits that must be 0 — getting this wrong yields invalid guest state.
    // CR0 = PE(bit0) | NE(bit5) | PG(bit31). NE is REQUIRED by VMX (guest CR0.NE
    // must be 1) — omitting it is "invalid guest state" -> reason 33. The inner
    // working KVM reports CR0=0x80000021 (note bit5). 0x21 low bits = PE|NE.
    let cr0v = 0x8000_0021u64; // PE|NE|PG
    ok &= e::vcpu_vmwrite(slot, GUEST_CR0, cr0v);
    ok &= e::vcpu_vmwrite(slot, CTL_CR0_MASK, 0); // guest owns CR0 (native; VMX saves/restores on exit/entry)
    ok &= e::vcpu_vmwrite(slot, CTL_CR0_SHADOW, 0);
    // CR4: PAE (bit5, long mode) + VMXE (bit13). Under nested KVM the L2 guest is
    // itself in VMX operation, and nested_guest_cr4_valid requires
    // VMXON_CR4_ALWAYSON = X86_CR4_VMXE (bit13) to be SET. Omitting VMXE is exactly
    // what caused reason 33 (kvm_nested_vmenter_failed: !nested_guest_cr4_valid).
    let cr4v = (1u64 << 5) | (1u64 << 13); // PAE|VMXE
    ok &= e::vcpu_vmwrite(slot, GUEST_CR4, cr4v);
    // Nested KVM requires L2's CR4.VMXE (bit13) to be permanently set
    // (nested_guest_cr4_valid). Linux's own CR4 writes (e.g. `and 0x1060; mov cr4`)
    // deliberately clear VMXE, which would #GP. Make bit13 host-owned via the
    // CR4 guest/host mask + read-shadow so the guest can't clear it: effective
    // CR4 = (guest_cr4 & ~mask) | (host_cr4 & mask), and host CR4 has VMXE set.
    ok &= e::vcpu_vmwrite(slot, CTL_CR4_MASK, 1 << 13); // host-own VMXE
    ok &= e::vcpu_vmwrite(slot, 0x6006, 0); // CTL_CR4_SHADOW = 0
    // Guest CR3 = guest PML4 GPA (0x4000); EPT translates it to rgn_pa+0x4000.
    ok &= e::vcpu_vmwrite(slot, GUEST_CR3, G_PML4 as u64); // guest PML4 GPA (EPT translates)
    // Exception bitmap: trap #DE(0), #UD(6), #GP(13), #PF(14) and #AC(17) so a guest
    // fault reaches us as reason 0 with the vector (instead of silently triple-
    // faulting), letting us see what Linux trips on. We re-inject it afterwards.
    // PVH has no valid IDT yet during early 64-bit init, so a #PF/#GP would triple-fault
    // silently. Trap #PF(14) and #GP(13) for PVH so we can see the fault vector/RIP/error.
    // PVH: trap #PF(14) + #GP(13) so the FIRST fault surfaces with vector/error/GLA, then
    // REINJECT it into the guest's own IDT (faithful VMM behavior). This both gives us ground
    // truth and lets the guest's real #PF/#GP handler run instead of silently triple-faulting.
    let exc_bitmap: u32 = if pvh_early { (1u32 << 14) | (1u32 << 13) } else { 0 };
    // DIAG: trap #PF (vector 14) and reinject, to observe the recursive-fault chain.
    ok &= e::vcpu_vmwrite(slot, 0x4004, exc_bitmap as u64); // CTL_EXCEPTION_BITMAP
    // EFER: LME=1 and LMA=1. With the "IA-32e mode guest" entry control set, the
    // guest-state EFER.LMA must be 1 (SDM 26.3.1.4) — LMA=0 is invalid guest state.
    ok &= e::vcpu_vmwrite(slot, 0x2806, (1u64<<8)|(1u64<<10)); // LME|LMA
    // ---- PVH (32-bit protected mode) boot for BSD/ELF kernels ----
    // The kernel stages the ELF entry at GPA 0x1000 and sets byte 0x1008 = 1 to select
    // 32-bit protected mode (PVH, no paging, no long mode). This is the x86/HVM direct-boot
    // ABI NetBSD/FreeBSD microvm kernels use: EBX=start_info, flat 32-bit CS/DS.
    let mode_byte = unsafe { core::ptr::read_volatile((rgn_va + 0x1008usize) as *const u8) };
    e::log(0xDE62u64 | ((mode_byte as u64) << 16));
    let pvh32 = mode_byte == 1;
    if pvh32 {
        unsafe { PVH_MODE = true; }
        let si = unsafe { core::ptr::read_volatile((rgn_va + 0x1010usize) as *const u64) };
        // CR0 = PE|NE (no PG). CR4 = VMXE only (no PAE). EFER = 0 (no LME/LMA).
        ok &= e::vcpu_vmwrite(slot, GUEST_CR0, 0x31); // PE|ET|NE (match easyemu PVH: PE|ET; NE for VMX)
        ok &= e::vcpu_vmwrite(slot, GUEST_CR4, 1u64 << 13);
        ok &= e::vcpu_vmwrite(slot, 0x2806, 0); // EFER = 0
        // 32-bit code segment: L=0, D/B=1, G=1, present, type 0xB. AR = 0xC09B.
        ok &= e::vcpu_vmwrite(slot, GUEST_CS_AR, 0xC09Bu64);
        ok &= e::vcpu_vmwrite(slot, GUEST_CS_LIMIT, 0xFFFF_FFFF);
        // Entry control: clear IA-32e mode (bit9).
        let ent2 = e::vcpu_vmread(slot, CTL_ENTRY) & !(1u64 << 9);
        ok &= e::vcpu_vmwrite(slot, CTL_ENTRY, ent2);
        // EBX = start_info (PVH contract); RIP = ELF entry.
        let entry = unsafe { core::ptr::read_volatile((rgn_va + 0x1000usize) as *const u64) };
        ok &= e::vcpu_vmwrite(slot, GUEST_RIP, entry & 0xffff_ffff);
        e::vcpu_setgpr(slot, 3, si); // RBX = start_info
        // Match easyemu's PVH entry register state exactly: rsp/rbp/rsi = 0, rflags=2.
        // A stale rsp (leftover from the Linux path) can derail the tiny PVH trampoline before
        // it sets up its own stack, altering early per-CPU/pmap setup.
        ok &= e::vcpu_vmwrite(slot, GUEST_RSP, 0);
        e::vcpu_setgpr(slot, 4, 0); // RSP via GPR too
        e::vcpu_setgpr(slot, 5, 0); // RBP
        e::vcpu_setgpr(slot, 6, 0); // RSI
        ok &= e::vcpu_vmwrite(slot, GUEST_RFLAGS, 0x2);
        e::log(0xDE60u64 | ((entry & 0xffff) << 16));
        e::log(0xDE61u64 | ((si & 0xffff) << 16));
    }
    // GUEST_IA32_PAT: the architectural default. KVM always sets this; leaving it 0
    // is an invalid PAT value and can fail VM-entry when PAT is loaded/used.
    ok &= e::vcpu_vmwrite(slot, 0x2804, 0x0007_0406_0007_0406);
    ok &= e::vcpu_vmwrite(slot, GUEST_RFLAGS, 0x2);
    ok &= e::vcpu_vmwrite(slot, 0x681A, 0x400); // DR7
    ok &= e::vcpu_vmwrite(slot, GUEST_RSP, 0x3a03f48u64);
    ok &= e::vcpu_vmwrite(slot, GUEST_INTR, 0);
    ok &= e::vcpu_vmwrite(slot, GUEST_ACTIVITY, 0);
    ok &= e::vcpu_vmwrite(slot, 0x6816, 0); // GDTR base
    ok &= e::vcpu_vmwrite(slot, 0x4810, 0xFFFF); // GUEST_GDTR_LIMIT (must be >=7 for 64-bit)
    ok &= e::vcpu_vmwrite(slot, 0x6818, 0); // IDTR base
    ok &= e::vcpu_vmwrite(slot, 0x4812, 0xFFFF); // GUEST_IDTR_LIMIT
    // End-to-end VT-x capability self-test (independent of Linux): a tiny 64-bit
    // guest that writes 'M' to COM1 (PIO), executes CPUID (forces a VM-exit we
    // handle), then HLT. Proves VM-entry + guest MMIO/PIO + VM-exit + VMRESUME.
    const MECH_TEST: bool = false;
    if MECH_TEST {
        // guest code at G_CODE (rgn GPA 0x8000):
        //   mov dx,0x3f8 ; mov al,'M' ; out dx,al      ; serial 'M'
        //   mov eax,1 ; xor ecx,ecx ; cpuid             ; -> VM-exit reason 10
        //   mov dx,0x3f8 ; mov al,'D' ; out dx,al       ; serial 'D' (after resume)
        //   hlt                                          ; -> VM-exit reason 12
        let g: [u8; 24] = [
            0x66,0xBA,0xF8,0x03,       // mov dx,0x3f8
            0xB0,0x4D,                 // mov al,'M'
            0xEE,                      // out dx,al
            0xB8,0x01,0,0,0,           // mov eax,1
            0x31,0xC9,                 // xor ecx,ecx
            0x0F,0xA2,                 // cpuid
            0x66,0xBA,0xF8,0x03,       // mov dx,0x3f8
            0xB0,0x44,                 // mov al,'D'
            0xEE,                      // out dx,al
            0xF4,                      // hlt
        ];
        for (i,b) in g.iter().enumerate() { unsafe { core::ptr::write_volatile((rgn_va + G_CODE + i) as *mut u8, *b); } }
        ok &= e::vcpu_vmwrite(slot, GUEST_RIP, G_CODE as u64);
    } else {
        // Firecracker vmlinux: entry address was stashed by the kernel at guest GPA 0x1000.
        let entry = unsafe { core::ptr::read_volatile((rgn_va + 0x1000usize) as *const u64) };
        ok &= e::vcpu_vmwrite(slot, GUEST_RIP, entry);
        e::log(0xDE30u64 | ((entry & 0xffff) << 16));
        e::log(0xDE31u64 | (((entry >> 16) & 0xffff) << 16));
        e::log(0xDE32u64 | (((entry >> 32) & 0xffff) << 16));
    }

    if !ok {
        e::log(FAIL | (3 << 16));
        e::exit(1);
    }
    e::log(0xDE20); // all mechanism writes done from ring 3
    e::log(0xDE01); // VM-entry point reached (guest about to run)
    // Linux boot protocol: ESI must point at boot_params (zero page) at entry.
    e::vcpu_setesi(slot, 0x90000); // rsi = boot_params (Linux boot protocol)
    // Trap RTC/CMOS ports so we can emulate a stable time (no real RTC in the guest).
    e::vcpu_trapio(slot, 0x70, true);
    e::vcpu_trapio(slot, 0x71, true);
    e::vcpu_trapio(slot, 0x40, true);
    e::vcpu_trapio(slot, 0x41, true);
    e::vcpu_trapio(slot, 0x42, true);
    e::vcpu_trapio(slot, 0x43, true);
    if unsafe { PVH_MODE } { e::vcpu_trapio(slot, 0x61, true); }
    // NOTE: FS/GS/KERNEL_GS base MSRs stay INTERCEPTED. We keep the guest's values
    // in the Vcpu and the kernel loads/saves the physical KERNEL_GS_BASE around
    // vmx_enter so the guest's `swapgs` works without clobbering easyos's GS.

    // ---- Exit-dispatch loop: ALL policy lives here (NOVA-style). The kernel only
    // entered the guest, captured GPRs + exit reason + qual, and returned. We read
    // guest state, decide what to do, set guest GPRs / VMCS fields, and resume. ----
    // GPR indices (Intel order used by the get/set syscalls):
    const RAX: u64 = 0; const RCX: u64 = 1; const RDX: u64 = 2; const RBX: u64 = 3;
    let mut n = 0u32;
    // Exit ring: snapshot the last 32 exits' full guest-visible state. If the guest
    // dies without producing a subsequent exit, dumping this after the loop shows
    // exactly where it was and what its CS/RSP/GS looked like right before dying.
    const RING: usize = 32;
    let mut ring: [[u64;8]; RING] = [[0;8]; RING];
    let mut ring_i = 0usize;
    let mut spin_log = 0u64;
    let mut tsc_base = 0u64;
    let mut rtc_index = 0u8;
    let mut pit_divisor: u32 = 0x10000;
    let mut pit_read_lo: u8 = 0;
    let mut pit_tsc_at_prog: u64 = 0;
    let mut pit_div_first: bool = true;
    let mut pit_latch: u8 = 0; // 0=none, else channel mode for readback
    let mut pit_prog = false; // guest has programmed PIT channel 0 (IRQ0 timer)
    let mut io_log = 0u32;
    let mut tick_cnt = 0u32;
    let mut tsd_wr = 0u32;
    let mut cpuid_log = 0u32;
    let mut cnt_a = 0u32; let mut cnt_1f = 0u32; let mut cnt_20 = 0u32; let mut cnt_30 = 0u32; let mut cnt_48 = 0u32; let mut cnt_12 = 0u32; let mut cnt_oth = 0u32;
    let mut next_tick: u64 = 0;
    let mut exit_idx = 0usize;
    let mut pf_cnt = 0u32;
    let mut ridx = 0usize;
    let mut rdi_done = 0u64;
    let mut hlt = false;
    // pvclock: fill the guest's KVM pvclock_vcpu_time_info struct so its clocksource advances
    // without a periodic tick. Fields (little-endian, 32 bytes):
    //   u32 version; u32 pad0; u64 tsc_timestamp; u64 system_time; u32 tsc_to_system_mul;
    //   s8 tsc_shift; u8 flags; u8 pad[2];
    unsafe fn update_kvmclock(rgn_va: usize, gpa: u64) {
        if gpa == 0 || gpa >= 0x0fff_0000 { return; }
        // Current host TSC.
        let tsc: u64; core::arch::asm!("rdtsc", out("eax") _, out("edx") _, options(nostack));
        let tsc = { let lo: u32; let hi: u32; core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); ((hi as u64)<<32)|lo as u64 };
        // system_time = tsc (at 2.9GHz ~ ns via mul=1e9/2.9e9 scaled <<32). Use tsc_to_system_mul.
        // mul = (1e9 << 32) / tsc_hz, tsc_hz=2900e6.
        let mul: u32 = (((1_000_000_000u128) << 32) / 2_900_000_000u128) as u32;
        let base = rgn_va + gpa as usize;
        let w32 = |o: usize, v: u32| core::ptr::write_volatile((base+o) as *mut u32, v);
        let w64 = |o: usize, v: u64| core::ptr::write_volatile((base+o) as *mut u64, v);
        // pvclock contract (KVM): guest computes
        //   delta = (tsc - tsc_timestamp) [shifted]
        //   ns    = system_time + (delta * tsc_to_system_mul >> 32)
        // With tsc_timestamp=0 and system_time=0, ns = tsc * mul >> 32 (ns since boot), which is
        // exactly what a 1 GHz-quality clocksource needs. system_time must be 0 here (NOT raw TSC
        // ticks — that would add ticks-worth of ns on top of the delta and skew the clock ~3.9x).
        let _ = tsc;
        w64(8, 0);                   // tsc_timestamp = 0
        w64(16, 0);                  // system_time (ns at tsc_timestamp=0) = 0
        w32(24, mul);                // tsc_to_system_mul
        core::ptr::write_volatile((base+28) as *mut u8, 0u8); // tsc_shift = 0
        core::ptr::write_volatile((base+29) as *mut u8, 0u8); // flags = 0
        core::ptr::write_volatile((base+30) as *mut u8, 0u8);
        core::ptr::write_volatile((base+31) as *mut u8, 0u8);
        w32(0, 0);                   // version = 0 (even, stable)
    }
    let mut kc_tick = 0u32;
    // PVH LAPIC timer model: decrement current-count (0x390) from init-count (0x380) at a fixed
    // real rate so FreeBSD's DELAY()/TSC calibration sees a consistent time base.
    let lapic_off: usize = 0x0FE03000;
    let mut lapic_init_seen: u32 = 0;
    let mut lapic_base_tsc: u64 = 0;
    let mut lapic_fired: u32 = 0; // periods already delivered (for periodic LVT timer pacing)
    let mut last_tick_tsc: u64 = 0; // host TSC at the last delivered PVH timer tick (paced 100 Hz)
    // LAPIC bus frequency used to decrement the current-count register. FreeBSD's clockcalib
    // measures counts-per-timecounter-tick and then builds a wait target = start + ratio*period.
    // If our counter runs far SLOWER than real hardware relative to the TSC timecounter, that
    // ratio estimate balloons and the target overflows 32 bits -> the spin never terminates
    // (observed: target r13=0x5b5f81e189 with getcount only ~0x03xxxxxx). Use the same order of
    // magnitude qemu's emulated LAPIC uses (100 MHz bus) so the ratio is realistic. The auto-rearm
    // below keeps current_count from sticking at 0 (the earlier pinning bug).
    let lapic_bus_hz: u64 = 100_000_000;
    let host_tsc_hz: u64 = 2_900_000_000;
    let read_tsc = || -> u64 { let lo:u32; let hi:u32; unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); } ((hi as u64)<<32)|lo as u64 };
    for _ in 0..300000 {
        if unsafe { PVH_MODE } {
            // Long-mode reconcile: the PVH entry starts in 32-bit protected mode (IA-32e cleared).
            // When the guest later transitions to long mode (pmap trampoline: set CR0.PG + EFER.LME,
            // then lret to a 64-bit CS), the VMCS entry control MUST have IA-32e set and EFER.LMA=1
            // or the next VM-entry fails (invalid guest state -> triple fault). Reconcile per entry.
            let cr0 = e::vcpu_vmread(slot, 0x6800);
            let efer = e::vcpu_vmread(slot, 0x2806);
            let want64 = (cr0 & (1u64<<31)) != 0 && (efer & (1u64<<8)) != 0; // PG && LME
            let entc = e::vcpu_vmread(slot, CTL_ENTRY);
            if want64 {
                if entc & (1u64<<9) == 0 { e::vcpu_vmwrite(slot, CTL_ENTRY, entc | (1u64<<9)); }
                if efer & (1u64<<10) == 0 { e::vcpu_vmwrite(slot, 0x2806, efer | (1u64<<10)); } // set LMA
            } else {
                if entc & (1u64<<9) != 0 { e::vcpu_vmwrite(slot, CTL_ENTRY, entc & !(1u64<<9)); }
                if efer & (1u64<<10) != 0 { e::vcpu_vmwrite(slot, 0x2806, efer & !(1u64<<10)); } // clear LMA
            }
            let rd = |off: usize| -> u32 { unsafe { core::ptr::read_volatile((rgn_va + lapic_off + off) as *const u32) } };
            let wr = |off: usize, v: u32| { unsafe { core::ptr::write_volatile((rgn_va + lapic_off + off) as *mut u32, v) } };
            let init = rd(0x380);
            let lvt = rd(0x320);
            let periodic = (lvt & (1u32 << 17)) != 0;
            let masked   = (lvt & (1u32 << 16)) != 0;
            if init != lapic_init_seen { lapic_init_seen = init; lapic_base_tsc = read_tsc(); }
            if init != 0 {
                let now = read_tsc();
                let elapsed = (now.wrapping_sub(lapic_base_tsc) as u128 * lapic_bus_hz as u128 / host_tsc_hz as u128) as u64;
                let initv = init as u64;
                if elapsed < initv {
                    wr(0x390, (initv - elapsed) as u32);
                } else {
                    // ALWAYS re-arm (treat one-shot and periodic alike). FreeBSD/Fx programs the
                    // LAPIC timer and, after it expires, re-writes init-count 0x380 with the SAME
                    // value; since writes land natively in the backing page we can't see them, so
                    // `init != lapic_init_seen` stays false and the base never resets — leaving the
                    // count stuck at 0 and no further interrupts (dead callout wheel → mount root
                    // stalls). By re-arming every period we keep a live tick regardless, which is
                    // what a periodic callout needs.
                    let periods = if periodic { elapsed / initv } else { 1 };
                    let adv = ((periods * initv) as u128 * host_tsc_hz as u128 / lapic_bus_hz as u128) as u64;
                    lapic_base_tsc = lapic_base_tsc.wrapping_add(adv);
                    let rem = (now.wrapping_sub(lapic_base_tsc) as u128 * lapic_bus_hz as u128 / host_tsc_hz as u128) as u64;
                    wr(0x390, if rem < initv { (initv - rem) as u32 } else { init as u32 });
                    let svr = rd(0xF0);
                    let vec = (lvt & 0xff) as u64;
                    let guest_if = (e::vcpu_vmread(slot, 0x6820) & (1<<9)) != 0;
                    let idt_ok = e::vcpu_vmread(slot, 0x6818) != 0;
                    // Fire once per elapsed period (both modes) so a dead one-shot that relies on
                    // re-arm still ticks.
                    let should_fire = !masked && (svr & (1 << 8)) != 0 && guest_if && idt_ok
                        && vec >= 0x20 && vec < 0xff
                        && (periods as u32) != lapic_fired;
                    if should_fire {
                        e::vcpu_vmwrite(slot, 0x4016, 0x8000_0000u64 | vec);
                        lapic_fired = periods as u32;
                    }
                }
            }
        }
        // Reload the VMX preemption timer before EVERY entry: it is a one-shot that fires once
        // per VM-entry (it does not auto-reload from the field). If any non-52 exit resumes
        // without reloading it, the timer stays expired and never fires again -> the guest spins
        // forever with no VM-exits (the observed freeze). Rewriting each iteration guarantees a
        // periodic exit regardless of which exit reason occurred.
        // PVH (FreeBSD/NetBSD) early boot: DISABLE the preemption timer for the whole PVH guest so
        // no VM-exit interrupts the 32->64-bit pmap trampoline (clear PG -> set LME -> set CR3 ->
        // restore PG -> lret). A timer exit in that window makes long-mode reconcile force IA32E
        // off / reject the lret. PVH boot still exits frequently on CPUID/MSR/IO; once it settles
        // into steady state we could re-enable, but early boot must not be interrupted.
        e::vcpu_vmwrite(slot, 0x482e, 0x4000);
        let reason = e::vcpu_run(slot);
        n += 1;
        // Clear the VM-entry interruption-info field after each exit. Any interrupt we injected
        // on the previous iteration's tail has now been consumed by this entry. Under NESTED KVM
        // the hardware does NOT clear the L1 VMCS field (0x4016) after delivering to L2, so its
        // valid bit (31) stays set forever — which would make every later injection's
        // `bit31==0` guard fail and wedge the guest after its FIRST interrupt (observed: one disk
        // read, then infinite stall in wait_for_completion). Clearing here each exit guarantees a
        // fresh injection slot every iteration.
        e::vcpu_vmwrite(slot, 0x4016, 0);
        // Poll the virtio backing-page queue every exit: writes (queue addresses, avail idx, notify)
        // land in the RW backing page without trapping, so service them here each iteration.
        if unsafe { VIRT_BASE } != 0 { unsafe { virtio_process_queue(rgn_va); } }
        // Harvest the virtio GSI's IOAPIC redirection vector. The IOAPIC page is RW-mapped at
        // 0xFEC00000; IOREGSEL is at +0x00 and IOWIN at +0x10. When the guest programs the RTE
        // low word for our GSI it writes SEL=<0x10+2*gsi> then IOWIN=<vector|flags>. Snapshot the
        // (SEL,IOWIN) pair each exit; when SEL corresponds to a GSI-10 low word, remember vector.
        {
            let io = rgn_va + 0x0FE05000;
            let sel = unsafe { core::ptr::read_volatile((io + 0x00) as *const u32) } & 0xff;
            let win = unsafe { core::ptr::read_volatile((io + 0x10) as *const u32) };
            // DIAG: log every even-RTE (SEL,IOWIN) snapshot so we see what Linux programs.
            if sel >= 0x10 && (sel & 1) == 0 && win != 0 {
                e::log(0xBE60u64 | ((sel as u64 & 0xffff) << 16));
                e::log(0xBE61u64 | ((win as u64 & 0xffff) << 16));
            }
            // PIN 10 low word index = 0x10 + 2*10 = 0x24. Accept any even RTE index and record
            // the last low-word vector seen (harmless if another pin).
            if sel >= 0x10 && (sel & 1) == 0 {
                let v = win & 0xff;
                if v >= 0x20 && v < 0xff {
                    unsafe { VIRT_IRQ_VECTOR = v; }
                }
            }
        }
        // (Virtio completion IRQ is installed at the END of the match below, so the reason-52
        // timer arm cannot overwrite it. See the "FINAL word" block after the match.)
        unsafe { if KVMCLOCK_ON && (n % 8 == 0) { update_kvmclock(rgn_va, KVMCLOCK_GPA); } }
        let _ = kc_tick; kc_tick = kc_tick.wrapping_add(1);
        if n % 2000 == 0 {
            for kk in 0..8 {
                let idx = (ring_i + RING - 4 + kk) % RING;
                let r = ring[idx];
                if r[0]==0 { continue; }
                e::log(0xDA00u64|(((kk as u64)&0xffff)<<16));
                e::log(0xDA01u64|((r[0]&0xffff)<<16));
                e::log(0xDA02u64|((r[1]&0xffff)<<16));
                e::log(0xDA03u64|((r[2]&0xffff)<<16));
                e::log(0xDA04u64|((r[3]&0xffff)<<16)); e::log(0xDA05u64|(((r[3]>>16)&0xffff)<<16));
                e::log(0xDA06u64|((r[4]&0xffff)<<16)); e::log(0xDA07u64|(((r[4]>>16)&0xffff)<<16));
                e::log(0xDA0Au64|((r[6]&0xffff)<<16)); e::log(0xDA0Bu64|(((r[6]>>32)&0xffff)<<16));
                e::log(0xDA0Cu64|((r[7]&0xffff)<<16)); e::log(0xDA0Du64|(((r[7]>>32)&0xffff)<<16));
            }
        }
        {
            let cs = e::vcpu_vmread(slot, 0x0802) & 0xffff;
            let rip2 = e::vcpu_vmread(slot, 0x681e);
            let rsp2 = e::vcpu_vmread(slot, 0x681c);
            let gsv = e::vcpu_vmread(slot, 0x6810);
            ring[ring_i] = [n as u64, reason & 0xffff, cs, rip2, rsp2, gsv,
                            e::vcpu_exitinfo(slot,31) & 0xffff_ffff_ffff_ffff,   // phys GS at exit
                            e::vcpu_exitinfo(slot,32) & 0xffff_ffff_ffff_ffff];  // phys KGS at exit
            ring_i = (ring_i + 1) % RING;
        }
        if n <= 40 { e::log(0xC700u64 | (((n as u64) & 0xffff) << 16)); e::log(0xC701u64 | ((reason & 0xffff) << 16)); }
        // DIAG: once kvmclock is live and the guest is spinning (likely srcu), sample RFLAGS.IF +
        // IDTR/GDTR + guest RIP so we can tell whether interrupts are even enabled to be delivered.
        if n % 2000 == 0 && n > 3000 {
            let rf = e::vcpu_vmread(slot, 0x6820);
            let idtb = e::vcpu_vmread(slot, 0x6818);
            let gdtb = e::vcpu_vmread(slot, 0x6816);
            let gcs = e::vcpu_vmread(slot, 0x0802) & 0xffff;
            let grip = e::vcpu_vmread(slot, 0x681e);
            e::log(0xDB10u64|(((n as u64)&0xffff)<<16));
            e::log(0xDB11u64|((rf&0xffff)<<16));          // RFLAGS low (bit9 = IF)
            e::log(0xDB12u64|((gcs&0xffff)<<16));
            e::log(0xDB13u64|((idtb&0xffff)<<16)); e::log(0xDB14u64|(((idtb>>32)&0xffff)<<16));
            e::log(0xDB15u64|((grip&0xffff)<<16)); e::log(0xDB16u64|(((grip>>16)&0xffff)<<16));
            e::log(0xDB17u64|((gdtb&0xffff)<<16));
            let rcx = e::vcpu_getgpr(slot, 1);
            e::log(0xDB18u64|((rcx&0xffff)<<16)); e::log(0xDB19u64|(((rcx>>16)&0xffff)<<16)); e::log(0xDB1Au64|(((rcx>>32)&0xffff)<<16));
            let kcg = unsafe { KVMCLOCK_GPA };
            e::log(0xDB1Bu64|((kcg&0xffff)<<16)); e::log(0xDB1Cu64|(((kcg>>16)&0xffff)<<16));
            // Dump the first 16 bytes of the pvclock struct we maintain.
            if kcg != 0 && kcg < 0x0fff_0000 {
                let b0 = unsafe { core::ptr::read_volatile((rgn_va + kcg as usize) as *const u64) };
                let b1 = unsafe { core::ptr::read_volatile((rgn_va + kcg as usize + 8) as *const u64) };
                e::log(0xDB20u64|((b0&0xffff)<<16)); e::log(0xDB21u64|(((b0>>16)&0xffff)<<16));
                e::log(0xDB22u64|(((b0>>32)&0xffff)<<16)); e::log(0xDB23u64|(((b0>>48)&0xffff)<<16));
                e::log(0xDB24u64|((b1&0xffff)<<16)); e::log(0xDB25u64|(((b1>>16)&0xffff)<<16));
                let b2 = unsafe { core::ptr::read_volatile((rgn_va + kcg as usize + 16) as *const u64) };
                let b3 = unsafe { core::ptr::read_volatile((rgn_va + kcg as usize + 24) as *const u64) };
                e::log(0xDB26u64|((b2&0xffff)<<16)); e::log(0xDB27u64|(((b2>>16)&0xffff)<<16));
                e::log(0xDB28u64|(((b2>>32)&0xffff)<<16)); e::log(0xDB29u64|(((b2>>48)&0xffff)<<16));
                e::log(0xDB2Au64|((b3&0xffff)<<16)); e::log(0xDB2Bu64|(((b3>>16)&0xffff)<<16));
            }
        }
        if (n <= 6 || (n % 2000 == 0)) { let rp = e::vcpu_vmread(slot,0x681e); e::log(0xC800u64|(((n as u64)&0xffff)<<16)); e::log(0xC801u64|((reason&0xffff)<<16)); e::log(0xC802u64|((rp&0xffff)<<16)); e::log(0xC803u64|(((rp>>16)&0xffff)<<16)); }
        if reason == 0xFFFF || reason == u64::MAX {
            e::log(0xDEB0u64 | ((reason & 0xffff) << 16)); // raw return (0xFFFF=VMFAIL)
            e::log(0xDEB2u64 | ((e::vcpu_exitinfo(slot, 0) & 0xffff) << 16)); // instr-err (last_exit_qual)
            // VM-entry failed: report the VM-instruction-error (in exit_qual).
            // VM-entry failed. exitinfo(0) holds the VM-instruction-error stashed by
            // the trampoline (mechanism). Report it.
            let ie = e::vcpu_exitinfo(slot, 0);
            e::log(0xDEFFu64 | ((ie & 0xffff) << 16));
            break;
        }
        if n % 20000 == 0 { e::log(0xC900u64 | (((n/1000) as u64 & 0xffff) << 16)); e::log(0xC901u64 | ((reason & 0xffff) << 16)); e::log(0xC902u64 | ((e::vcpu_vmread(slot,0x681e) & 0xffff) << 16)); }
        if n == 200 {
            // scan ALL guest RAM for cpio magic '070701' (relocated initrd?)
            let mut found = 0u32; let mut faddr = 0u64;
            let mut a = 0x1000usize;
            while a < 0x10000000 {
                if unsafe { core::ptr::read_volatile((rgn_va + a) as *const u32) } == 0x30373037 {
                    found += 1; if faddr==0 { faddr = a as u64; }
                }
                a += 0x1000;
            }
            let img200 = unsafe { core::ptr::read_volatile((rgn_va + 0x90000 + 0x218) as *const u32) };
            let sz200  = unsafe { core::ptr::read_volatile((rgn_va + 0x90000 + 0x21c) as *const u32) };
            e::log(0xCF08u64 | (((img200 as u64) & 0xffff) << 16));
            e::log(0xCF09u64 | (((sz200 as u64) & 0xffff) << 16));
            e::log(0xCF10u64 | (((found as u64) & 0xffff) << 16));
            e::log(0xCF11u64 | ((faddr & 0xffff) << 16)); e::log(0xCF12 | (((faddr>>16)&0xffff)<<16));
            // dump 8 words around first hit
            if faddr != 0 {
                let mut i = 0;
                let mut a = faddr as usize - 16;
                while i < 8 {
                    let wv = unsafe { core::ptr::read_volatile((rgn_va + a) as *const u64) };
                    e::log((0xCF20u64 + i as u64) | ((wv & 0xffff) << 16));
                    e::log((0xCF30u64 + i as u64) | (((wv>>16)&0xffff) << 16));
                    e::log((0xCF40u64 + i as u64) | (((wv>>32)&0xffff) << 16));
                    a += 8; i += 1;
                }
            }
        }
        if n == 1 {
            let img = unsafe { core::ptr::read_volatile((rgn_va + 0x90000 + 0x218) as *const u32) };
            let sz  = unsafe { core::ptr::read_volatile((rgn_va + 0x90000 + 0x21c) as *const u32) };
            let ver = unsafe { core::ptr::read_volatile((rgn_va + 0x90000 + 0x206) as *const u16) };
            let flag= unsafe { core::ptr::read_volatile((rgn_va + 0x90000 + 0x1fe) as *const u16) };
            e::log(0xCF00u64 | (((img as u64) & 0xffff) << 16));
            e::log(0xCF01u64 | ((((img as u64)>>16)&0xffff) << 16));
            e::log(0xCF02u64 | (((sz as u64) & 0xffff) << 16));
            e::log(0xCF03u64 | (((ver as u64) & 0xffff) << 16));
            e::log(0xCF04u64 | (((flag as u64) & 0xffff) << 16));
        }
        let rip = e::vcpu_vmread(slot, 0x681e);
        match reason { 10=>{cnt_a+=1;} 31=>{cnt_1f+=1;} 32=>{cnt_20+=1;} 30=>{cnt_30+=1;} 48=>{cnt_48+=1;} 12=>{cnt_12+=1;} _=>{cnt_oth+=1;} }
        match reason {
            10 => {
                e::log(0xDE0A); // guest executed CPUID and VM-exited back to us
                // CPUID: leaf=EAX, subleaf=ECX (captured pre-exec). Run cpuid on the
                // host in ring 3, write EAX/EBX/ECX/EDX back, advance RIP by 2.
                let leaf = e::vcpu_getgpr(slot, RAX) as u32;
                let sub  = e::vcpu_getgpr(slot, RCX) as u32;
                let (mut a,mut b,mut c,mut d): (u32,u32,u32,u32);
                unsafe { core::arch::asm!("push rbx","cpuid","mov {ebx:e},ebx","pop rbx",
                    inout("eax") leaf => a, inout("ecx") sub => c, ebx = out(reg) b, out("edx") d); }
                // Hide the KVM hypervisor: clear CPUID.1:ECX bit31 (hypervisor present) so
                // Linux does not try kvmclock (which needs host MSRs our guest can't read).
                if leaf == 1 {
                    // Hypervisor-present bit31: SET for PVH so FreeBSD reads the KVM vendor leaf
                    // (0x40000000) and registers kvmclock — exactly the direct-KVM boot that
                    // reaches login. Linux keeps it clear (plain boot path, already green).
                    if unsafe { PVH_MODE } { c |= 1u32 << 31; } else { c &= !(1u32 << 31); }
                    c &= !(1u32 << 21); // x2APIC
                    c &= !(1u32 << 17); // PCID: nested VMX + PCID CR3/TLB semantics are
                                        // fragile; force non-PCID CR3 so context switches
                                        // do full CR3 reloads (avoids stale per-cpu %gs).
                    // Hide XSAVE(26)/OSXSAVE(27)/AVX(28): without a working XSETBV
                    // mechanism the guest's xstate init is inconsistent and panics in
                    // fpstate_reset. With these masked Linux uses the legacy FPU path.
                    c &= !(1u32 << 26);
                    c &= !(1u32 << 27);
                    c &= !(1u32 << 28);
                }
                if leaf == 1 && unsafe { PVH_MODE } { b = (b & 0x0000_ffff) | (1u32 << 16); }
                if leaf == 1 { e::log(0xDB50u64|(((d as u64)&0xffff)<<16)); }
                // Clear INVPCID (CPUID.7:0 EBX bit10): nested VMX here does not permit the
                // INVPCID instruction -> #UD in native_flush_tlb_global. Linux then uses
                // the legacy CR4.PGE TLB-flush path.
                if leaf == 7 && sub == 0 {
                    b &= !(1u32 << 10); // INVPCID (nested VMX #UD)
                    b &= !(1u32 << 0);  // FSGSBASE (rdfsbase/rdgsbase -> #UD in current_save_fsgs)
                    // LA57 (ECX bit 16): our EPT/workspace and guest bootstrap tables are
                    // 4-level only. Advertising 5-level paging makes FreeBSD take its
                    // `la57_trampoline` path (sets CR4.LA57, swaps CR3 mid-flight, and the
                    // EFER/CR3 sequence is very sensitive to our MSR exits) -> it installs a
                    // pmap whose PDE[4] is still 0 and triple-faults at pmap_bootstrap. Mask
                    // it so the guest uses the standard 4-level pmap path (as on non-LA57 KVM).
                    c &= !(1u32 << 16);
                }
                // Extended-topology leaves (0xB/0x1F): report "not present" (all zero) so
                // detect_extended_topology() terminates instead of looping on our values.
                if leaf == 0xb || leaf == 0x1f || leaf == 0x21 { a=0; b=0; c=0; d=0; }
                // Deterministic-cache leaf 4: we run a SINGLE vCPU, but the host CPUID passthrough
                // reports the L0 host's many cores in EAX[31:26] (cores-1). NetBSD's
                // x86_cpu_topology then builds bit masks from that count and divides by zero
                // (observed #DE at 0x8025a830). For PVH, report "no more caches" (EAX=0) so the
                // cache/topology enumeration terminates cleanly with a 1-core view.
                if leaf == 4 && unsafe { PVH_MODE } { a = 0; b = 0; c = 0; d = 0; }
                // Leaf 0x80000008: EAX[7:0]=physical addr bits, ECX[7:0]=NC (cores-1). Clamp NC to 0
                // (1 core) for PVH so the topology code sees a consistent single-core machine.
                if leaf == 0x8000_0008 && unsafe { PVH_MODE } { c &= !0xffu32; }
                if leaf == 0xd { a=0; b=0; c=0; d=0; } // no XSAVE state enumeration
                if leaf == 5 { a=0; b=0; c=0; d=0; } // no MONITOR/MWAIT (MWAIT doesn't VM-exit -> guest freeze)
                if leaf == 0x15 { a = 1; b = 100; c = 29_000_000; d = 0; } // TSC=29MHz*100=2.9GHz for all guests
                if leaf == 0x16 { a = 2900; b = 2900; c = 100; d = 0; } // base/max 2900MHz for all guests
                // Leaf 0x80000001 EDX bit27 = RDTSCP. Nested VMX here does not permit the
                // RDTSCP instruction; the delay_tsc alternative patches rdtsc->rdtscp when
                // the feature is advertised -> #UD. Mask it so plain rdtsc is used.
                if leaf == 0x80000001 { d &= !(1u32 << 27); }
                // Leaf 0x80000008 ECX bit3 = INVLPGB (AMD). Nested VMX blocks invlpgb
                // -> #UD in flush_tlb_kernel_range. Mask it (and bit4 RDPRU) so Linux
                // uses the legacy INVLPG path.
                if leaf == 0x80000008 { c &= !(1u32 << 3); c &= !(1u32 << 4); }
                // KVM paravirt: advertise the KVM signature + kvmclock. easyemu/CH do this so the
                // guest reads wall time from a shared pvclock struct (MSR) instead of depending on a
                // periodic timer tick — the exact wall that freezes jiffies at hung_task here.
                // Hypervisor CPUID: present the XEN signature ("XenVMMXenVMM"). PVH-booted
                // FreeBSD/NetBSD guests probe for it (leaf 0x40000000..0x4000feff) and take the
                // Xen/PVH path; a KVM signature made FreeBSD fall through to a broken branch
                // (jump to 0). Linux doesn't care (it uses its own boot_params path).
                // Hypervisor CPUID leaf. The verified direct-KVM boot of this exact FreeBSD
                // kernel presents the KVM signature and FreeBSD then uses kvmclock (1 GHz,
                // quality 975) as its primary timecounter -> correct TSC/LAPIC calibration ->
                // reaches login. Without any hypervisor, FreeBSD's TSC calibration fails in our
                // emulation and clockcalib spins forever. So for PVH guests we present KVM +
                // kvmclock (bit0 = CLOCKSOURCE, bit1 = CLOCKSOURCE2) exactly like qemu. Linux
                // keeps the no-signature leaf (it uses its own boot path and is already green).
                if leaf == 0x4000_0000 {
                    if unsafe { PVH_MODE } {
                        // Max hypervisor leaf MUST be >= 0x40000010 so FreeBSD's
                        // lapic_calibrate_timer takes the KVM "TSC frequency" fast path
                        // (`cmp hv_high,0x40000010; jb <statistical calibration>`) instead of the
                        // statistical calibration that fails under our emulation and spins.
                        a = 0x4000_0010;
                        b = 0x4b4d_564b;                     // "KVMK"
                        c = 0x564b_4d56;                     // "VMKV"
                        d = 0x0000_004d;                     // "M"
                    } else {
                        a = 0; b = 0; c = 0; d = 0;
                    }
                }
                // KVM CPUID leaf 0x40000010: TSC frequency (EAX, kHz) and LAPIC bus frequency
                // (EBX, kHz). FreeBSD uses this to program the LAPIC timer directly instead of
                // measuring it. Match the TSC we advertise via 0x15/0x16 (2.9 GHz) and a 100 MHz
                // LAPIC bus (what qemu's emulated LAPIC reports), so calibration is skipped.
                if leaf == 0x4000_0010 {
                    if unsafe { PVH_MODE } {
                        a = 2_900_000;   // TSC 2.9 GHz in kHz
                        b = 100_000;     // LAPIC bus 100 MHz in kHz
                        c = 0; d = 0;
                    } else { a = 0; b = 0; c = 0; d = 0; }
                }
                if leaf == 0x4000_0001 {
                    if unsafe { PVH_MODE } {
                        a = 0x3; // KVM_FEATURE_CLOCKSOURCE | KVM_FEATURE_CLOCKSOURCE2 (kvmclock)
                    } else { a = 0; }
                    b = 0; c = 0; d = 0;
                }
                // Xen leaves are NOT presented (FreeBSD must not take a Xen hypercall path; it
                // boots as native PVH via hvm_start_info and only uses KVM for timekeeping).
                if leaf == 0x4000_0002 { a = 0; b = 0; c = 0; d = 0; }
                if leaf == 0x4000_0003 { a = 0; b = 0; c = 0; d = 0; }
                e::vcpu_setgpr(slot, RAX, a as u64);
                e::vcpu_setgpr(slot, RBX, b as u64);
                e::vcpu_setgpr(slot, RCX, c as u64);
                e::vcpu_setgpr(slot, RDX, d as u64);
                e::vcpu_vmwrite(slot, 0x681e, rip + 2);
            }
            31 => {
                let msr = e::vcpu_getgpr(slot, RCX) as u32;
                let val = match msr {
                    0x10 => { // TSC: return an advancing counter so delay/time loops progress
                        tsc_base = tsc_base.wrapping_add(1000);
                        tsc_base
                    }
                    0x1b => { // IA32_APIC_BASE: report xAPIC enabled at 0xFEE00000
                        e::log(0xDB51u64|(((n as u64)&0xffff)<<16));
                        0x0000_0000_fee0_0900u64
                    }
                    // Guest-owned MSRs: RDMSR must return the GUEST's value, not easyos's host
                    // MSR (the old fallthrough corrupted FreeBSD, which read-modify-writes these
                    // during per-CPU/EFER setup). EFER/GS_BASE/FS_BASE live in VMCS guest fields;
                    // KERNEL_GS_BASE + the SYSCALL MSRs have no VMCS field and use our shadow.
                    // Linux relies on the passthrough path below, so this only affects PVH.
                    0xc0000080 => e::vcpu_vmread(slot, 0x2806), // EFER (guest field)
                    0xc0000100 => e::vcpu_vmread(slot, 0x680e), // FS_BASE (guest field)
                    0xc0000101 => e::vcpu_vmread(slot, 0x6810), // GS_BASE (guest field)
                    0xc0000102 => unsafe { G_KGS },              // KERNEL_GS_BASE (shadow)
                    0xc0000081 => unsafe { G_STAR },
                    0xc0000082 => unsafe { G_LSTAR },
                    0xc0000083 => unsafe { G_CSTAR },
                    0xc0000084 => unsafe { G_FMASK },
                    _ => e::msr_read(msr),
                };
                e::vcpu_setgpr(slot, RAX, val & 0xffff_ffff);
                e::vcpu_setgpr(slot, RDX, (val >> 32) & 0xffff_ffff);
                e::vcpu_vmwrite(slot, 0x681e, rip + 2);
            }
            32 => {
                let msrw = e::vcpu_getgpr(slot, RCX) as u32;

                if msrw==0xc0000081||msrw==0xc0000082||msrw==0xc0000084 { e::log(0xCB91u64 | (((n as u64)&0xffff) << 16)); e::log(0xCB92u64 | (((msrw as u64)&0xffff) << 16)); }
                if msrw == 0x4b56_4d00 {
                    // MSR_KVM_WALL_CLOCK_NEW: EAX:EDX = GPA of pvclock_wall_clock. Fill it.
                    let gpa = (e::vcpu_getgpr(slot, RAX) & 0xffff_ffff)
                            | ((e::vcpu_getgpr(slot, RDX) & 0xffff_ffff) << 32);
                    if gpa != 0 && gpa < 0x0fff_0000 {
                        let base = rgn_va + gpa as usize;
                        unsafe {
                            core::ptr::write_volatile(base as *mut u32, 1u32);      // version
                            core::ptr::write_volatile((base+4) as *mut u32, 0u32);  // sec
                            core::ptr::write_volatile((base+8) as *mut u32, 0u32);  // nsec
                        }
                    }
                }
                if msrw == 0x4b56_4d01 {
                    // MSR_KVM_SYSTEM_TIME_NEW: EAX:EDX = GPA | enable(bit0). Record it; we fill the
                    // pvclock struct on each exit.
                    let gpa = (e::vcpu_getgpr(slot, RAX) & 0xffff_ffff)
                            | ((e::vcpu_getgpr(slot, RDX) & 0xffff_ffff) << 32);
                    unsafe { KVMCLOCK_GPA = gpa & !0x1; KVMCLOCK_ON = (gpa & 0x1) != 0; }
                }
                if msrw == 0x6e0 {
                    tsd_wr += 1;
                    let dl = (e::vcpu_getgpr(slot, RAX) & 0xffff_ffff) | ((e::vcpu_getgpr(slot, RDX) & 0xffff_ffff) << 32);
                    unsafe { TSC_DEADLINE = dl; }
                    let lvt = unsafe { core::ptr::read_volatile((rgn_va + 0x0FE03000 + 0x320) as *const u32) };
                    e::log(0xDD00u64|(((n as u64)&0xffff)<<16));
                    e::log(0xDD01u64|((lvt as u64 & 0xffff)<<16));
                    e::log(0xDD02u64|(((lvt as u64>>16)&0xffff)<<16));
                }
                if msrw == 0xc0000082 || msrw == 0xc0000081 || msrw == 0xc0000084 { e::log(0xCB90u64 | (((msrw as u64) & 0xffff) << 16)); }
                // WRMSR: index=ECX, value=EAX:EDX. EFER -> VMCS guest EFER (keep LMA);
                // GS/FS/KERNEL_GS base -> VMCS guest fields; others emulated (no host write).
                let msr = e::vcpu_getgpr(slot, RCX) as u32;
                let val = (e::vcpu_getgpr(slot, RAX) & 0xffff_ffff)
                        | ((e::vcpu_getgpr(slot, RDX) & 0xffff_ffff) << 32);
                match msr {
                    0xc0000080 => { // EFER: write VMCS guest EFER (keep LMA hw-owned)
                        let cur = e::vcpu_vmread(slot, 0x2806);
                        let new = (cur & (1 << 10)) | (val & !(1u64 << 10));
                        e::vcpu_vmwrite(slot, 0x2806, new);
                        // PVH long-mode entry: the guest sets EFER.LME, then CR0.PG, then far-jumps
                        // to a 64-bit CS. IA-32e entry control must be 1 ONLY when CR0.PG is also 1
                        // (IA32E=1 while PG=0 is invalid guest state -> reason 33). The kernel's
                        // run() reconcile derives this from the guest's own state each entry, so we
                        // only need to pre-set it here when the guest has ALREADY enabled paging at
                        // the moment of this WRMSR (avoids a stale entry-control value).
                        if unsafe { PVH_MODE } && (new & (1u64<<8)) != 0 {
                            let cr0 = e::vcpu_vmread(slot, 0x6800);
                            let entc = e::vcpu_vmread(slot, CTL_ENTRY);
                            if (cr0 & (1u64<<31)) != 0 {
                                if entc & (1u64<<9) == 0 { e::vcpu_vmwrite(slot, CTL_ENTRY, entc | (1u64<<9)); }
                            } else if entc & (1u64<<9) != 0 {
                                e::vcpu_vmwrite(slot, CTL_ENTRY, entc & !(1u64<<9));
                            }
                        }
                    }
                    0xc0000101 => { // GS_BASE: VMCS guest field (hardware save/restore)
                        e::vcpu_vmwrite(slot, 0x6810, val);
                        e::vcpu_setmsrshadow(slot, 0, val);
                    }
                    0xc0000102 => { // KERNEL_GS_BASE: write the PHYSICAL MSR (no VMCS
                        // field). easyos never touches KERNEL_GS_BASE, so it persists
                        // across exits and the guest's swapgs sees the right value.
                        unsafe { G_KGS = val; }
                        e::vcpu_setmsrshadow(slot, 1, val);
                        e::msr_write(0xc0000102, val);
                    }
                    0xc0000100 => { // FS_BASE
                        e::vcpu_vmwrite(slot, 0x680e, val);
                        e::vcpu_setmsrshadow(slot, 2, val);
                    }
                    // syscall MSRs: the guest owns the hardware ones (easyos userland
                    // enters via int 0x80, not syscall, so host LSTAR/STAR are unused).
                    // Write ALL FOUR syscall MSRs to the PHYSICAL hardware MSRs. SYSCALL
                    // reads LSTAR/STAR/FMASK; SYSRET reads STAR (CS/SS selectors) and also
                    // needs the hardware STAR, not just the entry-load list. Writing only
                    // the list left hardware STAR=0 -> SYSRET returned to garbage selectors
                    // -> #GP -> bad kernel stack -> task stack guard page.
                    0xc0000081 => { unsafe { G_STAR = val; } e::vcpu_setmsrshadow(slot, 3, val); unsafe { if MSR_LIST_VA!=0 { core::ptr::write_unaligned((MSR_LIST_VA+0+8) as *mut u64, val); } } } // STAR
                    0xc0000082 => { unsafe { G_LSTAR = val; } e::vcpu_setmsrshadow(slot, 4, val); e::msr_write(0xc0000082, val); unsafe { if MSR_LIST_VA!=0 { core::ptr::write_unaligned((MSR_LIST_VA+16+8) as *mut u64, val); } } } // LSTAR
                    0xc0000083 => { unsafe { G_CSTAR = val; } e::vcpu_setmsrshadow(slot, 5, val); unsafe { if MSR_LIST_VA!=0 { core::ptr::write_unaligned((MSR_LIST_VA+32+8) as *mut u64, val); } } } // CSTAR
                    0xc0000084 => { unsafe { G_FMASK = val; } e::vcpu_setmsrshadow(slot, 6, val); unsafe { if MSR_LIST_VA!=0 { core::ptr::write_unaligned((MSR_LIST_VA+48+8) as *mut u64, val); } } } // FMASK
                    _ => {
                        // Other MSRs: emulate read-back only (writing host MSRs from a
                        // guest is unsafe and usually wrong). Store nothing for now.
                    }
                }
                e::vcpu_vmwrite(slot, 0x681e, rip + 2);
            }
            28 => {
                // CR access. exit_qual: cr=bits0-3, access=bits4-5, reg=bits8-11.
                let q = e::vcpu_exitinfo(slot, 0);
                let cr = q & 0xf;
                let access = (q >> 4) & 0x3;
                let reg = (q >> 8) & 0xf;
                // MOV to control register (access==0). CR4 always applies (+VMXE for nested).
                // CR0/CR3 are only relevant to the PVH 32->64-bit transition; handle them only
                // in PVH mode so Linux's CR management is untouched.
                // Only CR4 writes are trapped (VMXE mask). CR0/CR3 update natively (no exiting),
                // so the VMCS guest CR0/CR3 stay in sync via VMX save/restore. Emulating CR3 by
                // reading the GPR was unreliable (stale register) and broke the pmap switch.
                if access == 0 && cr == 4 {
                    let val = e::vcpu_getgpr(slot, reg);
                    e::vcpu_vmwrite(slot, 0x6804, val | (1u64 << 13));
                }
                let ilen = { let l = e::vcpu_vmread(slot, 0x440c) & 0xf; if l == 0 { 3 } else { l } };
                e::vcpu_vmwrite(slot, 0x681e, rip + ilen as u64);
            }
            12 => { // HLT
                e::log(0xDE02u64 | (12u64 << 16));
                // Treat HLT as a NO-OP: advance RIP past the 1-byte HLT and keep the guest
                // RUNNABLE. Under nested VMX a real HLT puts the L1 vCPU into a halted state
                // where our one-shot preemption timer does not fire, so the guest stops issuing
                // VM-exits and freezes (observed: heartbeat n%50000 never reached). By making HLT
                // a nop the guest busy-polls its idle loop instead, so the preemption timer keeps
                // producing exits and we can deliver timer interrupts. Also drop a pending timer
                // interrupt so an idle guest advances its jiffies.
                // PVH (FreeBSD): the guest's LAPIC timer is delivered from the reason-52 path, so
                // HLT must be a PURE nop — do NOT also inject an interrupt here. Injecting on the
                // HLT exit (right after the skip) put the VMCS into an invalid entry state and the
                // very next VM-entry failed with reason 33. Linux (non-PVH) keeps the injection,
                // which its jiffies path relies on.
                if !unsafe { PVH_MODE } {
                    let lvt = unsafe { core::ptr::read_volatile((rgn_va + 0x0FE03000 + 0x320) as *const u32) };
                    let vec = (lvt & 0xff) as u64;
                    let wake = if vec >= 0x20 && vec < 0xff { vec } else { 0x20 };
                    let if_on = (e::vcpu_vmread(slot, 0x6820) & (1<<9)) != 0;
                    if if_on { e::vcpu_vmwrite(slot, 0x4016, 0x8000_0000u64 | wake); }
                }
                e::vcpu_vmwrite(slot, 0x681e, rip + 1); // skip the HLT byte; stay runnable
                hlt = true;
            }
            2 => { // triple fault
                let cr3 = e::vcpu_vmread(slot, 0x6802);
                let cr0 = e::vcpu_vmread(slot, 0x6800);
                let rip = e::vcpu_vmread(slot, 0x681e);
                // Walk the guest's own 4-level tables for the fault RIP VA (using cr3) to see if the
                // page is present. rip here = 0xffff80941fbc (note only 32 high bits set).
                let cr4 = e::vcpu_vmread(slot, 0x6804);
                e::log(0xDE91u64 | (((n as u64) & 0xffff) << 16));
                e::log(0xE100u64 | ((cr3 & 0xffff) << 16)); e::log(0xE101 | (((cr3>>16)&0xffff)<<16)); e::log(0xE102 | (((cr3>>32)&0xffff)<<16));
                e::log(0xE103u64 | ((cr0 & 0xffff) << 16));
                e::log(0xE107u64 | (((cr0>>16)&0xffff) << 16)); // CR0 bit31 (PG) lives here
                e::log(0xE108u64 | ((cr4 & 0xffff) << 16)); e::log(0xE109 | (((cr4>>16)&0xffff)<<16)); // CR4 (LA57=bit12, PAE=bit5)
                // Read the actual instruction bytes at the computed physical address of RIP
                // (via the guest's own page walk) to confirm what the CPU is fetching.
                {
                    let c = cr3 & !0xfffu64;
                    let rdw = |g: u64| -> u64 { unsafe { core::ptr::read_volatile((rgn_va + (g as usize & 0x0fff_ffff)) as *const u64) } };
                    let i4=((rip>>39)&0x1ff) as u64; let i3=((rip>>30)&0x1ff) as u64; let i2=((rip>>21)&0x1ff) as u64; let i1=((rip>>12)&0x1ff) as u64;
                    let e4=rdw(c+i4*8);
                    let mut phys: u64 = u64::MAX;
                    if e4&1!=0 {
                        let e3=rdw((e4&0xf_ffff_ffff_f000)+i3*8);
                        if e3&1!=0 {
                            if e3&0x80!=0 { phys=(e3&0xf_ffff_c000_0000)|(rip&0x3fff_ffff); }
                            else {
                                let e2=rdw((e3&0xf_ffff_ffff_f000)+i2*8);
                                if e2&1!=0 {
                                    if e2&0x80!=0 { phys=(e2&0xf_ffff_ffe0_0000)|(rip&0x1f_ffff); }
                                    else {
                                        let pte=rdw((e2&0xf_ffff_ffff_f000)+i1*8);
                                        if pte&1!=0 { phys=(pte&0xf_ffff_ffff_f000)|(rip&0xfff); }
                                    }
                                }
                            }
                        }
                    }
                    e::log(0xE170u64 | ((phys & 0xffff) << 16)); e::log(0xE171 | (((phys>>16)&0xffff)<<16)); e::log(0xE172 | (((phys>>32)&0xffff)<<16));
                    if phys != u64::MAX && phys < 0x0fff_0000 {
                        let mut b=0u64; for k in 0..8 { b |= (unsafe{core::ptr::read_volatile((rgn_va+(phys as usize)+k) as *const u8)} as u64)<<(k*8); }
                        e::log(0xE173u64 | ((b & 0xffff) << 16)); e::log(0xE174 | (((b>>16)&0xffff)<<16)); e::log(0xE175 | (((b>>32)&0xffff)<<16)); e::log(0xE176 | (((b>>48)&0xffff)<<16));
                    }
                }
                e::log(0xE104u64 | ((rip & 0xffff) << 16)); e::log(0xE105 | (((rip>>16)&0xffff)<<16)); e::log(0xE106 | (((rip>>32)&0xffff)<<16));
                // CR2 = last faulting linear address (captured by the kernel mechanism on exit).
                {
                    let cr2 = e::vcpu_exitinfo(slot, 30);
                    e::log(0xE160u64 | ((cr2 & 0xffff) << 16)); e::log(0xE161 | (((cr2>>16)&0xffff)<<16));
                    e::log(0xE162 | (((cr2>>32)&0xffff)<<16)); e::log(0xE163 | (((cr2>>48)&0xffff)<<16));
                }
                {
                    let c = cr3 & !0xfffu64;
                    let rdw = |g: u64| -> u64 { unsafe { core::ptr::read_volatile((rgn_va + (g as usize & 0x0fff_ffff)) as *const u64) } };
                    let i4=((rip>>39)&0x1ff) as u64; let i3=((rip>>30)&0x1ff) as u64; let i2=((rip>>21)&0x1ff) as u64;
                    let e4=rdw(c+i4*8); let e3=if e4&1!=0 {rdw((e4&0xf_ffff_ffff_f000)+i3*8)}else{0};
                    let e2=if e3&1!=0&&e3&0x80==0 {rdw((e3&0xf_ffff_ffff_f000)+i2*8)}else{0};
                    e::log(0xE110u64|((e4&0xffff)<<16)); e::log(0xE111u64|(((e4>>16)&0xffff)<<16)); 
                    e::log(0xE112u64|((e3&0xffff)<<16)); e::log(0xE113u64|(((e3>>16)&0xffff)<<16));
                    e::log(0xE114u64|((e2&0xffff)<<16)); e::log(0xE115u64|(((e2>>16)&0xffff)<<16));
                    e::log(0xE116u64|((i4<<16))); e::log(0xE117u64|((i3<<16))); e::log(0xE118u64|((i2<<16)));
                    // The faulting instruction at 0x80941fbc is `mov edx,[0x8107ab38]` (a DATA read).
                    // Walk the guest tables for that DATA VA too, and dump raw PD[0..12] of the
                    // high-half PD (PDPTE[510]) so we can see which 2MB regions are mapped.
                    if e3 & 1 != 0 && e3 & 0x80 == 0 {
                        let pdpd = e3 & 0xf_ffff_ffff_f000;
                        let dva: u64 = 0xffff_ffff_8107_ab38;
                        let di2 = ((dva>>21)&0x1ff) as u64;
                        let de2 = rdw(pdpd + di2*8);
                        e::log(0xE119u64|((di2<<16)));
                        e::log(0xE11Au64|((de2&0xffff)<<16)); e::log(0xE11Bu64|(((de2>>16)&0xffff)<<16));
                        e::log(0xE11Cu64|(((de2>>32)&0xffff)<<16));
                        for k in 0..12u64 {
                            let pe = rdw(pdpd + k*8);
                            e::log(0xE140u64|(((k as u64)<<16)));
                            e::log(0xE141u64|((pe&0xffff)<<16)); e::log(0xE142u64|(((pe>>16)&0xffff)<<16));
                            e::log(0xE143u64|(((pe>>32)&0xffff)<<16));
                        }
                    }
                }
                // Dump the last 8 exits (reason+rip) leading to the triple fault, plus EFER.
                {
                    let efer = e::vcpu_vmread(slot, 0x2806);
                    e::log(0xE120u64|((efer&0xffff)<<16)); e::log(0xE121u64|(((efer>>16)&0xffff)<<16));
                    let entc = e::vcpu_vmread(slot, CTL_ENTRY);
                    e::log(0xE122u64|((entc&0xffff)<<16));
                    for kk in 0..8u64 {
                        let idx = (ring_i + RING - 8 + kk as usize) % RING;
                        let r = ring[idx];
                        e::log(0xE130u64|((kk<<16)));
                        e::log(0xE131u64|((r[1]&0xffff)<<16));                    // reason
                        e::log(0xE132u64|((r[3]&0xffff)<<16));                    // rip lo
                        e::log(0xE133u64|(((r[3]>>16)&0xffff)<<16));
                        e::log(0xE134u64|(((r[3]>>32)&0xffff)<<16));
                    }
                }
                break;
            }
            0 => {
                let info = e::vcpu_vmread(slot, 0x4404);
                let errc = e::vcpu_vmread(slot, 0x4406);
                let vec = info & 0xff;
                let rip  = e::vcpu_vmread(slot, 0x681e);
                let rsp  = e::vcpu_vmread(slot, 0x681c);
                let cr3  = e::vcpu_vmread(slot, 0x6802);
                let cr0  = e::vcpu_vmread(slot, 0x6800);
                let csar = e::vcpu_vmread(slot, 0x4816);
                // CR2 / guest linear address (faulting VA).
                let gva = e::vcpu_vmread(slot, 0x2400); // GUEST_LINEAR_ADDRESS for EPT
                // CR2 is NOT a VMCS field; the kernel mechanism captures it right after VM-exit.
                let cr2 = e::vcpu_exitinfo(slot, 30);
                e::log(0xD020u64|((cr2&0xffff)<<16)); e::log(0xD021u64|(((cr2>>16)&0xffff)<<16)); e::log(0xD022u64|(((cr2>>32)&0xffff)<<16)); e::log(0xD023u64|(((cr2>>48)&0xffff)<<16));
                e::log(0xD024u64|((gva&0xffff)<<16)); e::log(0xD025u64|(((gva>>32)&0xffff)<<16));
                // Raw dump of the CR3 page table: entries [0] and [511].
                {
                    let c = e::vcpu_vmread(slot, 0x6802) & !0xfffu64;
                    let r = |off:u64| -> u64 { unsafe { core::ptr::read_volatile((rgn_va + ((c+off) as usize & 0x0fffffff)) as *const u64) } };
                    let p0=r(0); let p511=r(511*8);
                    e::log(0xD030u64|((p0&0xffff)<<16)); e::log(0xD031u64|(((p0>>16)&0xffff)<<16)); e::log(0xD032u64|(((p0>>32)&0xffff)<<16));
                    e::log(0xD033u64|((p511&0xffff)<<16)); e::log(0xD034u64|(((p511>>16)&0xffff)<<16)); e::log(0xD035u64|(((p511>>32)&0xffff)<<16));
                }
                e::log(0xE000u64 | (((info & 0xff) as u64) << 16));   // vector
                e::log(0xE001u64 | ((errc & 0xffff) << 16));          // error code
                e::log(0xE002u64 | ((rip & 0xffff) << 16));
                e::log(0xE003u64 | (((rip >> 16) & 0xffff) << 16));
                e::log(0xE004u64 | (((rip >> 32) & 0xffff) << 16));
                e::log(0xE005u64 | (((rip >> 48) & 0xffff) << 16));
                e::log(0xE006u64 | ((rsp & 0xffff) << 16));
                e::log(0xE007u64 | (((rsp >> 16) & 0xffff) << 16));
                e::log(0xE008u64 | (((rsp >> 32) & 0xffff) << 16));
                e::log(0xE009u64 | (((rsp >> 48) & 0xffff) << 16));
                e::log(0xE00Au64 | ((cr3 & 0xffff) << 16));
                e::log(0xE00Bu64 | (((cr3 >> 16) & 0xffff) << 16));
                e::log(0xE00Cu64 | (((cr3 >> 32) & 0xffff) << 16));
                e::log(0xE00Du64 | ((cr0 & 0xffff) << 16));
                e::log(0xE00Eu64 | ((csar & 0xffff) << 16));
                // Walk the guest's CURRENT CR3 for VA=rip. 4-level, handle 2MiB and 1GiB leaves.
                let rd = |g: u64| -> u64 { unsafe { core::ptr::read_volatile((rgn_va + (g as usize & 0x0fffffff)) as *const u64) } };
                let cr3b = cr3 & !0xfffu64;
                let pml4e = rd(cr3b + ((rip >> 39) & 0x1ff) * 8);
                let mut phys = 0u64; let mut leaf_kind = 0u64; // 0=none,1=1G,2=2M,3=4K
                if pml4e & 1 != 0 {
                    let pdpt_g = pml4e & 0x000f_ffff_ffff_f000;
                    let pdpte = rd(pdpt_g + ((rip >> 30) & 0x1ff) * 8);
                    if pdpte & 1 != 0 {
                        if pdpte & 0x80 != 0 { phys = (pdpte & 0x000f_ffff_c000_0000) | (rip & 0x3fff_ffff); leaf_kind = 1; }
                        else {
                            let pd_g = pdpte & 0x000f_ffff_ffff_f000;
                            let pde = rd(pd_g + ((rip >> 21) & 0x1ff) * 8);
                            if pde & 1 != 0 {
                                if pde & 0x80 != 0 { phys = (pde & 0x000f_ffff_ffe0_0000) | (rip & 0x1f_ffff); leaf_kind = 2; }
                                else {
                                    let pt_g = pde & 0x000f_ffff_ffff_f000;
                                    let pte = rd(pt_g + ((rip >> 12) & 0x1ff) * 8);
                                    if pte & 1 != 0 { phys = (pte & 0x000f_ffff_ffff_f000) | (rip & 0xfff); leaf_kind = 3; }
                                }
                            }
                        }
                    }
                }
                let cr3 = e::vcpu_vmread(slot, 0x6802) & !0xfffu64;
                let rdw = |g: u64| -> u64 { unsafe { core::ptr::read_volatile((rgn_va + (g as usize & 0x0fffffff)) as *const u64) } };
                // walk fault rip -> phys
                let mut ph = 0u64; let mut lk = 0u64;
                let pml4e = rdw(cr3 + ((rip >> 39) & 0x1ff) * 8);
                if pml4e & 1 != 0 {
                    let pdpte = rdw((pml4e & 0x000f_ffff_ffff_f000) + ((rip >> 30) & 0x1ff) * 8);
                    if pdpte & 1 != 0 {
                        if pdpte & 0x80 != 0 { ph = (pdpte & 0x000f_ffff_c000_0000) | (rip & 0x3fff_ffff); lk = 1; }
                        else {
                            let pde = rdw((pdpte & 0x000f_ffff_ffff_f000) + ((rip >> 21) & 0x1ff) * 8);
                            if pde & 1 != 0 {
                                if pde & 0x80 != 0 { ph = (pde & 0x000f_ffff_ffe0_0000) | (rip & 0x1f_ffff); lk = 2; }
                                else {
                                    let pte = rdw((pde & 0x000f_ffff_ffff_f000) + ((rip >> 12) & 0x1ff) * 8);
                                    if pte & 1 != 0 { ph = (pte & 0x000f_ffff_ffff_f000) | (rip & 0xfff); lk = 3; }
                                }
                            }
                        }
                    }
                }
                // Dump the raw walk: PML4E, PDPTE, PDE, PTE for rip.
                {
                    let i4=((rip>>39)&0x1ff) as usize; let i3=((rip>>30)&0x1ff) as usize;
                    let i2=((rip>>21)&0x1ff) as usize; let i1=((rip>>12)&0x1ff) as usize;
                    let e4=rdw(cr3 + (i4*8) as u64);
                    e::log(0xD010u64|((e4&0xffff)<<16)); e::log(0xD011u64|(((e4>>16)&0xffff)<<16)); e::log(0xD012u64|(((e4>>32)&0xffff)<<16)); e::log(0xD013u64|(((e4>>48)&0xffff)<<16));
                    e::log(0xD014u64|((i4 as u64)<<16));
                    if e4&1!=0 {
                        let e3=rdw((e4&0x000f_ffff_ffff_f000)+((i3*8) as u64));
                        e::log(0xD015u64|((e3&0xffff)<<16)); e::log(0xD016u64|(((e3>>16)&0xffff)<<16)); e::log(0xD017u64|(((e3>>32)&0xffff)<<16)); e::log(0xD018u64|(((e3>>48)&0xffff)<<16));
                        if e3&1!=0 && e3&0x80==0 {
                            let e2=rdw((e3&0x000f_ffff_ffff_f000)+((i2*8) as u64));
                            e::log(0xD019u64|((e2&0xffff)<<16)); e::log(0xD01Au64|(((e2>>16)&0xffff)<<16)); e::log(0xD01Bu64|(((e2>>32)&0xffff)<<16)); e::log(0xD01Cu64|(((e2>>48)&0xffff)<<16));
                        }
                    }
                }
                e::log(0xD000u64 | ((lk & 0xffff) << 16));
                e::log(0xD001u64 | ((ph & 0xffff) << 16)); e::log(0xD002 | (((ph>>16)&0xffff)<<16)); e::log(0xD003 | (((ph>>32)&0xffff)<<16));
                let mut w=0u64; if lk!=0 { for b in 0..8 { w |= (unsafe{core::ptr::read_volatile((rgn_va+(ph as usize & 0x0fffffff)+b) as *const u8)} as u64)<<(b*8);} }
                e::log(0xD004u64 | ((w & 0xffff) << 16)); e::log(0xD005 | (((w>>16)&0xffff)<<16)); e::log(0xD006 | (((w>>32)&0xffff)<<16)); e::log(0xD007 | (((w>>48)&0xffff)<<16));
                e::log(0xE00Fu64 | ((leaf_kind & 0xffff) << 16));
                e::log(0xE010u64 | ((phys & 0xffff) << 16));
                e::log(0xE011u64 | (((phys >> 16) & 0xffff) << 16));
                e::log(0xE012u64 | (((phys >> 32) & 0xffff) << 16));
                let mut w = 0u64;
                if leaf_kind != 0 { for b in 0..8 { w |= (unsafe{core::ptr::read_volatile((rgn_va + (phys as usize & 0x0fffffff) + b) as *const u8)} as u64) << (b*8); } }
                e::log(0xE013u64 | ((w & 0xffff) << 16));
                e::log(0xE014u64 | (((w >> 16) & 0xffff) << 16));
                e::log(0xE015u64 | (((w >> 32) & 0xffff) << 16));
                e::log(0xE016u64 | (((w >> 48) & 0xffff) << 16));
                let gla = e::vcpu_vmread(slot, 0x640a);
                let r12 = e::vcpu_getgpr(slot, 12);
                let r13 = e::vcpu_getgpr(slot, 13);
                let idtb = e::vcpu_vmread(slot, 0x6818);
                let idtl = e::vcpu_vmread(slot, 0x4812);
                e::log(0xFA00u64 | ((gla & 0xffff) << 16)); e::log(0xFA01u64 | (((gla>>16)&0xffff)<<16)); e::log(0xFA02u64 | (((gla>>32)&0xffff)<<16)); e::log(0xFA03u64 | (((gla>>48)&0xffff)<<16));
                e::log(0xFA04u64 | ((r12 & 0xffff) << 16)); e::log(0xFA05u64 | (((r12>>16)&0xffff)<<16)); e::log(0xFA06u64 | (((r12>>32)&0xffff)<<16)); e::log(0xFA07u64 | (((r12>>48)&0xffff)<<16));
                e::log(0xFA08u64 | ((r13 & 0xffff) << 16)); e::log(0xFA09u64 | (((r13>>16)&0xffff)<<16)); e::log(0xFA0Au64 | (((r13>>32)&0xffff)<<16)); e::log(0xFA0Bu64 | (((r13>>48)&0xffff)<<16));
                e::log(0xFA0Cu64 | ((idtb & 0xffff) << 16)); e::log(0xFA0Du64 | (((idtb>>16)&0xffff)<<16)); e::log(0xFA0Eu64 | (((idtb>>32)&0xffff)<<16));
                e::log(0xFA0Fu64 | ((idtl & 0xffff) << 16));
                e::log(0xE017u64 | (((ridx as u64) & 0xffff) << 16));
                // FAITHFUL VMM BEHAVIOR: re-inject the trapped exception into the guest's own
                // IDT (what real KVM does). VM-exit interruption info (0x4404) already carries
                // the correct vector/type/deliver-error-code bits; copy it to VM-entry
                // interruption info (0x4016) with the valid bit set, and the error code to
                // 0x4018 when the exception pushes one. Do NOT advance RIP. If the guest has a
                // valid IDT (FreeBSD installs idt0 early) its handler runs and prints/panics;
                // if not, the hardware escalates to a triple fault as before.
                if unsafe { PVH_MODE } && pf_cnt < 64 {
                    let deliver_err = (info & (1u64 << 11)) != 0;
                    // Keep vector[7:0] + type[10:8] + deliver-error-code[11], set valid[31].
                    let ei = (info & 0xfff) | (1u64 << 31);
                    e::vcpu_vmwrite(slot, 0x4016, ei);
                    if deliver_err { e::vcpu_vmwrite(slot, 0x4018, errc & 0xffff_ffff); }
                    pf_cnt = pf_cnt.wrapping_add(1);
                } else {
                    break;
                }
            }
            48 => {
                // EPT violation. Two cases: (a) the virtio-mmio block device MMIO window
                // (left unmapped in EPT by design -> every access traps here), serviced by the
                // userspace device model; (b) any other unmapped GPA -> unexpected, stop.
                let gpa = e::vcpu_vmread(slot, 0x2400);
                let erip0 = e::vcpu_vmread(slot, 0x681e);
                let cr3v0 = e::vcpu_vmread(slot, 0x6802);
                // IOAPIC window (0xFEC00000) is unmapped in EPT -> model it here.
                if gpa >= IOAPIC_BASE && gpa < IOAPIC_BASE + 0x1000 {
                    if unsafe { handle_ioapic_mov(rgn_va, slot, cr3v0, erip0, gpa) } { continue; }
                    let ilen = { let l = e::vcpu_vmread(slot, 0x440c) & 0xf; if l == 0 { 4 } else { l } };
                    e::vcpu_vmwrite(slot, 0x681e, erip0 + ilen);
                    continue;
                }
                let vb = unsafe { VIRT_BASE };
                if vb != 0 && gpa >= vb && gpa < vb + 0x1000 {
                    if unsafe { handle_mmio_mov(rgn_va, slot, cr3v0, erip0, gpa) } { continue; }
                    // Undecodable form: advance RIP past the instruction (do NOT break -> freeze).
                    let ilen = { let l = e::vcpu_vmread(slot, 0x440c) & 0xf; if l == 0 { 3 } else { l } };
                    e::vcpu_vmwrite(slot, 0x681e, erip0 + ilen);
                    continue;
                }
                e::log(0xDE95u64 | ((gpa & 0xffff) << 16));
                e::log(0xDE96u64 | (((gpa >> 16) & 0xffff) << 16));
                e::log(0xDE97u64 | (((gpa >> 32) & 0xffff) << 16));
                break;
            }
            30 => {
                // I/O instruction exit. exit_qual: [15]=in/out, [2:0]=size-1, [31:16]=port.
                let q = e::vcpu_exitinfo(slot, 0);
                let is_in = (q & 0x1) != 0;
                let port = ((q >> 16) & 0xffff) as u16;
                let ilen = { let l = e::vcpu_vmread(slot, 0x440c) & 0xf; if l == 0 { 1 } else { l } };
                let rax = e::vcpu_getgpr(slot, 0);
                // COM1 data port (0x3f8): emit the byte directly to easyos's serial.
                // This makes guest kernel + userspace banner output visible without
                // depending on the guest tty flip-buffer (which needs a timer tick).
                if port == 0x3f8 && !is_in {
                    e::console_put((rax & 0xff) as u8);
                }
                if port == 0x3f8 {
                    e::log(0xDE61u64|(((n as u64)&0xffff)<<16));
                }
                // COM1 (0x3f8-0x3ff) serial passthrough: the guest kernel and its
                // userspace write the serial console via `out` to 0x3f8. Without this
                // the bytes were silently discarded and no guest output ever appeared.
                // This is what makes `Run /init` / `[init] Hello ...` visible.
                if port == 0x43 && !is_in {
                    // control word: select channel 0 (bits 6-7=00) and mode.
                    // Mark PIT as programmed so we can start delivering IRQ0 ticks.
                    pit_latch = ((rax >> 6) & 0x3) as u8; // 0 = channel 0 latch cmd
                    if ((rax >> 6) & 0x3) == 0 { pit_prog = true; }
                } else if port == 0x40 && !is_in {
                    if unsafe { PVH_MODE } {
                        let now = { let lo:u32; let hi:u32; unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); } ((hi as u64)<<32)|lo as u64 };
                        if pit_div_first { pit_read_lo = (rax & 0xff) as u8; pit_div_first = false; }
                        else { pit_divisor = (((rax & 0xff) as u32) << 8) | (pit_read_lo as u32); if pit_divisor == 0 { pit_divisor = 0x10000; } pit_div_first = true; pit_tsc_at_prog = now; }
                    } else {
                        pit_divisor = ((pit_divisor >> 8) | (((rax & 0xff) as u32) << 8)) & 0xffff;
                        if pit_divisor == 0 { pit_divisor = 0x10000; }
                    }
                } else if port == 0x40 && is_in {
                    // Linux: static mid-range. PVH: TSC-derived countdown for DELAY/calibration.
                    let c: u64 = if unsafe { PVH_MODE } {
                        let now = { let lo:u32; let hi:u32; unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); } ((hi as u64)<<32)|lo as u64 };
                        let el = (now.wrapping_sub(pit_tsc_at_prog) as u128 * 1_193_182u128 / 2_900_000_000u128) as u64;
                        let cnt = if pit_divisor == 0 { 0 } else { (pit_divisor as u64).wrapping_sub(el % (pit_divisor as u64 + 1)) };
                        cnt & 0xff
                    } else { ((pit_divisor as u64) >> 1) & 0xff };
                    let ne = (rax & !0xff) | c; e::vcpu_setgpr(slot, 0, ne);
                } else if port == 0x42 && unsafe { PVH_MODE } {
                    // PVH i8254 channel 2 (i8254_delay): LSB/MSB divisor write, TSC-derived read.
                    let now = { let lo:u32; let hi:u32; unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); } ((hi as u64)<<32)|lo as u64 };
                    if is_in {
                        let el = (now.wrapping_sub(pit_tsc_at_prog) as u128 * 1_193_182u128 / 2_900_000_000u128) as u64;
                        let cnt = if pit_divisor == 0 { 0 } else { (pit_divisor as u64).wrapping_sub(el % (pit_divisor as u64 + 1)) };
                        let ne = (rax & !0xff) | (cnt & 0xff); e::vcpu_setgpr(slot, 0, ne);
                    } else {
                        if pit_div_first { pit_read_lo = (rax & 0xff) as u8; pit_div_first = false; }
                        else { pit_divisor = (((rax & 0xff) as u32) << 8) | (pit_read_lo as u32); if pit_divisor == 0 { pit_divisor = 0x10000; } pit_div_first = true; pit_tsc_at_prog = now; }
                    }
                } else if port == 0x61 && is_in && unsafe { PVH_MODE } {
                    // Port B bit5 = OUT2: 0 while channel-2 delay runs, 1 at terminal count.
                    let now = { let lo:u32; let hi:u32; unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); } ((hi as u64)<<32)|lo as u64 };
                    let el = (now.wrapping_sub(pit_tsc_at_prog) as u128 * 1_193_182u128 / 2_900_000_000u128) as u64;
                    let out2 = if pit_divisor == 0 || el >= pit_divisor as u64 { 0x20u64 } else { 0 };
                    let ne = (rax & !0x20) | out2; e::vcpu_setgpr(slot, 0, ne);
                }
                if port == 0x70 && !is_in {
                    rtc_index = (rax & 0xff) as u8;
                } else if port == 0x71 && is_in {
                    // Emulate a fixed RTC (BCD, 2000-01-01 00:00:00) with UIP=0.
                    let val: u8 = match rtc_index & 0x7f {
                        0x00 => 0x00, // seconds
                        0x02 => 0x00, // minutes
                        0x04 => 0x00, // hours
                        0x06 => 0x01, // day-of-week (Sat)
                        0x07 => 0x01, // day of month
                        0x08 => 0x01, // month
                        0x09 => 0x00, // year (00 -> 2000)
                        0x0a => 0x26, // status A: divider (UIP=0, DV=010)
                        0x0b => 0x02, // status B: 24h BCD
                        0x0c => 0x00, // status C
                        0x0d => 0x80, // status D: VRT set
                        0x32 => 0x20, // century (BCD 20)
                        _ => 0x00,
                    };
                    let ne = (rax & !0xff) | (val as u64);
                    e::vcpu_setgpr(slot, 0, ne);
                }
                e::vcpu_vmwrite(slot, 0x681e, rip + ilen as u64);
            }
            37 => {
                let r = e::vcpu_vmread(slot, 0x681e);
                if (r & 0xffffffff) == 0x3f143b9 && rdi_done == 0 {
                    rdi_done = 1;
                    let r8v = e::vcpu_getgpr(slot, 8);
                    let rdiv = e::vcpu_getgpr(slot, 7);
                    let rcxv = e::vcpu_getgpr(slot, 1);
                    e::log(0xE030u64 | ((r8v & 0xffff) << 16)); e::log(0xE031 | (((r8v>>16)&0xffff)<<16)); e::log(0xE032 | (((r8v>>32)&0xffff)<<16)); e::log(0xE033 | (((r8v>>48)&0xffff)<<16));
                    e::log(0xE034u64 | ((rdiv & 0xffff) << 16)); e::log(0xE035 | (((rdiv>>16)&0xffff)<<16)); e::log(0xE036 | (((rdiv>>32)&0xffff)<<16));
                    e::log(0xE037u64 | ((rcxv & 0xffff) << 16));
                }
                if ridx % 2000 == 0 { e::log(0xE017u64 | (((ridx as u64) & 0xffff) << 16)); e::log(0xE018 | ((r & 0xffff) << 16)); e::log(0xE019 | (((r>>16)&0xffff)<<16)); e::log(0xE01A | (((r>>32)&0xffff)<<16)); }
                ridx += 1;
                let pri = e::vcpu_vmread(slot, 0x4002) | (1 << 27);
                e::vcpu_vmwrite(slot, 0x4002, pri);
            }
            49 => {
                let gpa = e::vcpu_vmread(slot, 0x2400);
                let rip = e::vcpu_vmread(slot, 0x681e);
                let cr3 = e::vcpu_vmread(slot, 0x6802);
                let gla = e::vcpu_vmread(slot, 0x640a);
                e::log(0xE040u64 | ((gpa & 0xffff) << 16)); e::log(0xE041 | (((gpa>>16)&0xffff)<<16)); e::log(0xE042 | (((gpa>>32)&0xffff)<<16));
                e::log(0xE044u64 | ((rip & 0xffff) << 16)); e::log(0xE045 | (((rip>>16)&0xffff)<<16)); e::log(0xE046 | (((rip>>32)&0xffff)<<16));
                e::log(0xE047u64 | ((cr3 & 0xffff) << 16)); e::log(0xE048 | (((cr3>>16)&0xffff)<<16)); e::log(0xE049 | (((cr3>>32)&0xffff)<<16));
                e::log(0xE04Au64 | ((gla & 0xffff) << 16)); e::log(0xE04B | (((gla>>16)&0xffff)<<16));
                // EPT PT entry for gpa 0x4000: our EPT_PD[0] -> pt, pt[4].
                let ept_pte = unsafe { core::ptr::read_volatile((rgn_va + EPT_PT + 4*8) as *const u64) };
                e::log(0xE050u64 | ((ept_pte & 0xffff) << 16)); e::log(0xE051 | (((ept_pte>>16)&0xffff)<<16)); e::log(0xE052 | (((ept_pte>>32)&0xffff)<<16));
                // guest PML4[0] @ 0x4000 and PD entries
                let gp0 = unsafe { core::ptr::read_volatile((rgn_va + 0x4000) as *const u64) };
                let gp511 = unsafe { core::ptr::read_volatile((rgn_va + 0x4000 + 511*8) as *const u64) };
                e::log(0xE053u64 | ((gp0 & 0xffff) << 16)); e::log(0xE054 | (((gp0>>16)&0xffff)<<16));
                e::log(0xE055u64 | ((gp511 & 0xffff) << 16)); e::log(0xE056 | (((gp511>>16)&0xffff)<<16));
                e::log(0xDE98u64 | (49u64 << 16));
                break;
            }
            48 => {
                let gpa = e::vcpu_vmread(slot, 0x2400);
                let gla = e::vcpu_vmread(slot, 0x640a);
                let erip = e::vcpu_vmread(slot, 0x681e);
                // DIAG: decode the faulting instruction (first 8 bytes) so we know the MOV form.
                {
                    let cr3 = e::vcpu_vmread(slot, 0x6802);
                    let ipa = unsafe { gva_to_gpa(rgn_va, cr3, erip) };
                    if ipa != u64::MAX {
                        let mut b = 0u64;
                        for i in 0..8 { b |= (unsafe { core::ptr::read_volatile((rgn_va + (ipa as usize & 0x0fff_ffff) + i) as *const u8) } as u64) << (i*8); }
                        e::log(0xDB40u64|((b&0xffff)<<16)); e::log(0xDB41u64|(((b>>16)&0xffff)<<16));
                        e::log(0xDB42u64|(((b>>32)&0xffff)<<16)); e::log(0xDB43u64|(((b>>48)&0xffff)<<16));
                        
                    }
                }
                // virtio-mmio block device: the MMIO window is left UNMAPPED in EPT, so every
                // access lands here. Decode the MOV and service the register model.
                let cr3v = e::vcpu_vmread(slot, 0x6802);
                let vb = unsafe { VIRT_BASE };
                if n < 100000 && cnt_48 <= 40 { e::log(0xBC00u64|((gpa&0xffff)<<16)); e::log(0xBC01u64|(((gpa>>16)&0xffff)<<16)); }
                if vb != 0 && gpa >= vb && gpa < vb + 0x1000 {
                    if cnt_48 <= 60 { e::log(0xBC10u64|(((gpa-vb) as u64 & 0xffff)<<16)); }
                    if unsafe { handle_mmio_mov(rgn_va, slot, cr3v, erip, gpa) } { continue; }
                    // Undecodable MMIO MOV: do NOT break (that freezes the guest in a probe loop).
                    // Advance RIP past the faulting instruction (VM-exit instr length) and leave RDX:RAX
                    // unchanged; the virtio driver then reads whatever the backing/prev value held.
                    let ilen = { let l = e::vcpu_vmread(slot, 0x440c) & 0xf; if l == 0 { 3 } else { l } };
                    e::vcpu_vmwrite(slot, 0x681e, erip + ilen);
                    if n < 200 { e::log(0xBD02u64|(((gpa-vb) as u64 & 0xffff)<<16)); }
                    continue;
                }
                let q = e::vcpu_vmread(slot, 0x6400);
                e::log(0xA000u64 | ((gpa & 0xffff) << 16)); e::log(0xA001 | (((gpa>>16)&0xffff)<<16)); e::log(0xA002 | (((gpa>>32)&0xffff)<<16));
                e::log(0xA003u64 | ((gla & 0xffff) << 16)); e::log(0xA004 | (((gla>>16)&0xffff)<<16)); e::log(0xA005 | (((gla>>32)&0xffff)<<16));
                e::log(0xA006u64 | ((erip & 0xffff) << 16)); e::log(0xA007 | (((erip>>16)&0xffff)<<16)); e::log(0xA008 | (((erip>>32)&0xffff)<<16));
                e::log(0xA009u64 | ((q & 0xffff) << 16));
                e::log(0xDE98u64 | (48u64 << 16));
                break;
            }
            52 => {
                // DIAG: sample the guest's live LAPIC register file (backing page at 0x0FE03000)
                // so we learn exactly what it programmed (LVT timer 0x320, init 0x380, cur 0x390,
                // SVR 0xF0, TPR 0x80, divide 0x3E0) and whether TSC-deadline (0x6e0) is armed.
                if n % 3000 == 0 {
                    let lb = rgn_va + 0x0FE03000;
                    let rd = |o: usize| unsafe { core::ptr::read_volatile((lb+o) as *const u32) };
                    e::log(0xDB30u64|(((n as u64)&0xffff)<<16));
                    e::log(0xDB37u64|((rd(0x20) as u64 & 0xffff)<<16));   // APIC ID
                    e::log(0xDB38u64|((rd(0x30) as u64 & 0xffff)<<16));   // version
                    e::log(0xDB31u64|((rd(0x320) as u64 & 0xffff)<<16));   // LVT timer
                    e::log(0xDB32u64|((rd(0x380) as u64 & 0xffff)<<16));   // initial count
                    e::log(0xDB33u64|((rd(0x390) as u64 & 0xffff)<<16));   // current count
                    e::log(0xDB34u64|((rd(0xF0) as u64 & 0xffff)<<16));    // SVR
                    e::log(0xDB35u64|((rd(0x3E0) as u64 & 0xffff)<<16));   // divide
                    e::log(0xDB36u64|((tsd_wr as u64 & 0xffff)<<16));      // TSC-deadline writes
                }
                // clockcalib hang instrumentation: when spinning at the wait loop
                // (0x80984662: call r12=getcount; cmp rax,r13; jb), dump the target r13, the
                // getcount return (~current_count) and the raw current count so we can see why
                // the comparison never satisfies. Log once every 3000 timer exits.
                {
                    let rp = e::vcpu_vmread(slot, 0x681e);
                    if (rp & 0xffff_ffff) == 0x80984662 && n % 3000 == 0 {
                        let cur = unsafe { core::ptr::read_volatile((rgn_va + 0x0FE03000 + 0x390) as *const u32) };
                        let init = unsafe { core::ptr::read_volatile((rgn_va + 0x0FE03000 + 0x380) as *const u32) };
                        let r13 = e::vcpu_getgpr(slot, 13);
                        let rax = e::vcpu_getgpr(slot, 0);
                        let cur64 = cur as u64; let init64 = init as u64;
                        e::log(0xDC00u64|((cur64 & 0xffff)<<16)); e::log(0xDC01|(((cur64>>16)&0xffff)<<16));
                        e::log(0xDC02u64|((init64 & 0xffff)<<16)); e::log(0xDC03|(((init64>>16)&0xffff)<<16));
                        e::log(0xDC04u64|((r13 & 0xffff)<<16)); e::log(0xDC05|(((r13>>16)&0xffff)<<16)); e::log(0xDC06|(((r13>>32)&0xffff)<<16));
                        e::log(0xDC07u64|((rax & 0xffff)<<16)); e::log(0xDC08|(((rax>>16)&0xffff)<<16)); e::log(0xDC09|(((rax>>32)&0xffff)<<16));
                    }
                }
                // Preemption-timer exit: this is our clock. kvmclock gives the guest time READINGS
                // but NOT interrupts; the scheduler/timer-wheel only advances when a real timer IRQ
                // is DELIVERED. So we synthesize a ~100 Hz IRQ0 here, once kvmclock is live (the
                // guest has finished setup_arch and installed its IDT — injecting earlier broke
                // boot). Rate: one IRQ0 per ~10 host-TSC-ms.
                cnt_oth += 1;
                {
                    // REAL TSC-deadline APIC timer: the guest armed MSR 0x6e0 (TSC_DEADLINE) with an
                    // absolute host-TSC value, and set the LVT timer vector (0xec). When host TSC
                    // reaches the deadline, deliver that vector as a real interrupt and clear the
                    // deadline — exactly the hardware TSC-deadline timer's contract.
                    let now = unsafe { let lo: u32; let hi: u32;
                        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack));
                        ((hi as u64) << 32) | lo as u64 };
                    let lvt = unsafe { core::ptr::read_volatile((rgn_va + 0x0FE03000 + 0x320) as *const u32) };
                    let vec = (lvt & 0xff) as u64;
                    let wake = if vec >= 0x20 && vec < 0xff { vec } else { 0x20 };
                    let guest_if = (e::vcpu_vmread(slot, 0x6820) & (1<<9)) != 0;
                    let dl = unsafe { TSC_DEADLINE };
                    // PVH (FreeBSD/NetBSD) guests: do NOT synthesize timer interrupts. Their early
                    // boot has a fragile IDT/timer setup; an injected vector that arrives before the
                    // handler/APIC TPR is ready raises an exception INSIDE the guest that (with no
                    // exception bitmap) becomes #PF -> #DF -> triple fault with no VM-exit we can see.
                    // They drive time from the i8254/LAPIC model instead. Linux keeps the injection.
                    // PVH (FreeBSD/NetBSD) timer delivery: only AFTER the guest has a valid IDT,
                    // has software-enabled the LAPIC (SVR bit8), and left the LVT timer UNMASKED
                    // (bit16 clear). FreeBSD programs the LAPIC timer as its event timer; without
                    // delivered ticks its DELAY/idle/callout code spins forever after attach.
                    // Gating on those exact conditions avoids the earlier pre-IDT injection that
                    // escalated to a triple fault. Linux always injects (unchanged).
                    let lapic_svr = unsafe { core::ptr::read_volatile((rgn_va + 0x0FE03000 + 0xF0) as *const u32) };
                    let lapic_lvt = unsafe { core::ptr::read_volatile((rgn_va + 0x0FE03000 + 0x320) as *const u32) };
                    let pvh_timer_ready = (lapic_svr & (1 << 8)) != 0 && (lapic_lvt & (1 << 16)) == 0;
                    let guest_idt_ok = e::vcpu_vmread(slot, 0x6818) != 0;
                    {
                        // UNIFIED paced timer delivery for ALL guests (Linux/FreeBSD/NetBSD).
                        // Deliver exactly one timer tick per ~10 ms of HOST time to the guest's
                        // own LVT timer vector, only when the LAPIC is enabled + unmasked, the
                        // guest has a valid IDT, and interrupts are enabled (IF=1). Plus honor a
                        // TSC-deadline when it is actually due. This gives the scheduler/idle/callout
                        // code forward progress without the storm that starved the virtio IRQ.
                        // 100 Hz = 29_000_000 host-TSC ticks at the 2.9 GHz we advertise.
                        const TICK_TSC: u64 = 29_000_000;
                        let tvec = (lapic_lvt & 0xff) as u64;
                        if guest_if && guest_idt_ok && pvh_timer_ready
                            && tvec >= 0x20 && tvec < 0xff
                            && e::vcpu_vmread(slot, 0x4016) & (1u64<<31) == 0 {
                            if dl != 0 && now.wrapping_sub(dl) < (1u64 << 63) {
                                e::vcpu_vmwrite(slot, 0x4016, 0x8000_0000u64 | tvec);
                                unsafe { TSC_DEADLINE = 0; }
                                last_tick_tsc = now;
                            } else if now.wrapping_sub(last_tick_tsc) >= TICK_TSC {
                                e::vcpu_vmwrite(slot, 0x4016, 0x8000_0000u64 | tvec);
                                last_tick_tsc = now;
                            }
                        }
                    }
                }
                if cnt_oth % 5000 == 0 {
                    // Dump the tail of the exit ring so we see the last real activity
                    // before the guest went into a pure-timer spin (dead/stuck).
                    for kk in 0..6 {
                        let idx = (ring_i + RING - 6 + kk) % RING;
                        let r = ring[idx];
                        if r[0]==0 { continue; }
                        e::log(0xDA00u64|(((kk as u64)&0xffff)<<16));
                        e::log(0xDA01u64|((r[0]&0xffff)<<16));
                        e::log(0xDA02u64|((r[1]&0xffff)<<16));
                        e::log(0xDA03u64|((r[2]&0xffff)<<16));
                        e::log(0xDA04u64|((r[3]&0xffff)<<16)); e::log(0xDA05u64|(((r[3]>>16)&0xffff)<<16));
                        e::log(0xDA06u64|((r[4]&0xffff)<<16)); e::log(0xDA07u64|(((r[4]>>16)&0xffff)<<16));
                        e::log(0xDA08u64|((r[5]&0xffff)<<16)); e::log(0xDA09u64|(((r[5]>>32)&0xffff)<<16));
                        e::log(0xDA0Au64|((r[6]&0xffff)<<16)); e::log(0xDA0Bu64|(((r[6]>>32)&0xffff)<<16));
                        e::log(0xDA0Cu64|((r[7]&0xffff)<<16)); e::log(0xDA0Du64|(((r[7]>>32)&0xffff)<<16));
                    }
                }
                if cnt_oth <= 20 || (cnt_oth % 3000) == 0 {
                    let rp = e::vcpu_vmread(slot, 0x681e);
                    e::log(0xC810u64 | (((cnt_oth as u64) & 0xffff) << 16));
                    e::log(0xC811u64 | ((rp & 0xffff) << 16));
                    e::log(0xC812u64 | (((rp >> 16) & 0xffff) << 16));
                    e::log(0xC813u64 | (((rp >> 32) & 0xffff) << 16));
                }
                e::vcpu_vmwrite(slot, 0x482e, 0x4000);
            }
            1 => {
                // External interrupt exit: no emulated PIC delivered it; ignore and resume
                // (do not break — the guest must continue its timer/PIT init).
            }
            55 => {
                // XSETBV: the guest (Linux) enables XSAVE state (XCR0). A ring-3 VMM
                // cannot execute XSETBV (CPL0). If the guest's requested XCR0 equals
                // what we can support (x87 + SSE..AVX as the host permits), just record
                // it and advance past the instruction; the VMCS guest XCR0 is left at
                // the value the CPU already has so XSAVE/XRSTOR in the guest work.
                // exit_qual[0] tells whether this was XSETBV; instr len is in 0x440c.
                let ilen = { let l = e::vcpu_vmread(slot, 0x440c) & 0xf; if l == 0 { 3 } else { l } };
                e::vcpu_vmwrite(slot, 0x681e, rip + ilen as u64);
            }
            _ => { e::log(0xDE98u64 | (((reason & 0xffff) as u64) << 16)); break; }
        }
        // FINAL word on the VM-entry interrupt-info field each iteration: if a virtio block
        // request completed and is awaiting its completion IRQ, install it HERE — after the
        // reason-52 arm may have set a timer vector — so the block completion is never overwritten
        // (that overwrite was why the guest did one read then stalled: its driver's
        // wait_for_completion never saw the used-ring notification).
        if unsafe { VIRT_IRQ_PENDING } != 0 {
            let gif = (e::vcpu_vmread(slot, 0x6820) & (1<<9)) != 0;
            let idtok = e::vcpu_vmread(slot, 0x6818) != 0;
            let bvec = unsafe { VIRT_IRQ_VECTOR };
            if gif && idtok && bvec >= 0x20 && bvec < 0xff {
                e::vcpu_vmwrite(slot, 0x4016, 0x8000_0000u64 | (bvec as u64));
                unsafe { VIRT_IRQ_PENDING = 0; VIRT_INJ_OK = VIRT_INJ_OK.wrapping_add(1); }
            }
        }
        // Completion-path visibility (ALL guests): pending / injected / vector / guest IF / LAPIC.
        if n % 8000 == 0 {
            e::log(0xBE70u64 | ((unsafe { VIRT_IRQ_PENDING } as u64 & 0xffff) << 16));
            e::log(0xBE71u64 | ((unsafe { VIRT_INJ_OK } as u64 & 0xffff) << 16));
            e::log(0xBE72u64 | ((unsafe { VIRT_IRQ_VECTOR } as u64 & 0xffff) << 16));
            e::log(0xBE73u64 | (((e::vcpu_vmread(slot, 0x6820) & (1<<9)) != 0) as u64) << 16);
        }
    }
    // Dump the exit ring via log tags (RD=tag<<16|value scheme). Each snapshot is
    // 6 words; tags 0xDA01.. for ns index, then fields. Use 0xDA00=index marker.
    for k in 0..RING {
        let idx = (ring_i + k) % RING;
        let r = ring[idx];
        if r[0] == 0 { continue; }
        e::log(0xDA00u64 | (((k as u64) & 0xffff) << 16));       // slot order
        e::log(0xDA01u64 | ((r[0] & 0xffff) << 16));             // n low
        e::log(0xDA02u64 | ((r[1] & 0xffff) << 16));             // reason
        e::log(0xDA03u64 | ((r[2] & 0xffff) << 16));             // cs
        e::log(0xDA04u64 | ((r[3] & 0xffff) << 16)); e::log(0xDA05u64 | (((r[3]>>16)&0xffff)<<16)); // rip
        e::log(0xDA06u64 | ((r[4] & 0xffff) << 16)); e::log(0xDA07u64 | (((r[4]>>16)&0xffff)<<16)); // rsp
        e::log(0xDA08u64 | ((r[5] & 0xffff) << 16)); e::log(0xDA09u64 | (((r[5]>>32)&0xffff)<<16)); // gs
        e::log(0xDA0Au64 | ((r[6] & 0xffff) << 16));
        e::log(0xDA0Bu64 | (((r[6]>>32)&0xffff)<<16));
        e::log(0xDA0Cu64 | ((r[7] & 0xffff) << 16));
        e::log(0xDA0Du64 | (((r[7]>>32)&0xffff)<<16));
    }
    let _ = hlt;
    e::exit(0);
}
