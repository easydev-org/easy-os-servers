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
static mut MSR_LIST_PA: u64 = 0;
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
            // GPA 0xFEE00000 -> PML4 idx 0, PDPT idx (0xFEE00000>>30)&0x1ff, PD/PT.
            let g = 0xFEE00000u64;
            let pm_i = 0usize; // 0
            let pdpt_i = ((g >> 30) & 0x1ff) as usize;
            let pd_i = ((g >> 21) & 0x1ff) as usize;
            let pt_i = ((g >> 12) & 0x1ff) as usize;
            // Carve private tables at fixed free pages in the top area.
            const L_PDPT: usize = 0x0FE00000;
            const L_PD: usize = 0x0FE01000;
            const L_PT: usize = 0x0FE02000;
            const L_SCRATCH: usize = 0x0FE03000;
            // EPT_PML4[0] already points to EPT_PDPT; add pdpt entry.
            wr(rgn_va + EPT_PDPT + pdpt_i*8, (rgn_pa + L_PD as u64) | EPT_R | EPT_W | EPT_X);
            wr(rgn_va + L_PD + pd_i*8, (rgn_pa + L_PT as u64) | EPT_R | EPT_W | EPT_X);
            // Map the whole LAPIC 2MiB window's used pages to the same scratch page.
            for k in 0..512usize {
                wr(rgn_va + L_PT + k*8, (rgn_pa + L_SCRATCH as u64) | EPT_R | EPT_W | EPT_X);
            }
            // Seed LAPIC registers in the scratch page (little-endian u32 at reg offset):
            //  ID@0x20=0, VERSION@0x30=0x00170014 (v1.7, 4 LVT), SVR@0xF0=0x1FF (enabled,
            //  spurious vec 0xFF), TPR@0x80=0. The guest writes LVT timer@0x320,
            //  initial-count@0x380, divide@0x3E0; we read those back to know the vector.
            let sb = rgn_va + L_SCRATCH;
            let seed = |off: usize, v: u32| unsafe { core::ptr::write_volatile((sb + off) as *mut u32, v) };
            seed(0x20, 0);           // APIC ID 0
            seed(0x30, 0x00170014);  // version
            seed(0xF0, 0x1FF);       // SVR: APIC enabled, spurious 0xFF
            seed(0x390, 1);          // current count (nonzero so guest sees it running)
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
    let pin_msr = e::vcpu_capmsr(slot, 0x48D);
    let pri_msr = e::vcpu_capmsr(slot, 0x48E);
    let exit_msr = e::vcpu_capmsr(slot, 0x48F);
    let entry_msr = e::vcpu_capmsr(slot, 0x490);
    let sec_msr = e::vcpu_capmsr(slot, 0x48b);

    // Execution controls WITHOUT EPT (nested KVM shadow-pages). HLT exiting +
    // ext-int exiting, 64-bit host & guest.
    let mut pri = ctl((1 << 31) | (1 << 7), pri_msr); // 2nd + HLT (no IO bitmaps)
    let sec = ctl((1 << 1) | (1 << 7), sec_msr);        // enable EPT + unrestricted guest (32-bit prot, PG=0)
    let sec = (sec | must_be_set(sec_msr)) & may_be_set(sec_msr);
    pri = (pri | must_be_set(pri_msr)) & may_be_set(pri_msr);
    let pin = (ctl(1 << 6, pin_msr) | must_be_set(pin_msr)) & may_be_set(pin_msr); // preemption timer for sampling
    let exi = ctl((1 << 9) | (1 << 20) | (1 << 21), exit_msr); // 64-bit host + save/load EFER
    let ent = ctl((1 << 9) | (1 << 15), entry_msr); // IA-32e

    let mut ok = true;
    ok &= e::vcpu_vmwrite(slot, CTL_PIN, pin as u64);
    ok &= e::vcpu_vmwrite(slot, 0x482e, 0x4000); // preempt timer (sample)
    ok &= e::vcpu_vmwrite(slot, CTL_PRIMARY, pri as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_SECONDARY, sec as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_EXIT, exi as u64);
    // ---- VMCS entry-MSR-load list for guest syscall MSRs (STAR/LSTAR/CSTAR/FMASK) ----
    // Placed in a DEDICATED untyped frame (NOT in the EPT-mapped region, so the
    // guest cannot touch it and it never overlaps EPT tables). Hardware loads the
    // guest's values on VM-entry -> the guest's `syscall` jumps to its OWN entry
    // with ZERO per-exit software cost and no contamination of easyos's host MSRs.
    {
        // 4 list entries * 16 bytes = 64 bytes fit in one page.
        let uto = e::untyped_create(1);
        e::log(0xDE41u64 | ((uto.is_some() as u64) << 16));
        if let Some(ut) = uto {
            let rgo = e::region_create_from_untyped(ut, 0, 1);
            e::log(0xDE42u64 | ((rgo.is_some() as u64) << 16));
            if let Some(rg) = rgo {
                let vao = e::region_map(rg);
                e::log(0xDE43u64 | ((vao.is_some() as u64) << 16));
                if let Some(va) = vao {
                    let pa = e::region_phys(rg);
                    if pa != 0 && pa != u64::MAX {
                        // 4 entry-load entries: STAR/LSTAR/CSTAR/FMASK (syscall MSRs).
                        // NOTE: GS_BASE / KERNEL_GS_BASE are deliberately NOT listed.
                        // GS_BASE is a VMCS field (hardware saves/restores it around each
                        // exit); forcing it from a list every entry breaks the guest's
                        // swapgs invariant (user mode expects GS_BASE=0, KGS=percpu), which
                        // made the entry `swapgs` yield GS=0 -> recursive %gs #PF.
                        // 5 entry-load entries: STAR/LSTAR/CSTAR/FMASK + KERNEL_GS_BASE.
                        // KGS occupies slot 4 (msr@pa+64, data@pa+72). GS_BASE itself is a
                        // VMCS field hardware save/restores automatically, so it is NOT
                        // listed. KERNEL_GS_BASE has no VMCS field: the exit-store list
                        // below writes the guest's post-exit KGS value straight back into
                        // slot 4's data, and the entry list reloads it next entry. That
                        // keeps the guest's swapgs invariant (user: GS=0/KGS=percpu) intact
                        // across every VM-exit, so the entry `swapgs` yields the right GS.
                        let msrs: [u32;5] = [0xc0000081, 0xc0000082, 0xc0000083, 0xc0000084, 0xc0000102];
                        for (i,&m) in msrs.iter().enumerate() {
                            let e0 = va + i*16;
                            unsafe {
                                core::ptr::write_unaligned(e0 as *mut u32, m);
                                core::ptr::write_unaligned((e0+4) as *mut u32, 0);
                                core::ptr::write_unaligned((e0+8) as *mut u64, 0); // filled on WRMSR
                            }
                        }
                        ok &= e::vcpu_vmwrite(slot, 0x401a, 5);      // ENTRY_MSR_LOAD_COUNT
                        ok &= e::vcpu_vmwrite(slot, 0x401c, pa);     // ENTRY_MSR_LOAD_ADDR (host phys)
                        // Exit-store list, 1 entry rooted at pa+64: msr(=0xc0000102)@pa+64,
                        // data@pa+72 -> overlapping exactly with entry slot 4. Hardware
                        // saves the physical KERNEL_GS_BASE here on each exit; entry list
                        // reloads it. Both lists share the slot.
                        ok &= e::vcpu_vmwrite(slot, 0x4016, 1);      // EXIT_MSR_STORE_COUNT
                        ok &= e::vcpu_vmwrite(slot, 0x4018, pa + 64); // EXIT_MSR_STORE_ADDR
                        // Enable the exit-store list control (bit 12 of primary exit ctls).
                        let exi2 = e::vcpu_vmread(slot, CTL_EXIT) | (1 << 12);
                        ok &= e::vcpu_vmwrite(slot, CTL_EXIT, exi2);
                        let ent2 = e::vcpu_vmread(slot, CTL_ENTRY) | (1 << 13);
                        ok &= e::vcpu_vmwrite(slot, CTL_ENTRY, ent2);
                        unsafe { MSR_LIST_VA = va as u64; MSR_LIST_PA = pa; }
                        e::log(0xDE40u64 | (((pa & 0xffff)) << 16));
                    }
                }
            }
        }
    }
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
    ok &= e::vcpu_vmwrite(slot, CTL_CR0_MASK, 0);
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
    let exc_bitmap: u32 = 0; // trap nothing; guest handles all faults via its own IDT
    // DIAG: trap #PF (vector 14) and reinject, to observe the recursive-fault chain.
    ok &= e::vcpu_vmwrite(slot, 0x4004, exc_bitmap as u64); // CTL_EXCEPTION_BITMAP
    // EFER: LME=1 and LMA=1. With the "IA-32e mode guest" entry control set, the
    // guest-state EFER.LMA must be 1 (SDM 26.3.1.4) — LMA=0 is invalid guest state.
    ok &= e::vcpu_vmwrite(slot, 0x2806, (1u64<<8)|(1u64<<10)); // LME|LMA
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
    // NOTE: FS/GS/KERNEL_GS base MSRs stay INTERCEPTED. We keep the guest's values
    // in the Vcpu and the kernel loads/saves the physical KERNEL_GS_BASE around
    // vmx_enter so the guest's `swapgs` works without clobbering easyos's GS.

    // ---- Exit-dispatch loop: ALL policy lives here (NOVA-style). The kernel only
    // entered the guest, captured GPRs + exit reason + qual, and returned. We read
    // guest state, decide what to do, set guest GPRs / VMCS fields, and resume. ----
    // GPR indices (Intel order used by the get/set syscalls):
    const RAX: u64 = 0; const RCX: u64 = 1; const RDX: u64 = 2; const RBX: u64 = 3;
    let mut n = 0u32;
    let mut spin_log = 0u64;
    let mut tsc_base = 0u64;
    let mut rtc_index = 0u8;
    let mut pit_divisor: u32 = 0x10000;
    let mut pit_latch: u8 = 0; // 0=none, else channel mode for readback
    let mut io_log = 0u32;
    let mut tick_cnt = 0u32;
    let mut tsd_wr = 0u32;
    let mut cpuid_log = 0u32;
    let mut cnt_a = 0u32; let mut cnt_1f = 0u32; let mut cnt_20 = 0u32; let mut cnt_30 = 0u32; let mut cnt_48 = 0u32; let mut cnt_12 = 0u32; let mut cnt_oth = 0u32;
    let mut exit_idx = 0usize;
    let mut pf_cnt = 0u32;
    let mut gp_cnt = 0u32;
    let mut ridx = 0usize;
    let mut rdi_done = 0u64;
    let mut hlt = false;
    for _ in 0..300000 {
        let reason = e::vcpu_run(slot);
        n += 1;

        if n>=30000 && n<=44000 && n%250==0 {
            let cr3 = e::vcpu_vmread(slot, 0x6802) & !0xfffu64;
            let trb = e::vcpu_vmread(slot, 0x6814);
            let rd = |g: u64| -> u64 { unsafe { core::ptr::read_volatile((rgn_va + (g as usize & 0x0fff_ffff)) as *const u64) } };
            let mut p = cr3; let mut ok=1u64; let mut lvl=0u64;
            let idxs=[(trb>>39)&0x1ff,(trb>>30)&0x1ff,(trb>>21)&0x1ff,(trb>>12)&0x1ff];
            for i in 0..4 {
                let e=rd(p+idxs[i]*8);
                if e&1==0 { ok=0; break; }
                if i==1 && e&0x80!=0 { p=(e&0x000f_ffff_c000_0000)|(trb&0x3fff_ffff); lvl=1; break; }
                if i==2 && e&0x80!=0 { p=(e&0x000f_ffff_ffe0_0000)|(trb&0x1f_ffff); lvl=2; break; }
                p=e&0x000f_ffff_ffff_f000;
            }
            let tss = if ok==1 { if lvl==0 { p+(trb&0xfff) } else { p } } else { u64::MAX };
            let rsp0 = if tss!=u64::MAX && tss<0x1000_0000 { rd(tss+4) } else { 0 };
            let cs = e::vcpu_vmread(slot, 0x0802) & 0xffff;
            let gsv = e::vcpu_vmread(slot, 0x6810);
            e::log(0xC600u64|(((n as u64)&0xffff)<<16));
            e::log(0xC601u64|((cs&0xffff)<<16));
            e::log(0xC602u64|((tss&0xffff)<<16)); e::log(0xC603u64|(((tss>>16)&0xffff)<<16));
            e::log(0xC604u64|((rsp0&0xffff)<<16)); e::log(0xC605u64|(((rsp0>>16)&0xffff)<<16));
            e::log(0xC606u64|(((rsp0>>32)&0xffff)<<16)); e::log(0xC607u64|(((rsp0>>48)&0xffff)<<16));
            e::log(0xC608u64|((gsv&0xffff)<<16)); e::log(0xC609u64|(((gsv>>32)&0xffff)<<16));
        }

