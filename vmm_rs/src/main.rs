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
    const EPT_PML4: usize = 0x0000;
    const EPT_PDPT: usize = 0x1000;
    const EPT_PD:   usize = 0x2000;
    const EPT_PT:   usize = 0x3000;
    const G_PML4:   usize = 0x4000;
    const G_PDPT:   usize = 0x5000;
    const G_PD:     usize = 0x6000;
    const G_PT:     usize = 0x7000;
    const G_CODE:   usize = 0x8000;
    const G_STACK:  usize = 0x9000;

    unsafe {
        // --- EPT: map guest-physical [0, region_size) -> host physical rgn_pa..
        // using 4 KiB pages (EPT 2MiB/1GiB leaf pages require the target to be
        // aligned to the page size; rgn_pa is only 4K-aligned, so a 2MiB leaf is
        // INVALID and causes an EPT violation on first access). 4-level walk:
        // PML4->PDPT->PD->PT, each PT entry maps one 4K page GPA->HPA. ---
        const REGION_PAGES: usize = 1024; // 4 MiB region (holds a payload at 1 MiB)
        wr(rgn_va + EPT_PML4, (rgn_pa + EPT_PDPT as u64) | EPT_R | EPT_W | EPT_X);
        wr(rgn_va + EPT_PDPT, (rgn_pa + EPT_PD as u64) | EPT_R | EPT_W | EPT_X);
        wr(rgn_va + EPT_PD,   (rgn_pa + EPT_PT as u64) | EPT_R | EPT_W | EPT_X); // -> PT
        for i in 0..REGION_PAGES {
            let gpa = (i * 0x1000) as u64;
            let hpa = rgn_pa + gpa;
            wr(rgn_va + EPT_PT + i * 8, hpa | EPT_R | EPT_W | EPT_X);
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
        wr(rgn_va + G_PD,   (0u64) | P_PRESENT | P_WRITE | P_HUGE);
        let _ = G_PT;

        // --- "Kernel" payload loaded by the VMM at GPA 0x100000 (1 MiB), the place
        // a Linux bzImage would be loaded. This is a real mini-kernel image that
        // sets up its OWN stack (mov rsp,0x200000), calls a function (call/ret),
        // which computes sum 1..100 = 5050, stores it at 0x9000, then CPUID-exits.
        // Demonstrates the guest establishing its own runtime environment and using
        // function calls — the shape a real kernel entry uses. ---
        const KERNEL_ENTRY: u32 = 0x100000;
        let code = [
            0x48, 0xC7, 0xC4, 0x00, 0x00, 0x20, 0x00, // mov rsp, 0x200000 (own stack)
            0xE8, 0x0A, 0x00, 0x00, 0x00,             // call compute
            0x89, 0x04, 0x25, 0x00, 0x90, 0x00, 0x00, // mov [0x9000], eax
            0x0F, 0xA2, 0xF4,                         // cpuid ; hlt
            0x31, 0xC0,                               // compute: xor eax,eax
            0xB9, 0x64, 0x00, 0x00, 0x00,             // mov ecx,100
            0x01, 0xC8,                               // L: add eax,ecx
            0xFF, 0xC9,                               // dec ecx
            0x75, 0xFA,                               // jnz L
            0xC3,                                     // ret
        ];
        for (i, b) in code.iter().enumerate() {
            core::ptr::write_volatile((rgn_va + KERNEL_ENTRY as usize + i) as *mut u8, *b);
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
    let mut pri = ctl((1 << 31) | (1 << 24), pri_msr); // 2nd controls + HLT exit
    let sec = ctl(1 << 1, sec_msr);                     // enable EPT
    let sec = (sec | must_be_set(sec_msr)) & may_be_set(sec_msr);
    pri = (pri | must_be_set(pri_msr)) & may_be_set(pri_msr);
    let pin = (ctl(1 << 0, pin_msr) | must_be_set(pin_msr)) & may_be_set(pin_msr);
    let exi = ctl((1 << 9) | (1 << 20) | (1 << 21), exit_msr); // 64-bit host + save/load EFER
    let ent = ctl((1 << 9) | (1 << 15), entry_msr);   // IA-32e guest + LOAD_IA32_EFER

    let mut ok = true;
    ok &= e::vcpu_vmwrite(slot, CTL_PIN, pin as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_PRIMARY, pri as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_SECONDARY, sec as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_EXIT, exi as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_ENTRY, ent as u64);
    // EPTP: EPT PML4 physical | (WB memory type 6) | (walk length 3) = bits 3-5=3.
    let eptp = (rgn_pa + EPT_PML4 as u64) | (3 << 3) | (6 << 0);
    ok &= e::vcpu_vmwrite(slot, CTL_EPTP, eptp);

    // Guest 64-bit long mode, flat segments.
    let ar_data: u64 = 0xC093;
    let ar_code: u64 = 0xA09B; // P|S|code|L|G : 64-bit code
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
    let cr0v = 0x8000_0021u64;
    ok &= e::vcpu_vmwrite(slot, GUEST_CR0, cr0v);
    ok &= e::vcpu_vmwrite(slot, CTL_CR0_MASK, 0);
    ok &= e::vcpu_vmwrite(slot, CTL_CR0_SHADOW, 0);
    // CR4: PAE (bit5, long mode) + VMXE (bit13). Under nested KVM the L2 guest is
    // itself in VMX operation, and nested_guest_cr4_valid requires
    // VMXON_CR4_ALWAYSON = X86_CR4_VMXE (bit13) to be SET. Omitting VMXE is exactly
    // what caused reason 33 (kvm_nested_vmenter_failed: !nested_guest_cr4_valid).
    let cr4v = (1u64 << 5) | (1u64 << 13); // PAE | VMXE = 0x2020
    ok &= e::vcpu_vmwrite(slot, GUEST_CR4, cr4v);
    ok &= e::vcpu_vmwrite(slot, CTL_CR4_MASK, 0);
    // Guest CR3 = guest PML4 GPA (0x4000); EPT translates it to rgn_pa+0x4000.
    ok &= e::vcpu_vmwrite(slot, GUEST_CR3, G_PML4 as u64); // guest PML4 GPA (EPT translates)
    // EFER: LME=1 and LMA=1. With the "IA-32e mode guest" entry control set, the
    // guest-state EFER.LMA must be 1 (SDM 26.3.1.4) — LMA=0 is invalid guest state.
    ok &= e::vcpu_vmwrite(slot, 0x2806, (1 << 8) | (1 << 10)); // EFER: LME | LMA
    // GUEST_IA32_PAT: the architectural default. KVM always sets this; leaving it 0
    // is an invalid PAT value and can fail VM-entry when PAT is loaded/used.
    ok &= e::vcpu_vmwrite(slot, 0x2804, 0x0007_0406_0007_0406);
    ok &= e::vcpu_vmwrite(slot, GUEST_RFLAGS, 0x2);
    ok &= e::vcpu_vmwrite(slot, 0x681A, 0x400); // DR7
    ok &= e::vcpu_vmwrite(slot, GUEST_RSP, G_STACK as u64);
    ok &= e::vcpu_vmwrite(slot, GUEST_INTR, 0);
    ok &= e::vcpu_vmwrite(slot, GUEST_ACTIVITY, 0);
    ok &= e::vcpu_vmwrite(slot, 0x6816, 0); // GDTR base
    ok &= e::vcpu_vmwrite(slot, 0x4810, 0xFFFF); // GUEST_GDTR_LIMIT (must be >=7 for 64-bit)
    ok &= e::vcpu_vmwrite(slot, 0x6818, 0); // IDTR base
    ok &= e::vcpu_vmwrite(slot, 0x4812, 0xFFFF); // GUEST_IDTR_LIMIT
    // Guest RIP = GPA 0x8000 (identity via guest PT + EPT).
    ok &= e::vcpu_vmwrite(slot, GUEST_RIP, 0x100000); // entry of the VMM-loaded payload

    if !ok {
        e::log(FAIL | (3 << 16));
        e::exit(1);
    }
    e::log(0xDE20); // all mechanism writes done from ring 3
    // Dump computed controls (lower 32 bits each) vs the TRUE_* low/high, to see
    // if any bit is outside the nested-allowed set.

    let do_run = true;
    if do_run {
        let mut cpuid = 0u32;
        for _ in 0..4 {
            let reason = e::vcpu_run(slot);
            if reason == u64::MAX {
                let err = e::vcpu_exitinfo(slot, 0) & 0xffff;
                e::log(0xDEFF | (err << 16));
                break;
            }
            e::log(0xDE02 | ((reason & 0xffff) << 16));
            if reason == 10 { // CPUID: guest ran the store then cpuid; check mem
                cpuid += 1;
                // Read what the guest wrote at GPA 0x9000 (region offset 0x9000).
                let val = unsafe { core::ptr::read_volatile((rgn_va + 0x9000) as *const u32) };
                e::log(0xDE0C | ((val as u64 & 0xffff) << 16)); // report guest's value
                break; // one CPUID exit is enough; don't resume into HLT
            } else {
                break;
            }
        }
        e::log(ENTERED);
        e::log(0xDE0B | ((cpuid as u64 & 0xffff) << 16));
    }
    e::exit(0);
}
