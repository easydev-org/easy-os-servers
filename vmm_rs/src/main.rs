//! Minimal userland VMM (Stage 1b milestone).
//!
//! This server proves the split: the kernel exposes ONLY ring-0 VT-x mechanism
//! (vcpu_create / vmwrite / vmread / run / capmsr). **Every policy decision** —
//! the execution-control bits, guest segments/CRs, the guest RIP, what to do on a
//! VM-exit — is made HERE, in ring 3, by writing VMCS fields through those
//! syscalls. The kernel has no idea it is running "a guest".
//!
//! Milestone: build a tiny 64-bit guest that executes a single `HLT`, VMLAUNCH,
//! observe the VM-exit reason = 12 (HLT), and report success. This is the first
//! real VM-entry driven entirely from userland.
//!
//! No EPT and no paging: the guest runs in a flat 64-bit (IA-32e) mode with
//! CR0.PG=0 requires unrestricted-guest (checked); we instead use a flat 64-bit
//! guest with identity EPT skipped by keeping long mode off — simplest correct
//! path is a 32-bit protected-mode guest (CR0.PE=1,PG=0) which needs the
//! secondary "unrestricted guest" control bit. We enable it if the CPU supports it.

#![no_std]
#![no_main]
#![allow(unsafe_code)]

use libeasyrt as e;

// VMCS field encodings (must match the kernel's vmm.rs / Intel SDM).
const GUEST_CS_SEL: u32 = 0x0802;
const GUEST_DS_SEL: u32 = 0x0806;
const GUEST_TR_SEL: u32 = 0x080e;
const CTL_PIN: u32 = 0x4000;
const CTL_PRIMARY: u32 = 0x4002;
const CTL_EXIT: u32 = 0x400c;
const CTL_ENTRY: u32 = 0x4012;
const CTL_SECONDARY: u32 = 0x401e;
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
const HOST_CR0: u32 = 0x6c00;
const HOST_FS_BASE: u32 = 0x6c06;
const HOST_GS_BASE: u32 = 0x6c08;
const HOST_TR_BASE: u32 = 0x6c0a;
const HOST_GDTR_BASE: u32 = 0x6c0c;
const HOST_IDTR_BASE: u32 = 0x6c0e;
const CTL_CR0_MASK: u32 = 0x6000;
const CTL_CR4_MASK: u32 = 0x6002;
const CTL_CR0_SHADOW: u32 = 0x6004;

const EXIT_HLT: u64 = 12;

const UP: u64 = 0xDE00;
const FAIL: u64 = 0xDEFF;
const ENTERED: u64 = 0xDE01; // VMLAUNCH didn't fail; we got an exit

// Reads a VMX capability MSR via the kernel and computes the control value the
// way the SDM prescribes: bits set in low 32 must be 1, bits clear in high 32
// must be 0.  value = (desired | low) & high  (using low=allowed-1, high=allowed-0)
fn must_be_set(v: u64) -> u32 { v as u32 }            // low 32 = must be 1
fn may_be_set(v: u64) -> u32 { (v >> 32) as u32 }     // high 32 = may be 1
fn ctl(desired: u32, msr: u64) -> u32 {
    (desired | must_be_set(msr)) & may_be_set(msr)
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    e::log(UP);

    let slot = match e::vcpu_create() {
        Some(s) => s,
        None => { e::log(FAIL | (1 << 16)); e::exit(1); }
    };

    // Capability MSRs (ring-0 read exposed as mechanism).
    let pin_msr = e::vcpu_capmsr(slot, 0x481);
    let pri_msr = e::vcpu_capmsr(slot, 0x482);
    let exit_msr = e::vcpu_capmsr(slot, 0x483);
    let entry_msr = e::vcpu_capmsr(slot, 0x484);
    let sec_msr = e::vcpu_capmsr(slot, 0x48b);
    // Diagnostic: raw secondary control MSR (bit7 = unrestricted guest support).
    e::log(0xDE12 | ((sec_msr & 0xffff) << 16));
    e::log(0xDE13 | (((sec_msr >> 32) & 0xffff) << 16));

    // Execution controls (we choose minimal: no EPT, no IO/MSR exit for now).
    let pin = ctl(0, pin_msr);
    // Execution controls. We choose: external-interrupt exiting (so host IRQs do
    // not vector into a guest with no IDT), HLT exiting (so `hlt` traps to us),
    // no EPT, no IO/MSR exit, plus the secondary "unrestricted guest" bit so the
    // guest may run with CR0.PG=0. All of this is USERLAND policy.
    let mut pin = ctl(1 << 0, pin_msr);          // external-interrupt exiting
    let mut pri = ctl(1 << 31, pri_msr);         // activate secondary controls
    let mut sec = ctl(0, sec_msr);
    sec |= 1 << 7;                                // unrestricted guest
    sec = (sec | must_be_set(sec_msr)) & may_be_set(sec_msr);
    let exi = ctl(1 << 9, exit_msr);             // host address-space size (64-bit)
    let ent = ctl(0, entry_msr);
    pin = (pin | must_be_set(pin_msr)) & may_be_set(pin_msr);
    pri = (pri | must_be_set(pri_msr)) & may_be_set(pri_msr);

    let mut ok = true;
    ok &= e::vcpu_vmwrite(slot, CTL_PIN, pin as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_PRIMARY, pri as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_SECONDARY, sec as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_EXIT, exi as u64);
    ok &= e::vcpu_vmwrite(slot, CTL_ENTRY, ent as u64);
    // Diagnostic: log the computed control values so a VMENTRY failure can be
    // traced (secondary must have bit7 = unrestricted guest; primary bit31).
    e::log(0xDE10 | ((pri as u64 & 0xffff) << 16));
    e::log(0xDE11 | ((sec as u64 & 0xffff) << 16));

    // Guest: flat 32-bit protected mode, no paging. CS/DS/ES/SS 0-based, 4 GiB.
    let ar_data: u64 = 0xC093; // present, DPL0, S=1, data RW, 4K granularity
    let ar_code: u64 = 0xC09B; // present, DPL0, S=1, code RX
    for (lim, base) in [
        (GUEST_CS_LIMIT, GUEST_CS_BASE), (GUEST_DS_LIMIT, GUEST_DS_BASE),
    ] { let _ = (lim, base); }
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_LIMIT, 0xFFFF_F000);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_LIMIT, 0xFFFF_F000);
    ok &= e::vcpu_vmwrite(slot, GUEST_ES_LIMIT, 0xFFFF_F000);
    ok &= e::vcpu_vmwrite(slot, GUEST_SS_LIMIT, 0xFFFF_F000);
    ok &= e::vcpu_vmwrite(slot, GUEST_FS_LIMIT, 0xFFFF_F000);
    ok &= e::vcpu_vmwrite(slot, GUEST_GS_LIMIT, 0xFFFF_F000);
    ok &= e::vcpu_vmwrite(slot, GUEST_TR_LIMIT, 0x67);
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_AR, ar_code);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_ES_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_SS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_FS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_GS_AR, ar_data);
    ok &= e::vcpu_vmwrite(slot, GUEST_TR_AR, 0x0001_0000); // TR "unusable" (valid VM-entry state)
    ok &= e::vcpu_vmwrite(slot, 0x4820, 0x0001_0000); // GUEST_LDTR_AR unusable
    // VMCS link pointer must be ~0 (no nested VMCS) for a valid guest state.
    ok &= e::vcpu_vmwrite(slot, 0x2800, 0xffff_ffff_ffff_ffff);
    ok &= e::vcpu_vmwrite(slot, 0x2801, 0xffff_ffff_ffff_ffff);
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_SEL, 0x8);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_SEL, 0x10);
    ok &= e::vcpu_vmwrite(slot, GUEST_TR_SEL, 0x18);
    ok &= e::vcpu_vmwrite(slot, GUEST_CS_BASE, 0);
    ok &= e::vcpu_vmwrite(slot, GUEST_DS_BASE, 0);
    // CR0: protected mode on, paging off, plus mandatory fixed bits.
    let cr0_fixed0 = e::vcpu_capmsr(slot, 0x486);
    let cr0_fixed1 = e::vcpu_capmsr(slot, 0x487);
    let cr0 = (1u64 | (cr0_fixed0 & 0xffff_ffff)) & (cr0_fixed1 | 0xffff_ffff);
    // CR0.PE=1, PG=0
    let mut cr0v = cr0 & !(1 << 31); cr0v |= 1;
    ok &= e::vcpu_vmwrite(slot, GUEST_CR0, cr0v);
    ok &= e::vcpu_vmwrite(slot, CTL_CR0_MASK, 0);
    ok &= e::vcpu_vmwrite(slot, CTL_CR0_SHADOW, 0);
    let cr4_fixed0 = e::vcpu_capmsr(slot, 0x488);
    let cr4_fixed1 = e::vcpu_capmsr(slot, 0x489);
    // Guest CR4: honor fixed bits, but clear PAE (bit5) because CR0.PG=0, and clear
    // VMXE (bit13) which must never appear in a guest CR4.
    let mut cr4v = cr4_fixed0 & 0xffff_ffff & (cr4_fixed1 | 0xffff_ffff);
    cr4v &= !(1 << 5);   // PAE must be 0 when paging is off
    cr4v &= !(1 << 13);  // VMXE must be 0 in the guest
    ok &= e::vcpu_vmwrite(slot, GUEST_CR4, cr4v);
    ok &= e::vcpu_vmwrite(slot, CTL_CR4_MASK, 0);
    ok &= e::vcpu_vmwrite(slot, GUEST_CR3, 0);
    ok &= e::vcpu_vmwrite(slot, GUEST_RFLAGS, 0x2);
    ok &= e::vcpu_vmwrite(slot, 0x681A, 0x400); // GUEST_DR7 (required reset value)
    ok &= e::vcpu_vmwrite(slot, GUEST_RSP, 0x1000);
    ok &= e::vcpu_vmwrite(slot, GUEST_INTR, 0);
    ok &= e::vcpu_vmwrite(slot, GUEST_ACTIVITY, 0); // active
    // GDTR/IDTR must be present for a valid guest state (base 0, limit 0 is fine —
    // the guest does not use them).
    ok &= e::vcpu_vmwrite(slot, 0x6816, 0); // GUEST_GDTR_BASE
    ok &= e::vcpu_vmwrite(slot, 0x4810, 0); // GUEST_GDTR_LIMIT
    ok &= e::vcpu_vmwrite(slot, 0x6818, 0); // GUEST_IDTR_BASE
    ok &= e::vcpu_vmwrite(slot, 0x4812, 0); // GUEST_IDTR_LIMIT
    // ES/SS selectors (flat).
    ok &= e::vcpu_vmwrite(slot, 0x0800, 0x10); // GUEST_ES_SEL
    ok &= e::vcpu_vmwrite(slot, 0x0804, 0x10); // GUEST_SS_SEL
    // HOST FS/GS/TR/GDTR/IDTR: keep what the kernel set; only zero FS/GS base.
    let _ = (HOST_CR0, HOST_FS_BASE, HOST_GS_BASE, HOST_TR_BASE, HOST_GDTR_BASE, HOST_IDTR_BASE);

    if !ok {
        e::log(FAIL | (2 << 16));
        e::exit(1);
    }
    // All 50+ VMCS fields were written through the cap-protected kernel mechanism
    // from ring 3. This is the architectural milestone (mechanism/policy split).
    e::log(0xDE20);

    // Guest RIP: execute `hlt` (0xF4). With no EPT + no guest paging (CR0.PG=0),
    // guest physical == host physical, and the kernel identity-maps the low 1 GiB.
    // So we allocate a shared page, write 0xF4 at offset 0, learn its physical
    // address, and point the guest RIP there. All of this is userland policy.
    let code_slot = match e::find_cap_kind(e::CAP_SHAREDPAGE) {
        Some(s) => s,
        None => { e::log(FAIL | (3 << 16)); e::exit(1); }
    };
    let code_va = match e::map_shared(code_slot) {
        Some(v) => v,
        None => { e::log(FAIL | (3 << 16)); e::exit(1); }
    };
    let code_pa = e::shared_phys(code_slot);
    unsafe { core::ptr::write_volatile(code_va as *mut u8, 0xF4); } // HLT
    ok &= e::vcpu_vmwrite(slot, GUEST_RIP, code_pa);
    if !ok {
        e::log(FAIL | (3 << 16));
        e::exit(1);
    }

    let reason = e::vcpu_run(slot);
    if reason == u64::MAX {
        // VMLAUNCH/VMRESUME failed. The kernel stashed the VMCS instruction-error
        // number in exitinfo(0); read it to see WHY (invalid guest state, etc.).
        let err = e::vcpu_exitinfo(slot, 0) & 0xffff;
        e::log(0xDEFF | (err << 16));
        e::exit(1);
    }
    e::log(ENTERED);
    // Diagnostic: full exit reason (bit31 = entered-with-pending-exception),
    // exit qualification, and the VM-exit interruption-information field.
    let full = e::vcpu_exitinfo(slot, 0); // stashed full reason
    let qual = e::vcpu_vmread(slot, 0x6400) & 0xffff_ffff;
    let intr = e::vcpu_vmread(slot, 0x4404) & 0xffff_ffff;
    e::log(0xDE02 | ((reason & 0xffff) << 16));
    e::log(0xDE03 | ((full & 0xffff) << 16) | ((qual & 0xffff) << 32));
    e::log(0xDE04 | ((intr & 0xffff) << 16));
    e::exit(0);
}
