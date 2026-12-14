//! Two-phase boot (ADR-0012).
//!
//! - **Phase A** runs in `kmod_start`: logging, boot args (`rilu.*`), the
//!   allocator self-test (in `rilu`), kernel image + symbols, kext
//!   enumeration. Essential failures return `Status` errors; the entry
//!   glue maps them to `KERN_FAILURE`. No heap is needed before the
//!   Phase A table exists (the host API table is a static stub).
//! - **Phase B** is a delayed `thread_call` guarded by
//!   `PHASE_A_DONE` / `PHASE_B_STARTED` atomics — **no console hook in
//!   v1** (Lilu's `_PE_initialize_console` routing is study material).
//!   Guest evidence: collection callbacks run before mountroot
//!   (`rootvnode` unset), so Phase B retries until the root filesystem
//!   mounts before delivering `on_user_ready` (see [`phase_b`]).
//!   Late-registered plugins (M2 registry) still receive it exactly once.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use rilu_abi::Status;
use rilu_murky::{KernelAlloc, KernelMemory};
use rilu_pristine::journal::MemoryAccess;
#[cfg(not(feature = "host-mock"))]
use rilu_pristine::services::DeviceBackend;

use crate::image;
use crate::kext;
use crate::symbols::{self, SymbolKind};
use crate::{HostState, with_host};

/// Phase A completed (image/symbols/registry foundations ready).
pub static PHASE_A_DONE: AtomicBool = AtomicBool::new(false);
/// Phase B callback entered (exactly-once guard).
pub static PHASE_B_STARTED: AtomicBool = AtomicBool::new(false);
/// Phase B completed (`on_user_ready` deliverable).
pub static USER_READY: AtomicBool = AtomicBool::new(false);
/// Phase B scheduling claimed (first schedule wins; retries chain from
/// the trampoline itself).
pub static PHASE_B_SCHEDULED: AtomicBool = AtomicBool::new(false);
/// Phase B root-mount retry count.
pub static PHASE_B_ATTEMPTS: AtomicU32 = AtomicU32::new(0);
/// Max Phase B retries before delivering anyway (fail-soft): 200 × 100 ms
/// ≈ 20 s of mountroot grace.
pub const MAX_PHASE_B_ATTEMPTS: u32 = 200;
/// Phase B retry interval (nanoseconds).
pub const PHASE_B_RETRY_NS: u64 = 100_000_000;

/// `true` once Phase A succeeded.
#[must_use]
pub fn is_phase_a_done() -> bool {
    PHASE_A_DONE.load(Ordering::Acquire)
}

/// `true` once Phase B completed.
#[must_use]
pub fn is_user_ready() -> bool {
    USER_READY.load(Ordering::Acquire)
}

/// Debug bisection: `rilu.phasea=N` stops Phase A after stage N
/// (1=image, 2=+symbols, 3=full; default 3). VM-only diagnostic.
#[must_use]
pub fn phasea_limit() -> u8 {
    let mut buf = [0u8; 8];
    match rilu_murky::boot_arg("rilu.phasea", &mut buf) {
        Some(n) if n >= 1 => match buf.first().copied().unwrap_or(b'3') {
            // ASCII digit form, or XNU numeric form (small u64 LE).
            b'0'..=b'9' => buf.first().copied().unwrap_or(b'3').saturating_sub(b'0'),
            0..=9 => buf.first().copied().unwrap_or(3),
            _ => 3,
        },
        _ => 3,
    }
}

/// Run Phase A against the real kernel memory.
/// # Errors
/// Essential failures (`NOT_FOUND` image/symbols, `DISABLED` via
/// `rilu.off`) propagate; the caller maps them to `KERN_FAILURE` —
/// except `DISABLED`, which loads inert by design.
#[allow(clippy::too_many_lines)] // single Phase A sequence; markers aid bring-up
pub fn phase_a(mem: KernelMemory) -> Result<(), Status> {
    rilu_murky::serial_write(b"RILU-PHASEA-ENTRY\n");
    rilu_murky::log_str(1, "rilu: phase A starting");
    // Boot-arg policy: `rilu.off` disables patching entirely (fail-safe
    // inert load, observability retained).
    let mut buf = [0u8; 64];
    if rilu_murky::boot_arg("rilu.off", &mut buf).is_some() {
        rilu_murky::log_str(1, "rilu: disabled by rilu.off boot arg");
        PHASE_A_DONE.store(true, Ordering::Release);
        return Err(Status::DISABLED);
    }
    rilu_murky::serial_write(b"RILU-AFTER-BOOTARG\n");
    rilu_murky::log_str(2, "rilu: phase A boot args ok");
    let mut base = rilu_murky::kernel_header_addr();
    if base == 0 {
        return Err(Status::NOT_FOUND);
    }
    rilu_murky::serial_write(b"RILU-AFTER-KHDR\n");
    // Runtime kernel base: the _mh_execute_header symbol value is not the
    // mapped runtime header in recovery/kernelcollection boots (reading it
    // faults), and the _kmod list contains only loaded kexts (Rilu first).
    // Lilu-style recovery: scan down 2MB-aligned candidates from a known
    // runtime kernel function address (IOLog via GOT, slide-applied) to the
    // Mach-O header. Kernel text is one contiguous mapping, so the scan
    // hits the header before any unmapped candidate.
    let kmod_candidate = {
        let mut out = 0u64;
        let anchor = rilu_murky::kmod_var_addr();
        if anchor != 0 {
            let mut cand = anchor & !0x1f_ffffu64;
            let mut steps = 0u32;
            while steps < 512 {
                steps = steps.saturating_add(1);
                let qword = rilu_murky::read_qword(cand);
                let magic = u32::try_from(qword & 0xffff_ffff).unwrap_or(0);
                let cpu = u32::try_from(qword >> 32).unwrap_or(0);
                if magic == 0xfeed_facf && cpu == 0x0100_0007 {
                    out = cand;
                    break;
                }
                match cand.checked_sub(0x20_0000) {
                    Some(v) => cand = v,
                    None => break,
                }
            }
        }
        out
    };
    if kmod_candidate != 0 {
        base = kmod_candidate;
    }
    rilu_murky::serial_write(b"RILU-KMODCAND-OK\n");
    rilu_murky::log_str(2, "rilu: phase A parsing kernel image");
    let mut img = image::parse_image(&mem, base)?;
    rilu_murky::log_str(2, "rilu: phase A image parsed");
    rilu_murky::serial_write(b"RILU-IMAGE-OK\n");
    // Kernel collection: outer MH_FILESET header has a stripped symtab;
    // the inner kernel (at __TEXT_EXEC vmaddr) carries the real one.
    if img.symtab.is_none_or(|loc| loc.nsyms == 0)
        && let Some(inner_addr) = img.inner_kernel_addr()
    {
        rilu_murky::serial_write(b"RILU-KC-INNER\n");
        if let Ok(inner) = image::parse_image(&mem, inner_addr) {
            rilu_murky::serial_write(b"RILU-KC-INNER-OK\n");
            img = inner;
        }
    }
    if phasea_limit() <= 1 {
        rilu_murky::log_str(2, "rilu: phase A limited (image only)");
        PHASE_A_DONE.store(true, Ordering::Release);
        return Ok(());
    }
    let slide = img.slide;
    let kinds: alloc::vec::Vec<SymbolKind> = {
        let mut v = alloc::vec::Vec::new();
        for name in img.section_names() {
            v.push(if name == b"__text" {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            });
        }
        v
    };
    rilu_murky::log_str(2, "rilu: phase A loading symbols");
    let table = match img.symtab {
        Some(loc) => symbols::SymbolTable::load(&mem, &img, &loc, &kinds, 1)?,
        None => {
            // Kernel without LC_SYMTAB in memory: symbol resolution is an
            // essential Phase A service — fail closed rather than guess.
            return Err(Status::NOT_FOUND);
        }
    };
    rilu_murky::log_str(2, "rilu: phase A symbols loaded");
    rilu_murky::serial_write(b"RILU-SYMBOLS-OK\n");
    // Self-check: resolve a known kernel symbol and read its first byte.
    match table.resolve(&img, &["_panic", "_version", "_IOLog"]) {
        Ok(sym) => {
            let mut byte = [0u8; 1];
            match table.read(&mem, &img, &sym, 0, &mut byte) {
                Ok(()) => rilu_murky::serial_write(b"RILU-SYMBOL-OK\n"),
                Err(_) => rilu_murky::serial_write(b"RILU-SYMBOL-READFAIL\n"),
            }
        }
        Err(_) => rilu_murky::serial_write(b"RILU-SYMBOL-FAIL\n"),
    }
    // ADR-0014 precondition 2: every curated hook target must resolve
    // in the running kernel's symtab (guest existence proof).
    let hooks_ok = rilu_murky::cpp_manifest::HOOK_TARGET_SYMBOLS
        .iter()
        .all(|name| table.resolve(&img, &[*name]).is_ok());
    if hooks_ok {
        rilu_murky::serial_write(b"RILU-HOOKSYM-OK\n");
    } else {
        rilu_murky::serial_write(b"RILU-HOOKSYM-FAIL\n");
        rilu_murky::log_str(1, "rilu: curated hook symbol missing in kernel symtab");
    }
    // RestrictEvents migration: resolve the vn_getpath KPI for the
    // host-side vnode_path helper (HookApiV1, ABI 1.3). Runtime symtab
    // resolution, not a linked import (absent from Lilu's golden set).
    if let Ok(sym) = table.resolve(&img, &["_vn_getpath"]) {
        rilu_murky::store_vn_getpath(sym.addr);
        rilu_murky::serial_write(b"RILU-VNPATH-OK\n");
    } else {
        rilu_murky::serial_write(b"RILU-VNPATH-MISS\n");
        rilu_murky::log_str(1, "rilu: _vn_getpath missing in kernel symtab");
    }
    if phasea_limit() <= 2 {
        rilu_murky::log_str(2, "rilu: phase A limited (no kext enumeration)");
        with_host(|state: &mut HostState| {
            state.image = Some(img);
            state.symbols = Some(table);
            state.slide = slide;
        });
        PHASE_A_DONE.store(true, Ordering::Release);
        return Ok(());
    }
    rilu_murky::log_str(2, "rilu: phase A enumerating kexts");
    let loaded = kext::enumerate_loaded(&mem, rilu_murky::kmod_list_head_addr())
        .unwrap_or_else(|_| alloc::vec::Vec::new_in(KernelAlloc));
    rilu_murky::log_str(2, "rilu: phase A kexts enumerated");
    rilu_murky::serial_write(b"RILU-ENUM-OK\n");
    with_host(|state: &mut HostState| {
        state.image = Some(img);
        state.symbols = Some(table);
        state.slide = slide;
        state.loaded_kexts = loaded;
    });
    rilu_murky::log_str(2, "rilu: phase A done (image, symbols, kexts ready)");
    PHASE_A_DONE.store(true, Ordering::Release);
    Ok(())
}

/// Phase B body (runs on the one-shot `thread_call` worker).
/// M1: marks user-ready. M3 adds device/EFI/NVRAM/FileIO delivery.
///
/// Root-mount wait (guest evidence 2026-12-10): the collection-load
/// callbacks run before mountroot (`rootvnode` unset — every absolute
/// `vnode_lookup` fails ENOENT), so file-backed services cannot work
/// until the root filesystem mounts. Phase B therefore probes
/// `root_ready()` and re-schedules itself (100 ms × up to
/// [`MAX_PHASE_B_ATTEMPTS`]) before delivering `on_user_ready`; on
/// exhaustion it delivers anyway (fail-soft, matching v1 inertness).
/// Delivery itself stays exactly-once via `PHASE_B_STARTED`.
pub fn phase_b() {
    if PHASE_B_STARTED.load(Ordering::Acquire) {
        return; // already delivered
    }
    if !is_phase_a_done() {
        // Phase B without Phase A is a logic error upstream; stay inert
        // rather than deliver half-initialised services.
        rilu_murky::log_str(0, "rilu: phase B skipped (phase A incomplete)");
        return;
    }
    if !rilu_murky::root_ready() {
        let attempt = PHASE_B_ATTEMPTS
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if attempt < MAX_PHASE_B_ATTEMPTS
            && rilu_murky::schedule_once_delayed(
                phase_b_trampoline,
                core::ptr::null_mut(),
                PHASE_B_RETRY_NS,
            ) == Status::OK
        {
            return; // retry pending
        }
        rilu_murky::log_str(
            1,
            "rilu: phase B root mount not seen; delivering anyway (fail-soft)",
        );
    }
    if PHASE_B_STARTED.swap(true, Ordering::AcqRel) {
        return; // exactly once
    }
    USER_READY.store(true, Ordering::Release);
    rilu_murky::serial_write(b"RILU-PHASEB-OK\n");
    rilu_murky::log_str(2, "rilu: phase B done (user-ready, root mounted)");
    crate::registry::deliver_user_ready();
    kstop_selftest();
    needle_scan();
    start_kext_polling();
}

/// DIAG: dump the dyld subcache array header fields (offsets
/// computed from `dyld_cache_format.h` field order anchored at
/// the guest-measured `sharedRegionStart` @0xe0) and each
/// entry's file suffix. Locates subcache files for needle scans.
#[allow(clippy::too_many_lines)] // bounded diag
fn needle_scan() {
    const PATHS: &[&core::ffi::CStr] = &[
        c"/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64",
        c"/System/Library/dyld/dyld_shared_cache_x86_64",
    ];
    let hex64 = |tag: &[u8], v: u64| {
        rilu_murky::serial_write(tag);
        for i in 0..16u32 {
            let shift = 60u32.saturating_sub(i.saturating_mul(4));
            let nib = u8::try_from((v >> shift) & 0xF).unwrap_or(0);
            let ch = if nib < 10 {
                b'0'.saturating_add(nib)
            } else {
                b'a'.saturating_add(nib.saturating_sub(10))
            };
            rilu_murky::serial_write(&[ch]);
        }
        rilu_murky::serial_write(b"\n");
    };
    let mut head = [0u8; 1024];
    let mut path: Option<&core::ffi::CStr> = None;
    for cand in PATHS {
        if rilu_murky::read_file_at(cand, 0, &mut head).is_ok() {
            path = Some(cand);
            break;
        }
    }
    let Some(path) = path else {
        rilu_murky::serial_write(b"RILU-SUBCACHE-MISS\n");
        return;
    };
    let read_u32 = |off: usize| -> u64 {
        match head
            .get(off..off.saturating_add(4))
            .and_then(|b| b.try_into().ok())
        {
            Some(raw) => u64::from(u32::from_le_bytes(raw)),
            None => 0,
        }
    };
    let sub_off = read_u32(0x188);
    let sub_count = read_u32(0x18C);
    hex64(b"RILU-SUBCACHE-OFF ", sub_off);
    hex64(b"RILU-SUBCACHE-COUNT ", sub_count);
    if sub_count == 0 || sub_count > 16 || sub_off < 0x1000 {
        rilu_murky::serial_write(b"RILU-SUBCACHE-BAD\n");
        return;
    }
    let total = usize::try_from(sub_count).unwrap_or(0).saturating_mul(56);
    let mut buf = [0u8; 896];
    let Some(entries) = buf.get_mut(..total) else {
        return;
    };
    if rilu_murky::read_file_at(path, i64::try_from(sub_off).unwrap_or(0), entries).is_err() {
        rilu_murky::serial_write(b"RILU-SUBCACHE-READFAIL\n");
        return;
    }
    let mut idx = 0usize;
    while idx < usize::try_from(sub_count).unwrap_or(0) {
        let base = idx.saturating_mul(56);
        let Some(entry) = entries.get(base..base.saturating_add(56)) else {
            return;
        };
        let vm_off = match entry.get(16..24).and_then(|b| b.try_into().ok()) {
            Some(raw) => u64::from_le_bytes(raw),
            None => 0,
        };
        hex64(b"RILU-SUBCACHE-VMOFF ", vm_off);
        rilu_murky::serial_write(b"RILU-SUBCACHE-SUFFIX ");
        if let Some(suffix) = entry.get(24..56) {
            let len = suffix.iter().position(|b| *b == 0).unwrap_or(32);
            if let Some(shown) = suffix.get(..len) {
                rilu_murky::serial_write(shown);
            }
        }
        rilu_murky::serial_write(b"\n");
        idx = idx.saturating_add(1);
    }
    subcache_needle_scan(hex64);
}

/// DIAG: scan subcache `.01` Profil-family image ranges for the
/// `MEM_FIND` / CPU-brand needles; dump file offsets.
#[allow(clippy::too_many_lines)] // bounded diag
fn subcache_needle_scan(hex64: impl Fn(&[u8], u64)) {
    const SUB_PATHS: &[&core::ffi::CStr] = &[
        c"/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64.01",
        c"/System/Library/dyld/dyld_shared_cache_x86_64.01",
    ];
    const MEM_NEEDLE: &[u8] = b"MacBookAir\0MacBookPro10\0";
    const CPU_NEEDLE: &[u8] = b"Quad-Core Intel Core i5";
    let mut head = [0u8; 1024];
    let mut path: Option<&core::ffi::CStr> = None;
    for cand in SUB_PATHS {
        if rilu_murky::read_file_at(cand, 0, &mut head).is_ok() {
            path = Some(cand);
            break;
        }
    }
    let Some(path) = path else {
        rilu_murky::serial_write(b"RILU-SUBNEEDLE-MISS\n");
        return;
    };
    let Some(header) = rilu_pristine::cache::parse_header(&head) else {
        rilu_murky::serial_write(b"RILU-SUBNEEDLE-BADHDR\n");
        return;
    };
    let map_off = usize::try_from(header.mapping_offset).unwrap_or(0);
    let Some(map_bytes) = head.get(map_off..) else {
        return;
    };
    let Some(mappings) = rilu_pristine::cache::parse_mappings(map_bytes, header.mapping_count)
    else {
        return;
    };
    let img_off = i64::try_from(header.images_text_offset).unwrap_or(0);
    let total = usize::try_from(header.images_text_count).unwrap_or(0);
    let mut chunk = [0u8; 2048];
    let mut path_buf = [0u8; 256];
    let mut ranges = alloc::vec::Vec::new();
    let mut start = 0usize;
    while start < total {
        let want = total.saturating_sub(start).min(64);
        let want_len = want.saturating_mul(32);
        let Some(buf) = chunk.get_mut(..want_len) else {
            return;
        };
        let off = img_off.saturating_add(i64::try_from(start).unwrap_or(0).saturating_mul(32));
        if rilu_murky::read_file_at(path, off, buf).is_err() {
            return;
        }
        let Some(images) =
            rilu_pristine::cache::parse_images_text(buf, u32::try_from(want).unwrap_or(0))
        else {
            return;
        };
        for img in &images {
            let Ok(n) = rilu_murky::read_file_at(path, i64::from(img.path_offset), &mut path_buf)
            else {
                continue;
            };
            let text = path_buf.get(..n).unwrap_or(&[]);
            let text = match text.iter().position(|b| *b == 0) {
                Some(z) => text.get(..z).unwrap_or(&[]),
                None => text,
            };
            if text.windows(b"Profil".len()).any(|w| w == b"Profil") {
                if ranges.len() < 8 {
                    rilu_murky::serial_write(b"RILU-SUBIMG-PATH ");
                    if let Some(shown) = text.get(..120) {
                        rilu_murky::serial_write(shown);
                    }
                    rilu_murky::serial_write(b"\n");
                }
                ranges.push((img.load_address, u64::from(img.text_segment_size)));
            }
        }
        start = start.saturating_add(want);
    }
    hex64(
        b"RILU-SUBNEEDLE-IMAGES ",
        u64::try_from(ranges.len()).unwrap_or(0),
    );
    let mut found_mem = false;
    let mut found_cpu = false;
    let mut cbuf = [0u8; 4096];
    for (load_addr, text_size) in &ranges {
        if found_mem && found_cpu {
            break;
        }
        let Some(mut foff) = rilu_pristine::cache::to_file_offset(&mappings, *load_addr) else {
            continue;
        };
        let end = foff.saturating_add(*text_size);
        while foff < end {
            let want = 4096usize.min(usize::try_from(end.saturating_sub(foff)).unwrap_or(0));
            if want == 0 {
                break;
            }
            let Some(buf) = cbuf.get_mut(..want) else {
                break;
            };
            if rilu_murky::read_file_at(path, i64::try_from(foff).unwrap_or(0), buf).is_err() {
                break;
            }
            if !found_mem
                && let Some(at) = buf.windows(MEM_NEEDLE.len()).position(|w| w == MEM_NEEDLE)
            {
                hex64(
                    b"RILU-SUBNEEDLE-MEM ",
                    foff.saturating_add(u64::try_from(at).unwrap_or(0)),
                );
                found_mem = true;
            }
            if !found_cpu
                && let Some(at) = buf.windows(CPU_NEEDLE.len()).position(|w| w == CPU_NEEDLE)
            {
                hex64(
                    b"RILU-SUBNEEDLE-CPU ",
                    foff.saturating_add(u64::try_from(at).unwrap_or(0)),
                );
                found_cpu = true;
            }
            foff = foff.saturating_add(u64::try_from(want).unwrap_or(0));
        }
    }
    if !found_mem {
        rilu_murky::serial_write(b"RILU-SUBNEEDLE-MEM-NONE\n");
    }
    if !found_cpu {
        rilu_murky::serial_write(b"RILU-SUBNEEDLE-CPU-NONE\n");
    }
}

/// Guest proof for the `kmod_stop` refusal predicate (ADR-0012):
/// Phase B has no plugin unload channel in the recovery VM, so
/// the self-test drives the shared predicate directly — apply a
/// one-byte data patch as the first kernel-patch-capable active
/// plugin, observe `unload_refused()`, revert, observe clean.
/// Runs after `deliver_user_ready` (example plugin already
/// reverted its own patch; other plugins' live patches count as
/// the baseline).
fn kstop_selftest() {
    use rilu_pristine::journal::PatchKind;
    // NOTE: capability check inlined — `capability_has` itself
    // takes the HOST lock, and nesting it here deadlocks the
    // non-recursive spinlock (guest-proven hang).
    let token = with_host(|state: &mut HostState| {
        state
            .plugins
            .iter()
            .find(|r| {
                r.state == crate::registry::PluginState::Active
                    && r.granted & rilu_abi::CAP_KERNEL_PATCH == rilu_abi::CAP_KERNEL_PATCH
            })
            .map(|r| r.token)
    });
    let Some(token) = token else {
        rilu_murky::serial_write(b"RILU-KSTOP-SKIP\n");
        return;
    };
    let addr = with_host(|state: &mut HostState| -> Option<u64> {
        let table = state.symbols.as_ref()?;
        let img = state.image.as_ref()?;
        let entry = table
            .entries
            .iter()
            .find(|e| e.name.as_slice() == b"_version")?;
        if entry.value == 0 {
            return None;
        }
        Some(img.slide_addr(entry.value))
    });
    let Some(addr) = addr else {
        rilu_murky::serial_write(b"RILU-KSTOP-SKIP\n");
        return;
    };
    let mut expected = [0u8; 1];
    if KernelMemory.read_bytes(addr, &mut expected).is_err() {
        rilu_murky::serial_write(b"RILU-KSTOP-FAIL\n");
        return;
    }
    let before = crate::patch::live_patch_count();
    let replacement = [expected.first().copied().unwrap_or(0).wrapping_add(1)];
    match crate::patch::apply(
        token,
        addr,
        PatchKind::Bytes,
        &expected,
        &replacement,
        b"kstop selftest",
        false,
    ) {
        Ok(id) => {
            if crate::patch::unload_refused()
                && crate::patch::live_patch_count() == before.saturating_add(1)
            {
                rilu_murky::serial_write(b"RILU-KSTOP-REFUSED\n");
            } else {
                rilu_murky::serial_write(b"RILU-KSTOP-FAILCOUNT\n");
            }
            match crate::patch::revert(token, id) {
                Ok(()) if crate::patch::live_patch_count() == before => {
                    rilu_murky::serial_write(b"RILU-KSTOP-REVERTED\n");
                }
                _ => rilu_murky::serial_write(b"RILU-KSTOP-FAILREVERT\n"),
            }
        }
        Err(_) => rilu_murky::serial_write(b"RILU-KSTOP-FAIL\n"),
    }
}

/// `OSBoolean` late-availability probe latch (one marker per boot).
#[cfg(not(feature = "host-mock"))]
static OSBOOL_FOUND: AtomicBool = AtomicBool::new(false);

/// `OSBoolean` candidates (path, key): `IOPCIConfigured` on the PCI
/// root bridge (Lilu polls this exact property) and
/// `IOConsoleLocked` on the platform expert. Paths span the
/// IOService/IODeviceTree planes the backend selects between.
#[cfg(not(feature = "host-mock"))]
const OSBOOL_CANDIDATES: [(&str, &str); 5] = [
    ("IOService:/AppleACPIPlatformExpert/PCI0", "IOPCIConfigured"),
    ("/AppleACPIPlatformExpert/PCI0", "IOPCIConfigured"),
    (
        "IODeviceTree:/AppleACPIPlatformExpert/PCI0",
        "IOPCIConfigured",
    ),
    ("IOService:/AppleACPIPlatformExpert", "IOConsoleLocked"),
    ("/AppleACPIPlatformExpert", "IOConsoleLocked"),
];

/// One `OSBoolean` probe attempt (no-op once found or host-mock):
/// late PCI/platform state lands after Phase B, so the kext poll
/// loop re-probes until a candidate resolves (`Written` or `TooSmall`
/// from the backend both prove property + `OSBoolean` kind).
#[cfg(not(feature = "host-mock"))]
fn osbool_probe_poll() {
    if OSBOOL_FOUND.load(Ordering::Acquire) {
        return;
    }
    let backend = rilu_murky::MurkyDeviceBackend;
    let mut buf = [0u8; 16];
    for (i, (path, key)) in OSBOOL_CANDIDATES.iter().enumerate() {
        if backend.property(path, key, &mut buf).is_ok() {
            OSBOOL_FOUND.store(true, Ordering::Release);
            rilu_murky::serial_write(b"RILU-OSBOOL-OK\n");
            let mut marker = *b"RILU-OSBOOL-CAND0\n";
            let digit = u8::try_from(i).unwrap_or(0);
            if let Some(slot) = marker.get_mut(18) {
                *slot = b'0'.saturating_add(digit);
            }
            rilu_murky::serial_write(&marker);
            return;
        }
    }
}

/// Kext-listener poll interval (nanoseconds). Each poll re-enumerates
/// the `_kmod` list and diffs by stable `kext_id` (the `kmod_info`
/// entry address); new entries fire `notify_kext_loaded` (UUID/version
/// verified by the registry before delivery), vanished entries fire
/// `notify_kext_unloaded`. Polling is the v1 listener mechanism: the
/// `OSKext` C++ notification route is E6-gated. Note: each delayed
/// schedule leaks one small `thread_call` param (murky `schedule_once`
/// contract) — bounded by the 2 s interval.
pub const KEXT_POLL_NS: u64 = 2_000_000_000;

/// Start the polling kext listener (called once from Phase B).
fn start_kext_polling() {
    if rilu_murky::schedule_once_delayed(kext_poll_trampoline, core::ptr::null_mut(), KEXT_POLL_NS)
        == Status::OK
    {
        rilu_murky::serial_write(b"RILU-KEVENT-POLLING\n");
    } else {
        rilu_murky::log_str(0, "rilu: kext poll scheduling failed");
    }
}

/// One listener poll: enumerate, diff against host state, notify.
/// Runs on the delayed `thread_call` worker (thread context).
pub fn poll_kexts() {
    #[cfg(not(feature = "host-mock"))]
    osbool_probe_poll();
    if rilu_murky::kmod_list_head_addr() == 0 {
        return; // no list to poll (host-mock / pre-Phase-A)
    }
    let Ok(enumerated) = kext::enumerate_loaded(&KernelMemory, rilu_murky::kmod_list_head_addr())
    else {
        return;
    };
    let (fresh, gone) = with_host(|state: &mut HostState| apply_enumeration(state, enumerated));
    for info in &fresh {
        crate::registry::notify_kext_loaded(info);
    }
    for id in &gone {
        crate::registry::notify_kext_unloaded(*id);
    }
}

/// Replace the loaded-kext table with a fresh enumeration and report
/// the (new, removed) sets keyed by stable `kext_id`. Pure host logic
/// over the state (memory access stays in the caller).
fn apply_enumeration(
    state: &mut HostState,
    enumerated: alloc::vec::Vec<kext::LoadedKextInfo, KernelAlloc>,
) -> (
    alloc::vec::Vec<kext::LoadedKextInfo, KernelAlloc>,
    alloc::vec::Vec<u64, KernelAlloc>,
) {
    let mut fresh: alloc::vec::Vec<kext::LoadedKextInfo, KernelAlloc> =
        alloc::vec::Vec::new_in(KernelAlloc);
    for info in &enumerated {
        if !state.loaded_kexts.iter().any(|e| e.kext_id == info.kext_id)
            && fresh.try_reserve(1).is_ok()
        {
            fresh.push(info.clone());
        }
    }
    let mut gone: alloc::vec::Vec<u64, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
    for entry in &state.loaded_kexts {
        if !enumerated.iter().any(|n| n.kext_id == entry.kext_id) && gone.try_reserve(1).is_ok() {
            gone.push(entry.kext_id);
        }
    }
    state.loaded_kexts = enumerated;
    (fresh, gone)
}

/// Poll trampoline: poll once, then chain the next delayed poll.
pub extern "C" fn kext_poll_trampoline(_param: *mut c_void, _arg: *mut c_void) {
    poll_kexts();
    if rilu_murky::schedule_once_delayed(kext_poll_trampoline, core::ptr::null_mut(), KEXT_POLL_NS)
        != Status::OK
    {
        rilu_murky::log_str(0, "rilu: kext poll reschedule failed; listener stopped");
    }
}

/// `thread_call` trampoline (safe body; called from murky's one-shot).
pub extern "C" fn phase_b_trampoline(_param: *mut c_void, _arg: *mut c_void) {
    phase_b();
}

/// Current Darwin major version parsed from the kernel `version` string
/// (`"Darwin Kernel Version X.Y..."`), when Phase A loaded symbols.
#[must_use]
pub fn current_darwin_major() -> Option<u16> {
    let addr = with_host(|state: &mut HostState| -> Option<u64> {
        let table = state.symbols.as_ref()?;
        let img = state.image.as_ref()?;
        let entry = table
            .entries
            .iter()
            .find(|e| e.name.as_slice() == b"_version" || e.name.as_slice() == b"version")?;
        if entry.value == 0 {
            return None;
        }
        Some(img.slide_addr(entry.value))
    })?;
    let mut buf = [0u8; 256];
    KernelMemory.read_bytes(addr, &mut buf).ok()?;
    let text = core::str::from_utf8(&buf).ok()?;
    let marker = "Darwin Kernel Version ";
    let start = text.find(marker)?.checked_add(marker.len())?;
    let digits: alloc::string::String = text[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse::<u16>().ok()
}

/// Marketing version packed for a Darwin major (21→12 … 24→15, 25→26).
#[must_use]
pub fn marketing_packed(darwin_major: u16) -> u32 {
    let marketing = match darwin_major {
        21 => 12,
        22 => 13,
        23 => 14,
        24 => 15,
        25 => 26,
        other if other > 25 => u32::from(other) + 1,
        other => u32::from(other).saturating_sub(9),
    };
    marketing << 16
}

/// Active run mode from boot args (`-x` ⇒ safe mode; recovery detection
/// via ramdisk properties lands with M3 services).
#[must_use]
pub fn current_run_mode() -> u32 {
    let mut probe = [0u8; 8];
    if rilu_murky::boot_arg("-x", &mut probe).is_some() {
        rilu_abi::RUN_MODE_SAFE
    } else {
        rilu_abi::RUN_MODE_NORMAL
    }
}

/// Schedule Phase B once. Safe to call repeatedly; the atomic guards in
/// [`phase_b`] make delivery exactly-once regardless of scheduling races.
/// # Errors
/// `NO_MEMORY`/`UNSUPPORTED` from the `thread_call` allocation.
pub fn schedule_phase_b() -> Result<(), Status> {
    if !is_phase_a_done() {
        return Err(Status::WRONG_CONTEXT);
    }
    if PHASE_B_SCHEDULED.swap(true, Ordering::AcqRel) {
        return Ok(()); // first schedule (and its retry chain) owns Phase B
    }
    match rilu_murky::schedule_once(phase_b_trampoline, core::ptr::null_mut()) {
        Status::OK => Ok(()),
        other => {
            PHASE_B_SCHEDULED.store(false, Ordering::Release);
            Err(other)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake(id: u64, name: &[u8]) -> kext::LoadedKextInfo {
        let mut ident: alloc::vec::Vec<u8, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
        assert!(ident.try_reserve_exact(name.len()).is_ok());
        ident.extend_from_slice(name);
        kext::LoadedKextInfo {
            kext_id: id,
            load_tag: 0,
            identifier: ident,
            version: alloc::vec::Vec::new_in(KernelAlloc),
            uuid: [0u8; 16],
            size_bytes: 0,
            addr: id,
        }
    }

    #[test]
    fn apply_enumeration_reports_fresh_and_gone_by_stable_id() {
        let mut state = HostState::new();
        let mut first: alloc::vec::Vec<kext::LoadedKextInfo, KernelAlloc> =
            alloc::vec::Vec::new_in(KernelAlloc);
        assert!(first.try_reserve_exact(2).is_ok());
        first.push(fake(0x1000, b"com.example.A"));
        first.push(fake(0x2000, b"com.example.B"));
        let (fresh, gone) = apply_enumeration(&mut state, first);
        assert_eq!(fresh.len(), 2);
        assert_eq!(gone.len(), 0);

        // Same ids, reversed order, B replaced by C: only C is fresh,
        // only B is gone. Order-independence is the stable-id property.
        let mut second: alloc::vec::Vec<kext::LoadedKextInfo, KernelAlloc> =
            alloc::vec::Vec::new_in(KernelAlloc);
        assert!(second.try_reserve_exact(2).is_ok());
        second.push(fake(0x3000, b"com.example.C"));
        second.push(fake(0x1000, b"com.example.A"));
        let (fresh, gone) = apply_enumeration(&mut state, second);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh.first().map(|f| f.kext_id), Some(0x3000));
        assert_eq!(gone.len(), 1);
        assert_eq!(gone.first().copied(), Some(0x2000));
        assert_eq!(state.loaded_kexts.len(), 2);
    }
}
