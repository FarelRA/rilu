//! `RestrictEvents` — a Rilu plugin (author crate).
//!
//! M5 second migration: a port of acidanthera/RestrictEvents'
//! code-signing-validation half to the Rilu SDK. The original hooks
//! `cs_validate_page` (`BigSur`+) / `cs_validate_range` (Sierra–
//! Catalina) via Lilu `routeMultiple`, calls the original, then
//! performs path-gated find/replace edits on the validated page
//! (`performReplacements`: model whitelist strings in System
//! Information / `SPMemoryReporter` / `AboutExtension`, CPU brand
//! string and core-count unlock in the shared cache's
//! `AppleSystemInfo`, and the `DiskArbitrationAgent` readable-disk
//! case). The Rilu equivalent is the ADR-0014 typed
//! `cs_validate_page` hook: the plugin-sys shim resolves the vnode
//! path and hands the author callback the page as `&mut [u8]` plus
//! a safe call-original closure; this crate contains only the
//! pure replacement logic.
//!
//! Documented deltas from the Lilu original:
//! - The `TrustedBSD` exec policy (`revblock` process blacklist) is
//!   not ported: v1 has no kauth-policy registration surface.
//! - `revpatch`/`revblock`/`revcpu`/`revcpuname` are read from boot
//!   args only; the NVRAM vendor-GUID fallback needs an allowlist
//!   entry the v1 NVRAM policy does not grant.
//! - The CPU brand replacement requires `revcpuname=<brand>`; the
//!   CPUID-derived default brand and core-count detection have no
//!   SDK v1 equivalent (the find string defaults to the 4-core
//!   `Quad-Core Intel Core i5` form, and the shared-cache
//!   core-count unlock is not ported).
//! - `asset` / `sbvmm` / `f16c` patching (`SoftwareUpdate`, HV
//!   routing) is not ported; on Tahoe the `cs_validate_page`
//!   signature used here is the `BigSur`+ form the original routes.
//! - A brand longer than the find string is refused (the safe
//!   helper never writes past the match, unlike Lilu's blind
//!   `memcpy` of `replaceSize` bytes).
//! - Replacement gates are packed into one word at arm/probe
//!   time; the callback checks only that word (fault-path stack
//!   budget, guest-proven). Model selection lands at Phase B, so
//!   validations before Phase B are not patched.
//! - Live gated execution (`revcpuname=` in the VM) is not
//!   guest-proven: mutating shared-cache pages in the pager fault
//!   path risks revalidation mismatch under emulation (the same
//!   mutation is `RestrictEvents`' normal mode on hardware, where
//!   cache pages stay resident). The ungated hook proof plus the
//!   in-guest self-test cover the logic; treat gated execution
//!   as hardware-parity only until a resident-cache VM proves it.
//!
//! This crate is pristine safe Rust: `#![forbid(unsafe_code)]`,
//! depends only on `rilu-plugin`. Entry code lives in the
//! generated `rilu-plugin-restrictevents-kext` glue crate; never
//! add it here.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rilu_plugin::prelude::*;

/// System Information binary (Catalina+ path).
const PATH_SYSINFO: &str =
    "/System/Applications/Utilities/System Information.app/Contents/MacOS/System Information";
/// `SPMemoryReporter` binary.
const PATH_SPMEM: &str =
    "/System/Library/SystemProfiler/SPMemoryReporter.spreporter/Contents/MacOS/SPMemoryReporter";
/// `AboutExtension` binary (Ventura+).
const PATH_ABOUT_EXT: &str =
    "/System/Library/ExtensionKit/Extensions/AboutExtension.appex/Contents/MacOS/AboutExtension";
/// `DiskArbitrationAgent` binary.
const PATH_DISKARB: &str =
    "/System/Library/Frameworks/DiskArbitration.framework/Versions/A/Support/DiskArbitrationAgent";
/// Shared-cache prefixes (`UserPatcher::matchSharedCachePath`).
const CACHE_PREFIX_VENTURA: &str =
    "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64";
/// Shared-cache prefix, BigSur/Monterey form.
const CACHE_PREFIX_LEGACY: &str = "/System/Library/dyld/dyld_shared_cache_x86_64";

/// Model find/replace pairs by index (1-based; 0 = none), mirroring
/// the original's `modelFindPatch` selection. Sizes include the NUL
/// where the original uses `sizeof`, and exclude it for `MacPro7,`
/// (partial matching, per the original comment).
const MODEL_PAIRS: [(u32, &[u8], &[u8]); 3] = [
    (1, b"MacPro7,", b"HacPro7,"),
    (2, b"MacBookAir\0", b"HacBookAir\0"),
    (3, b"MacBookPro10\0", b"HacBookPro10\0"),
];

/// Shared-cache model whitelist (`memFindPatch`/`memReplPatch`).
const MEM_FIND: &[u8] = b"MacBookAir\0MacBookPro10\0";
/// Replacement for [`MEM_FIND`].
const MEM_REPL: &[u8] = b"HacBookAir\0HacBookPro10\0";

/// `DiskArbitrationAgent` readable-disk case bytes.
const DISK_FIND: &[u8] = &[0x83, 0xF8, 0x02];
/// Replacement for [`DISK_FIND`].
const DISK_REPL: &[u8] = &[0x83, 0xF8, 0x0F];

/// Default CPU find string (`"\0Quad-Core Intel Core i5"` form with
/// both NULs, as in the original's `sizeof` patch sizes).
const CPU_FIND_DEFAULT: &[u8] = b"\0Quad-Core Intel Core i5\0";

/// Maximum CPU replacement length (`\0` + 47-char brand + `\0`).
const CPU_REPL_CAP: usize = 49;

/// Snapshot of the replacement configuration (pure data; the hook
/// callback snapshots the statics below once per validation).
#[derive(Debug, Clone, Copy)]
struct RevConfig {
    enable_cpu_name: bool,
    enable_disk: bool,
    needs_mem: bool,
    model_idx: u32,
    cpu_find: &'static [u8],
    cpu_repl: [u8; CPU_REPL_CAP],
    cpu_repl_len: usize,
}

impl RevConfig {
    /// Model (find, replace) pair for `model_idx`, if any.
    fn model_pair(&self) -> Option<(&'static [u8], &'static [u8])> {
        MODEL_PAIRS
            .iter()
            .find(|(idx, _, _)| *idx == self.model_idx)
            .map(|(_, f, r)| (*f, *r))
    }
}

/// `revpatch=memtab` / auto memory-UI patching enable (static; set
/// at arm time, cleared on Apple firmware in Phase B).
static ENABLE_MEM: AtomicBool = AtomicBool::new(false);
/// `revpatch=pci` / auto PCI-UI patching enable (only gates model
/// selection, mirroring the original's load-time condition).
static ENABLE_PCI: AtomicBool = AtomicBool::new(false);
/// `revpatch=cpuname` / auto CPU-name patching enable.
static ENABLE_CPU_NAME: AtomicBool = AtomicBool::new(false);
/// `revpatch=diskread` `DiskArbitration` patching enable.
static ENABLE_DISK: AtomicBool = AtomicBool::new(false);
/// Model needs the memory whitelist patch (MacBookAir/Pro10).
static NEEDS_MEM: AtomicBool = AtomicBool::new(false);
/// Selected model pair index (0 = none).
static MODEL_IDX: AtomicU32 = AtomicU32::new(0);
/// CPU replacement bytes (`\0` + brand + `\0`).
static CPU_REPL: [AtomicU8; CPU_REPL_CAP] = [const { AtomicU8::new(0) }; CPU_REPL_CAP];
/// Valid CPU replacement length (0 = patching inactive).
static CPU_REPL_LEN: AtomicUsize = AtomicUsize::new(0);

/// Packed gate word: `true` when any replacement gate is active
/// (maintained by `refresh_gate` at arm/probe time). The callback
/// checks only this one word — fault-path stack/time budget is
/// guest-proven tight (callback frames beyond ~150 bytes total
/// added stack kill launchd; see shim notes).
static GATE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Recompute `GATE_ACTIVE` from the configuration statics
/// (mirrors `perform_replacements`' gate conditions exactly).
fn refresh_gate() {
    let active = MODEL_IDX.load(Ordering::Acquire) != 0
        || NEEDS_MEM.load(Ordering::Acquire)
        || ENABLE_DISK.load(Ordering::Acquire)
        || CPU_REPL_LEN.load(Ordering::Acquire) > 0;
    GATE_ACTIVE.store(active, Ordering::Release);
}

/// Snapshot the live configuration statics.
fn snapshot_config() -> RevConfig {
    // Fault-context cheap path: the 49-cell brand copy runs only
    // when a CPU replacement is actually configured (the common
    // case is disabled, len == 0).
    let cpu_repl_len = CPU_REPL_LEN.load(Ordering::Acquire).min(CPU_REPL_CAP);
    let mut cpu_repl = [0u8; CPU_REPL_CAP];
    if cpu_repl_len > 0 {
        for (i, cell) in CPU_REPL.iter().take(cpu_repl_len).enumerate() {
            if let Some(slot) = cpu_repl.get_mut(i) {
                *slot = cell.load(Ordering::Acquire);
            }
        }
    }
    RevConfig {
        enable_cpu_name: ENABLE_CPU_NAME.load(Ordering::Acquire),
        enable_disk: ENABLE_DISK.load(Ordering::Acquire),
        needs_mem: NEEDS_MEM.load(Ordering::Acquire),
        model_idx: MODEL_IDX.load(Ordering::Acquire),
        cpu_find: CPU_FIND_DEFAULT,
        cpu_repl,
        cpu_repl_len,
    }
}

/// `true` when `haystack` contains `needle` (byte substring).
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Replace every occurrence of `find` in `data` with `repl`,
/// mirroring Lilu `findAndReplaceWithMask` without a mask:
/// `memcpy(repl)` at each match, scanning resumes after the
/// replacement. Fail-closed deltas: an empty `find`, or a `repl`
/// longer than `find`, replaces nothing (the original writes
/// `replaceSize` bytes blindly).
fn find_replace(data: &mut [u8], find: &[u8], repl: &[u8]) -> bool {
    if find.is_empty() || repl.len() > find.len() {
        return false;
    }
    let mut replaced = false;
    let mut offset = 0usize;
    while offset <= data.len()
        && let Some(end) = offset.checked_add(find.len())
        && end <= data.len()
    {
        let Some(idx) = data
            .get(offset..)
            .and_then(|tail| tail.windows(find.len()).position(|w| w == find))
        else {
            break;
        };
        let Some(at) = offset.checked_add(idx) else {
            break;
        };
        let Some(stop) = at.checked_add(repl.len()) else {
            break;
        };
        let Some(slot) = data.get_mut(at..stop) else {
            break;
        };
        slot.copy_from_slice(repl);
        replaced = true;
        // Lilu advances by replaceSize; for an empty replacement
        // advance by find.len() so the scan always makes progress.
        let move_by = if repl.is_empty() {
            find.len()
        } else {
            repl.len()
        };
        let Some(next) = at.checked_add(move_by) else {
            break;
        };
        offset = next;
    }
    replaced
}

/// `UserPatcher::matchSharedCachePath` for `BigSur`+ suffix rules:
/// known dyld cache prefix, optional `h` (Haswell; accepted
/// unconditionally — documented superset of Lilu's AVX2 gate),
/// then the Monterey+ suffix skip (optional `.`, optional `0`,
/// optional digit), then end of string.
fn is_shared_cache_path(path: &str) -> bool {
    let rest = if let Some(r) = path.strip_prefix(CACHE_PREFIX_VENTURA) {
        r
    } else if let Some(r) = path.strip_prefix(CACHE_PREFIX_LEGACY) {
        r
    } else {
        return false;
    };
    let mut rest = rest.as_bytes();
    // Skip one byte when the head matches (checked slice tail).
    for skip in b"h.0" {
        if rest.first() == Some(skip) {
            rest = rest.get(1..).unwrap_or(&[]);
        }
    }
    if matches!(rest.first(), Some(b'1'..=b'9')) {
        rest = rest.get(1..).unwrap_or(&[]);
    }
    rest.is_empty()
}

/// The original's `performReplacements`: path-gated find/replace
/// on a validated page. Returns the number of replacement sites
/// patched (the branch taken; `> 0` means an edit happened).
// Out-of-line: see snapshot_config (callback frame must stay small).
#[inline(never)]
fn perform_replacements(path: &str, data: &mut [u8], cfg: &RevConfig) -> u32 {
    let model = cfg.model_pair();
    if let Some((find, repl)) = model
        && path == PATH_ABOUT_EXT
    {
        if find_replace(data, find, repl) {
            return 1;
        }
    } else if let Some((find, repl)) = model
        && path == PATH_SYSINFO
    {
        if find_replace(data, find, repl) {
            return 1;
        }
    } else if cfg.needs_mem
        && model.is_some()
        && path == PATH_SPMEM
        && let Some((find, repl)) = model
    {
        if find_replace(data, find, repl) {
            return 1;
        }
    } else if cfg.enable_disk && path == PATH_DISKARB {
        if find_replace(data, DISK_FIND, DISK_REPL) {
            return 1;
        }
    } else if is_shared_cache_path(path) {
        let mut edits = 0u32;
        if cfg.needs_mem && find_replace(data, MEM_FIND, MEM_REPL) {
            edits = edits.saturating_add(1);
        }
        if cfg.enable_cpu_name && cfg.cpu_repl_len > 0 {
            let Some(repl) = cfg.cpu_repl.get(..cfg.cpu_repl_len) else {
                return edits;
            };
            if find_replace(data, cfg.cpu_find, repl) {
                return edits.saturating_add(1);
            }
        }
        return edits;
    }
    0
}

/// Gated perform entry (out-of-line: keeps the callback frame
/// minimal; snapshot materializes only on this cold path).
#[inline(never)]
fn perform_gated(path: &str, data: &mut [u8]) -> u32 {
    let cfg = snapshot_config();
    perform_replacements(path, data, &cfg)
}

/// Fault-context write spike mode (boot arg `pagespike`):
/// 0 = off, 1 = same-value write, 2 = flip + restore.
static SPIKE_MODE: AtomicU32 = AtomicU32::new(0);
/// Spike already attempted (first gated call only).
static SPIKE_DONE: AtomicBool = AtomicBool::new(false);
/// Spike outcome: 0 = not run, 1 = same-value ok, 2 = flip-restore
/// ok, 3 = unexpected (short page / readback mismatch).
static SPIKE_OUTCOME: AtomicU32 = AtomicU32::new(0);

/// Fault-context write probe (out-of-line: callback frame stays
/// tiny). Writes at offset 64 of the validated page data: mode 1
/// rewrites the same byte; mode 2 flips, verifies readback, and
/// restores — all within the one call.
#[inline(never)]
fn spike_perform(data: &mut [u8], mode: u32) -> u32 {
    let Some(slot) = data.get_mut(64) else {
        return 3;
    };
    let orig_byte = *slot;
    if mode == 1 {
        *slot = orig_byte;
        return if *slot == orig_byte { 1 } else { 3 };
    }
    *slot = !orig_byte;
    let flipped_ok = *slot == !orig_byte;
    *slot = orig_byte;
    if flipped_ok && *slot == orig_byte {
        2
    } else {
        3
    }
}

/// Bounded gated-perform probe (boot arg `revgated`): 0 = off,
/// 1 = armed. Distinct from the pagespike write probe: this runs
/// the real `perform_replacements` on live cache-path pages, at
/// most [`GATED_MAX_TRIES`] pages, under the spike discipline
/// (out-of-line, no logging in fault context).
static REVGATED_MODE: AtomicU32 = AtomicU32::new(0);
/// Gated performs attempted so far.
static GATED_TRIES: AtomicU32 = AtomicU32::new(0);
/// Gated outcome: 0 = pending, 1 = mutated (edits > 0),
/// 2 = tries exhausted without a match.
static GATED_OUTCOME: AtomicU32 = AtomicU32::new(0);
/// Maximum gated performs (bounds live-path scan cost).
const GATED_MAX_TRIES: u32 = 4;
/// Separate `DiskArbitrationAgent` page budget: the agent's
/// `__TEXT` validates page-by-page at exec, and the disk needle
/// may sit beyond the first pages (cache tries must not starve
/// it — the shared budget exhausted before DA ever validated
/// in run 49124629712's successor measurement).
const DISK_MAX_TRIES: u32 = 128;
/// `DiskArbitrationAgent` pages seen while armed.
static DISK_SEEN: AtomicBool = AtomicBool::new(false);
/// `DiskArbitrationAgent` cryptex path (Tahoe vnode form; exact
/// match keeps the fault-path compares length-cheap).
const PATH_DISKARB_CRYPTEX: &str = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/DiskArbitration.framework/Versions/A/Support/DiskArbitrationAgent";
/// Disk-path gated performs attempted.
static DISK_TRIES: AtomicU32 = AtomicU32::new(0);
/// Total gated calls seen (bounds the suffix-compare window:
/// the agent validates early or not at all in this boot).
static GATED_CALLS: AtomicU32 = AtomicU32::new(0);
/// Calls during which the DA suffix compare runs.
const DISK_SUFFIX_WINDOW: u32 = 512;

/// One bounded gated perform attempt (out-of-line). Non-cache
/// paths return immediately; cache-path pages consume one try.
#[inline(never)]
fn gated_once(path: &str, data: &mut [u8]) {
    // Budget first: once both budgets are spent this is one
    // atomic load (the suffix form ran a compare on every
    // validation forever and wedged slow boots).
    if GATED_TRIES.load(Ordering::Acquire) >= GATED_MAX_TRIES
        && DISK_TRIES.load(Ordering::Acquire) >= DISK_MAX_TRIES
    {
        return;
    }
    // DiskArbitrationAgent page: single-occurrence disk patch
    // on its own budget (does not starve on cache tries).
    // DA match: exact legacy/cryptex paths always; suffix form
    // only inside the bounded early window (per-call suffix
    // compares forever wedged slow boots — runs 49143554947
    // successor soffit: three stalls at HOOKPAGE-FIRED).
    let calls = GATED_CALLS.fetch_add(1, Ordering::AcqRel).saturating_add(1);
    if path == PATH_DISKARB
        || path == PATH_DISKARB_CRYPTEX
        || (calls <= DISK_SUFFIX_WINDOW && path.ends_with("/DiskArbitrationAgent"))
    {
        DISK_SEEN.store(true, Ordering::Release);
        if DISK_TRIES.load(Ordering::Acquire) >= DISK_MAX_TRIES {
            return;
        }
        let cfg = snapshot_config();
        if cfg.enable_disk
            && let Some(at) = data.windows(DISK_FIND.len()).position(|w| w == DISK_FIND)
            && let Some(slot) = data.get_mut(at..at.saturating_add(DISK_REPL.len()))
        {
            slot.copy_from_slice(DISK_REPL);
            DISK_TRIES.store(DISK_MAX_TRIES, Ordering::Release);
            GATED_OUTCOME.store(1, Ordering::Release);
        } else {
            let tries = DISK_TRIES.fetch_add(1, Ordering::AcqRel).saturating_add(1);
            if tries >= DISK_MAX_TRIES && GATED_OUTCOME.load(Ordering::Acquire) == 0 {
                GATED_OUTCOME.store(2, Ordering::Release);
            }
        }
        return;
    }
    if GATED_TRIES.load(Ordering::Acquire) >= GATED_MAX_TRIES {
        return;
    }
    if !is_shared_cache_path(path) {
        return;
    }
    let tries = GATED_TRIES.fetch_add(1, Ordering::AcqRel).saturating_add(1);
    let cfg = snapshot_config();
    let edits = perform_replacements(path, data, &cfg);
    if edits > 0 {
        GATED_OUTCOME.store(1, Ordering::Release);
    } else if tries >= GATED_MAX_TRIES && !DISK_SEEN.load(Ordering::Acquire) {
        GATED_OUTCOME.store(2, Ordering::Release);
    }
}

/// Offset-gate range (libsystem file offsets from ABI 1.10
/// `shared_cache_info`); 0 = unset.
static RANGE_LO: AtomicU64 = AtomicU64::new(0);
/// Exclusive end of the offset-gate range.
static RANGE_HI: AtomicU64 = AtomicU64::new(0);
/// An in-range page has been seen while armed.
static RANGE_SEEN: AtomicBool = AtomicBool::new(false);
/// Offset-gated mutation already attempted.
static AT_DONE: AtomicBool = AtomicBool::new(false);
/// Diag ring: paths of the first offset-0 validations seen
/// while armed (evidence for post-arm gate targets).
static PATH0_RING: [AtomicU8; 448] = [const { AtomicU8::new(0) }; 448];
/// Diag ring fill count.
static PATH0_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Range successfully fetched (reported once).
static RANGE_SET_LOGGED: AtomicBool = AtomicBool::new(false);

/// Expected-bytes site mutation (out-of-line): the first page
/// of a Mach-O image starts with `MH_MAGIC_64`; flip its first
/// byte, verify readback, restore, verify — journal discipline
/// (expected bytes, bounded, restored) inside one call, after
/// `orig` already validated the page.
#[inline(never)]
fn site_perform(data: &mut [u8]) -> u32 {
    if data.get(..4) != Some(&[0xCF, 0xFA, 0xED, 0xFE]) {
        return 3;
    }
    let Some(slot) = data.first_mut() else {
        return 3;
    };
    let orig_byte = *slot;
    *slot = !orig_byte;
    let flipped_ok = *slot == !orig_byte;
    *slot = orig_byte;
    if flipped_ok && *slot == orig_byte {
        1
    } else {
        3
    }
}

/// Max LINKEDIT cache offset validated while armed (diag).
static LEMAX_OFF: AtomicU64 = AtomicU64::new(0);

/// Diag ring: first cache-path validation offsets while armed.
static CACHEOFF_RING: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
/// Cache-offset ring fill count.
static CACHEOFF_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Cache-needle gate (guest-located, run 49344261033): dyld's
/// first cache page is at file offset `0x385000`; the string
/// `/usr/lib/dyld` sits at in-page offset `0x7A4`.
const NEEDLE_PAGE_OFF: u64 = 0x38_5000;
/// In-page offset of the needle string.
const NEEDLE_IN_PAGE: usize = 0x7A4;
/// Needle bytes (expected-bytes discipline).
const NEEDLE_BYTES: &[u8] = b"/usr/lib/dyld";
/// Needle page seen while armed.
static NEEDLE_SEEN: AtomicBool = AtomicBool::new(false);
/// Needle flip already attempted.
static NEEDLE_DONE: AtomicBool = AtomicBool::new(false);
/// Needle flip landed (byte currently flipped by us).
static NEEDLE_FLIPPED: AtomicBool = AtomicBool::new(false);
/// Flipped byte re-observed on a later validation (persistence).
static NEEDLE_PERSIST: AtomicBool = AtomicBool::new(false);

/// Persistent needle edit (out-of-line): flip the needle's
/// first byte in place (no restore), verify readback.
/// Returns 1 = flipped now, 2 = already flipped (persisted),
/// 3 = unexpected bytes.
#[inline(never)]
fn needle_perform(data: &mut [u8]) -> u32 {
    let end = NEEDLE_IN_PAGE.saturating_add(NEEDLE_BYTES.len());
    let Some(window) = data.get(NEEDLE_IN_PAGE..end) else {
        return 3;
    };
    if window != NEEDLE_BYTES {
        return if window.first() == Some(&0xD0) && window.get(1..) == NEEDLE_BYTES.get(1..) {
            2
        } else {
            3
        };
    }
    let Some(slot) = data.get_mut(NEEDLE_IN_PAGE) else {
        return 3;
    };
    let orig_byte = *slot;
    *slot = !orig_byte;
    if *slot == !orig_byte { 1 } else { 3 }
}

/// Offset-aware `cs_validate_page` callback (the `revgated`
/// carrier): call `orig` first, then — only for pages inside
/// the libsystem file-offset range — attempt the bounded
/// expected-bytes site mutation once.
#[allow(clippy::too_many_arguments)] // mirrors the shim callback signature
fn cs_page_at_cb(
    _arg: usize,
    orig: CsValidatePageAtOrig<'_>,
    offset: u64,
    path: &str,
    data: &mut [u8],
    validated: *mut i32,
    tainted: *mut i32,
    nx: *mut i32,
) -> u32 {
    orig(data, validated, tainted, nx);
    if REVGATED_MODE.load(Ordering::Acquire) == 0 {
        return 0;
    }
    // Diag: record first offset-0 validation paths (bounded).
    if offset == 0 {
        let slot_idx = PATH0_COUNT.load(Ordering::Acquire);
        if slot_idx < 8 {
            let base = slot_idx.saturating_mul(56);
            let bytes = path.as_bytes();
            let start = bytes.len().saturating_sub(55);
            let tail = bytes.get(start..).unwrap_or(&[]);
            for (i, b) in tail.iter().enumerate().take(55) {
                if let Some(cell) = PATH0_RING.get(base.saturating_add(i)) {
                    cell.store(*b, Ordering::Release);
                }
            }
            if let Some(cell) = PATH0_RING.get(base.saturating_add(tail.len())) {
                cell.store(0, Ordering::Release);
            }
            PATH0_COUNT.fetch_add(1, Ordering::AcqRel);
        }
    }
    if is_shared_cache_path(path) {
        if (0x243_BC000..0x243_BC000u64.saturating_add(0x8C3_0000)).contains(&offset) {
            LEMAX_OFF.fetch_max(offset, Ordering::AcqRel);
        }
        let idx = CACHEOFF_COUNT.load(Ordering::Acquire);
        if idx < 16
            && let Some(cell) = CACHEOFF_RING.get(idx)
        {
            cell.store(offset, Ordering::Release);
            CACHEOFF_COUNT.fetch_add(1, Ordering::AcqRel);
        }
    }
    // Cache-needle gate (guest-located page): persistent flip
    // at the expected-bytes needle site in dyld's first cache
    // page; a later validation re-observing the flipped byte
    // proves persistence across validations.
    if offset == NEEDLE_PAGE_OFF && is_shared_cache_path(path) {
        NEEDLE_SEEN.store(true, Ordering::Release);
        if !NEEDLE_DONE.swap(true, Ordering::AcqRel) {
            match needle_perform(data) {
                1 => {
                    NEEDLE_FLIPPED.store(true, Ordering::Release);
                    GATED_OUTCOME.store(1, Ordering::Release);
                    return 1;
                }
                2 => {
                    NEEDLE_PERSIST.store(true, Ordering::Release);
                }
                _ => {
                    if GATED_OUTCOME.load(Ordering::Acquire) == 0 {
                        GATED_OUTCOME.store(2, Ordering::Release);
                    }
                }
            }
        } else if NEEDLE_FLIPPED.load(Ordering::Acquire) && needle_perform(data) == 2 {
            NEEDLE_PERSIST.store(true, Ordering::Release);
        }
        return 0;
    }
    // dyld gate (guest-proven post-arm offset-0 validation,
    // PATH0 ring run 49175848665): flip+restore at dyld's
    // Mach-O header site.
    if offset == 0 && path == "/usr/lib/dyld" && !AT_DONE.swap(true, Ordering::AcqRel) {
        if site_perform(data) == 1 {
            GATED_OUTCOME.store(1, Ordering::Release);
            return 1;
        }
        if GATED_OUTCOME.load(Ordering::Acquire) == 0 {
            GATED_OUTCOME.store(2, Ordering::Release);
        }
        return 0;
    }
    let lo = RANGE_LO.load(Ordering::Acquire);
    let hi = RANGE_HI.load(Ordering::Acquire);
    if lo == 0 || hi <= lo || offset < lo || offset >= hi {
        return 0;
    }
    RANGE_SEEN.store(true, Ordering::Release);
    if AT_DONE.swap(true, Ordering::AcqRel) {
        return 0;
    }
    // Only the image's first page carries the Mach-O header;
    // other in-range pages keep the attempt armed.
    if offset != lo {
        AT_DONE.store(false, Ordering::Release);
        return 0;
    }
    if site_perform(data) == 1 {
        GATED_OUTCOME.store(1, Ordering::Release);
        1
    } else {
        if GATED_OUTCOME.load(Ordering::Acquire) == 0 {
            GATED_OUTCOME.store(2, Ordering::Release);
        }
        0
    }
}

/// Fetch the libsystem offset range via the ABI 1.10 service
/// (normal context only; retries until the cache is readable).
fn fetch_range(ctx: &Context<'_>) {
    if RANGE_LO.load(Ordering::Acquire) != 0 {
        return;
    }
    if let Ok(info) = ctx.shared_cache_info()
        && info.libsystem_file_offset != 0
        && info.libsystem_text_size > 0
    {
        if !RANGE_SET_LOGGED.swap(true, Ordering::AcqRel) {
            ctx.log_info("REV-GATED-RANGESET");
        }
        RANGE_LO.store(info.libsystem_file_offset, Ordering::Release);
        RANGE_HI.store(
            info.libsystem_file_offset
                .saturating_add(u64::from(info.libsystem_text_size)),
            Ordering::Release,
        );
    }
}

/// `cs_validate_page` hook callback (the `BigSur`+ routing): call
/// the original first, then perform replacements — exactly the
/// original handler order.
#[allow(clippy::too_many_arguments)] // mirrors the shim callback signature
fn cs_page_cb(
    _arg: usize,
    orig: CsValidatePageOrig<'_>,
    path: &str,
    data: &mut [u8],
    validated: *mut i32,
    tainted: *mut i32,
    nx: *mut i32,
) -> u32 {
    orig(data, validated, tainted, nx);
    // Write spike (first gated call only; mode 0 in normal boots
    // costs one atomic load). Outcome is reported later from
    // normal context — never log from here.
    let spike_mode = SPIKE_MODE.load(Ordering::Acquire);
    if spike_mode != 0 && !SPIKE_DONE.swap(true, Ordering::AcqRel) {
        let outcome = spike_perform(data, spike_mode);
        SPIKE_OUTCOME.store(outcome, Ordering::Release);
        return 0;
    }
    // Bounded gated mutation probe (revgated): replaces the
    // unbounded perform_gated path while armed.
    if REVGATED_MODE.load(Ordering::Acquire) != 0 {
        gated_once(path, data);
        return 0;
    }
    // Fault-path budget: one atomic load decides; the common
    // (ungated) case returns without touching path or data.
    if !GATE_ACTIVE.load(Ordering::Acquire) {
        return 0;
    }
    perform_gated(path, data)
}

/// `RestrictEvents` plugin state.
#[derive(Debug, Default)]
pub struct RestrictEvents {
    hook: Option<HookHandle>,
}

#[rilu_plugin(
    id = "dev.rilu.plugin.restrictevents",
    name = "RestrictEvents",
    capabilities = "kernel_patch, symbol_read, boot_args, device_info",
    deps = [],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
    disable_args = ["-revoff"],
)]
impl Plugin for RestrictEvents {
    fn init(_ctx: &Context<'_>) -> Result<Self> {
        Ok(Self::default())
    }

    fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        // revpatch parsing (boot args only; see module deltas).
        // Default is the original's "auto".
        let mut value_buf = [0u8; 128];
        let mut value_len = 0usize;
        if let Ok(n) = ctx.boot_arg("revpatch", &mut value_buf)
            && n > 0
            && let Some(v) = value_buf.get_mut(..n)
        {
            value_len = v.len();
        }
        let value: &[u8] = if value_len > 0 {
            value_buf.get(..value_len).unwrap_or(b"auto")
        } else {
            b"auto"
        };
        let mut enable_mem = contains(value, b"memtab");
        let mut enable_pci = contains(value, b"pci");
        let mut enable_cpu = contains(value, b"cpuname");
        let enable_disk = contains(value, b"diskread");
        if contains(value, b"auto") {
            // Real-Mac exclusion (firmwareVendor == Apple) is
            // corrected in Phase B once /efi is readable; the VM
            // and typical Hackintosh default is non-Apple.
            enable_mem = true;
            enable_pci = true;
            enable_cpu = true;
        }
        ENABLE_MEM.store(enable_mem, Ordering::Release);
        ENABLE_PCI.store(enable_pci, Ordering::Release);
        ENABLE_CPU_NAME.store(enable_cpu, Ordering::Release);
        ENABLE_DISK.store(enable_disk, Ordering::Release);

        // revcpuname: CPU brand replacement (`\0` + brand + `\0`).
        let mut brand = [0u8; 128];
        if let Ok(n) = ctx.boot_arg("revcpuname", &mut brand)
            && n > 0
            && n.checked_add(2).is_some_and(|need| need <= CPU_REPL_CAP)
            && brand
                .get(..n)
                .is_some_and(|b| b.iter().all(|c| (0x20..=0x7e).contains(c)))
        {
            if let Some(cell) = CPU_REPL.first() {
                cell.store(0, Ordering::Release);
            }
            for (i, b) in brand.get(..n).unwrap_or(&[]).iter().enumerate() {
                if let Some(at) = i.checked_add(1)
                    && let Some(cell) = CPU_REPL.get(at)
                {
                    cell.store(*b, Ordering::Release);
                }
            }
            if let Some(at) = n.checked_add(1)
                && let Some(cell) = CPU_REPL.get(at)
            {
                cell.store(0, Ordering::Release);
            }
            if let Some(total) = n.checked_add(2) {
                CPU_REPL_LEN.store(total, Ordering::Release);
            }
        }
        refresh_gate();

        // Fault-context write spike arming (`pagespike=1|2`).
        let mut spike_buf = [0u8; 8];
        if let Ok(n) = ctx.boot_arg("pagespike", &mut spike_buf)
            && let Some(text) = spike_buf.get(..n)
            && let Some(first) = text.first()
        {
            // Numeric boot args arrive as raw u64 LE (PE_parse_boot_argn
            // getval), string ones as text; accept both forms.
            let mode = match first {
                1 | b'1' => 1,
                2 | b'2' => 2,
                _ => 0,
            };
            if mode != 0 {
                SPIKE_MODE.store(mode, Ordering::Release);
                ctx.log_info("REV-SPIKE-ARMED");
            }
        }

        // Bounded gated mutation probe (`revgated=1`): arms the
        // cache-path perform with the spike discipline and forces
        // needs_mem so the cache mem branch is live.
        let mut gated_buf = [0u8; 8];
        if let Ok(n) = ctx.boot_arg("revgated", &mut gated_buf)
            && let Some(text) = gated_buf.get(..n)
            && let Some(first) = text.first()
            && matches!(first, 1 | b'1')
        {
            REVGATED_MODE.store(1, Ordering::Release);
            NEEDS_MEM.store(true, Ordering::Release);
            refresh_gate();
            ctx.log_info("REV-GATED-ARMED");
        }

        let hook_result = if REVGATED_MODE.load(Ordering::Acquire) != 0 {
            ctx.hook_cs_validate_page_at(cs_page_at_cb, 0)
        } else {
            ctx.hook_cs_validate_page(cs_page_cb, 0)
        };
        match hook_result {
            Ok(handle) => match ctx.hook_enable(handle) {
                Ok(()) => {
                    self.hook = Some(handle);
                    ctx.log_info("REV-ARMED");
                }
                Err(Status::INVALID_ARGUMENT) => ctx.log_info("REV-ARMFAIL-INV"),
                Err(Status::MISMATCH) => ctx.log_info("REV-ARMFAIL-MISMATCH"),
                Err(Status::UNSUPPORTED) => ctx.log_info("REV-ARMFAIL-UNS"),
                Err(_) => ctx.log_info("REV-ARMFAIL-OTHER"),
            },
            Err(_) => ctx.log_info("REV-ARMFAIL-CREATE"),
        }
        fetch_range(ctx);
        Ok(())
    }

    fn on_kext_loaded(&mut self, ctx: &mut Context<'_>, _kext: &KextInfo<'_>) -> Result<()> {
        fetch_range(ctx);
        if RANGE_SEEN.load(Ordering::Acquire) {
            ctx.log_info("REV-GATED-RANGESEEN");
        }
        if NEEDLE_SEEN.load(Ordering::Acquire) {
            ctx.log_info("REV-GATED-NEEDLESEEN");
        }
        if NEEDLE_PERSIST.load(Ordering::Acquire) {
            ctx.log_info("REV-GATED-PERSIST");
        }
        if DISK_SEEN.load(Ordering::Acquire) {
            ctx.log_info("REV-GATED-DISKSEEN");
        }
        match GATED_OUTCOME.load(Ordering::Acquire) {
            1 => ctx.log_info("REV-GATED-OK"),
            2 => ctx.log_info("REV-GATED-NOOP"),
            _ => {}
        }
        Ok(())
    }

    fn on_user_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        if DISK_SEEN.load(Ordering::Acquire) {
            ctx.log_info("REV-GATED-DISKSEEN");
        }
        match GATED_OUTCOME.load(Ordering::Acquire) {
            1 => ctx.log_info("REV-GATED-OK"),
            2 => ctx.log_info("REV-GATED-NOOP"),
            _ => {}
        }
        if NEEDLE_SEEN.load(Ordering::Acquire) {
            ctx.log_info("REV-GATED-NEEDLESEEN");
        }
        if NEEDLE_PERSIST.load(Ordering::Acquire) {
            ctx.log_info("REV-GATED-PERSIST");
        }
        // Diag: max validated LINKEDIT offset (hex).
        {
            let v = LEMAX_OFF.load(Ordering::Acquire);
            let mut buf = [0u8; 24];
            buf[..8].copy_from_slice(b"REV-LEMAX-");
            for i in 0..16usize {
                let shift = 60u32.saturating_sub(u32::try_from(i).unwrap_or(0).saturating_mul(4));
                let nib = u8::try_from((v >> shift) & 0xF).unwrap_or(0);
                let ch = if nib < 10 {
                    b'0'.saturating_add(nib)
                } else {
                    b'a'.saturating_add(nib.saturating_sub(10))
                };
                if let Some(slot) = buf.get_mut(10usize.saturating_add(i)) {
                    *slot = ch;
                }
            }
            if let Ok(text) = core::str::from_utf8(&buf) {
                ctx.log_info(text);
            }
        }
        // Diag: dump recorded cache validation offsets (hex).
        for slot_idx in 0..CACHEOFF_COUNT.load(Ordering::Acquire).min(16) {
            if let Some(cell) = CACHEOFF_RING.get(slot_idx) {
                let v = cell.load(Ordering::Acquire);
                let mut buf = [0u8; 24];
                buf[..8].copy_from_slice(b"REV-OFF-");
                for i in 0..16usize {
                    let shift =
                        60u32.saturating_sub(u32::try_from(i).unwrap_or(0).saturating_mul(4));
                    let nib = u8::try_from((v >> shift) & 0xF).unwrap_or(0);
                    let ch = if nib < 10 {
                        b'0'.saturating_add(nib)
                    } else {
                        b'a'.saturating_add(nib.saturating_sub(10))
                    };
                    if let Some(slot) = buf.get_mut(8usize.saturating_add(i)) {
                        *slot = ch;
                    }
                }
                if let Ok(text) = core::str::from_utf8(&buf) {
                    ctx.log_info(text);
                }
            }
        }
        // Diag: dump recorded offset-0 validation path tails.
        for slot_idx in 0..PATH0_COUNT.load(Ordering::Acquire).min(8) {
            let base = slot_idx.saturating_mul(56);
            let Some(row) = PATH0_RING.get(base..base.saturating_add(56)) else {
                continue;
            };
            let mut buf = [0u8; 56];
            for (i, cell) in row.iter().enumerate() {
                if let Some(slot) = buf.get_mut(i) {
                    *slot = cell.load(Ordering::Acquire);
                }
            }
            let len = buf.iter().position(|b| *b == 0).unwrap_or(56);
            if let Some(text) = buf.get(..len)
                && let Ok(s) = core::str::from_utf8(text)
                && !s.is_empty()
            {
                ctx.log_info(s);
            }
        }
        match SPIKE_OUTCOME.load(Ordering::Acquire) {
            1 => ctx.log_info("REV-SPIKE1-OK"),
            2 => ctx.log_info("REV-SPIKE2-OK"),
            3 => ctx.log_info("REV-SPIKE-FAIL3"),
            _ => {}
        }
        Self::model_probe(ctx);
        Self::self_test(ctx);
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        if let Some(handle) = self.hook.take() {
            ctx.hook_remove(handle)?;
        }
        ctx.revert_all()
    }
}

impl RestrictEvents {
    /// Phase-B model/firmware identification: select the model
    /// pair from the `IODeviceTree` `model` property and apply the
    /// original's Apple-firmware exclusion for `auto` mem/pci
    /// patching. Probe failures only log (patching stays at the
    /// Phase-A defaults, fail-closed for model edits).
    fn model_probe(ctx: &mut Context<'_>) {
        let mut model_buf = [0u8; 64];
        let mut found_len = 0usize;
        for path in ["IODeviceTree:/", "IODeviceTree:/smbios", "/"] {
            if let Ok(n) = ctx.device_property(path, "model", &mut model_buf)
                && n > 0
            {
                found_len = n.min(model_buf.len());
                break;
            }
        }
        if found_len == 0 {
            ctx.log_info("REV-MODEL-MISS");
        } else if let Ok(model) = core::str::from_utf8(model_buf.get(..found_len).unwrap_or(&[])) {
            let trimmed = model.trim_end_matches('\0');
            let idx = if trimmed.starts_with("MacPro7,1") {
                1
            } else if trimmed.starts_with("MacBookAir") {
                NEEDS_MEM.store(true, Ordering::Release);
                2
            } else if trimmed.starts_with("MacBookPro10") {
                NEEDS_MEM.store(true, Ordering::Release);
                3
            } else {
                0
            };
            // Original gates modelFindPatch on mem|pci UI patching.
            let gated = if ENABLE_MEM.load(Ordering::Acquire) || ENABLE_PCI.load(Ordering::Acquire)
            {
                idx
            } else {
                0
            };
            MODEL_IDX.store(gated, Ordering::Release);
            if idx == 0 {
                ctx.log_info("REV-MODEL-OTHER");
            } else {
                ctx.log_info("REV-MODEL-OK");
            }
        } else {
            ctx.log_info("REV-MODEL-MISS");
        }
        // Firmware vendor (`/efi`): Apple firmware disables the
        // auto mem/pci UI patching in the original.
        let mut vendor = [0u8; 32];
        match ctx.device_property("/efi", "firmware-vendor", &mut vendor) {
            Ok(n) if n > 0 => {
                let bytes = vendor.get(..n.min(vendor.len())).unwrap_or(&[]);
                if bytes.starts_with(b"Apple") {
                    ENABLE_MEM.store(false, Ordering::Release);
                    ctx.log_info("REV-VENDOR-APPLE");
                } else {
                    ctx.log_info("REV-VENDOR-OTHER");
                }
            }
            _ => ctx.log_info("REV-VENDOR-MISS"),
        }
        refresh_gate();
    }

    /// Guest self-test of the pure replacement logic on synthetic
    /// pages (the live hook proof is `HOOKPAGE-FIRED` in the shim):
    /// model string in System Information, disk bytes in
    /// `DiskArbitrationAgent`, mem + CPU strings in a shared-cache
    /// page. Any failure logs `REV-SELFTEST-FAIL`.
    fn self_test(ctx: &mut Context<'_>) {
        let cfg = RevConfig {
            enable_cpu_name: true,
            enable_disk: true,
            needs_mem: true,
            model_idx: 2,
            cpu_find: CPU_FIND_DEFAULT,
            cpu_repl: {
                let mut r = [0u8; CPU_REPL_CAP];
                let brand = b"\0TestBrand\0";
                if let Some(dst) = r.get_mut(..brand.len()) {
                    dst.copy_from_slice(brand);
                }
                r
            },
            cpu_repl_len: 11,
        };
        let mut ok = true;
        // 1. System Information model replacement.
        let mut page = [0u8; 64];
        if let Some(dst) = page.get_mut(..MEM_FIND.len()) {
            dst.copy_from_slice(MEM_FIND);
        }
        // Model pair for MacBookAir matches the first mem string;
        // embed the model find explicitly for the SysInfo branch.
        let mut page1 = [0u8; 64];
        if let Some(dst) = page1.get_mut(..11) {
            dst.copy_from_slice(b"MacBookAir\0");
        }
        ok &= perform_replacements(PATH_SYSINFO, &mut page1, &cfg) == 1
            && page1.starts_with(b"HacBookAir\0");
        // 2. DiskArbitrationAgent byte case.
        let mut page2 = [0u8; 16];
        if let Some(dst) = page2.get_mut(..3) {
            dst.copy_from_slice(DISK_FIND);
        }
        ok &= perform_replacements(PATH_DISKARB, &mut page2, &cfg) == 1
            && page2.starts_with(&[0x83, 0xF8, 0x0F]);
        // 3. Shared-cache mem whitelist.
        let cache_path =
            "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64.01";
        ok &= perform_replacements(cache_path, &mut page, &cfg) >= 1
            && page.starts_with(b"HacBookAir\0");
        // 4. Shared-cache CPU brand.
        let mut page4 = [0u8; 64];
        if let Some(dst) = page4.get_mut(..CPU_FIND_DEFAULT.len()) {
            dst.copy_from_slice(CPU_FIND_DEFAULT);
        }
        ok &=
            perform_replacements(cache_path, &mut page4, &cfg) == 1 && page4.get(1) == Some(&b'T');
        if ok {
            ctx.log_info("REV-SELFTEST-OK");
        } else {
            ctx.log_info("REV-SELFTEST-FAIL");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_replace_all_occurrences_and_bounds() {
        let mut data = *b"xxMacBookAir\0yyMacBookAir\0zz";
        assert!(find_replace(&mut data, b"MacBookAir\0", b"HacBookAir\0"));
        assert!(data.starts_with(b"xxHacBookAir\0yyHacBookAir\0"));
        // repl longer than find fails closed.
        let mut data2 = *b"abcabc";
        assert!(!find_replace(&mut data2, b"ab", b"xyz"));
        assert_eq!(&data2, b"abcabc");
        // empty find fails closed.
        assert!(!find_replace(&mut data2, b"", b"x"));
    }

    #[test]
    fn shared_cache_path_rules() {
        assert!(is_shared_cache_path(
            "/System/Library/dyld/dyld_shared_cache_x86_64"
        ));
        assert!(is_shared_cache_path(
            "/System/Library/dyld/dyld_shared_cache_x86_64.01"
        ));
        assert!(is_shared_cache_path(
            "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h.1"
        ));
        assert!(!is_shared_cache_path(
            "/System/Library/dyld/dyld_shared_cache_x86_64x"
        ));
        assert!(!is_shared_cache_path("/bin/ls"));
    }

    #[test]
    fn perform_replacements_gates_by_path() {
        let cfg = RevConfig {
            enable_cpu_name: true,
            enable_disk: true,
            needs_mem: true,
            model_idx: 2,
            cpu_find: CPU_FIND_DEFAULT,
            cpu_repl: [0; CPU_REPL_CAP],
            cpu_repl_len: 0,
        };
        // Wrong path: no edit.
        let mut data = *b"MacBookAir\0";
        assert_eq!(perform_replacements("/bin/ls", &mut data, &cfg), 0);
        assert_eq!(&data, b"MacBookAir\0");
        // Right path: edited.
        assert_eq!(perform_replacements(PATH_SYSINFO, &mut data, &cfg), 1);
        assert_eq!(&data, b"HacBookAir\0");
    }
}
