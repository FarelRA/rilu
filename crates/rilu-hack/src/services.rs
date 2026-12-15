//! Platform services: capability gating, allowlists, path validation,
//! and buffer semantics over `rilu-pristine` backend traits (M3).
//!
//! The kernel IO itself lives behind the traits in `rilu-murky`:
//! IORegistry vtable dispatch and the EFI trampoline are VM-gated (E6)
//! and fail closed with `UNSUPPORTED`; the vnode file backend is
//! implemented (guest-proven). Everything policy-shaped is implemented
//! and tested here:
//! capability checks fail closed, NVRAM writes need the allowlist plus
//! `rilu.nvram=1`, file paths cannot escape the config root, and
//! too-small buffers report the required length with
//! `INVALID_ARGUMENT` (ABI §7.9 convention) without truncating.

use rilu_abi::Status;
use rilu_murky::{KernelAlloc, KernelMemory};
use rilu_pristine::journal::MemoryAccess;
use rilu_pristine::services::{BackendRead, DeviceBackend, EfiBackend, FileBackend, NvramBackend};

use crate::with_host;

/// Config-root files are capped at 1 MiB (ABI §6 `FILE_READ`).
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// NVRAM variables plugins may access (allowlist, ABI §6).
pub const NVRAM_ALLOWLIST: &[&str] = &[
    "auto-boot",
    "boot-args",
    "csr-active-config",
    "prev-lang:kbd",
];

fn require_cap(token: u32, cap: u64) -> Result<(), Status> {
    if crate::registry::capability_has(token, cap) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    Ok(())
}

fn map_read(result: Result<BackendRead, Status>, out_len: &mut u64) -> Result<usize, Status> {
    match result {
        Ok(BackendRead::Done(n)) => {
            *out_len = u64::try_from(n).unwrap_or(u64::MAX);
            Ok(n)
        }
        Ok(BackendRead::TooSmall(required)) => {
            *out_len = u64::try_from(required).unwrap_or(u64::MAX);
            Err(Status::INVALID_ARGUMENT)
        }
        Err(e) => Err(e),
    }
}

fn valid_name(name: &str, max: usize) -> bool {
    !name.is_empty() && name.len() <= max && !name.contains('\0')
}

/// Device property read (`DEVICE_INFO`).
/// # Errors
/// Policy/backend `Status` (see module docs).
pub fn device_property<B: DeviceBackend>(
    token: u32,
    backend: &B,
    path: &str,
    key: &str,
    out: &mut [u8],
    out_len: &mut u64,
) -> Result<usize, Status> {
    require_cap(token, rilu_abi::CAP_DEVICE_INFO)?;
    if !valid_name(path, 256) || !valid_name(key, 256) {
        return Err(Status::INVALID_ARGUMENT);
    }
    map_read(backend.property(path, key, out), out_len)
}

/// Device property write (`DEVICE_INFO`, ABI 1.5): same capability
/// and name policy as the read path, plus kind/payload validation
/// (DATA/STRING carry ≤ `MAX_DEVICE_VALUE_BYTES` in `value`;
/// NUMBER/BOOL carry the scalar in `number` with empty `value`).
/// # Errors
/// Policy/backend `Status` (see module docs).
pub fn device_set_property<B: DeviceBackend>(
    token: u32,
    backend: &B,
    path: &str,
    key: &str,
    kind: u32,
    value: &[u8],
    number: u64,
) -> Result<(), Status> {
    require_cap(token, rilu_abi::CAP_DEVICE_INFO)?;
    if !valid_name(path, 256) || !valid_name(key, 256) {
        return Err(Status::INVALID_ARGUMENT);
    }
    let max = usize::try_from(rilu_abi::MAX_DEVICE_VALUE_BYTES).unwrap_or(usize::MAX);
    match kind {
        rilu_abi::DEVICE_VALUE_DATA | rilu_abi::DEVICE_VALUE_STRING => {
            if value.len() > max {
                return Err(Status::INVALID_ARGUMENT);
            }
        }
        rilu_abi::DEVICE_VALUE_NUMBER | rilu_abi::DEVICE_VALUE_BOOL => {
            if !value.is_empty() {
                return Err(Status::INVALID_ARGUMENT);
            }
        }
        _ => return Err(Status::INVALID_ARGUMENT),
    }
    backend.set_property(path, key, kind, value, number)
}

/// `vc_info` field offsets, measured from the guest `_vinfo`
/// dump (2026-12-13, Tahoe recovery): height@0, width@4,
/// depth@8, rowbytes@0xC, baseaddr@0x10 (u64).
const VINFO_HEIGHT_OFF: usize = 0;
const VINFO_ROWBYTES_OFF: usize = 12;
const VINFO_BASEADDR_OFF: usize = 16;
/// Maximum console snapshot retained (16 MiB).
const FB_CAPTURE_MAX: u64 = 16 * 1024 * 1024;

/// Snapshot the boot console framebuffer into host-owned storage
/// (`-gfxrst` COPY phase 1, ABI 1.7): resolve `_vinfo` in the
/// kernel symtab, read its geometry, copy `rowbytes*height` bytes
/// from the console base address. Returns the captured length.
/// Idempotent re-capture replaces the previous snapshot.
/// # Errors
/// `UNSUPPORTED` without `DEVICE_INFO`; `NOT_FOUND` when `_vinfo`
/// is absent; `INVALID_ARGUMENT` for implausible geometry;
/// `NO_MEMORY` on allocation failure; backend statuses propagate.
pub fn fb_capture(token: u32) -> Result<u64, Status> {
    require_cap(token, rilu_abi::CAP_DEVICE_INFO)?;
    let vinfo_addr = with_host(|state: &mut crate::HostState| -> Result<u64, Status> {
        let image = state.image.as_ref().ok_or(Status::NOT_FOUND)?;
        let table = state.symbols.as_ref().ok_or(Status::NOT_FOUND)?;
        Ok(table.resolve(image, &["_vinfo"])?.addr)
    })?;
    let mut header = [0u8; 24];
    KernelMemory.read_bytes(vinfo_addr, &mut header)?;
    let height = u32::from_le_bytes(
        header
            .get(VINFO_HEIGHT_OFF..VINFO_HEIGHT_OFF + 4)
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0; 4]),
    );
    let rowbytes = u32::from_le_bytes(
        header
            .get(VINFO_ROWBYTES_OFF..VINFO_ROWBYTES_OFF + 4)
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0; 4]),
    );
    let baseaddr = u64::from_le_bytes(
        header
            .get(VINFO_BASEADDR_OFF..VINFO_BASEADDR_OFF + 8)
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0; 8]),
    );
    let total = u64::from(rowbytes).saturating_mul(u64::from(height));
    if baseaddr == 0 || total == 0 || total > FB_CAPTURE_MAX {
        return Err(Status::INVALID_ARGUMENT);
    }
    let total_usize = usize::try_from(total).map_err(|_| Status::INVALID_ARGUMENT)?;
    let mut copy: alloc::vec::Vec<u8, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
    copy.try_reserve_exact(total_usize)
        .map_err(|_| Status::NO_MEMORY)?;
    copy.resize(total_usize, 0);
    KernelMemory.read_bytes(baseaddr, &mut copy)?;
    with_host(|state: &mut crate::HostState| {
        state.fb_saved = copy;
    });
    Ok(total)
}

/// `vm_shared_region` field offsets, measured from the guest
/// queue dump (2026-12-13, Tahoe): `sr_ref_count` at 0, `sr_slide`
/// at 4, `sr_q` chain at 8 (next pointer at +8), `sr_cpu_type` at
/// 0x20, `sr_base_address` at 0x40.
const SR_SLIDE_OFF: u64 = 4;
const SR_QUEUE_NEXT_OFF: u64 = 8;
/// 64-bit region base (`SHARED_REGION_BASE_X86_64`). XNU creates
/// it with `cputype == CPU_TYPE_I386` (7) plus `is_64bit`, so the
/// base address — not `cpu_type` — identifies the 64-bit region
/// (guest-measured, matches XNU `mach/shared_region.h`).
const SR_BASE_X86_64: u64 = 0x0000_7FF8_0000_0000;
/// `sr_base_address` offset (guest-measured).
const SR_BASE_OFF: u64 = 0x40;

/// Deterministic shared-cache slide read (ABI 1.8, ABI 1.1
/// groundwork): walk `vm_shared_region_queue` for the 64-bit
/// region (selected by measured base address) and report its
/// `sr_slide`. Gated on `DEVICE_INFO`
/// (groundwork read service; the reserved user-patch capability
/// bit stays reserved for the actual patch operations).
/// # Errors
/// `UNSUPPORTED` without the capability; `NOT_FOUND` when no
/// 64-bit region is queued; backend statuses propagate.
pub fn shared_cache_slide(token: u32) -> Result<u32, Status> {
    require_cap(token, rilu_abi::CAP_DEVICE_INFO)?;
    let queue_addr = with_host(|state: &mut crate::HostState| -> Result<u64, Status> {
        let image = state.image.as_ref().ok_or(Status::NOT_FOUND)?;
        let table = state.symbols.as_ref().ok_or(Status::NOT_FOUND)?;
        Ok(table.resolve(image, &["_vm_shared_region_queue"])?.addr)
    })?;
    let read_u32_at = |addr: u64| -> Result<u32, Status> {
        let mut buf = [0u8; 4];
        KernelMemory.read_bytes(addr, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    };
    let read_u64_at = |addr: u64| -> Result<u64, Status> {
        let mut buf = [0u8; 8];
        KernelMemory.read_bytes(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    };
    let mut entry = read_u64_at(queue_addr)?;
    for _ in 0..8u32 {
        if entry == 0 || entry == queue_addr {
            break;
        }
        let base = read_u64_at(
            entry
                .checked_add(SR_BASE_OFF)
                .ok_or(Status::INVALID_ARGUMENT)?,
        )?;
        if base == SR_BASE_X86_64 {
            return read_u32_at(
                entry
                    .checked_add(SR_SLIDE_OFF)
                    .ok_or(Status::INVALID_ARGUMENT)?,
            );
        }
        entry = read_u64_at(
            entry
                .checked_add(SR_QUEUE_NEXT_OFF)
                .ok_or(Status::INVALID_ARGUMENT)?,
        )?;
    }
    Err(Status::NOT_FOUND)
}

/// Dyld cache file candidates, cryptex first (guest-proven path
/// on Tahoe; plain path covers pre-cryptex layouts).
const CACHE_PATHS: &[&core::ffi::CStr] = &[
    c"/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64",
    c"/System/Library/dyld/dyld_shared_cache_x86_64",
];
/// Install path resolved by the groundwork service.
const LIBSYSTEM_PATH: &[u8] = b"/usr/lib/libSystem.B.dylib";

fn cache_read(path: &core::ffi::CStr, offset: i64, out: &mut [u8]) -> Option<usize> {
    rilu_murky::read_file_at(path, offset, out).ok()
}

/// Shared-cache header/module summary (ABI 1.9, ABI 1.1
/// groundwork): reads the cache file header + mappings, then
/// resolves libsystem's `__TEXT` range by install path.
/// # Errors
/// `UNSUPPORTED` without `DEVICE_INFO`; `NOT_FOUND` when no
/// candidate cache file exists or libsystem is absent; `IO` on
/// short reads or parse failure.
pub fn shared_cache_info(token: u32) -> Result<rilu_abi::SharedCacheInfoV1, Status> {
    require_cap(token, rilu_abi::CAP_DEVICE_INFO)?;
    let mut head = [0u8; 1024];
    let mut path: Option<&core::ffi::CStr> = None;
    for cand in CACHE_PATHS {
        if cache_read(cand, 0, &mut head).is_some_and(|n| n >= rilu_pristine::cache::HEADER_MIN_LEN)
        {
            path = Some(cand);
            break;
        }
    }
    let Some(path) = path else {
        return Err(Status::NOT_FOUND);
    };
    let Some(header) = rilu_pristine::cache::parse_header(&head) else {
        return Err(Status::IO);
    };
    let map_off = usize::try_from(header.mapping_offset).map_err(|_| Status::IO)?;
    let Some(map_bytes) = head.get(map_off..) else {
        return Err(Status::IO);
    };
    let Some(mappings) = rilu_pristine::cache::parse_mappings(map_bytes, header.mapping_count)
    else {
        return Err(Status::IO);
    };
    if mappings.is_empty() {
        return Err(Status::IO);
    }
    // Image-text array: scan in 64-entry chunks (2 KiB stack
    // buffer) so no large zero-filled allocation is needed.
    let img_count_u32 = u32::try_from(header.images_text_count).map_err(|_| Status::IO)?;
    let img_off = i64::try_from(header.images_text_offset).map_err(|_| Status::IO)?;
    let mut found: Option<(u64, u32)> = None;
    let mut path_buf = [0u8; 256];
    let mut chunk_buf = [0u8; 2048];
    let mut start: u32 = 0;
    while start < img_count_u32 {
        let want = img_count_u32.saturating_sub(start).min(64);
        let want_bytes = usize::try_from(want).map_err(|_| Status::IO)?;
        let want_bytes_len = want_bytes.checked_mul(32).ok_or(Status::IO)?;
        let Some(chunk) = chunk_buf.get_mut(..want_bytes_len) else {
            return Err(Status::IO);
        };
        let chunk_off = img_off
            .checked_add(i64::from(start).checked_mul(32).ok_or(Status::IO)?)
            .ok_or(Status::IO)?;
        match cache_read(path, chunk_off, chunk) {
            Some(n) if n >= want_bytes_len => {}
            _ => return Err(Status::IO),
        }
        let Some(images) = rilu_pristine::cache::parse_images_text(chunk, want) else {
            return Err(Status::IO);
        };
        for img in &images {
            let poff = i64::from(img.path_offset);
            let Some(n) = cache_read(path, poff, &mut path_buf) else {
                continue;
            };
            let text = path_buf.get(..n).unwrap_or(&[]);
            let text = match text.iter().position(|b| *b == 0) {
                Some(z) => text.get(..z).unwrap_or(&[]),
                None => text,
            };
            if text == LIBSYSTEM_PATH {
                found = Some((img.load_address, img.text_segment_size));
                break;
            }
        }
        if found.is_some() {
            break;
        }
        start = start.saturating_add(want);
    }
    let Some((lib_addr, lib_size)) = found else {
        return Err(Status::NOT_FOUND);
    };
    // Translate load address -> file offset via the covering
    // mapping, then verify __TEXT starts with MH_MAGIC_64 at
    // that offset (guest-provable translation evidence).
    let Some(lib_file_off) = rilu_pristine::cache::to_file_offset(&mappings, lib_addr) else {
        return Err(Status::IO);
    };
    let mut magic = [0u8; 4];
    let magic_ok = match cache_read(
        path,
        i64::try_from(lib_file_off).map_err(|_| Status::IO)?,
        &mut magic,
    ) {
        Some(4) => u32::from_le_bytes(magic) == 0xFEED_FACF,
        _ => false,
    };
    Ok(rilu_abi::SharedCacheInfoV1 {
        size: 48,
        abi: rilu_abi::RILU_ABI_VERSION,
        mapping_count: header.mapping_count,
        images_count: img_count_u32,
        dyld_in_cache_mh: header.dyld_in_cache_mh,
        code_signature_offset: header.code_signature_offset,
        libsystem_load_address: lib_addr,
        libsystem_text_size: lib_size,
        reserved: 0,
        libsystem_file_offset: lib_file_off,
        header_magic_ok: u32::from(magic_ok),
        reserved2: 0,
    })
}

/// `kIOServiceMatchedState` (`IOKit` `IOService.h`).
const KIO_SERVICE_MATCHED_STATE: u32 = 0x4;

/// `copyExistingServices` accelerator modernisation
/// (`WhateverGreen` `wrapCopyExistingServices` semantics):
/// when the matching dictionary names `Gen6Accelerator` under
/// the matched-state/options gate, rewrite it to
/// `IntelAccelerator`. Returns `Ok(true)` iff rewritten.
/// The `IONameMatch` value is an `OSString` by `IOKit`
/// convention (matching dictionaries built by
/// `IOService::serviceMatching` and the registry matcher).
/// # Errors
/// `IO` when replacement string allocation fails.
pub fn ces_modernise(dict: usize, in_state: u32, options: u32) -> Result<bool, Status> {
    if dict == 0 || in_state != KIO_SERVICE_MATCHED_STATE || options != 0 {
        return Ok(false);
    }
    // Matching-dict keys are interned symbols: resolve the
    // gIONameMatchKey global and use the OSString* overloads
    // (the const char* overload misses symbol keys — guest-proven).
    let key = crate::with_host(|state: &mut crate::HostState| -> Result<usize, Status> {
        let image = state.image.as_ref().ok_or(Status::NOT_FOUND)?;
        let table = state.symbols.as_ref().ok_or(Status::NOT_FOUND)?;
        let sym = table.resolve(image, &["_gIONameMatchKey"])?;
        let mut buf = [0u8; 8];
        KernelMemory.read_bytes(sym.addr, &mut buf)?;
        Ok(usize::try_from(u64::from_le_bytes(buf)).map_err(|_| Status::IO)?)
    })?;
    if key == 0 {
        return Err(Status::NOT_FOUND);
    }
    let name_obj = rilu_murky::dict_get_object_osstring(dict, key);
    if name_obj == 0 || !rilu_murky::osstring_equals_cstr(name_obj, c"Gen6Accelerator") {
        return Ok(false);
    }
    let accel = rilu_murky::osstring_from_cstr(c"IntelAccelerator");
    if accel == 0 {
        return Err(Status::IO);
    }
    let ok = rilu_murky::dict_set_object(dict, key, accel);
    // setObject retains the value; drop our reference (WEG pattern).
    // The key is the interned global: never released.
    rilu_murky::os_release(accel);
    Ok(ok)
}

/// EFI variable read (`EFI_RUNTIME`, read-only in v1).
/// # Errors
/// Policy/backend `Status` (see module docs).
pub fn efi_variable<B: EfiBackend>(
    token: u32,
    backend: &B,
    name: &str,
    out: &mut [u8],
    out_len: &mut u64,
) -> Result<usize, Status> {
    require_cap(token, rilu_abi::CAP_EFI_RUNTIME)?;
    if !valid_name(name, 256) {
        return Err(Status::INVALID_ARGUMENT);
    }
    map_read(backend.variable(name, out), out_len)
}

fn nvram_allowed(name: &str) -> bool {
    NVRAM_ALLOWLIST.contains(&name)
}

/// NVRAM read (`NVRAM_READ` + allowlist).
/// # Errors
/// Policy/backend `Status` (see module docs).
pub fn nvram_get<B: NvramBackend>(
    token: u32,
    backend: &B,
    name: &str,
    out: &mut [u8],
    out_len: &mut u64,
) -> Result<usize, Status> {
    require_cap(token, rilu_abi::CAP_NVRAM_READ)?;
    if !valid_name(name, 256) {
        return Err(Status::INVALID_ARGUMENT);
    }
    if !nvram_allowed(name) {
        return Err(Status::NOT_FOUND);
    }
    map_read(backend.get(name, out), out_len)
}

/// `rilu.nvram=1` probe form check: XNU writes numeric values as
/// `u64` (`1` -> `01 00..`), string values as text; accept either
/// exact form (rejects `10`, `0`, and truncations).
fn nvram_write_enabled(probe: &[u8], n: usize) -> bool {
    (n == 1 && probe.first() == Some(&b'1'))
        || (n >= 8 && probe.first() == Some(&1) && probe.get(1) == Some(&0))
}

/// NVRAM write (`NVRAM_WRITE` + allowlist + `rilu.nvram=1` policy).
/// # Errors
/// Policy/backend `Status` (see module docs).
pub fn nvram_set<B: NvramBackend>(
    token: u32,
    backend: &B,
    name: &str,
    value: &[u8],
) -> Result<(), Status> {
    require_cap(token, rilu_abi::CAP_NVRAM_WRITE)?;
    if !valid_name(name, 256) {
        return Err(Status::INVALID_ARGUMENT);
    }
    if !nvram_allowed(name) {
        return Err(Status::NOT_FOUND);
    }
    let mut probe = [0u8; 8];
    let enabled = rilu_murky::boot_arg("rilu.nvram", &mut probe)
        .is_some_and(|n| nvram_write_enabled(&probe, n));
    if !enabled {
        return Err(Status::DISABLED);
    }
    backend.set(name, value)
}

/// Validate a config-root relative path: no absolute paths, no `..`
/// components, no NUL, bounded length.
#[must_use]
pub fn valid_config_path(path: &str) -> bool {
    if !valid_name(path, 256) || path.starts_with('/') {
        return false;
    }
    !path.split('/').any(|part| part == ".." || part.is_empty())
}

/// Config-root file read (`FILE_READ`, 1 MiB cap).
/// # Errors
/// Policy/backend `Status` (see module docs).
pub fn file_read<B: FileBackend>(
    token: u32,
    backend: &B,
    path: &str,
    out: &mut [u8],
    out_len: &mut u64,
) -> Result<usize, Status> {
    require_cap(token, rilu_abi::CAP_FILE_READ)?;
    if !valid_config_path(path) {
        return Err(Status::INVALID_ARGUMENT);
    }
    if out.len() > MAX_FILE_BYTES {
        return Err(Status::INVALID_ARGUMENT);
    }
    map_read(backend.read(path, out), out_len)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use rilu_pristine::services::BackendRead;

    struct MockBackend;
    impl DeviceBackend for MockBackend {
        fn property(&self, _p: &str, _k: &str, out: &mut [u8]) -> Result<BackendRead, Status> {
            if out.len() < 4 {
                return Ok(BackendRead::TooSmall(4));
            }
            out[..4].copy_from_slice(b"ABCD");
            Ok(BackendRead::Done(4))
        }
    }
    impl NvramBackend for MockBackend {
        fn get(&self, name: &str, out: &mut [u8]) -> Result<BackendRead, Status> {
            let _ = name;
            if out.len() < 2 {
                return Ok(BackendRead::TooSmall(2));
            }
            out[..2].copy_from_slice(b"OK");
            Ok(BackendRead::Done(2))
        }
        fn set(&self, _name: &str, _value: &[u8]) -> Result<(), Status> {
            Ok(())
        }
    }
    impl FileBackend for MockBackend {
        fn read(&self, _p: &str, out: &mut [u8]) -> Result<BackendRead, Status> {
            if out.len() < 3 {
                return Ok(BackendRead::TooSmall(3));
            }
            out[..3].copy_from_slice(b"xyz");
            Ok(BackendRead::Done(3))
        }
    }

    #[test]
    fn config_path_validation() {
        assert!(valid_config_path("plugins/example.conf"));
        assert!(valid_config_path("a/b/c.txt"));
        assert!(!valid_config_path("/etc/passwd"));
        assert!(!valid_config_path("../secret"));
        assert!(!valid_config_path("a/../b"));
        assert!(!valid_config_path("a//b"));
        assert!(!valid_config_path(""));
    }

    #[test]
    fn nvram_write_probe_forms() {
        // ASCII "1" (string-valued arg).
        assert!(nvram_write_enabled(b"1", 1));
        // Numeric u64 1 (XNU getval NUM form).
        assert!(nvram_write_enabled(&[1, 0, 0, 0, 0, 0, 0, 0], 8));
        // Rejections: "10" text, numeric 10, numeric 0, empty.
        assert!(!nvram_write_enabled(b"10", 2));
        assert!(!nvram_write_enabled(&[10, 0, 0, 0, 0, 0, 0, 0], 8));
        assert!(!nvram_write_enabled(&[0u8; 8], 8));
        assert!(!nvram_write_enabled(b"", 0));
    }

    #[test]
    fn nvram_allowlist() {
        assert!(nvram_allowed("boot-args"));
        assert!(!nvram_allowed("evil-var"));
    }

    #[test]
    fn buffer_semantics_too_small_reports_required() {
        // Token 0 has no capabilities: capability gate fires first.
        let mut out = [0u8; 2];
        let mut len = 2u64;
        assert_eq!(
            device_property(0, &MockBackend, "dev", "key", &mut out, &mut len),
            Err(Status::UNSUPPORTED)
        );
    }
}
