//! Rilu host kext entry glue — mechanical items only (ADR-0006).
//!
//! This crate owns the exported symbols (`_kmod_info`, `_RILU_HOST_API_V1`),
//! the panic handler, and the global allocator instantiation. All policy
//! lives in `rilu-hack`; all unsafe kernel primitives live in `rilu-murky`.
//! The only unsafe here is the mechanical set the two-crate split forces:
//! `#[unsafe(no_mangle)]`, `link_section`, `Sync` wrappers, and the
//! `GlobalAlloc`/panic-handler glue.
//!
//! M0 state: the plugin registry does not exist yet (M1/M2), so `register`
//! fails closed with `DISABLED` instead of admitting a half-initialised
//! host — the same behaviour the feasibility spike proved linkable.

#![no_std]
#![deny(missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ffi::c_void;

use rilu_abi::{
    AbiVersion, HostApiV1, KERN_FAILURE, KERN_SUCCESS, KMOD_INFO_VERSION, KmodInfo,
    PluginDescriptorV1, RegisterResultV1, Status, StrRef,
};
use rilu_murky::{IOLog, alloc_aligned, free_aligned};

/// Build id advertised in `HostApiV1::build_id` (informational only).
pub const BUILD_ID: &[u8] = b"rilu-1.0.0";

const _: () = assert!(BUILD_ID.len() == 10);

/// Packed host version `0xMM_mm_pp`.
pub const HOST_VERSION: u32 = 0x0001_0000;

// ---- Global allocator (mechanical glue over murky) -------------------------

// Referenced only through lang items (global allocator); dead-code
// analysis cannot see the `#[global_allocator]` static in test builds.
#[allow(dead_code)]
struct GlobalKernel;

// SAFETY: alloc/dealloc/realloc delegate to murky's checked
// alloc_aligned/free_aligned pair; null is returned on OOM.
unsafe impl GlobalAlloc for GlobalKernel {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: GlobalAlloc contract — `layout` is valid; alloc_aligned
        // requires thread context. The kernel allocator is only reachable
        // from thread context in practice (no spinlock/IRQ allocation in
        // Rilu paths); OOM returns null, which alloc's fallback turns into
        // an abort only on infallible paths that lints ban in the kernel.
        unsafe { alloc_aligned(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: GlobalAlloc contract — `ptr` came from alloc() above.
        unsafe { free_aligned(ptr) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, old_layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: checked Layout construction keeps the realloc contract;
        // on any failure the old allocation is left untouched and null is
        // returned, matching GlobalAlloc semantics.
        unsafe {
            let Ok(new_layout) = Layout::from_size_align(new_size, old_layout.align()) else {
                return core::ptr::null_mut();
            };
            let new = alloc_aligned(new_layout);
            if new.is_null() {
                return core::ptr::null_mut();
            }
            core::ptr::copy_nonoverlapping(ptr, new, old_layout.size().min(new_size));
            free_aligned(ptr);
            new
        }
    }
}

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: GlobalKernel = GlobalKernel;

// ---- Panic handler -----------------------------------------------------------

#[allow(dead_code)] // used only by the cfg(not(test)) panic handler
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl SliceWriter<'_> {
    #[allow(dead_code)] // used only by the cfg(not(test)) panic handler
    fn new(buf: &mut [u8]) -> SliceWriter<'_> {
        SliceWriter { buf, len: 0 }
    }
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return Err(core::fmt::Error);
        };
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            return Err(core::fmt::Error);
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic_handler(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut buf = [0u8; 160];
    {
        use core::fmt::Write as _;
        let mut w = SliceWriter::new(&mut buf);
        let _ = write!(&mut w, "rilu panic: {info}\0");
    }
    // SAFETY: `buf` is a live, NUL-terminated (zero-initialised, writes stop
    // before the end) stack buffer for the duration of the panic() call;
    // panic is variadic printf-style and noreturn.
    unsafe { rilu_murky::panic(c"%s".as_ptr(), buf.as_ptr()) }
}

// ---- Host API table ----------------------------------------------------------

// SAFETY: the table is immutable after static initialisation and lives in
// read-only data; no field is ever written through this wrapper.
/// Immutable host table in read-only data.
#[repr(transparent)]
#[derive(Debug)]
pub struct SyncHostApi(HostApiV1);

// SAFETY: see SyncHostApi doc — HostApiV1 contains only fn pointers, raw
// pointers to immutable sub-tables, and Copy scalars.
unsafe impl Sync for SyncHostApi {}

unsafe extern "C" fn abi_log(_level: u32, msg: StrRef) {
    if msg.ptr.is_null() || msg.len == 0 {
        return;
    }
    let len_i32 = i32::try_from(msg.len).unwrap_or(i32::MAX);
    // SAFETY: the plugin contract (abi.md §4.1) requires the string to be
    // valid for the call; the SDK passes literals/stack buffers. Precision
    // truncates at the kernel side; no NUL termination is assumed on msg.
    unsafe {
        IOLog(c"%.*s".as_ptr(), len_i32, msg.ptr);
    }
}

unsafe extern "C" fn abi_register(
    desc: *const PluginDescriptorV1,
    out: *mut RegisterResultV1,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let outcome = match rilu_murky::copy_plugin_descriptor(desc) {
        Ok(copy) => rilu_hack::registry::register(copy),
        Err(e) => rilu_hack::registry::RegisterOutcome {
            status: e,
            token: 0,
            granted: 0,
        },
    };
    // SAFETY: `out` is caller-provided writable storage per abi.md §4.2.
    unsafe {
        (*out).status = outcome.status;
        (*out).token = outcome.token;
        (*out).granted_capabilities = outcome.granted;
        (*out).host_version = HOST_VERSION;
        (*out).host_abi = RILU_ABI_VERSION_CONST;
    }
    outcome.status
}

unsafe extern "C" fn abi_unregister(token: u32) -> Status {
    rilu_hack::registry::unregister(token)
}

// ---- sub-table implementations (thin glue over rilu-hack) --------------------

fn status_of(r: Result<(), Status>) -> Status {
    match r {
        Ok(()) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn cap_has(token: u32, cap: u64) -> u8 {
    rilu_hack::registry::capability_has(token, cap)
}

unsafe extern "C" fn kernel_os_version(out: *mut rilu_abi::OsVersion) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let Some(darwin) = rilu_hack::boot::current_darwin_major() else {
        return Status::NOT_FOUND;
    };
    let packed = rilu_hack::boot::marketing_packed(darwin);
    // SAFETY: out is caller-provided writable storage (checked non-null).
    unsafe {
        (*out).major = u16::try_from(packed >> 16).unwrap_or(0);
        (*out).minor = u16::try_from((packed >> 8) & 0xff).unwrap_or(0);
        (*out).patch = u16::try_from(packed & 0xff).unwrap_or(0);
        (*out).darwin_major = darwin;
    }
    Status::OK
}

unsafe extern "C" fn kernel_run_mode() -> u32 {
    rilu_hack::boot::current_run_mode()
}

unsafe extern "C" fn kernel_collection() -> u8 {
    match rilu_hack::boot::current_darwin_major() {
        Some(d) => u8::from(d >= 20),
        None => 1, // supported range is macOS 12+ (Darwin 21+)
    }
}

fn names_from_slice(
    names: rilu_abi::SliceRef<StrRef>,
) -> Result<alloc::vec::Vec<alloc::string::String>, Status> {
    let slice = rilu_murky::validated_slice(names.ptr, names.len, 64)?;
    let mut out = alloc::vec::Vec::new();
    out.try_reserve(slice.len())
        .map_err(|_| Status::NO_MEMORY)?;
    for item in slice {
        let bytes = rilu_murky::validated_slice(item.ptr, item.len, rilu_abi::MAX_STR)?;
        let text = core::str::from_utf8(bytes).map_err(|_| Status::INVALID_ARGUMENT)?;
        out.push(alloc::string::String::from(text));
    }
    Ok(out)
}

unsafe extern "C" fn symbols_resolve(
    token: u32,
    names: rilu_abi::SliceRef<StrRef>,
    out: *mut u64,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let owned = match names_from_slice(names) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let refs: alloc::vec::Vec<&str> = owned.iter().map(alloc::string::String::as_str).collect();
    match rilu_hack::registry::symbols_resolve(token, &refs) {
        Ok(handle) => {
            // SAFETY: out checked non-null above; caller contract.
            unsafe { *out = handle };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn symbols_resolve_in_kext(
    token: u32,
    kext: u64,
    names: rilu_abi::SliceRef<StrRef>,
    out: *mut u64,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let owned = match names_from_slice(names) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let refs: alloc::vec::Vec<&str> = owned.iter().map(alloc::string::String::as_str).collect();
    match rilu_hack::registry::symbols_resolve_in_kext(token, kext, &refs) {
        Ok(handle) => {
            // SAFETY: out checked non-null above.
            unsafe { *out = handle };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn symbols_read(
    token: u32,
    symbol: u64,
    offset: u64,
    out: *mut u8,
    len: u64,
) -> Status {
    match rilu_murky::validated_slice_mut(out, len, 1 << 20) {
        Ok(buf) => status_of(rilu_hack::registry::symbols_read(
            token, symbol, offset, buf,
        )),
        Err(e) => e,
    }
}

unsafe extern "C" fn symbols_write_byte(token: u32, symbol: u64, offset: u64, val: u8) -> Status {
    status_of(rilu_hack::registry::symbols_write_byte(
        token, symbol, offset, val,
    ))
}

unsafe extern "C" fn symbols_size(token: u32, symbol: u64, out: *mut u64) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let mut value = 0u64;
    match rilu_hack::registry::symbols_size(token, symbol, &mut value) {
        Ok(()) => {
            // SAFETY: out checked non-null above.
            unsafe { *out = value };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn patches_apply(
    token: u32,
    request: *const rilu_abi::PatchRequestV1,
    out: *mut u32,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let req = match rilu_murky::copy_pod(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match rilu_hack::registry::patch_apply(token, &req) {
        Ok(id) => {
            // SAFETY: out checked non-null above.
            unsafe { *out = id };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn patches_revert(token: u32, patch: u32) -> Status {
    status_of(rilu_hack::registry::patch_revert(token, patch))
}

unsafe extern "C" fn patches_revert_all(token: u32) -> Status {
    status_of(rilu_hack::registry::patch_revert_all(token))
}

unsafe extern "C" fn patches_lookup(
    token: u32,
    kext_id: u64,
    find: rilu_abi::SliceRef<u8>,
    repl: rilu_abi::SliceRef<u8>,
    count: u32,
) -> Status {
    let find_slice =
        match rilu_murky::validated_slice(find.ptr, find.len, rilu_abi::MAX_PATCH_BYTES) {
            Ok(s) => s,
            Err(e) => return e,
        };
    let repl_slice =
        match rilu_murky::validated_slice(repl.ptr, repl.len, rilu_abi::MAX_PATCH_BYTES) {
            Ok(s) => s,
            Err(e) => return e,
        };
    status_of(rilu_hack::patch::lookup_patch(
        token, kext_id, find_slice, repl_slice, count,
    ))
}

fn ident_bytes(id: StrRef) -> Result<alloc::vec::Vec<u8>, Status> {
    let slice = rilu_murky::validated_slice(id.ptr, id.len, rilu_abi::MAX_STR)?;
    Ok(slice.to_vec())
}

unsafe extern "C" fn kexts_version(
    token: u32,
    id: StrRef,
    out: *mut rilu_abi::KextVersion,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let bytes = match ident_bytes(id) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let mut value = rilu_abi::KextVersion {
        major: 0,
        minor: 0,
        patch: 0,
        build: 0,
    };
    match rilu_hack::registry::kext_version(token, &bytes, &mut value) {
        Ok(()) => {
            // SAFETY: out checked non-null above.
            unsafe { *out = value };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn kexts_is_loaded(token: u32, id: StrRef) -> u8 {
    match ident_bytes(id) {
        Ok(bytes) => rilu_hack::registry::kext_is_loaded(token, &bytes),
        Err(_) => 0,
    }
}

unsafe extern "C" fn kexts_uuid(token: u32, id: StrRef, out: *mut u8) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let bytes = match ident_bytes(id) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let mut value = [0u8; 16];
    match rilu_hack::registry::kext_uuid(token, &bytes, &mut value) {
        Ok(()) => {
            // SAFETY: out is caller-provided 16-byte storage (checked).
            unsafe {
                core::ptr::copy_nonoverlapping(value.as_ptr(), out, 16);
            }
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn user_shared_cache_info(
    token: u32,
    out: *mut rilu_abi::SharedCacheInfoV1,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    match rilu_hack::services::shared_cache_info(token) {
        Ok(info) => {
            // SAFETY: out checked non-null above; caller-provided storage.
            unsafe { *out = info };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn user_shared_cache_slide(token: u32, out: *mut u32) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    match rilu_hack::services::shared_cache_slide(token) {
        Ok(slide) => {
            // SAFETY: out checked non-null above; caller-provided storage.
            unsafe { *out = slide };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn user_patch(
    _token: u32,
    _request: *const rilu_abi::UserPatchRequestV1,
    _out: *mut u32,
) -> Status {
    // Reserved for ABI 1.1: v1 always UNSUPPORTED (abi.md §7.7).
    Status::UNSUPPORTED
}

unsafe extern "C" fn user_revert(_token: u32, _patch: u32) -> Status {
    Status::UNSUPPORTED
}

fn buffer_precheck(out: *mut u8, out_len: *mut u64) -> Result<(), Status> {
    if out_len.is_null() {
        return Err(Status::INVALID_ARGUMENT);
    }
    // SAFETY: out_len checked non-null immediately above.
    let cap = unsafe { *out_len };
    if out.is_null() && cap != 0 {
        return Err(Status::INVALID_ARGUMENT);
    }
    Ok(())
}

fn str_arg<'a>(s: StrRef, max: u64) -> Result<&'a str, Status> {
    let bytes = rilu_murky::validated_slice(s.ptr, s.len, max)?;
    core::str::from_utf8(bytes).map_err(|_| Status::INVALID_ARGUMENT)
}

fn out_buffer<'a>(out: *mut u8, out_len: *mut u64) -> Result<(&'a mut [u8], &'a mut u64), Status> {
    buffer_precheck(out, out_len)?;
    // SAFETY: buffer_precheck validated out_len non-null and out/capacity
    // consistency; capacity comes from the caller's *out_len.
    unsafe {
        let len_ref = &mut *out_len;
        let cap = usize::try_from(*len_ref).unwrap_or(usize::MAX);
        let buf =
            rilu_murky::validated_slice_mut(out, u64::try_from(cap).unwrap_or(u64::MAX), 1 << 20)?;
        Ok((buf, len_ref))
    }
}

unsafe extern "C" fn device_get_property(
    token: u32,
    device_path: StrRef,
    key: StrRef,
    out: *mut u8,
    out_len: *mut u64,
) -> Status {
    let path = match str_arg(device_path, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let key = match str_arg(key, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (buf, len) = match out_buffer(out, out_len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match rilu_hack::services::device_property(
        token,
        &rilu_murky::MurkyDeviceBackend,
        path,
        key,
        buf,
        len,
    ) {
        Ok(_) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn device_set_property(
    token: u32,
    device_path: StrRef,
    key: StrRef,
    kind: u32,
    value: rilu_abi::SliceRef<u8>,
    number: u64,
) -> Status {
    let path = match str_arg(device_path, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let key = match str_arg(key, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let value_slice =
        match rilu_murky::validated_slice(value.ptr, value.len, rilu_abi::MAX_DEVICE_VALUE_BYTES) {
            Ok(v) => v,
            Err(e) => return e,
        };
    match rilu_hack::services::device_set_property(
        token,
        &rilu_murky::MurkyDeviceBackend,
        path,
        key,
        kind,
        value_slice,
        number,
    ) {
        Ok(()) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn device_fb_capture(token: u32, out_len: *mut u64) -> Status {
    if out_len.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    match rilu_hack::services::fb_capture(token) {
        Ok(len) => {
            // SAFETY: out_len checked non-null above; caller-provided storage.
            unsafe { *out_len = len };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn device_ces_modernise(
    token: u32,
    dict: usize,
    in_state: u32,
    options: u32,
    out: *mut u32,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    if rilu_hack::registry::capability_has(token, rilu_abi::CAP_DEVICE_INFO) == 0 {
        return Status::UNSUPPORTED;
    }
    match rilu_hack::services::ces_modernise(dict, in_state, options) {
        Ok(rewritten) => {
            // SAFETY: out checked non-null above; caller-provided storage.
            unsafe { *out = u32::from(rewritten) };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn efi_get_variable(
    token: u32,
    name: StrRef,
    out: *mut u8,
    out_len: *mut u64,
) -> Status {
    let name = match str_arg(name, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (buf, len) = match out_buffer(out, out_len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match rilu_hack::services::efi_variable(token, &rilu_murky::MurkyEfiBackend, name, buf, len) {
        Ok(_) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn nvram_get(
    token: u32,
    name: StrRef,
    out: *mut u8,
    out_len: *mut u64,
) -> Status {
    let name = match str_arg(name, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (buf, len) = match out_buffer(out, out_len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match rilu_hack::services::nvram_get(token, &rilu_murky::MurkyNvramBackend, name, buf, len) {
        Ok(_) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn nvram_set(token: u32, name: StrRef, value: rilu_abi::SliceRef<u8>) -> Status {
    let name = match str_arg(name, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let bytes = match rilu_murky::validated_slice(value.ptr, value.len, 4096) {
        Ok(b) => b,
        Err(e) => return e,
    };
    match rilu_hack::services::nvram_set(token, &rilu_murky::MurkyNvramBackend, name, bytes) {
        Ok(()) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn files_read(
    token: u32,
    path: StrRef,
    out: *mut u8,
    out_len: *mut u64,
) -> Status {
    let path = match str_arg(path, 256) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (buf, len) = match out_buffer(out, out_len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match rilu_hack::services::file_read(token, &rilu_murky::MurkyFileBackend, path, buf, len) {
        Ok(_) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn boot_get(
    _token: u32,
    name: StrRef,
    out: *mut u8,
    out_len: *mut u64,
) -> Status {
    if buffer_precheck(out, out_len).is_err() {
        return Status::INVALID_ARGUMENT;
    }
    let name_bytes =
        match rilu_murky::validated_slice(name.ptr, name.len, rilu_abi::MAX_BOOT_ARG_NAME) {
            Ok(b) => b,
            Err(e) => return e,
        };
    let Ok(name_str) = core::str::from_utf8(name_bytes) else {
        return Status::INVALID_ARGUMENT;
    };
    // SAFETY: out/out_len checked non-null; out_len is the capacity in/out.
    unsafe {
        let cap = usize::try_from(*out_len).unwrap_or(0);
        let Ok(buf) =
            rilu_murky::validated_slice_mut(out, u64::try_from(cap).unwrap_or(u64::MAX), 4096)
        else {
            return Status::INVALID_ARGUMENT;
        };
        match rilu_murky::boot_arg(name_str, buf) {
            Some(n) => {
                *out_len = u64::try_from(n).unwrap_or(u64::MAX);
                Status::OK
            }
            None => Status::NOT_FOUND,
        }
    }
}

/// Sub-tables (immutable; `Sync` via plain data + fn pointers).
pub static CAPABILITY_API: rilu_abi::CapabilityApiV1 = rilu_abi::CapabilityApiV1 {
    size: 16,
    abi: RILU_ABI_VERSION_CONST,
    has: Some(cap_has),
};
/// Kernel sub-table.
pub static KERNEL_API: rilu_abi::KernelApiV1 = rilu_abi::KernelApiV1 {
    size: 32,
    abi: RILU_ABI_VERSION_CONST,
    os_version: Some(kernel_os_version),
    run_mode: Some(kernel_run_mode),
    kernel_collection: Some(kernel_collection),
};
/// Symbol sub-table.
pub static SYMBOL_API: rilu_abi::SymbolApiV1 = rilu_abi::SymbolApiV1 {
    size: 48,
    abi: RILU_ABI_VERSION_CONST,
    resolve: Some(symbols_resolve),
    resolve_in_kext: Some(symbols_resolve_in_kext),
    read: Some(symbols_read),
    symbol_size: Some(symbols_size),
    write_byte: Some(symbols_write_byte),
};
/// Patch sub-table.
pub static PATCH_API: rilu_abi::PatchApiV1 = rilu_abi::PatchApiV1 {
    size: 40,
    abi: RILU_ABI_VERSION_CONST,
    apply: Some(patches_apply),
    revert: Some(patches_revert),
    revert_all: Some(patches_revert_all),
    lookup: Some(patches_lookup),
};
/// Kext sub-table.
pub static KEXT_API: rilu_abi::KextApiV1 = rilu_abi::KextApiV1 {
    size: 32,
    abi: RILU_ABI_VERSION_CONST,
    version: Some(kexts_version),
    is_loaded: Some(kexts_is_loaded),
    uuid: Some(kexts_uuid),
};
/// User sub-table (reserved; always `UNSUPPORTED`).
pub static USER_API: rilu_abi::UserApiV1 = rilu_abi::UserApiV1 {
    size: 40,
    abi: RILU_ABI_VERSION_CONST,
    patch: Some(user_patch),
    revert: Some(user_revert),
    shared_cache_slide: Some(user_shared_cache_slide),
    shared_cache_info: Some(user_shared_cache_info),
};
/// Device sub-table.
pub static DEVICE_API: rilu_abi::DeviceApiV1 = rilu_abi::DeviceApiV1 {
    size: 40,
    abi: RILU_ABI_VERSION_CONST,
    get_property: Some(device_get_property),
    set_property: Some(device_set_property),
    fb_capture: Some(device_fb_capture),
    ces_modernise: Some(device_ces_modernise),
};
/// EFI sub-table.
pub static EFI_API: rilu_abi::EfiApiV1 = rilu_abi::EfiApiV1 {
    size: 16,
    abi: RILU_ABI_VERSION_CONST,
    get_variable: Some(efi_get_variable),
};
/// NVRAM sub-table.
pub static NVRAM_API: rilu_abi::NvramApiV1 = rilu_abi::NvramApiV1 {
    size: 24,
    abi: RILU_ABI_VERSION_CONST,
    get: Some(nvram_get),
    set: Some(nvram_set),
};
/// File sub-table.
pub static FILE_API: rilu_abi::FileApiV1 = rilu_abi::FileApiV1 {
    size: 16,
    abi: RILU_ABI_VERSION_CONST,
    read: Some(files_read),
};
/// Boot sub-table.
pub static BOOT_API: rilu_abi::BootApiV1 = rilu_abi::BootApiV1 {
    size: 16,
    abi: RILU_ABI_VERSION_CONST,
    get: Some(boot_get),
};
/// Hook sub-table (since 1.2, ADR-0014; `vnode_path` since 1.3).
pub static HOOK_API: rilu_abi::HookApiV1 = rilu_abi::HookApiV1 {
    size: 56,
    abi: RILU_ABI_VERSION_CONST,
    create: Some(hooks_create),
    enable: Some(hooks_enable),
    disable: Some(hooks_disable),
    remove: Some(hooks_remove),
    vnode_path: Some(hooks_vnode_path),
    create_in_kext: Some(hooks_create_in_kext),
};

unsafe extern "C" fn hooks_create_in_kext(
    token: u32,
    kext_id: u64,
    kext_hook_id: u32,
    callback: usize,
    arg: usize,
    out: *mut u32,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let mut id = 0u32;
    match rilu_hack::hooks::create_in_kext(
        token,
        kext_id,
        kext_hook_id,
        u64::try_from(callback).unwrap_or(0),
        u64::try_from(arg).unwrap_or(0),
        &mut id,
    ) {
        Ok(()) => {
            // SAFETY: out checked non-null above; caller-provided storage.
            unsafe { *out = id };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn hooks_create(
    token: u32,
    hook_id: u32,
    callback: usize,
    arg: usize,
    out: *mut u32,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    let mut id = 0u32;
    match rilu_hack::hooks::create(
        token,
        hook_id,
        u64::try_from(callback).unwrap_or(0),
        u64::try_from(arg).unwrap_or(0),
        &mut id,
    ) {
        Ok(()) => {
            // SAFETY: out checked non-null above; caller-provided storage.
            unsafe { *out = id };
            Status::OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn hooks_enable(token: u32, hook: u32) -> Status {
    match rilu_hack::hooks::enable(token, hook) {
        Ok(()) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn hooks_disable(token: u32, hook: u32) -> Status {
    match rilu_hack::hooks::disable(token, hook) {
        Ok(()) => Status::OK,
        Err(e) => e,
    }
}

unsafe extern "C" fn hooks_remove(token: u32, hook: u32) -> Status {
    match rilu_hack::hooks::remove(token, hook) {
        Ok(()) => Status::OK,
        Err(e) => e,
    }
}

/// `vn_getpath` helper for hook shims (ABI 1.3): bytes written
/// excluding NUL, or a negative `Status` value on failure.
unsafe extern "C" fn hooks_vnode_path(vp: usize, buf: *mut u8, len: u32) -> i64 {
    if buf.is_null() || len == 0 {
        return i64::from(Status::INVALID_ARGUMENT.0).wrapping_neg();
    }
    let cap = usize::try_from(len).unwrap_or(0);
    // SAFETY: caller (plugin-sys shim) guarantees a writable buffer of
    // `len` bytes for the call; buf/len checked non-null/non-zero.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    match rilu_murky::vnode_path(vp, slice) {
        Ok(n) => i64::try_from(n).unwrap_or(-1),
        Err(e) => i64::from(e.0).wrapping_neg(),
    }
}

/// ABI version re-exported for the table initializer.
const RILU_ABI_VERSION_CONST: AbiVersion = AbiVersion {
    major: rilu_abi::RILU_ABI_MAJOR,
    minor: rilu_abi::RILU_ABI_MINOR,
};

/// The single host symbol plugins import (`_RILU_HOST_API_V1`), read-only.
#[used]
#[unsafe(no_mangle)]
// NOTE: __DATA (not __DATA_CONST) to match the segment shape real
// Lilu ships (TEXT/DATA/LINKEDIT); kxld handled DATA_CONST poorly in
// VM testing (reset during collection load). Immutability is by
// convention: nothing writes through this table after init.
#[unsafe(link_section = "__DATA,__data")]
pub static RILU_HOST_API_V1: SyncHostApi = SyncHostApi(HostApiV1 {
    size: 152, // asserted == size_of::<HostApiV1>() in rilu-abi (144 in 1.0, +hooks since 1.2)
    abi: RILU_ABI_VERSION_CONST,
    host_version: HOST_VERSION,
    build_id: StrRef {
        ptr: BUILD_ID.as_ptr(),
        len: 10, // == BUILD_ID.len(), asserted below
    },
    log: abi_log,
    register: abi_register,
    unregister: abi_unregister,
    capabilities: core::ptr::addr_of!(CAPABILITY_API),
    kernel: core::ptr::addr_of!(KERNEL_API),
    symbols: core::ptr::addr_of!(SYMBOL_API),
    patches: core::ptr::addr_of!(PATCH_API),
    kexts: core::ptr::addr_of!(KEXT_API),
    user: core::ptr::addr_of!(USER_API),
    device: core::ptr::addr_of!(DEVICE_API),
    efi: core::ptr::addr_of!(EFI_API),
    nvram: core::ptr::addr_of!(NVRAM_API),
    files: core::ptr::addr_of!(FILE_API),
    boot: core::ptr::addr_of!(BOOT_API),
    hooks: core::ptr::addr_of!(HOOK_API),
});

// ---- kmod_info ----------------------------------------------------------------

// Const context: slice `get` is not const-stable, so indexing with the
// explicit `i < 63 && i < name.len()` bound (both arrays >= 64 bytes for
// our literals) is the proof. The allow is scoped to this function.
#[allow(clippy::indexing_slicing)]
const fn fixed_name(name: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < name.len() && i < 63 {
        out[i] = name[i];
        match i.checked_add(1) {
            Some(v) => i = v,
            None => break,
        }
    }
    out
}

/// Exercise the fallible kernel allocator once at load (the spike's
/// allocator proof, kept live so `kern_os_malloc`/`kern_os_free` and the
/// panic handler survive LTO/dead-stripping into the final link).
/// Returns `None` on OOM — the caller logs and continues degraded.
fn self_test_alloc() -> Option<usize> {
    use alloc::vec::Vec;
    let mut v: Vec<usize, rilu_murky::KernelAlloc> = Vec::new_in(rilu_murky::KernelAlloc);
    v.try_reserve_exact(16).ok()?;
    for i in 0..16usize {
        v.push(i);
    }
    Some(v.iter().copied().sum())
}

unsafe extern "C" fn kmod_start(_ki: *mut KmodInfo, _data: *mut c_void) -> i32 {
    // Serial marker: the VM test's primary evidence channel (framebuffer
    // IOLog scrolls away; COM1 is captured verbatim by the harness).
    rilu_murky::serial_write(b"\nRILU-START\n");
    // SAFETY: IOLog with a string literal is always valid.
    unsafe {
        IOLog(c"rilu: loaded\n".as_ptr());
    }
    // Debug bisection (VM test): rilu.phasea=0 skips Phase A + allocator self-test.
    {
        let mut probe = [0u8; 8];
        if rilu_murky::boot_arg("rilu.phasea", &mut probe).is_some()
            && matches!(probe.first().copied(), Some(b'0' | 0))
        {
            // SAFETY: IOLog with a string literal is always valid.
            unsafe {
                IOLog(c"rilu: phasea=0 debug skip\n".as_ptr());
            }
            return KERN_SUCCESS;
        }
    }
    rilu_murky::serial_write(b"RILU-AFTER-IOLOG\n");
    let selftest_ok = self_test_alloc().is_some();
    rilu_murky::serial_write(b"RILU-AFTER-SELFTEST\n");
    if !selftest_ok {
        // SAFETY: IOLog with a string literal is always valid.
        unsafe {
            IOLog(c"rilu: WARN allocator self-test OOM, continuing degraded\n".as_ptr());
        }
    }
    // ADR-0014 spike precondition 1: executable-memory proof at load
    // time. Non-fatal: typed hooks are spike-gated, v1 does not need it.
    match rilu_murky::exec_mem_spike() {
        Ok(_) => rilu_murky::serial_write(b"RILU-EXECMEM-OK\n"),
        Err(e) => {
            rilu_murky::serial_write(b"RILU-EXECMEM-FAIL\n");
            // SAFETY: IOLog with a string literal is always valid.
            unsafe {
                IOLog(
                    c"rilu: WARN exec-mem spike failed (status %u), continuing\n".as_ptr(),
                    e.raw(),
                );
            }
        }
    }
    // Phase A (ADR-0012): boot args, kernel image, symbols, kext list.
    // Essential failures fail the load (KERN_FAILURE); `rilu.off`
    // disables patching but loads inert for observability.
    match rilu_hack::boot::phase_a(rilu_murky::KernelMemory) {
        Ok(()) => {
            rilu_murky::serial_write(b"RILU-PHASEA-OK\n");
            match rilu_hack::boot::schedule_phase_b() {
                Ok(()) => {}
                Err(e) => {
                    // SAFETY: IOLog with a string literal is always valid.
                    unsafe {
                        IOLog(
                            c"rilu: WARN phase B scheduling failed (status %u)\n".as_ptr(),
                            e.raw(),
                        );
                    }
                }
            }
            KERN_SUCCESS
        }
        Err(rilu_abi::Status::DISABLED) => KERN_SUCCESS,
        Err(e) => {
            rilu_murky::serial_write(b"RILU-PHASEA-FAIL\n");
            // SAFETY: IOLog with a string literal is always valid.
            unsafe {
                IOLog(
                    c"rilu: phase A failed (status %u), refusing load\n".as_ptr(),
                    e.raw(),
                );
            }
            KERN_FAILURE
        }
    }
}

unsafe extern "C" fn kmod_stop(_ki: *mut KmodInfo, _data: *mut c_void) -> i32 {
    // Refuse unload with live patches (ADR-0012): plugins revert via
    // unregister -> on_stop -> revert_all; a retry does not re-call
    // on_stop. The predicate is shared with the Phase-B guest
    // self-test (`boot::kstop_selftest`, RILU-KSTOP-REFUSED).
    if rilu_hack::patch::unload_refused() {
        // SAFETY: IOLog with a string literal is always valid.
        unsafe {
            IOLog(c"rilu: unload refused (live patches)\n".as_ptr());
        }
        return KERN_FAILURE;
    }
    KERN_SUCCESS
}

/// `kxld` writes `address`/`size`/`hdr_size` through this symbol, so the
/// cell makes that mutation legal Rust and the section keeps it writable.
/// Writable `kmod_info` cell (`kxld` mutates it during load).
#[repr(transparent)]
#[derive(Debug)]
pub struct KmodInfoCell(UnsafeCell<KmodInfo>);

// SAFETY: XNU owns the kmod list and mutates next/address/size during load,
// serialized by the kernel before any concurrent Rust reader exists.
unsafe impl Sync for KmodInfoCell {}

/// The kext entry point XNU finds by symbol (`_kmod_info`).
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = "__DATA,__data")]
pub static kmod_info: KmodInfoCell = KmodInfoCell(UnsafeCell::new(KmodInfo {
    next: core::ptr::null_mut(),
    info_version: KMOD_INFO_VERSION,
    id: u32::MAX,
    name: fixed_name(b"dev.rilu.Rilu"),
    version: fixed_name(b"1.0.0"),
    reference_count: -1,
    reference_list: core::ptr::null_mut(),
    address: 0,
    size: 0,
    hdr_size: 0,
    start: kmod_start,
    stop: kmod_stop,
}));
