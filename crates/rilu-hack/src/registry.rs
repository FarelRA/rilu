//! Plugin registry and host-API service logic (M2).
//!
//! `rilu` glue owns the raw ABI pointers; this module owns policy:
//! descriptor validation, capability grants (fail-closed `UNSUPPORTED`,
//! no devmode downgrade), disable-arg handling (`DISABLED`, inert),
//! duplicate detection (`BUSY`), and callback delivery with
//! quarantine-on-error. Callback *invocation* goes through `rilu-murky`
//! helpers so this crate stays `forbid(unsafe_code)`.
//!
//! Locking discipline: the HOST spinlock is never held across a callback
//! or a journal revert (both may call back into this module). Every
//! delivery sequence is: lock → snapshot/copy → unlock → call → lock →
//! update state.

use alloc::vec::Vec;

use rilu_abi::{AbiVersion, PluginDescriptorV1, Status};
use rilu_murky::{KernelAlloc, KernelMemory};
use rilu_pristine::journal::{MemoryAccess, PatchKind};
use rilu_pristine::version;

use crate::kext::{self, DeclaredDependency, LoadedKextInfo};
use crate::{HostState, boot, patch, with_host};

/// Host ABI version implemented by this build.
pub const HOST_ABI: AbiVersion = AbiVersion { major: 1, minor: 0 };
/// Packed host version `0xMM_mm_pp` (mirrors `rilu::HOST_VERSION`).
pub const HOST_VERSION: u32 = 0x0001_0000;

/// Record lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginState {
    /// Registered, callbacks flowing.
    Active,
    /// A callback returned `Err`: ordinary callbacks suppressed,
    /// patches from that callback reverted; `on_stop` still runs once
    /// at unregister.
    Quarantined,
}

/// Callback addresses (0 = absent), converted via murky helpers.
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_field_names)] // mirrors the ABI callback names
pub struct CallbackAddrs {
    /// `on_patcher_ready`
    pub on_patcher_ready: u64,
    /// `on_kext_loaded`
    pub on_kext_loaded: u64,
    /// `on_kext_unloaded`
    pub on_kext_unloaded: u64,
    /// `on_user_ready`
    pub on_user_ready: u64,
    /// `on_stop`
    pub on_stop: u64,
}

/// One delivered kext dependency (for unload matching + symbol scope).
#[derive(Debug, Clone)]
pub struct DeliveredDep {
    /// Opaque kext id handed to the plugin.
    pub kext_id: u64,
    /// Bundle identifier bytes.
    pub identifier: Vec<u8, KernelAlloc>,
}

/// Registered plugin record (owned copies; the plugin kext stays loaded
/// until unregister completes, after which the record is dropped).
#[derive(Debug, Clone)]
pub struct PluginRecord {
    /// Registration token.
    pub token: u32,
    /// Identifier bytes.
    pub identifier: Vec<u8, KernelAlloc>,
    /// Requested capabilities.
    pub requested: u64,
    /// Granted capabilities.
    pub granted: u64,
    /// Declared dependencies.
    pub dependencies: Vec<DeclaredDependency, KernelAlloc>,
    /// Callback addresses.
    pub callbacks: CallbackAddrs,
    /// Lifecycle state.
    pub state: PluginState,
    /// `on_patcher_ready` delivered.
    pub patcher_ready_done: bool,
    /// `on_user_ready` delivered.
    pub user_ready_done: bool,
    /// `on_stop` already called (exactly-once, survives BUSY retries).
    pub stop_called: bool,
    /// Dependencies delivered via `on_kext_loaded`.
    pub delivered: Vec<DeliveredDep, KernelAlloc>,
}

/// Address book entry for a resolved symbol handle.
#[derive(Debug, Clone)]
pub struct HandleEntry {
    /// Handle value handed to the plugin.
    pub handle: u64,
    /// Owning plugin token.
    pub owner: u32,
    /// Runtime address.
    pub addr: u64,
    /// Owning image region end (exclusive) for bounded reads.
    pub region_end: u64,
    /// Owning kext id (0 = kernel).
    pub kext_id: u64,
    /// Executable (`__text`) symbol.
    pub is_text: bool,
}

/// Registration outcome.
#[derive(Debug, Clone, Copy)]
pub struct RegisterOutcome {
    /// Status returned to the plugin.
    pub status: Status,
    /// Token (0 on failure).
    pub token: u32,
    /// Granted capabilities.
    pub granted: u64,
}

fn copy_bytes(src: &[u8]) -> Result<Vec<u8, KernelAlloc>, Status> {
    let mut v: Vec<u8, KernelAlloc> = Vec::new_in(KernelAlloc);
    v.try_reserve_exact(src.len())
        .map_err(|_| Status::NO_MEMORY)?;
    v.extend_from_slice(src);
    Ok(v)
}

fn str_bytes(r: rilu_abi::StrRef, max: u64) -> Result<Vec<u8, KernelAlloc>, Status> {
    let slice = rilu_murky::validated_slice(r.ptr, r.len, max)?;
    copy_bytes(slice)
}

fn find_record_mut(state: &mut HostState, token: u32) -> Result<&mut PluginRecord, Status> {
    state
        .plugins
        .iter_mut()
        .find(|p| p.token == token)
        .ok_or(Status::NOT_FOUND)
}

fn record_granted(state: &HostState, token: u32) -> Result<u64, Status> {
    state
        .plugins
        .iter()
        .find(|p| p.token == token)
        .map(|p| p.granted)
        .ok_or(Status::NOT_FOUND)
}

/// Quarantine: revert the plugin's patches and suppress ordinary
/// callbacks. Runs outside the registry lock (revert locks HOST itself).
fn quarantine(token: u32) {
    let _ = patch::revert_all(token);
    with_host(|state: &mut HostState| {
        if let Ok(rec) = find_record_mut(state, token) {
            rec.state = PluginState::Quarantined;
        }
    });
}

fn remove_record(token: u32) {
    with_host(|state: &mut HostState| {
        if let Some(pos) = state.plugins.iter().position(|p| p.token == token) {
            state.plugins.remove(pos);
        }
    });
}

/// Fire one status-style callback if due; mark delivered before calling
/// (exactly-once even if the callback re-enters the registry).
fn deliver_status_callback(
    token: u32,
    addr_of: impl Fn(&PluginRecord) -> u64,
    mark: impl Fn(&mut PluginRecord),
) -> Result<(), Status> {
    let addr = with_host(
        |state: &mut HostState| match find_record_mut(state, token) {
            Ok(rec) => {
                if rec.state == PluginState::Quarantined {
                    return Ok(0u64);
                }
                let addr = addr_of(rec);
                mark(rec);
                Ok(addr)
            }
            Err(e) => Err(e),
        },
    )?;
    if addr == 0 {
        return Ok(());
    }
    // SAFETY: addr from a validated descriptor of a still-registered
    // plugin; records are removed only after unregister reverts patches.
    let st = rilu_murky::call_status_callback(addr, token);
    if st.is_error() { Err(st) } else { Ok(()) }
}

fn rollback_registration(token: u32, status: Status) -> RegisterOutcome {
    quarantine(token);
    remove_record(token);
    RegisterOutcome {
        status,
        token: 0,
        granted: 0,
    }
}

/// Build the wire `KextInfoV1` for a load event. String copies live in
/// the returned vecs for the call's duration.
/// Wire info + owned string copies backing it for the callback duration.
type KextInfoBundle = (
    rilu_abi::KextInfoV1,
    Vec<u8, KernelAlloc>,
    Vec<u8, KernelAlloc>,
);

fn build_kext_info(info: &LoadedKextInfo) -> Result<KextInfoBundle, Status> {
    let ident = copy_bytes(&info.identifier)?;
    let ver = copy_bytes(&info.version)?;
    let wire = rilu_abi::KextInfoV1 {
        size: 80,
        abi: HOST_ABI,
        load_tag: info.load_tag,
        size_bytes: info.size_bytes,
        kext_id: info.kext_id,
        identifier: rilu_abi::StrRef {
            ptr: ident.as_ptr(),
            len: u64::try_from(ident.len()).unwrap_or(u64::MAX),
        },
        version: rilu_abi::StrRef {
            ptr: ver.as_ptr(),
            len: u64::try_from(ver.len()).unwrap_or(u64::MAX),
        },
        uuid: info.uuid,
    };
    Ok((wire, ident, ver))
}

/// Deliver `on_kext_loaded` for one (record, dep, info) triple if the
/// dependency check passes. UUID/version are verified first by
/// construction: this function refuses to call on mismatch.
fn deliver_kext_loaded(
    token: u32,
    dep: &DeclaredDependency,
    info: &LoadedKextInfo,
) -> Result<(), Status> {
    kext::check_dependency(dep, info)?;
    let addr = with_host(
        |state: &mut HostState| match find_record_mut(state, token) {
            Ok(rec) => {
                if rec.state == PluginState::Quarantined {
                    return Ok(0u64);
                }
                // Record delivery before calling (exactly-once per dep).
                let already = rec.delivered.iter().any(|d| d.kext_id == info.kext_id);
                if already {
                    return Ok(0u64);
                }
                rec.delivered
                    .try_reserve(1)
                    .map_err(|_| Status::NO_MEMORY)?;
                rec.delivered.push(DeliveredDep {
                    kext_id: info.kext_id,
                    identifier: copy_bytes(&info.identifier)?,
                });
                Ok(rec.callbacks.on_kext_loaded)
            }
            Err(e) => Err(e),
        },
    )?;
    if addr == 0 {
        return Ok(());
    }
    let (wire, _ident, _ver) = build_kext_info(info)?;
    // SAFETY: addr from the validated descriptor (see deliver_status_callback).
    let st = rilu_murky::call_kext_loaded_callback(addr, token, &wire);
    if st.is_error() { Err(st) } else { Ok(()) }
}

/// Register a plugin from its wire descriptor (already copied by murky).
/// Never calls back into the plugin while holding the HOST lock.
#[must_use]
#[allow(clippy::too_many_lines)] // one registration flow; splitting hides the lock discipline
pub fn register(desc: PluginDescriptorV1) -> RegisterOutcome {
    let fail = |status: Status| RegisterOutcome {
        status,
        token: 0,
        granted: 0,
    };
    if desc.validate_scalars().is_error() {
        return fail(desc.validate_scalars());
    }
    if !desc.abi.is_compatible_with(HOST_ABI) {
        return fail(Status::INCOMPATIBLE);
    }
    if desc.unsupported_capabilities() != 0 {
        return fail(Status::UNSUPPORTED);
    }
    if !version::in_range(HOST_VERSION, desc.min_host, desc.max_host) {
        return fail(Status::INCOMPATIBLE);
    }
    if let Some(darwin) = boot::current_darwin_major() {
        let packed = boot::marketing_packed(darwin);
        if !version::in_range(packed, desc.min_macos, desc.max_macos) {
            return fail(Status::INCOMPATIBLE);
        }
    }
    if desc.run_modes & boot::current_run_mode() == 0 {
        return fail(Status::DISABLED);
    }
    // Copy identifier/deps/disable-args out of plugin memory (validated).
    let identifier = match str_bytes(desc.identifier, 128) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let dep_slice = match rilu_murky::validated_slice(
        desc.dependencies.ptr,
        desc.dependencies.len,
        rilu_abi::MAX_DEPENDENCIES,
    ) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let mut dependencies: Vec<DeclaredDependency, KernelAlloc> = Vec::new_in(KernelAlloc);
    for dep in dep_slice {
        if dep.validate_scalars().is_error() {
            return fail(dep.validate_scalars());
        }
        let dep_ident = match str_bytes(dep.identifier, rilu_abi::MAX_STR) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        let dep_min = match str_bytes(dep.min_version, rilu_abi::MAX_STR) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        if dependencies.try_reserve(1).is_err() {
            return fail(Status::NO_MEMORY);
        }
        dependencies.push(DeclaredDependency {
            identifier: dep_ident,
            min_version: dep_min,
            uuid: dep.uuid,
            require_uuid: dep.flags & rilu_abi::DEP_REQUIRE_UUID != 0,
            watch_unload: dep.flags & rilu_abi::DEP_WATCH_UNLOAD != 0,
        });
    }
    let disable_slice = match rilu_murky::validated_slice(
        desc.disable_args.ptr,
        desc.disable_args.len,
        rilu_abi::MAX_DISABLE_ARGS,
    ) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let mut disable_names: Vec<Vec<u8, KernelAlloc>, KernelAlloc> = Vec::new_in(KernelAlloc);
    for arg in disable_slice {
        match str_bytes(*arg, rilu_abi::MAX_BOOT_ARG_NAME) {
            Ok(v) => {
                if disable_names.try_reserve(1).is_err() {
                    return fail(Status::NO_MEMORY);
                }
                disable_names.push(v);
            }
            Err(e) => return fail(e),
        }
    }
    // Disable-arg policy: any present ⇒ inert, no callbacks, no token.
    for name_bytes in &disable_names {
        if let Ok(name) = core::str::from_utf8(name_bytes) {
            let mut probe = [0u8; 256];
            if rilu_murky::boot_arg(name, &mut probe).is_some() {
                return fail(Status::DISABLED);
            }
        }
    }

    let granted = desc.capabilities & rilu_abi::CAP_V1_IMPLEMENTED_MASK;
    let callbacks = CallbackAddrs {
        on_patcher_ready: rilu_murky::status_fn_addr(desc.callbacks.on_patcher_ready),
        on_kext_loaded: rilu_murky::kext_loaded_fn_addr(desc.callbacks.on_kext_loaded),
        on_kext_unloaded: rilu_murky::kext_unloaded_fn_addr(desc.callbacks.on_kext_unloaded),
        on_user_ready: rilu_murky::status_fn_addr(desc.callbacks.on_user_ready),
        on_stop: rilu_murky::status_fn_addr(desc.callbacks.on_stop),
    };

    let token = with_host(|state: &mut HostState| -> Result<u32, Status> {
        if state.plugins.iter().any(|p| p.identifier == identifier) {
            return Err(Status::BUSY);
        }
        let next = state.next_token.wrapping_add(1);
        state.next_token = if next == 0 { 1 } else { next };
        state
            .plugins
            .try_reserve(1)
            .map_err(|_| Status::NO_MEMORY)?;
        state.plugins.push(PluginRecord {
            token: state.next_token,
            identifier: copy_bytes(&identifier)?,
            requested: desc.capabilities,
            granted,
            dependencies,
            callbacks,
            state: PluginState::Active,
            patcher_ready_done: false,
            user_ready_done: false,
            stop_called: false,
            delivered: Vec::new_in(KernelAlloc),
        });
        Ok(state.next_token)
    });
    let token = match token {
        Ok(t) => t,
        Err(e) => return fail(e),
    };

    // Deliveries, outside the lock. Registration-time failures roll back.
    if boot::is_phase_a_done()
        && let Err(e) = deliver_status_callback(
            token,
            |r| r.callbacks.on_patcher_ready,
            |r| r.patcher_ready_done = true,
        )
    {
        return rollback_registration(token, e);
    }
    // Already-loaded declared dependencies.
    let to_deliver: Vec<(DeclaredDependency, LoadedKextInfo), KernelAlloc> =
        with_host(|state: &mut HostState| {
            let mut v: Vec<(DeclaredDependency, LoadedKextInfo), KernelAlloc> =
                Vec::new_in(KernelAlloc);
            let deps_snapshot: Vec<DeclaredDependency, KernelAlloc> =
                match find_record_mut(state, token) {
                    Ok(rec) => rec.dependencies.clone(),
                    Err(_) => Vec::new_in(KernelAlloc),
                };
            for dep in &deps_snapshot {
                for info in &state.loaded_kexts {
                    if kext::check_dependency(dep, info).is_ok() {
                        let _ = v.try_reserve(1);
                        v.push((dep.clone(), info.clone()));
                    }
                }
            }
            v
        });
    for (dep, info) in &to_deliver {
        if let Err(e) = deliver_kext_loaded(token, dep, info) {
            return rollback_registration(token, e);
        }
    }
    if boot::is_user_ready()
        && let Err(e) = deliver_status_callback(
            token,
            |r| r.callbacks.on_user_ready,
            |r| r.user_ready_done = true,
        )
    {
        return rollback_registration(token, e);
    }
    RegisterOutcome {
        status: Status::OK,
        token,
        granted,
    }
}

/// Unregister: `on_stop` exactly once, then revert; `BUSY` while patches
/// remain live (record kept, `on_stop` not re-called on retry).
#[must_use]
pub fn unregister(token: u32) -> Status {
    let Ok((stop_addr, already_called)) = with_host(|state: &mut HostState| match find_record_mut(
        state, token,
    ) {
        Ok(rec) => {
            let already = rec.stop_called;
            rec.stop_called = true;
            Ok((rec.callbacks.on_stop, already))
        }
        Err(e) => Err(e),
    }) else {
        return Status::NOT_FOUND;
    };
    if stop_addr != 0 && !already_called {
        // SAFETY: idem deliver_status_callback contract.
        let st = rilu_murky::call_status_callback(stop_addr, token);
        if st.is_error() {
            patch::revert_all(token).unwrap_or(());
            if patch::live_patch_count_for(token) > 0 {
                return Status::BUSY;
            }
            crate::hooks::remove_all_for(token);
            remove_record(token);
            return Status::OK;
        }
    }
    if patch::revert_all(token).is_err() || patch::live_patch_count_for(token) > 0 {
        return Status::BUSY;
    }
    crate::hooks::remove_all_for(token);
    remove_record(token);
    Status::OK
}

/// Quarantine a plugin after a failed callback (revert + suppress).
pub fn quarantine_token(token: u32) {
    quarantine(token);
}

/// Phase B delivery to all active plugins (called from `boot::phase_b`).
pub fn deliver_user_ready() {
    let tokens: Vec<u32, KernelAlloc> = with_host(|state: &mut HostState| {
        let mut v: Vec<u32, KernelAlloc> = Vec::new_in(KernelAlloc);
        let _ = v.try_reserve_exact(state.plugins.len());
        for rec in &state.plugins {
            if rec.state == PluginState::Active && !rec.user_ready_done {
                v.push(rec.token);
            }
        }
        v
    });
    for token in tokens {
        if deliver_status_callback(
            token,
            |r| r.callbacks.on_user_ready,
            |r| r.user_ready_done = true,
        )
        .is_err()
        {
            quarantine(token);
        }
    }
}

/// Notify a kext load: verify each declared dep (UUID before callback)
/// and deliver to matching active plugins.
pub fn notify_kext_loaded(info: &LoadedKextInfo) {
    let matches: Vec<(u32, DeclaredDependency), KernelAlloc> =
        with_host(|state: &mut HostState| {
            let mut v: Vec<(u32, DeclaredDependency), KernelAlloc> = Vec::new_in(KernelAlloc);
            for rec in &state.plugins {
                if rec.state != PluginState::Active {
                    continue;
                }
                for dep in &rec.dependencies {
                    if kext::check_dependency(dep, info).is_ok() {
                        let _ = v.try_reserve(1);
                        v.push((rec.token, dep.clone()));
                    }
                }
            }
            v
        });
    for (token, dep) in &matches {
        if deliver_kext_loaded(*token, dep, info).is_err() {
            quarantine(*token);
        }
    }
}

/// Notify a kext unload by opaque handle: fire `on_kext_unloaded` for
/// plugins that received this dep and declared `WATCH_UNLOAD`.
pub fn notify_kext_unloaded(kext_id: u64) {
    let targets: Vec<(u32, u64, u64), KernelAlloc> = with_host(|state: &mut HostState| {
        let mut v: Vec<(u32, u64, u64), KernelAlloc> = Vec::new_in(KernelAlloc);
        for rec in &state.plugins {
            if rec.state != PluginState::Active {
                continue;
            }
            let watched = rec
                .delivered
                .iter()
                .find(|d| d.kext_id == kext_id)
                .is_some()
                && rec.dependencies.iter().any(|d| d.watch_unload);
            if watched {
                let _ = v.try_reserve(1);
                v.push((rec.token, rec.callbacks.on_kext_unloaded, kext_id));
            }
        }
        v
    });
    for (token, addr, id) in targets {
        if addr != 0 {
            // SAFETY: idem deliver_status_callback contract.
            let _ = rilu_murky::call_kext_unloaded_callback(addr, token, id);
        }
    }
}

// ---- Sub-API service entries (called from rilu glue) ------------------------

fn require_cap(token: u32, cap: u64) -> Result<u64, Status> {
    with_host(|state: &mut HostState| {
        let granted = record_granted(state, token)?;
        if granted & cap != cap {
            return Err(Status::UNSUPPORTED);
        }
        Ok(granted)
    })
}

fn alloc_handle(
    state: &mut HostState,
    owner: u32,
    addr: u64,
    region_end: u64,
    kext_id: u64,
    is_text: bool,
) -> Result<u64, Status> {
    let handle = state.next_handle.wrapping_add(1);
    state.next_handle = if handle == 0 { 1 } else { handle };
    state
        .symbol_handles
        .try_reserve(1)
        .map_err(|_| Status::NO_MEMORY)?;
    state.symbol_handles.push(HandleEntry {
        handle,
        owner,
        addr,
        region_end,
        kext_id,
        is_text,
    });
    Ok(handle)
}

/// `SymbolApiV1::resolve` (kernel image only).
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn symbols_resolve(token: u32, names: &[&str]) -> Result<u64, Status> {
    require_cap(token, rilu_abi::CAP_SYMBOL_READ)?;
    with_host(|state: &mut HostState| {
        let image = state.image.as_ref().ok_or(Status::NOT_FOUND)?;
        let table = state.symbols.as_ref().ok_or(Status::NOT_FOUND)?;
        let resolved = table.resolve(image, names)?;
        let region = image
            .segments
            .iter()
            .find(|s| s.contains(image.slide, resolved.addr, 1))
            .ok_or(Status::NOT_FOUND)?;
        let region_end = region
            .vmaddr
            .wrapping_add(image.slide)
            .wrapping_add(region.vmsize);
        alloc_handle(
            state,
            token,
            resolved.addr,
            region_end,
            0,
            resolved.kind == crate::symbols::SymbolKind::Function,
        )
    })
}

/// Parse+load+resolve a symbol in the kext image at `img`
/// (shared by `symbols_resolve_in_kext` and kext-scoped hooks).
/// # Errors
/// `NOT_FOUND` when the image carries no symtab or no name resolves.
pub(crate) fn resolve_in_kext_image(
    img: &crate::image::ImageInfo,
    names: &[&str],
) -> Result<crate::symbols::ResolvedSymbol, Status> {
    let mem = KernelMemory;
    let kinds: alloc::vec::Vec<crate::symbols::SymbolKind> = img
        .section_names()
        .iter()
        .map(|n| {
            if *n == b"__text" {
                crate::symbols::SymbolKind::Function
            } else {
                crate::symbols::SymbolKind::Data
            }
        })
        .collect();
    let loc = img.symtab.ok_or(Status::NOT_FOUND)?;
    let table = crate::symbols::SymbolTable::load(&mem, img, &loc, &kinds, 1)?;
    table.resolve(img, names)
}

/// Resolve a symbol address inside a delivered kext (hook service).
/// # Errors
/// `NOT_FOUND` when the kext is not loaded for this token, the
/// image has no symtab, or no name resolves.
pub(crate) fn resolve_kext_symbol_addr(
    token: u32,
    kext_id: u64,
    names: &[&str],
) -> Result<u64, Status> {
    let target_addr = with_host(|state: &mut HostState| -> Result<u64, Status> {
        let rec = find_record_mut(state, token)?;
        if !rec.delivered.iter().any(|d| d.kext_id == kext_id) {
            return Err(Status::NOT_FOUND);
        }
        state
            .loaded_kexts
            .iter()
            .find(|k| k.kext_id == kext_id)
            .map(|k| k.addr)
            .ok_or(Status::NOT_FOUND)
    })?;
    if target_addr == 0 {
        return Err(Status::NOT_FOUND);
    }
    let mem = KernelMemory;
    let img = crate::image::parse_image(&mem, target_addr)?;
    Ok(resolve_in_kext_image(&img, names)?.addr)
}

/// `SymbolApiV1::resolve_in_kext` (declared + delivered deps only).
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn symbols_resolve_in_kext(token: u32, kext_id: u64, names: &[&str]) -> Result<u64, Status> {
    require_cap(token, rilu_abi::CAP_SYMBOL_READ)?;
    let target_addr = with_host(|state: &mut HostState| -> Result<u64, Status> {
        let rec = find_record_mut(state, token)?;
        if !rec.delivered.iter().any(|d| d.kext_id == kext_id) {
            return Err(Status::NOT_FOUND);
        }
        state
            .loaded_kexts
            .iter()
            .find(|k| k.kext_id == kext_id)
            .map(|k| k.addr)
            .ok_or(Status::NOT_FOUND)
    })?;
    if target_addr == 0 {
        return Err(Status::NOT_FOUND);
    }
    let mem = KernelMemory;
    let img = crate::image::parse_image(&mem, target_addr)?;
    let resolved = resolve_in_kext_image(&img, names)?;
    let region = img
        .segments
        .iter()
        .find(|s| s.contains(img.slide, resolved.addr, 1))
        .ok_or(Status::NOT_FOUND)?;
    let region_end = region
        .vmaddr
        .wrapping_add(img.slide)
        .wrapping_add(region.vmsize);
    with_host(|state: &mut HostState| {
        alloc_handle(
            state,
            token,
            resolved.addr,
            region_end,
            kext_id,
            resolved.kind == crate::symbols::SymbolKind::Function,
        )
    })
}

fn handle_entry(state: &HostState, token: u32, handle: u64) -> Result<HandleEntry, Status> {
    state
        .symbol_handles
        .iter()
        .find(|h| h.handle == handle && h.owner == token)
        .cloned()
        .ok_or(Status::NOT_FOUND)
}

/// `SymbolApiV1::read` (bounded by the symbol's region).
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn symbols_read(token: u32, handle: u64, offset: u64, out: &mut [u8]) -> Result<(), Status> {
    require_cap(token, rilu_abi::CAP_SYMBOL_READ)?;
    let entry = with_host(|state: &mut HostState| handle_entry(state, token, handle))?;
    let addr = entry.addr.checked_add(offset).ok_or(Status::NOT_FOUND)?;
    let end = addr
        .checked_add(u64::try_from(out.len()).unwrap_or(u64::MAX))
        .ok_or(Status::NOT_FOUND)?;
    if end > entry.region_end {
        return Err(Status::NOT_FOUND);
    }
    KernelMemory.read_bytes(addr, out)
}

/// `SymbolApiV1::write_byte` (@since 1.12): single-byte write
/// inside the symbol region (bounds-checked like `symbols_read`).
/// # Errors
/// `UNSUPPORTED` without `SYMBOL_READ`; `NOT_FOUND` outside region.
pub fn symbols_write_byte(token: u32, handle: u64, offset: u64, val: u8) -> Result<(), Status> {
    require_cap(token, rilu_abi::CAP_SYMBOL_READ)?;
    let entry = with_host(|state: &mut HostState| handle_entry(state, token, handle))?;
    let addr = entry.addr.checked_add(offset).ok_or(Status::NOT_FOUND)?;
    let end = addr.checked_add(1).ok_or(Status::NOT_FOUND)?;
    if end > entry.region_end {
        return Err(Status::NOT_FOUND);
    }
    KernelMemory.write_bytes(addr, &[val])
}

/// `SymbolApiV1::symbol_size` (0 = unknown).
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn symbols_size(token: u32, handle: u64, out: &mut u64) -> Result<(), Status> {
    with_host(|state: &mut HostState| {
        let _ = handle_entry(state, token, handle)?;
        *out = 0;
        Ok(())
    })
}

/// `PatchApiV1::apply` for a wire request (already copied by murky read
/// of the struct; byte slices validated here).
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn patch_apply(token: u32, req: &rilu_abi::PatchRequestV1) -> Result<u32, Status> {
    if req.validate_scalars().is_error() {
        return Err(req.validate_scalars());
    }
    let (entry, replacement_symbol_addr) = with_host(
        |state: &mut HostState| -> Result<(HandleEntry, Option<u64>), Status> {
            let entry = handle_entry(state, token, req.symbol)?;
            let repl = if matches!(
                req.kind,
                rilu_abi::PATCH_KIND_POINTER | rilu_abi::PATCH_KIND_JUMP
            ) {
                Some(handle_entry(state, token, req.replacement_symbol)?.addr)
            } else {
                None
            };
            Ok((entry, repl))
        },
    )?;
    // Capability by target kind: text needs KERNEL_PATCH or (in-kext) KEXT_PATCH.
    let cap = if entry.kext_id != 0 {
        rilu_abi::CAP_KEXT_PATCH
    } else {
        rilu_abi::CAP_KERNEL_PATCH
    };
    require_cap(token, cap)?;
    let expected = rilu_murky::validated_slice(
        req.expected.ptr,
        req.expected.len,
        rilu_abi::MAX_PATCH_BYTES,
    )?;
    let replacement_slice = rilu_murky::validated_slice(
        req.replacement.ptr,
        req.replacement.len,
        rilu_abi::MAX_PATCH_BYTES,
    )?;
    let description = rilu_murky::validated_slice(
        req.description.ptr,
        req.description.len,
        rilu_abi::MAX_PATCH_DESCRIPTION,
    )?;
    let addr = entry
        .addr
        .checked_add(req.offset)
        .ok_or(Status::NOT_FOUND)?;
    let (kind, owned_replacement): (PatchKind, alloc::vec::Vec<u8>) = match req.kind {
        rilu_abi::PATCH_KIND_BYTES => (PatchKind::Bytes, replacement_slice.to_vec()),
        rilu_abi::PATCH_KIND_NOP => (PatchKind::Nop, alloc::vec::Vec::new()),
        rilu_abi::PATCH_KIND_FILL => (PatchKind::Fill, replacement_slice.to_vec()),
        rilu_abi::PATCH_KIND_POINTER => {
            let target = replacement_symbol_addr.ok_or(Status::INVALID_ARGUMENT)?;
            if addr % 8 != 0 {
                return Err(Status::INVALID_ARGUMENT);
            }
            (PatchKind::Pointer, target.to_le_bytes().to_vec())
        }
        rilu_abi::PATCH_KIND_JUMP => {
            let target = replacement_symbol_addr.ok_or(Status::INVALID_ARGUMENT)?;
            let rel_base = i64::try_from(addr)
                .ok()
                .and_then(|a| a.checked_add(5))
                .ok_or(Status::UNSUPPORTED)?;
            let rel = i64::try_from(target)
                .map_err(|_| Status::UNSUPPORTED)?
                .checked_sub(rel_base)
                .ok_or(Status::UNSUPPORTED)?;
            let rel32 = i32::try_from(rel).map_err(|_| Status::UNSUPPORTED)?;
            let mut v = alloc::vec![0x90u8; expected.len()];
            if v.len() < 5 {
                return Err(Status::INVALID_ARGUMENT);
            }
            if let Some(first) = v.first_mut() {
                *first = 0xe9;
            }
            if let Some(dst) = v.get_mut(1..5) {
                dst.copy_from_slice(&rel32.to_le_bytes());
            }
            (PatchKind::Bytes, v)
        }
        _ => return Err(Status::INVALID_ARGUMENT),
    };
    patch::apply(
        token,
        addr,
        kind,
        expected,
        &owned_replacement,
        description,
        entry.is_text,
    )
}

/// `PatchApiV1::revert` / `revert_all`.
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn patch_revert(token: u32, id: u32) -> Result<(), Status> {
    patch::revert(token, id)
}

/// See [`patch_revert`].
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn patch_revert_all(token: u32) -> Result<(), Status> {
    patch::revert_all(token)
}

/// `CapabilityApiV1::has` → 1/0 as `u8`.
#[must_use]
pub fn capability_has(token: u32, cap: u64) -> u8 {
    match with_host(|state: &mut HostState| record_granted(state, token)) {
        Ok(granted) => u8::from(granted & cap == cap && cap != 0),
        Err(_) => 0,
    }
}

fn dep_visible(
    state: &HostState,
    token: u32,
    identifier: &[u8],
) -> Result<Option<LoadedKextInfo>, Status> {
    let rec = state
        .plugins
        .iter()
        .find(|p| p.token == token)
        .ok_or(Status::NOT_FOUND)?;
    if !rec
        .dependencies
        .iter()
        .any(|d| d.identifier.as_slice() == identifier)
    {
        return Ok(None);
    }
    Ok(state
        .loaded_kexts
        .iter()
        .find(|k| k.identifier.as_slice() == identifier)
        .cloned())
}

/// `KextApiV1::version` for declared deps only.
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn kext_version(
    token: u32,
    identifier: &[u8],
    out: &mut rilu_abi::KextVersion,
) -> Result<(), Status> {
    let info = with_host(|state: &mut HostState| dep_visible(state, token, identifier))?
        .ok_or(Status::NOT_FOUND)?;
    let packed = version::parse(core::str::from_utf8(&info.version).map_err(|_| Status::IO)?)
        .ok_or(Status::IO)?;
    let (major, minor, patch) = version::unpack(packed);
    *out = rilu_abi::KextVersion {
        major,
        minor,
        patch,
        build: 0,
    };
    Ok(())
}

/// `KextApiV1::is_loaded` → 1/0.
#[must_use]
pub fn kext_is_loaded(token: u32, identifier: &[u8]) -> u8 {
    match with_host(|state: &mut HostState| dep_visible(state, token, identifier)) {
        Ok(Some(_)) => 1,
        _ => 0,
    }
}

/// `KextApiV1::uuid` (16 bytes) for declared deps only.
/// # Errors
/// Propagates the underlying `Status` (see module docs).
pub fn kext_uuid(token: u32, identifier: &[u8], out: &mut [u8; 16]) -> Result<(), Status> {
    let info = with_host(|state: &mut HostState| dep_visible(state, token, identifier))?
        .ok_or(Status::NOT_FOUND)?;
    *out = info.uuid;
    Ok(())
}
