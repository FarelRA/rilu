//! Typed hook service (ADR-0014 preconditions 2+3).
//!
//! Hooks exist only for curated registry targets
//! (`murky::cpp_manifest::HOOK_TARGET_SYMBOLS`, hook-id order). A hook
//! is: a murky-built trampoline page (relocated prologue copy +
//! detour stub calling the plugin callback with call-original
//! access) plus a journaled entry jump installed on enable. The
//! entry jump is an ordinary text patch, so journal rollback,
//! TOCTOU, overlap, and refuse-unload all apply unchanged;
//! `disable` reverts it, `remove` additionally frees the page.
//! Capability gate: `CAP_KERNEL_PATCH` (hooks are kernel text
//! patches; no separate bit in 1.2).

use alloc::vec::Vec;

use rilu_abi::Status;
use rilu_murky::{KernelAlloc, KernelMemory};
use rilu_pristine::journal::{MemoryAccess, PatchKind};

use crate::{HostState, patch, registry, with_host};

/// One registered hook (owned copies; page freed on remove).
#[derive(Debug, Clone)]
pub struct HookRecord {
    /// Registration handle (never 0, never reused this boot).
    pub id: u32,
    /// Owning plugin token.
    pub owner: u32,
    /// Curated registry id (index into `HOOK_TARGET_SYMBOLS`, or
    /// into `KEXT_HOOK_TARGETS` when `kext_id != 0`).
    pub target_id: u32,
    /// Scope kext id (0 = kernel scope).
    pub kext_id: u64,
    /// Runtime target function address.
    pub target_addr: u64,
    /// Exec trampoline page base address.
    pub page_addr: u64,
    /// Detour stub address inside the page.
    pub detour_addr: u64,
    /// Prologue bytes copied to the trampoline / overwritten at entry.
    pub copy_len: usize,
    /// Journal patch id while enabled.
    pub patch_id: Option<u32>,
    /// Whether the detour is currently installed.
    pub enabled: bool,
}

fn find_hook_mut(
    state: &mut HostState,
    token: u32,
    handle: u32,
) -> Result<&mut HookRecord, Status> {
    state
        .hooks
        .iter_mut()
        .find(|h| h.id == handle && h.owner == token)
        .ok_or(Status::NOT_FOUND)
}

fn require_kernel_patch(token: u32) -> Result<(), Status> {
    if registry::capability_has(token, rilu_abi::CAP_KERNEL_PATCH) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    Ok(())
}

/// Resolve a curated target's runtime address from kernel symbols.
fn resolve_target(hook_id: u32) -> Result<(u64, &'static str), Status> {
    let symbol = rilu_murky::cpp_manifest::HOOK_TARGET_SYMBOLS
        .get(usize::try_from(hook_id).unwrap_or(usize::MAX))
        .copied()
        .ok_or(Status::INVALID_ARGUMENT)?;
    let addr = with_host(|state: &mut HostState| -> Result<u64, Status> {
        let image = state.image.as_ref().ok_or(Status::NOT_FOUND)?;
        let table = state.symbols.as_ref().ok_or(Status::NOT_FOUND)?;
        let resolved = table.resolve(image, &[symbol])?;
        Ok(resolved.addr)
    })?;
    Ok((addr, symbol))
}

/// Create (disabled) hook for registry id `hook_id` with plugin
/// `callback`/`arg` (raw addresses from the SDK shim; never raw
/// target addresses — those stay host-side).
///
/// # Errors
/// `UNSUPPORTED` without `CAP_KERNEL_PATCH`, `INVALID_ARGUMENT`
/// unknown hook id or unsuitable prologue, `NOT_FOUND` symbol
/// missing, trampoline planner/builder statuses propagate.
pub fn create(
    token: u32,
    hook_id: u32,
    callback: u64,
    arg: u64,
    out: &mut u32,
) -> Result<(), Status> {
    require_kernel_patch(token)?;
    let (target_addr, _symbol) = resolve_target(hook_id)?;
    create_with_target(token, target_addr, hook_id, 0, callback, arg, out)
}

/// Create (disabled) hook for a kext-scoped curated target
/// (`KEXT_HOOK_TARGETS[kext_hook_id]`) inside delivered kext
/// `kext_id`. The kext identifier is re-verified against the
/// registry entry; the symbol resolves from the kext's own
/// symtab at create time (kext must already be loaded/delivered).
///
/// # Errors
/// `UNSUPPORTED` without `CAP_KERNEL_PATCH`, `INVALID_ARGUMENT`
/// unknown hook id or unsuitable prologue, `NOT_FOUND` kext not
/// delivered/loaded, identifier mismatch, or symbol missing.
pub fn create_in_kext(
    token: u32,
    kext_id: u64,
    kext_hook_id: u32,
    callback: u64,
    arg: u64,
    out: &mut u32,
) -> Result<(), Status> {
    require_kernel_patch(token)?;
    let (expected_kext, symbol) = rilu_murky::cpp_manifest::KEXT_HOOK_TARGETS
        .get(usize::try_from(kext_hook_id).unwrap_or(usize::MAX))
        .copied()
        .ok_or(Status::INVALID_ARGUMENT)?;
    // Bind the delivered kext to the registry entry's identifier.
    let identifier_matches = with_host(|state: &mut HostState| -> Result<bool, Status> {
        let rec = state
            .plugins
            .iter()
            .find(|r| r.token == token)
            .ok_or(Status::NOT_FOUND)?;
        if !rec.delivered.iter().any(|d| d.kext_id == kext_id) {
            return Err(Status::NOT_FOUND);
        }
        let loaded = state
            .loaded_kexts
            .iter()
            .find(|k| k.kext_id == kext_id)
            .ok_or(Status::NOT_FOUND)?;
        Ok(loaded.identifier == expected_kext.as_bytes())
    })?;
    if !identifier_matches {
        return Err(Status::NOT_FOUND);
    }
    let target_addr = registry::resolve_kext_symbol_addr(token, kext_id, &[symbol])?;
    create_with_target(
        token,
        target_addr,
        kext_hook_id,
        kext_id,
        callback,
        arg,
        out,
    )
}

/// Shared create path (prologue plan → trampoline → record).
fn create_with_target(
    token: u32,
    target_addr: u64,
    target_id: u32,
    kext_id: u64,
    callback: u64,
    arg: u64,
    out: &mut u32,
) -> Result<(), Status> {
    let mut entry = [0u8; 32];
    KernelMemory.read_bytes(target_addr, &mut entry)?;
    // Plan for >= 12 bytes so the entry can use either a rel32 jump
    // (5 bytes + NOPs) or the absolute movabs jump (12 bytes) when the
    // exec page lands outside rel32 range of the target.
    let plan = rilu_pristine::trampoline::plan_trampoline_prologue(&entry, 12)?;
    let prologue = entry.get(..plan.copy_len).ok_or(Status::INVALID_ARGUMENT)?;
    let (page_addr, layout) = rilu_murky::build_trampoline(prologue, target_addr, callback, arg)?;
    let detour_addr = page_addr
        .checked_add(u64::try_from(layout.detour_offset).unwrap_or(u64::MAX))
        .ok_or(Status::INVALID_ARGUMENT)?;
    let id = with_host(|state: &mut HostState| -> Result<u32, Status> {
        let next = state.next_hook.wrapping_add(1);
        state.next_hook = if next == 0 { 1 } else { next };
        state.hooks.try_reserve(1).map_err(|_| Status::NO_MEMORY)?;
        state.hooks.push(HookRecord {
            id: state.next_hook,
            owner: token,
            target_id,
            kext_id,
            target_addr,
            page_addr,
            detour_addr,
            copy_len: plan.copy_len,
            patch_id: None,
            enabled: false,
        });
        Ok(state.next_hook)
    })?;
    *out = id;
    Ok(())
}

/// Enable a hook: journal-patch the target entry to jump to the detour.
///
/// # Errors
/// `NOT_FOUND` unknown/foreign handle; journal statuses propagate
/// (record stays disabled on failure).
pub fn enable(token: u32, handle: u32) -> Result<(), Status> {
    require_kernel_patch(token)?;
    let (target_addr, detour_addr, copy_len, already) = with_host(
        |state: &mut HostState| -> Result<(u64, u64, usize, bool), Status> {
            let rec = find_hook_mut(state, token, handle)?;
            Ok((rec.target_addr, rec.detour_addr, rec.copy_len, rec.enabled))
        },
    )?;
    if already {
        return Ok(());
    }
    let mut expected = [0u8; 32];
    let expected = expected
        .get_mut(..copy_len)
        .ok_or(Status::INVALID_ARGUMENT)?;
    KernelMemory.read_bytes(target_addr, expected)?;
    let (jump, jump_len) =
        match rilu_pristine::trampoline::encode_entry_jump(target_addr, detour_addr, copy_len) {
            Ok(v) => v,
            Err(_) => rilu_pristine::trampoline::encode_entry_jump_abs(detour_addr, copy_len)?,
        };
    let replacement = jump.get(..jump_len).ok_or(Status::INVALID_ARGUMENT)?;
    let patch_id = patch::apply(
        token,
        target_addr,
        PatchKind::Bytes,
        expected,
        replacement,
        b"hook detour",
        true,
    )?;
    with_host(|state: &mut HostState| -> Result<(), Status> {
        let rec = find_hook_mut(state, token, handle)?;
        rec.patch_id = Some(patch_id);
        rec.enabled = true;
        Ok(())
    })
}

/// Disable a hook: revert the entry jump (trampoline retained).
///
/// # Errors
/// `NOT_FOUND` unknown/foreign handle (or already-reverted patch);
/// journal statuses propagate (record stays enabled on failure).
pub fn disable(token: u32, handle: u32) -> Result<(), Status> {
    require_kernel_patch(token)?;
    let patch_id = with_host(|state: &mut HostState| -> Result<Option<u32>, Status> {
        let rec = find_hook_mut(state, token, handle)?;
        Ok(if rec.enabled { rec.patch_id } else { None })
    })?;
    let Some(patch_id) = patch_id else {
        return Ok(());
    };
    patch::revert(token, patch_id)?;
    with_host(|state: &mut HostState| -> Result<(), Status> {
        let rec = find_hook_mut(state, token, handle)?;
        rec.patch_id = None;
        rec.enabled = false;
        Ok(())
    })
}

/// Remove a hook: disable (if enabled), free its trampoline page,
/// drop the record.
///
/// # Errors
/// `NOT_FOUND` unknown/foreign handle; disable failures propagate
/// and the record is kept.
pub fn remove(token: u32, handle: u32) -> Result<(), Status> {
    require_kernel_patch(token)?;
    disable(token, handle)?;
    let page_addr = with_host(|state: &mut HostState| -> Result<u64, Status> {
        let pos = state
            .hooks
            .iter()
            .position(|h| h.id == handle && h.owner == token)
            .ok_or(Status::NOT_FOUND)?;
        Ok(state.hooks.remove(pos).page_addr)
    })?;
    rilu_murky::free_exec_page(core::ptr::with_exposed_provenance_mut(
        usize::try_from(page_addr).unwrap_or(0),
    ));
    Ok(())
}

/// Remove every hook owned by `token` (unregister path; entry jumps
/// are already reverted by journal `revert_all`, so per-hook revert
/// errors are tolerated here — pages are freed regardless).
pub fn remove_all_for(token: u32) {
    let pages: Vec<u64, KernelAlloc> = with_host(|state: &mut HostState| {
        let mut pages: Vec<u64, KernelAlloc> = Vec::new_in(KernelAlloc);
        let mut i = 0usize;
        while i < state.hooks.len() {
            if state.hooks.get(i).is_some_and(|h| h.owner == token) {
                if pages.try_reserve(1).is_ok()
                    && let Some(rec) = state.hooks.get(i)
                {
                    pages.push(rec.page_addr);
                }
                state.hooks.remove(i);
            } else {
                i = i.saturating_add(1);
            }
        }
        pages
    });
    for page in &pages {
        rilu_murky::free_exec_page(core::ptr::with_exposed_provenance_mut(
            usize::try_from(*page).unwrap_or(0),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_hook_id_is_invalid() {
        // Bounds check happens before any state/kernel access.
        assert_eq!(resolve_target(999), Err(Status::INVALID_ARGUMENT));
        // Every curated id resolves its symbol name (host-mock has no
        // kernel image, so resolution itself is NOT_FOUND here — the
        // guest Phase-A check is the existence proof).
        for id in 0..u32::try_from(rilu_murky::cpp_manifest::HOOK_TARGET_SYMBOLS.len())
            .unwrap_or(u32::MAX)
        {
            assert!(matches!(resolve_target(id), Ok(_) | Err(Status::NOT_FOUND)));
        }
    }

    #[test]
    fn create_without_capability_is_unsupported() {
        let mut out = 0u32;
        assert_eq!(create(0, 0, 0x1000, 0, &mut out), Err(Status::UNSUPPORTED));
        assert_eq!(enable(0, 1), Err(Status::UNSUPPORTED));
        assert_eq!(disable(0, 1), Err(Status::UNSUPPORTED));
        assert_eq!(remove(0, 1), Err(Status::UNSUPPORTED));
    }
}
