//! Patch engine over the pristine journal: declarative patches only
//! (ADR-0005). Plugins describe patches with exact expected bytes; this
//! layer (with `rilu-murky`) performs them transactionally.
//!
//! Semantics (dangerous parts, per plan):
//! - Text patches quiesce the writing CPU locally (interrupts off,
//!   Lilu `setKernelWriting` pattern in murky); the earlier
//!   `mp_cpus_call` rendezvous design hung the guest at registration
//!   time and was replaced (see murky section header).
//! - Data patches go through CR0.WP clearing inside `KernelMemory`.
//! - Expected bytes are re-checked at write time (TOCTOU); overlap with
//!   live patches is rejected; every commit/revert is journaled with a
//!   generation counter and a human-readable description.
//! - A callback that fails is the registry's concern (M2): the journal
//!   offers `revert_all(owner)` for rollback/quarantine.

use rilu_abi::Status;
use rilu_murky::{CpuRendezvous, KernelAlloc, KernelMemory};
use rilu_pristine::journal::{MemoryAccess, PatchKind, TextRendezvous};

use crate::{HostState, with_host};

/// Apply a byte/replacement patch at `addr` for plugin `owner`.
/// `is_text` selects rendezvous (text) vs CR0.WP (data) execution.
///
/// # Errors
/// Journal statuses propagate (`MISMATCH`, `UNSUPPORTED`, `NO_MEMORY`, …).
pub fn apply(
    owner: u32,
    addr: u64,
    kind: PatchKind,
    expected: &[u8],
    replacement: &[u8],
    description: &[u8],
    is_text: bool,
) -> Result<u32, Status> {
    // Stage + snapshot under the HOST lock, then rendezvous/write
    // WITHOUT it: the rendezvous waits for APs that may need the lock
    // to deliver callbacks (guest-proven deadlock when held across
    // mp_cpus_call during plugin registration). The Committing
    // record blocks overlapping stages in the window.
    let (id, snapshot) = with_host(|state: &mut HostState| -> Result<_, Status> {
        let id = state.journal.stage(
            owner,
            addr,
            kind,
            expected,
            replacement,
            description,
            is_text,
        )?;
        let snapshot = state.journal.begin_commit(id)?;
        Ok((id, snapshot))
    })?;
    let outcome = commit_write_unlocked(&snapshot, is_text);
    match outcome {
        Ok(()) => {
            with_host(|state: &mut HostState| state.journal.finish_commit(id))?;
            Ok(id)
        }
        Err(e) => {
            with_host(|state: &mut HostState| {
                let _ = state.journal.abort_commit(id);
            });
            Err(e)
        }
    }
}

/// Rendezvous + TOCTOU-check + write + verify for a begun commit,
/// outside the HOST lock (see [`apply`]).
fn commit_write_unlocked(
    snapshot: &rilu_pristine::journal::CommitSnapshot<KernelAlloc>,
    is_text: bool,
) -> Result<(), Status> {
    let mem = KernelMemory;
    let rz = CpuRendezvous;
    let mut guard: Option<alloc::boxed::Box<dyn rilu_pristine::journal::RendezvousGuard + '_>> =
        None;
    if is_text {
        guard = Some(rz.quiesce()?);
    }
    let mut current: alloc::vec::Vec<u8, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
    current
        .try_reserve_exact(snapshot.expected.len())
        .map_err(|_| Status::NO_MEMORY)?;
    current.resize(snapshot.expected.len(), 0);
    mem.read_bytes(snapshot.addr, &mut current)?;
    if current.as_slice() != snapshot.expected.as_slice() {
        return Err(Status::MISMATCH);
    }
    mem.write_bytes(snapshot.addr, &snapshot.replacement)?;
    mem.read_bytes(snapshot.addr, &mut current)?;
    if current.as_slice() != snapshot.replacement.as_slice() {
        return Err(Status::IO);
    }
    if let Some(g) = guard.as_mut() {
        g.release();
    }
    drop(guard);
    Ok(())
}

/// Engine core over an explicit state + memory + rendezvous (host-testable
/// against mock memory without touching the global kernel state).
/// # Errors
/// Propagates journal/memory statuses (see [`Journal::commit`]).
#[allow(clippy::too_many_arguments)] // mirrors PatchRequestV1 fields
pub fn apply_in<M: MemoryAccess, R: TextRendezvous>(
    state: &mut HostState,
    owner: u32,
    addr: u64,
    kind: PatchKind,
    expected: &[u8],
    replacement: &[u8],
    description: &[u8],
    is_text: bool,
    mem: &M,
    rendezvous: Option<&R>,
) -> Result<u32, Status> {
    let id = state.journal.stage(
        owner,
        addr,
        kind,
        expected,
        replacement,
        description,
        is_text,
    )?;
    state.journal.commit(
        id,
        mem,
        is_text,
        rendezvous.map(|r| -> &dyn TextRendezvous { r }),
    )?;
    Ok(id)
}

/// Revert one patch by id (owner-checked).
///
/// # Errors
/// `NOT_FOUND` for unknown/foreign/stale ids, `MISMATCH` when target
/// bytes changed since commit.
pub fn revert(owner: u32, id: u32) -> Result<(), Status> {
    with_host(|state: &mut HostState| {
        let is_owned = state
            .journal
            .records()
            .iter()
            .any(|r| r.id == id && r.owner == owner);
        if !is_owned {
            return Err(Status::NOT_FOUND);
        }
        state.journal.revert(id, &KernelMemory)
    })
}

/// Revert all of `owner`'s patches in reverse order (rollback path used
/// by `on_stop` and by quarantine after a callback error).
///
/// # Errors
/// First revert error encountered, if any.
pub fn revert_all(owner: u32) -> Result<(), Status> {
    with_host(|state: &mut HostState| state.journal.revert_all(owner, &KernelMemory))
}

/// `kmod_stop` refusal predicate (ADR-0012): unload is refused
/// while any journal patch stays live. Shared by the entry glue
/// and the Phase-B guest self-test (`boot::kstop_selftest`).
#[must_use]
pub fn unload_refused() -> bool {
    live_patch_count() > 0
}

/// Total live patches. Non-zero ⇒ `kmod_stop` must refuse unload.
#[must_use]
pub fn live_patch_count() -> usize {
    with_host(|state: &mut HostState| state.journal.live_count())
}

/// Maximum kext image size the lookup scan will read whole
/// (8 MiB; graphics/policy kexts are far smaller).
const MAX_LOOKUP_IMAGE: u64 = 8 * 1024 * 1024;

/// Lookup patch (Lilu `applyLookupPatch` equivalent, ABI 1.4):
/// replace occurrences of `find` (up to `count`; `0` = all, hard
/// cap 64) in the loaded image of a kext delivered to `owner`
/// (declared dependency, UUID-verified at delivery) with
/// journaled same-length replacements. Requires `CAP_KEXT_PATCH`.
///
/// # Errors
/// `UNSUPPORTED` without the capability or delivered-dep match;
/// `INVALID_ARGUMENT` for empty or unequal-length patterns;
/// `NOT_FOUND` when the kext is not loaded or the pattern is
/// absent (e.g. already patched); journal statuses propagate.
pub fn lookup_patch(
    owner: u32,
    kext_id: u64,
    find: &[u8],
    repl: &[u8],
    count: u32,
) -> Result<(), Status> {
    if find.is_empty() || repl.len() != find.len() {
        return Err(Status::INVALID_ARGUMENT);
    }
    if crate::registry::capability_has(owner, rilu_abi::CAP_KEXT_PATCH) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    let (base, size) = with_host(|state: &mut HostState| -> Result<(u64, u64), Status> {
        let rec = state
            .plugins
            .iter()
            .find(|r| r.token == owner)
            .ok_or(Status::NOT_FOUND)?;
        if !rec.delivered.iter().any(|d| d.kext_id == kext_id) {
            return Err(Status::UNSUPPORTED);
        }
        let kext = state
            .loaded_kexts
            .iter()
            .find(|k| k.kext_id == kext_id)
            .ok_or(Status::NOT_FOUND)?;
        Ok((kext.addr, kext.size_bytes))
    })?;
    if size == 0 || size > MAX_LOOKUP_IMAGE {
        return Err(Status::UNSUPPORTED);
    }
    let size_usize = usize::try_from(size).map_err(|_| Status::INVALID_ARGUMENT)?;
    let mut image: alloc::vec::Vec<u8, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
    image
        .try_reserve_exact(size_usize)
        .map_err(|_| Status::NO_MEMORY)?;
    image.resize(size_usize, 0);
    KernelMemory.read_bytes(base, &mut image)?;
    // Collect occurrence offsets on the snapshot, then apply in
    // order (each apply re-checks expected bytes at write time).
    // `count == 0` means all occurrences; hard cap 64 applies.
    let mut offsets: alloc::vec::Vec<usize, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
    let mut from = 0usize;
    while count == 0 || u32::try_from(offsets.len()).unwrap_or(u32::MAX) < count {
        if offsets.len() >= 64 {
            break;
        }
        let Some(found_at) =
            rilu_pristine::journal::find_subslice(image.get(from..).unwrap_or(&[]), find)
        else {
            break;
        };
        let Some(at) = from.checked_add(found_at) else {
            break;
        };
        offsets.try_reserve(1).map_err(|_| Status::NO_MEMORY)?;
        offsets.push(at);
        let Some(next) = at.checked_add(1) else { break };
        from = next;
    }
    if offsets.is_empty() {
        return Err(Status::NOT_FOUND);
    }
    for at in offsets {
        let addr = base
            .checked_add(u64::try_from(at).map_err(|_| Status::INVALID_ARGUMENT)?)
            .ok_or(Status::INVALID_ARGUMENT)?;
        apply(
            owner,
            addr,
            PatchKind::Bytes,
            find,
            repl,
            b"lookup patch",
            false,
        )?;
    }
    Ok(())
}

/// Live patches for one plugin owner.
#[must_use]
pub fn live_patch_count_for(owner: u32) -> usize {
    with_host(|state: &mut HostState| state.journal.live_count_for(owner))
}

/// Wire-form entry used by the (M2) registry: validate the request's
/// scalar rules via the ABI types, resolve nothing raw, then apply.
/// M1 implements Bytes/Nop/Fill/Pointer-to-address (address resolution
/// from `SymbolId` lands with the registry in M2); Jump is translated
/// to a 5-byte relative jump by the caller-side planner in M2.
/// # Errors
/// Propagates journal/memory statuses.
pub fn apply_bytes(
    owner: u32,
    addr: u64,
    expected: &[u8],
    replacement: &[u8],
    description: &[u8],
    is_text: bool,
) -> Result<u32, Status> {
    apply(
        owner,
        addr,
        PatchKind::Bytes,
        expected,
        replacement,
        description,
        is_text,
    )
}
