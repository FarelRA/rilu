//! Patch journal: stage/commit/revert bookkeeping for declarative patches.
//!
//! Pure logic over a [`MemoryAccess`] trait so it is host-testable against a
//! mock memory and fuzzable (ADR-0001, ADR-0005, ADR-0007). The kernel-side
//! transaction is:
//!
//! 1. **stage** — validate kind/length rules, whole-instruction ranges for
//!    text, and overlap against live records. No memory is touched.
//! 2. **commit** — for text, quiesce all CPUs via [`TextRendezvous`] first
//!    (unavailable ⇒ `UNSUPPORTED`, no write); re-read the target and
//!    compare against the expected bytes (TOCTOU); only then write.
//! 3. **revert** — verify the current bytes still equal the replacement,
//!    then restore the expected bytes. A mismatch leaves memory untouched
//!    and returns `MISMATCH` (fail closed, kernel stays up).
//!
//! Every record carries a generation counter: a stale revert (record
//! already reverted, or superseded) is rejected, never double-applied.
//! All allocation is fallible (`Vec::try_reserve`); OOM is
//! `Status::NO_MEMORY`, never a panic.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Allocator;

use rilu_abi::Status;

use crate::hde64;

/// Byte access to patchable memory (kernel memory in production, mock in
/// tests). Implementations must never panic on bad addresses.
pub trait MemoryAccess {
    /// Fill `out` with bytes at `addr`.
    /// # Errors
    /// Returns a `Status` (typically `NOT_FOUND`) without partial reads
    /// promised by the caller contract.
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), Status>;
    /// Write all of `bytes` at `addr`.
    /// # Errors
    /// Returns a `Status` on failure; partial writes are the caller's
    /// problem to detect via re-read (journal commit re-verifies).
    fn write_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), Status>;
}

/// CPU quiesce for text patches (`mp_cpus_call` rendezvous in `rilu-murky`).
/// If quiesce cannot be proven, implementations return `UNSUPPORTED` and
/// the caller must not write text.
pub trait TextRendezvous {
    /// Quiesce for a text write (implementation-defined scope; the
    /// kernel implementation quiesces the writing CPU locally,
    /// Lilu-style). The returned guard releases on drop.
    /// # Errors
    /// `UNSUPPORTED` when a rendezvous is unavailable or unprovable.
    fn quiesce(&self) -> Result<Box<dyn RendezvousGuard + '_>, Status>;
}

/// Guard half of [`TextRendezvous`]; dropping releases other CPUs.
pub trait RendezvousGuard {
    /// Release the rendezvous now (drop does the same).
    fn release(&mut self);
}

/// No-op rendezvous for data-only patches and host mocks that do not model
/// CPUs. Text commits through it are refused by the journal unless the
/// caller explicitly supplied a real rendezvous — see
/// [`Journal::commit_with_rendezvous`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRendezvous;

impl TextRendezvous for NoRendezvous {
    fn quiesce(&self) -> Result<Box<dyn RendezvousGuard + '_>, Status> {
        Err(Status::UNSUPPORTED)
    }
}

/// Patch kinds mirrored from `PatchRequestV1::kind` (without depending on
/// the wire struct here; `rilu-hack` maps wire → journal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    /// Same-length byte replacement.
    Bytes,
    /// 8-byte pointer-to-symbol write (data only; replacement bytes are the
    /// resolved address computed by the caller).
    Pointer,
    /// Whole-instruction NOP fill.
    Nop,
    /// Single-byte fill over the expected range.
    Fill,
}

/// Record lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordState {
    /// Staged but not yet committed (no memory written).
    Staged,
    /// Commit in progress (snapshot taken; rendezvous/write may be
    /// running outside the caller's lock). Blocks overlapping stages.
    Committing,
    /// Committed and live.
    Live,
    /// Reverted; bytes restored.
    Reverted,
}

/// Snapshot taken by [`Journal::begin_commit`] for lock-free commit work.
#[derive(Debug, Clone)]
pub struct CommitSnapshot<A: Allocator> {
    /// Target address.
    pub addr: u64,
    /// Expected current bytes (TOCTOU-checked at write time).
    pub expected: Vec<u8, A>,
    /// Replacement bytes to write.
    pub replacement: Vec<u8, A>,
}

/// One journaled patch.
#[derive(Debug, Clone)]
pub struct PatchRecord<A: Allocator> {
    /// Host-assigned patch id (monotonic within the journal).
    pub id: u32,
    /// Owning plugin token.
    pub owner: u32,
    /// Absolute target address.
    pub addr: u64,
    /// Generation counter value at commit time (stale-revert guard).
    pub generation: u64,
    /// Patch kind.
    pub kind: PatchKind,
    /// Expected bytes before the patch.
    pub expected: Vec<u8, A>,
    /// Replacement bytes written at commit (for `Nop`, all `0x90`).
    pub replacement: Vec<u8, A>,
    /// Human-readable description (log attribution).
    pub description: Vec<u8, A>,
    /// Lifecycle state.
    pub state: RecordState,
}

impl<A: Allocator> PatchRecord<A> {
    /// End address (exclusive), `None` on overflow.
    #[must_use]
    pub fn end(&self) -> Option<u64> {
        self.addr
            .checked_add(u64::try_from(self.expected.len()).unwrap_or(u64::MAX))
    }

    /// `true` when this record is committed and not yet reverted.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self.state, RecordState::Live)
    }
}

/// Allocator-generic patch journal.
pub struct Journal<A: Allocator> {
    records: Vec<PatchRecord<A>, A>,
    alloc: A,
    next_id: u32,
    generation: u64,
}

impl<A: Allocator + Clone> core::fmt::Debug for Journal<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Journal")
            .field("records", &self.records.len())
            .field("live", &self.live_count())
            .finish_non_exhaustive()
    }
}

impl<A: Allocator + Clone> Journal<A> {
    /// Create an empty journal using `alloc` for all record storage.
    pub fn new(alloc: A) -> Self {
        Self {
            records: Vec::new_in(alloc.clone()),
            alloc,
            next_id: 1,
            generation: 0,
        }
    }

    /// Number of live (committed, not reverted) patches across all owners.
    /// Non-zero ⇒ unload must be refused (`kmod_stop` → `KERN_FAILURE`).
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.records.iter().filter(|r| r.is_live()).count()
    }

    /// Live patches owned by `owner`.
    #[must_use]
    pub fn live_count_for(&self, owner: u32) -> usize {
        self.records
            .iter()
            .filter(|r| r.is_live() && r.owner == owner)
            .count()
    }

    fn ranges_overlap(a_start: u64, a_len: usize, b_start: u64, b_len: usize) -> bool {
        let (Some(a_end), Some(b_end)) = (
            a_start.checked_add(u64::try_from(a_len).unwrap_or(u64::MAX)),
            b_start.checked_add(u64::try_from(b_len).unwrap_or(u64::MAX)),
        ) else {
            return true; // overflow: treat as conflicting (fail closed)
        };
        a_start < b_end && b_start < a_end
    }

    /// Stage a patch without touching memory.
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` for empty/over-long ranges, kind-rule violations,
    /// whole-instruction violations on text, or overlap with a live/staged
    /// record. `NO_MEMORY` on allocation failure.
    // Mirrors the PatchRequestV1 field set; bundling would diverge from
    // the wire mapping in rilu-hack.
    #[allow(clippy::too_many_arguments)]
    pub fn stage(
        &mut self,
        owner: u32,
        addr: u64,
        kind: PatchKind,
        expected: &[u8],
        replacement: &[u8],
        description: &[u8],
        is_text: bool,
    ) -> Result<u32, Status> {
        if expected.is_empty() || expected.len() > 4096 || description.len() > 128 {
            return Err(Status::INVALID_ARGUMENT);
        }
        let effective_replacement_len = match kind {
            PatchKind::Bytes => {
                if replacement.len() != expected.len() {
                    return Err(Status::INVALID_ARGUMENT);
                }
                replacement.len()
            }
            PatchKind::Pointer => {
                if expected.len() != 8 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                8
            }
            PatchKind::Nop => {
                if !replacement.is_empty() {
                    return Err(Status::INVALID_ARGUMENT);
                }
                expected.len()
            }
            PatchKind::Fill => {
                if replacement.len() != 1 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                expected.len()
            }
        };
        if is_text && kind != PatchKind::Pointer && !hde64::covers_whole_instructions(expected) {
            return Err(Status::INVALID_ARGUMENT);
        }
        for rec in &self.records {
            if matches!(
                rec.state,
                RecordState::Live | RecordState::Staged | RecordState::Committing
            ) && Self::ranges_overlap(addr, expected.len(), rec.addr, rec.expected.len())
            {
                return Err(Status::INVALID_ARGUMENT);
            }
        }
        let mut expected_owned: Vec<u8, A> = Vec::new_in(self.alloc.clone());
        expected_owned
            .try_reserve_exact(expected.len())
            .map_err(|_| Status::NO_MEMORY)?;
        expected_owned.extend_from_slice(expected);

        let mut replacement_owned: Vec<u8, A> = Vec::new_in(self.alloc.clone());
        replacement_owned
            .try_reserve_exact(effective_replacement_len)
            .map_err(|_| Status::NO_MEMORY)?;
        match kind {
            PatchKind::Nop => replacement_owned.resize(effective_replacement_len, 0x90),
            PatchKind::Fill => {
                let byte = replacement.first().copied().unwrap_or(0);
                replacement_owned.resize(effective_replacement_len, byte);
            }
            PatchKind::Bytes | PatchKind::Pointer => {
                replacement_owned.extend_from_slice(replacement);
            }
        }

        let mut desc_owned: Vec<u8, A> = Vec::new_in(self.alloc.clone());
        desc_owned
            .try_reserve_exact(description.len())
            .map_err(|_| Status::NO_MEMORY)?;
        desc_owned.extend_from_slice(description);

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.records.try_reserve(1).map_err(|_| Status::NO_MEMORY)?;
        self.records.push(PatchRecord {
            id,
            owner,
            addr,
            generation: 0,
            kind,
            expected: expected_owned,
            replacement: replacement_owned,
            description: desc_owned,
            state: RecordState::Staged,
        });
        Ok(id)
    }

    fn clone_bytes(&self, src: &[u8]) -> Result<Vec<u8, A>, Status> {
        let mut v: Vec<u8, A> = Vec::new_in(self.alloc.clone());
        v.try_reserve_exact(src.len())
            .map_err(|_| Status::NO_MEMORY)?;
        v.extend_from_slice(src);
        Ok(v)
    }

    fn record_mut(&mut self, id: u32) -> Result<&mut PatchRecord<A>, Status> {
        self.records
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(Status::NOT_FOUND)
    }

    /// Begin a commit: validate the record is staged, snapshot
    /// (addr, expected, replacement), and mark it `Committing` so
    /// overlapping stages are blocked while the caller performs the
    /// rendezvous/write outside any lock. Pair with
    /// [`Journal::finish_commit`] (success) or
    /// [`Journal::abort_commit`]/`fail_commit` (failure).
    ///
    /// # Errors
    /// `NOT_FOUND` unknown id, `INVALID_ARGUMENT` not staged,
    /// `NO_MEMORY` on snapshot allocation failure.
    pub fn begin_commit(&mut self, id: u32) -> Result<CommitSnapshot<A>, Status> {
        let idx = self
            .records
            .iter()
            .position(|r| r.id == id)
            .ok_or(Status::NOT_FOUND)?;
        let (addr, expected, replacement) = {
            let rec = self.records.get(idx).ok_or(Status::NOT_FOUND)?;
            if !matches!(rec.state, RecordState::Staged) {
                return Err(Status::INVALID_ARGUMENT);
            }
            (
                rec.addr,
                self.clone_bytes(&rec.expected)?,
                self.clone_bytes(&rec.replacement)?,
            )
        };
        let rec = self.record_mut(id)?;
        rec.state = RecordState::Committing;
        Ok(CommitSnapshot {
            addr,
            expected,
            replacement,
        })
    }

    /// Finish a begun commit: bump the generation and mark live.
    ///
    /// # Errors
    /// `NOT_FOUND` unknown id, `INVALID_ARGUMENT` not committing.
    pub fn finish_commit(&mut self, id: u32) -> Result<(), Status> {
        {
            let rec = self.record_mut(id)?;
            if !matches!(rec.state, RecordState::Committing) {
                return Err(Status::INVALID_ARGUMENT);
            }
        }
        self.generation = self.generation.wrapping_add(1).max(1);
        let generation = self.generation;
        let rec = self.record_mut(id)?;
        rec.generation = generation;
        rec.state = RecordState::Live;
        Ok(())
    }

    /// Abort a begun (or staged) commit: drop the record entirely.
    /// Use after a failed write attempt whose bytes never landed or
    /// whose expected-check failed before any write.
    ///
    /// # Errors
    /// `NOT_FOUND` unknown id, `INVALID_ARGUMENT` record already live.
    pub fn abort_commit(&mut self, id: u32) -> Result<(), Status> {
        let idx = self
            .records
            .iter()
            .position(|r| r.id == id)
            .ok_or(Status::NOT_FOUND)?;
        let rec = self.records.get(idx).ok_or(Status::NOT_FOUND)?;
        if !matches!(rec.state, RecordState::Committing | RecordState::Staged) {
            return Err(Status::INVALID_ARGUMENT);
        }
        self.records.remove(idx);
        Ok(())
    }

    fn fail_commit(&mut self, id: u32) -> Result<(), Status> {
        let rec = self.record_mut(id)?;
        if matches!(rec.state, RecordState::Committing) {
            rec.state = RecordState::Staged;
        }
        Ok(())
    }

    /// Commit a staged patch. Text patches require a working rendezvous
    /// (`rendezvous` must be `Some`); without one they fail `UNSUPPORTED`
    /// before any write. TOCTOU: expected bytes are re-read immediately
    /// before writing (inside the quiesce for text).
    ///
    /// # Errors
    /// `NOT_FOUND` unknown id, `INVALID_ARGUMENT` not staged or already
    /// committed, `MISMATCH` expected bytes changed under us,
    /// `UNSUPPORTED` text rendezvous unavailable, `NO_MEMORY`, or the
    /// memory backend's status. On error the record returns to
    /// `Staged` (retryable), matching prior semantics.
    pub fn commit<M: MemoryAccess>(
        &mut self,
        id: u32,
        mem: &M,
        is_text: bool,
        rendezvous: Option<&dyn TextRendezvous>,
    ) -> Result<(), Status> {
        let snapshot = self.begin_commit(id)?;
        let (addr, expected, replacement) =
            (snapshot.addr, snapshot.expected, snapshot.replacement);
        let outcome = (|mem: &M| -> Result<(), Status> {
            let mut guard: Option<Box<dyn RendezvousGuard + '_>> = None;
            if is_text {
                let rz = rendezvous.ok_or(Status::UNSUPPORTED)?;
                guard = Some(rz.quiesce()?);
            }
            let mut current: Vec<u8, A> = Vec::new_in(self.alloc.clone());
            current
                .try_reserve_exact(expected.len())
                .map_err(|_| Status::NO_MEMORY)?;
            current.resize(expected.len(), 0);
            mem.read_bytes(addr, &mut current)?;
            if current.as_slice() != expected.as_slice() {
                return Err(Status::MISMATCH);
            }
            mem.write_bytes(addr, &replacement)?;
            mem.read_bytes(addr, &mut current)?;
            if current.as_slice() != replacement.as_slice() {
                return Err(Status::IO);
            }
            if let Some(g) = guard.as_mut() {
                g.release();
            }
            drop(guard);
            Ok(())
        })(mem);
        match outcome {
            Ok(()) => self.finish_commit(id),
            Err(e) => {
                let _ = self.fail_commit(id);
                Err(e)
            }
        }
    }

    /// Revert one live patch, verifying current bytes still match the
    /// replacement before restoring the expected bytes.
    ///
    /// # Errors
    /// `NOT_FOUND` unknown/non-live id, `MISMATCH` target bytes changed
    /// since commit (nothing written), or the memory backend's status.
    pub fn revert<M: MemoryAccess>(&mut self, id: u32, mem: &M) -> Result<(), Status> {
        let idx = self
            .records
            .iter()
            .position(|r| r.id == id && r.is_live())
            .ok_or(Status::NOT_FOUND)?;
        let (addr, expected, replacement) = {
            let rec = self.records.get(idx).ok_or(Status::NOT_FOUND)?;
            (
                rec.addr,
                self.clone_bytes(&rec.expected)?,
                self.clone_bytes(&rec.replacement)?,
            )
        };
        let mut current: Vec<u8, A> = Vec::new_in(self.alloc.clone());
        current
            .try_reserve_exact(replacement.len())
            .map_err(|_| Status::NO_MEMORY)?;
        current.resize(replacement.len(), 0);
        mem.read_bytes(addr, &mut current)?;
        if current.as_slice() != replacement.as_slice() {
            return Err(Status::MISMATCH);
        }
        mem.write_bytes(addr, &expected)?;
        let rec = self.record_mut(id)?;
        rec.state = RecordState::Reverted;
        Ok(())
    }

    /// Revert all of `owner`'s live patches in reverse commit order.
    /// Continues past individual failures; returns the first error seen.
    ///
    /// # Errors
    /// First revert error encountered, if any.
    pub fn revert_all<M: MemoryAccess>(&mut self, owner: u32, mem: &M) -> Result<(), Status> {
        let mut first_err: Option<Status> = None;
        let ids: Vec<u32, A> = {
            let mut v: Vec<u32, A> = Vec::new_in(self.alloc.clone());
            match v.try_reserve_exact(self.records.len()) {
                Ok(()) => {
                    for rec in self.records.iter().rev() {
                        if rec.owner == owner && rec.is_live() {
                            v.push(rec.id);
                        }
                    }
                    v
                }
                Err(_) => return Err(Status::NO_MEMORY),
            }
        };
        for id in ids {
            if first_err.is_none()
                && let Err(e) = self.revert(id, mem)
            {
                first_err = Some(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Snapshot of records for diagnostics/tests (ids, owners, states).
    #[must_use]
    pub fn records(&self) -> &[PatchRecord<A>] {
        &self.records
    }
}

/// First occurrence offset of `needle` in `haystack` (lookup-patch
/// pattern search, Lilu `applyLookupPatch` equivalent). `None` for
/// an empty needle or no match. Pure scan; overlapping matches
/// report the first.
#[must_use]
pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// All occurrence offsets of `needle` in `haystack` (advance by
/// one byte per hit, so overlapping matches are included), up to
/// `count` entries (`0` = all) and a hard cap of 64. Empty result
/// means absent. Fallible allocation only.
///
/// # Errors
/// `NO_MEMORY` when the offset vector cannot grow.
pub fn find_all_subslice<A: Allocator>(
    haystack: &[u8],
    needle: &[u8],
    count: u32,
    alloc: A,
) -> Result<alloc::vec::Vec<usize, A>, Status> {
    let mut offsets: alloc::vec::Vec<usize, A> = alloc::vec::Vec::new_in(alloc);
    if needle.is_empty() || needle.len() > haystack.len() {
        return Ok(offsets);
    }
    let mut from = 0usize;
    while count == 0 || u32::try_from(offsets.len()).unwrap_or(u32::MAX) < count {
        if offsets.len() >= 64 {
            break;
        }
        let Some(found_at) = find_subslice(haystack.get(from..).unwrap_or(&[]), needle) else {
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
    Ok(offsets)
}

#[cfg(test)]
mod tests {
    // Test-only mock memory may index under checked test assertions.
    #![allow(clippy::indexing_slicing)]
    #![allow(clippy::arithmetic_side_effects)]
    #![allow(clippy::as_conversions)]
    use super::*;
    use alloc::alloc::Global;
    use alloc::vec::Vec as StdVec;

    /// Flat mock memory: `base`..`base+storage.len()`.
    struct Mock {
        base: u64,
        storage: core::cell::RefCell<StdVec<u8>>,
        fail_write: core::cell::RefCell<bool>,
    }

    impl Mock {
        fn new(base: u64, bytes: &[u8]) -> Self {
            Self {
                base,
                storage: core::cell::RefCell::new(bytes.to_vec()),
                fail_write: core::cell::RefCell::new(false),
            }
        }
        fn bytes(&self) -> StdVec<u8> {
            self.storage.borrow().clone()
        }
        fn set(&self, addr: u64, bytes: &[u8]) {
            let off = usize::try_from(addr - self.base).unwrap_or(usize::MAX);
            self.storage.borrow_mut()[off..off + bytes.len()].copy_from_slice(bytes);
        }
    }

    impl MemoryAccess for Mock {
        fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), Status> {
            let off = usize::try_from(addr.checked_sub(self.base).ok_or(Status::NOT_FOUND)?)
                .map_err(|_| Status::NOT_FOUND)?;
            let storage = self.storage.borrow();
            let slice = storage
                .get(off..off.checked_add(out.len()).ok_or(Status::NOT_FOUND)?)
                .ok_or(Status::NOT_FOUND)?;
            out.copy_from_slice(slice);
            Ok(())
        }
        fn write_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), Status> {
            if *self.fail_write.borrow() {
                return Err(Status::IO);
            }
            let off = usize::try_from(addr.checked_sub(self.base).ok_or(Status::NOT_FOUND)?)
                .map_err(|_| Status::NOT_FOUND)?;
            let mut storage = self.storage.borrow_mut();
            let slice = storage
                .get_mut(off..off.checked_add(bytes.len()).ok_or(Status::NOT_FOUND)?)
                .ok_or(Status::NOT_FOUND)?;
            slice.copy_from_slice(bytes);
            Ok(())
        }
    }

    struct Guard;
    impl RendezvousGuard for Guard {
        fn release(&mut self) {}
    }
    struct OkRendezvous;
    impl TextRendezvous for OkRendezvous {
        fn quiesce(&self) -> Result<Box<dyn RendezvousGuard + '_>, Status> {
            Ok(Box::new(Guard))
        }
    }

    fn journal() -> Journal<Global> {
        Journal::new(Global)
    }

    #[test]
    fn find_subslice_cases() {
        assert_eq!(find_subslice(b"xxboard-id\0yy", b"board-id\0"), Some(2));
        assert_eq!(find_subslice(b"aaaa", b"aa"), Some(0));
        assert_eq!(find_subslice(b"abc", b""), None);
        assert_eq!(find_subslice(b"abc", b"abcd"), None);
        assert_eq!(find_subslice(b"abc", b"d"), None);
        assert_eq!(find_subslice(b"", b"x"), None);
        assert_eq!(
            find_subslice(&[0xBA, 0x05, 0x00, 0x00, 0x00], &[0xBA, 0x05]),
            Some(0)
        );
        // Match at the very end of the haystack.
        assert_eq!(find_subslice(b"xyzboard-ix\0", b"board-ix\0"), Some(3));
    }

    #[test]
    fn find_all_subslice_cases() {
        let all = find_all_subslice(b"Sound as xx Sound as", b"Sound as", 0, Global)
            .unwrap_or_else(|_| panic!("alloc"));
        assert_eq!(all, alloc::vec![0, 12]);
        let capped =
            find_all_subslice(b"aaaa", b"aa", 2, Global).unwrap_or_else(|_| panic!("alloc"));
        assert_eq!(capped, alloc::vec![0, 1]);
        let overlaps =
            find_all_subslice(b"aaaa", b"aa", 0, Global).unwrap_or_else(|_| panic!("alloc"));
        assert_eq!(overlaps, alloc::vec![0, 1, 2]);
        let none = find_all_subslice(b"abc", b"z", 0, Global).unwrap_or_else(|_| panic!("alloc"));
        assert!(none.is_empty());
        let empty_needle =
            find_all_subslice(b"abc", b"", 0, Global).unwrap_or_else(|_| panic!("alloc"));
        assert!(empty_needle.is_empty());
    }

    #[test]
    fn byte_patch_commit_and_revert_round_trip() {
        // `push rbp` at 0x1000 is one whole instruction.
        let mem = Mock::new(0x1000, &[0x55, 0x48, 0x89, 0xe5, 0xc3]);
        let mut j = journal();
        let id = j
            .stage(
                7,
                0x1000,
                PatchKind::Bytes,
                &[0x55],
                &[0x90],
                b"nop push",
                true,
            )
            .unwrap_or(0);
        assert_ne!(id, 0);
        assert_eq!(j.commit(id, &mem, true, Some(&OkRendezvous)), Ok(()));
        assert_eq!(&mem.bytes()[0..1], &[0x90]);
        assert_eq!(j.live_count(), 1);
        assert_eq!(j.revert(id, &mem), Ok(()));
        assert_eq!(&mem.bytes()[0..1], &[0x55]);
        assert_eq!(j.live_count(), 0);
    }

    #[test]
    fn mismatch_at_commit_writes_nothing() {
        let mem = Mock::new(0x1000, &[0x55, 0x48, 0x89, 0xe5]);
        let mut j = journal();
        let id = j
            .stage(7, 0x1000, PatchKind::Bytes, &[0x55], &[0x90], b"x", true)
            .unwrap_or(0);
        mem.set(0x1000, &[0xcc]); // TOCTOU: bytes changed after stage
        assert_eq!(
            j.commit(id, &mem, true, Some(&OkRendezvous)),
            Err(Status::MISMATCH)
        );
        assert_eq!(&mem.bytes()[0..1], &[0xcc]);
        assert_eq!(j.live_count(), 0);
    }

    #[test]
    fn text_patch_without_rendezvous_is_unsupported() {
        let mem = Mock::new(0x1000, &[0x55, 0x48, 0x89, 0xe5]);
        let mut j = journal();
        let id = j
            .stage(7, 0x1000, PatchKind::Bytes, &[0x55], &[0x90], b"x", true)
            .unwrap_or(0);
        assert_eq!(j.commit(id, &mem, true, None), Err(Status::UNSUPPORTED));
        assert_eq!(
            j.commit(id, &mem, true, Some(&NoRendezvous)),
            Err(Status::UNSUPPORTED)
        );
        assert_eq!(&mem.bytes()[0..1], &[0x55]);
    }

    #[test]
    fn overlapping_live_patch_is_rejected() {
        let mem = Mock::new(0x1000, &[0x55, 0x48, 0x89, 0xe5, 0xc3]);
        let mut j = journal();
        let first = j
            .stage(7, 0x1000, PatchKind::Bytes, &[0x55], &[0x90], b"a", true)
            .unwrap_or(0);
        assert_eq!(j.commit(first, &mem, true, Some(&OkRendezvous)), Ok(()));
        let overlap = j.stage(8, 0x1000, PatchKind::Bytes, &[0x90], &[0xcc], b"b", true);
        assert_eq!(overlap, Err(Status::INVALID_ARGUMENT));
    }

    #[test]
    fn partial_instruction_range_is_rejected() {
        let mut j = journal();
        // 0x48 alone is a truncated REX prefix; not whole instructions.
        let err = j.stage(7, 0x1000, PatchKind::Nop, &[0x48], &[], b"partial", true);
        assert_eq!(err, Err(Status::INVALID_ARGUMENT));
    }

    #[test]
    fn double_revert_is_rejected() {
        let mem = Mock::new(0x1000, &[0x55, 0x48, 0x89, 0xe5]);
        let mut j = journal();
        let id = j
            .stage(7, 0x1000, PatchKind::Bytes, &[0x55], &[0x90], b"x", true)
            .unwrap_or(0);
        assert_eq!(j.commit(id, &mem, true, Some(&OkRendezvous)), Ok(()));
        assert_eq!(j.revert(id, &mem), Ok(()));
        assert_eq!(j.revert(id, &mem), Err(Status::NOT_FOUND));
    }

    #[test]
    fn revert_all_restores_owner_patches_only() {
        // push rbp; push rbx; mov ebp,esp; nop; nop; ret
        let mem = Mock::new(0x1000, &[0x55, 0x53, 0x89, 0xe5, 0x90, 0x90, 0xc3]);
        let mut j = journal();
        let a = j
            .stage(7, 0x1000, PatchKind::Bytes, &[0x55], &[0x31], b"a", true)
            .unwrap_or(0);
        let b = j
            .stage(7, 0x1004, PatchKind::Nop, &[0x90, 0x90], &[], b"b", true)
            .unwrap_or(0);
        let c = j
            .stage(
                9,
                0x1002,
                PatchKind::Bytes,
                &[0x89, 0xe5],
                &[0x90, 0x90],
                b"c",
                true,
            )
            .unwrap_or(0);
        for id in [a, b, c] {
            assert_eq!(j.commit(id, &mem, true, Some(&OkRendezvous)), Ok(()));
        }
        assert_eq!(j.live_count_for(7), 2);
        assert_eq!(j.revert_all(7, &mem), Ok(()));
        assert_eq!(j.live_count(), 1);
        // Owner 7 restored (0x55 back, nops already nops); owner 9 stays patched.
        assert_eq!(&mem.bytes()[0..4], &[0x55, 0x53, 0x90, 0x90]);
    }

    #[test]
    fn nop_stage_expands_replacement() {
        let mem = Mock::new(0x1000, &[0x55, 0x53, 0x89, 0xe5]);
        let mut j = journal();
        let id = j
            .stage(7, 0x1000, PatchKind::Nop, &[0x55, 0x53], &[], b"nop2", true)
            .unwrap_or(0);
        assert_eq!(j.commit(id, &mem, true, Some(&OkRendezvous)), Ok(()));
        assert_eq!(&mem.bytes()[0..3], &[0x90, 0x90, 0x89]);
    }
}
