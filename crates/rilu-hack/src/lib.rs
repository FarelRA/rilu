//! Safe XNU technique layer (ADR-0001): kernel image/KASLR discovery,
//! symbol resolution, the patch engine, the kext listener, and the
//! two-phase boot (ADR-0012).
//!
//! This crate is entirely safe Rust (`#![forbid(unsafe_code)]`): every
//! kernel effect goes through a `rilu-murky` primitive or a
//! `rilu-pristine` trait. Host tests drive the same code against a
//! mock memory (see `tests/mock_kernel.rs`) — real FFI is only linked
//! into the kext.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

/// Two-phase boot (Phase A in `kmod_start`, Phase B via one-shot
/// `thread_call`; no console hook in v1).
pub mod boot;
/// Typed hook service (ADR-0014 preconditions 2+3).
pub mod hooks;
/// Kernel image discovery (Mach-O parse, KASLR slide, regions, UUID).
pub mod image;
/// Kext-load listening: dependency checks and loaded-kext enumeration.
pub mod kext;
/// Patch engine over the pristine journal (bytes/pointer/jump/nop).
pub mod patch;
/// Plugin registry and host-API service logic.
pub mod registry;
/// Platform service stubs (device/EFI/NVRAM/file land at M3).
pub mod services;
/// Symbol table loading and validated resolution.
pub mod symbols;

use alloc::vec::Vec;

use rilu_abi::Status;
use rilu_murky::{KernelAlloc, SpinLock};
use rilu_pristine::journal::Journal;

/// Mutable host state behind a short spinlock. Critical sections must be
/// brief; the journal commit path (rendezvous wait) is the documented
/// exception and is bounded by the rendezvous timeout.
pub struct HostState {
    /// Patch journal.
    pub journal: Journal<KernelAlloc>,
    /// Running kernel image info (set by Phase A).
    pub image: Option<image::ImageInfo>,
    /// Running kernel symbol table (set by Phase A).
    pub symbols: Option<symbols::SymbolTable>,
    /// Loaded kexts enumerated at Phase A.
    pub loaded_kexts: Vec<kext::LoadedKextInfo, KernelAlloc>,
    /// Registered plugins.
    pub plugins: Vec<registry::PluginRecord, KernelAlloc>,
    /// Next registration token (never 0, never reused in a boot).
    pub next_token: u32,
    /// Resolved-symbol handle book.
    pub symbol_handles: Vec<registry::HandleEntry, KernelAlloc>,
    /// Next symbol handle counter.
    pub next_handle: u64,
    /// Registered typed hooks (ADR-0014).
    pub hooks: Vec<hooks::HookRecord, KernelAlloc>,
    /// Next hook handle counter (never 0, never reused in a boot).
    pub next_hook: u32,
    /// Kernel slide (`header_addr` - linked `__TEXT` vmaddr).
    pub slide: u64,
    /// Saved boot-console framebuffer copy (`-gfxrst` capture,
    /// ABI 1.7; empty until `services::fb_capture` runs).
    pub fb_saved: Vec<u8, KernelAlloc>,
}

impl HostState {
    /// Empty state for lazy one-time initialization under the lock.
    #[must_use]
    pub fn new() -> Self {
        Self {
            journal: Journal::new(KernelAlloc),
            image: None,
            symbols: None,
            loaded_kexts: Vec::new_in(KernelAlloc),
            plugins: Vec::new_in(KernelAlloc),
            next_token: 0,
            symbol_handles: Vec::new_in(KernelAlloc),
            next_handle: 0,
            hooks: Vec::new_in(KernelAlloc),
            fb_saved: Vec::new_in(KernelAlloc),
            next_hook: 0,
            slide: 0,
        }
    }
}

impl core::fmt::Debug for HostState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostState")
            .field("journal", &self.journal)
            .field("slide", &self.slide)
            .field("has_image", &self.image.is_some())
            .field("has_symbols", &self.symbols.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for HostState {
    fn default() -> Self {
        Self::new()
    }
}

/// Global host state, lazily initialized by Phase A.
pub static HOST: SpinLock<Option<HostState>> = SpinLock::new(None);

/// Run `f` with exclusive access to the host state, initializing it on
/// first use. Returns `NO_MEMORY` if lazy initialization cannot allocate
/// the (small) state shell — the journal itself allocates fallibly later.
pub fn with_host<R>(f: impl FnOnce(&mut HostState) -> R) -> R {
    let mut guard = HOST.lock();
    if guard.is_none() {
        *guard = Some(HostState::new());
    }
    if let Some(state) = guard.as_mut() {
        return f(state);
    }
    // Unreachable by construction (just assigned above; the assignment
    // cannot fail — it moves a value). Recursing re-locks and observes
    // the initialized state; this terminates after at most one retry.
    drop(guard);
    with_host(f)
}

/// Borrow-free status form of [`with_host`] for fallible closures.
///
/// # Errors
/// Propagates the closure's `Status`.
pub fn with_host_status(
    f: impl FnOnce(&mut HostState) -> Result<(), Status>,
) -> Result<(), Status> {
    with_host(f)
}
