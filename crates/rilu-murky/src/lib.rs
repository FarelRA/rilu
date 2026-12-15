//! The only unsafe library crate in Rilu (ADR-0001, ADR-0006).
//!
//! `rilu-murky` owns every direct XNU/IOKit FFI declaration, the kernel
//! allocator, CPU/memory primitives, and (from M1/M3) the audited
//! `global_asm!` EFI trampoline and the generated C++ ABI manifest calls.
//! Higher layers (`rilu-hack`, plugin glue) are safe code over these
//! primitives.
//!
//! M0 scope: the kernel allocator primitives proven by the feasibility
//! spike (over-aligned allocation on `kern_os_malloc`, whose XNU
//! implementation is `Z_WAITOK_ZERO` — may sleep, zeroed — so allocation is
//! thread-context only, never under a spinlock or in a rendezvous).
//! Real Lilu imports `kern_os_malloc`/`kern_os_realloc`/`kern_os_free` but
//! not `kern_os_calloc`; nothing here assumes it.

#![no_std]
#![deny(missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]
// Pointer-to-integer casts are the purpose of this FFI crate (recovering
// allocation headers, converting kernel pointers); every cast site below
// carries a SAFETY comment. Arithmetic allowances are per-function.
#![allow(clippy::as_conversions)]

extern crate alloc;

#[cfg(not(feature = "host-mock"))]
use core::ffi::c_char;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::NonNull;

#[cfg(not(feature = "host-mock"))]
unsafe extern "C" {
    /// XNU `kern_os_malloc` (`libkern/kalloc.c`): `Z_WAITOK_ZERO`, may sleep.
    pub fn kern_os_malloc(size: usize) -> *mut c_void;
    /// XNU `kern_os_free`.
    pub fn kern_os_free(ptr: *mut c_void);
    /// XNU `IOLog` (printf-style).
    pub fn IOLog(fmt: *const c_char, ...);
    /// XNU `panic` (printf-style, noreturn).
    pub fn panic(fmt: *const c_char, ...) -> !;
    /// XNU `mp_ncpus`: number of processors (read-only after boot).
    pub static mp_ncpus: u32;
    /// XNU `smp_initialized`: SMP rendezvous machinery live flag.
    pub static smp_initialized: u8;
    /// XNU `mp_cpus_call` (`osfmk/i386/mp.c`): invoke `action` on
    /// the cpus in `mask`; mode 2 = NOSYNC (queued, returns
    /// immediately). Action runs with interrupts disabled.
    pub fn mp_cpus_call(
        cpus: u64,
        mode: u32,
        action: Option<unsafe extern "C" fn(*mut c_void)>,
        arg: *mut c_void,
    ) -> u64;
    /// XNU `thread_call_allocate`.
    pub fn thread_call_allocate() -> *mut c_void;
    /// XNU `thread_call_setup`.
    pub fn thread_call_setup(
        param: *mut c_void,
        func: unsafe extern "C" fn(*mut c_void, *mut c_void),
        arg: *mut c_void,
    );
    /// XNU `thread_call_enter`.
    pub fn thread_call_enter(param: *mut c_void);
    /// XNU `thread_call_enter_delayed` (`osfmk/kern/thread_call.h`):
    /// deadline in absolute-time ticks.
    pub fn thread_call_enter_delayed(param: *mut c_void, deadline: u64) -> i32;
    /// XNU `nanoseconds_to_absolutetime`: ns → absolute-time ticks
    /// (the conversion Lilu's `kern_start.cpp` uses for delayed calls;
    /// `mach_timebase_info` itself is a syscall trap, not kext-callable).
    pub fn nanoseconds_to_absolutetime(nsec: u64, abs: *mut u64);
    /// XNU `thread_call_free`.
    pub fn thread_call_free(param: *mut c_void);
    /// XNU `PE_parse_boot_argn` (`pexpert/gen/bootargs.c`): third
    /// argument is `max_len` **by value**; numeric values are written
    /// as a 64-bit integer, string values NUL-terminated.
    pub fn PE_parse_boot_argn(name: *const c_char, arg: *mut c_void, max_len: i32) -> u32;
    /// XNU `mach_absolute_time`.
    pub fn mach_absolute_time() -> u64;
    /// XNU `IOSimpleLockAlloc`.
    pub fn IOSimpleLockAlloc() -> *mut c_void;
    /// XNU `IOSimpleLockLock`.
    pub fn IOSimpleLockLock(lock: *mut c_void);
    /// XNU `IOSimpleLockUnlock`.
    pub fn IOSimpleLockUnlock(lock: *mut c_void);
    /// XNU `IOSimpleLockFree`.
    pub fn IOSimpleLockFree(lock: *mut c_void);
    /// XNU vnode KPI (`bsd/sys/vnode.h`, `bsd/vfs/kpi_vfs.c`): path lookup
    /// returning a vnode with an iocount held (drop with `vnode_put`).
    pub fn vnode_lookup(
        path: *const c_char,
        flags: i32,
        vpp: *mut *mut c_void,
        ctx: *mut c_void,
    ) -> i32;
    /// XNU vnode KPI: drop one iocount from a looked-up vnode.
    pub fn vnode_put(vp: *mut c_void) -> i32;
    /// XNU `vfs_context_create` (`bsd/sys/vnode.h`): NULL template uses the
    /// running thread's context (the Lilu `kern_file.cpp` pattern).
    pub fn vfs_context_create(ctx: *mut c_void) -> *mut c_void;
    /// XNU `vfs_context_rele`: release a context from `vfs_context_create`.
    pub fn vfs_context_rele(ctx: *mut c_void) -> i32;
    /// XNU `uio_create` (`bsd/sys/uio.h`): kernel-space IO vector.
    pub fn uio_create(iovcount: i32, offset: i64, spacetype: i32, iodirection: i32) -> *mut c_void;
    /// XNU `uio_addiov`: append one iovec to a `uio_create` vector.
    pub fn uio_addiov(uio: *mut c_void, baseaddr: u64, length: u64) -> i32;
    /// XNU `uio_resid`: bytes remaining in the vector.
    pub fn uio_resid(uio: *mut c_void) -> i64;
    /// XNU `uio_free`: release a `uio_create` vector.
    pub fn uio_free(uio: *mut c_void);
    /// XNU `VNOP_READ` (`bsd/vfs/kpi_vfs.c`): dispatch a read through the
    /// vnode ops vector; returns an errno.
    pub fn VNOP_READ(vp: *mut c_void, uio: *mut c_void, ioflag: i32, ctx: *mut c_void) -> i32;
    /// XNU `vm_allocate` (`mach/vm_map.h` userspace/kernel API): allocate
    /// pages in `map`. `kernel_map` is the kernel's `vm_map` (extern below).
    pub fn vm_allocate(map: *mut c_void, addr: *mut u64, size: u64, flags: i32) -> i32;
    /// XNU `vm_protect`: change protections (`set_maximum` is `boolean_t`).
    pub fn vm_protect(map: *mut c_void, addr: u64, size: u64, set_maximum: i32, prot: i32) -> i32;
    /// XNU `vm_deallocate`: release pages from `map`.
    pub fn vm_deallocate(map: *mut c_void, addr: u64, size: u64) -> i32;
    /// XNU `kernel_map`: the kernel's `vm_map_t` (pointer variable).
    pub static kernel_map: *mut c_void;
    /// `OSString::withCString` (`libkern/c++/OSString.h`): probe-object
    /// constructor for kind detection (retained `OSPtr` return in rax).
    #[link_name = "_ZN8OSString11withCStringEPKc"]
    pub fn osstring_with_cstring(s: *const c_char) -> *mut c_void;
    /// `OSNumber::withNumber(unsigned long long, unsigned int)` probe.
    #[link_name = "_ZN8OSNumber10withNumberEyj"]
    pub fn osnumber_with_number(value: u64, bits: u32) -> *mut c_void;
    /// `OSBoolean::withBoolean(bool)` probe.
    #[link_name = "_ZN9OSBoolean11withBooleanEb"]
    pub fn osboolean_with_boolean(value: bool) -> *mut c_void;
    /// Kernel Mach-O header (defined by the kernel image; its address is
    /// the kernel base including the KASLR slide).
    pub static mh_execute_header: u8;
    /// XNU `kmod`: head pointer variable for the loaded-kext list.
    pub static kmod: *mut c_void;
    /// `IOKit` plane globals (`extern const IORegistryPlane *gIOServicePlane`,
    /// `gIODTPlane`): pointer variables to the plane objects.
    pub static gIOServicePlane: *const c_void;
    /// Device-tree plane global (see `gIOServicePlane`).
    pub static gIODTPlane: *const c_void;
    /// XNU EFI globals (`pexpert/i386/efi.h` users): system table and
    /// the virtual-mapped runtime services table (null pre-EFI-boot).
    pub static gPEEFISystemTable: *const c_void;
    /// Virtual-mapped `EFI_RUNTIME_SERVICES` (see `gPEEFISystemTable`).
    pub static gPEEFIRuntimeServices: *const c_void;
}

/// Address of the running kernel's Mach-O header (0 when unavailable).
#[must_use]
pub fn kernel_header_addr() -> u64 {
    #[cfg(feature = "host-mock")]
    {
        0
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: address-of a defined kernel symbol; the value is the
        // slide-adjusted header address kxld/XNU resolved at load.
        core::ptr::addr_of!(mh_execute_header).expose_provenance() as u64
    }
}

/// Address **of the variable** holding the first `kmod_info` pointer
/// (0 when unavailable). Callers read the pointer value from memory.
#[must_use]
pub fn kmod_list_head_addr() -> u64 {
    #[cfg(feature = "host-mock")]
    {
        0
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: as kernel_header_addr.
        core::ptr::addr_of!(kmod).expose_provenance() as u64
    }
}

/// Schedule `func(param, arg)` once on a kernel thread via `thread_call`.
/// The `thread_call` allocation is intentionally leaked (one-shot boot
/// use; freeing rules for a still-running callback would be racy).
/// Returns `UNSUPPORTED` when allocation fails (host-mock: runs inline).
// The pointer contract is documented on this function: `func` must be a
// valid trampoline and `arg` must outlive the one-shot callback (boot
// trampolines pass null). Flagged here rather than making every caller
// unsafe for a one-shot boot primitive.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn schedule_once(
    func: unsafe extern "C" fn(*mut c_void, *mut c_void),
    arg: *mut c_void,
) -> rilu_abi::Status {
    #[cfg(feature = "host-mock")]
    {
        // SAFETY: in the single-threaded host model the callback runs now;
        // function pointers passed here are the caller's trampolines.
        unsafe { func(core::ptr::null_mut(), arg) };
        rilu_abi::Status::OK
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: thread_call_allocate/setup/enter per XNU contracts; the
        // param allocation outlives the callback by intentional leak.
        unsafe {
            let param = thread_call_allocate();
            if param.is_null() {
                return rilu_abi::Status::NO_MEMORY;
            }
            thread_call_setup(param, func, arg);
            thread_call_enter(param);
        }
        rilu_abi::Status::OK
    }
}

/// Schedule `func(param, arg)` once after `delay_ns` (same intentional
/// param leak as [`schedule_once`]). Used for Phase B root-mount retry.
/// Host-mock runs the callback inline (no clock in the mock).
#[allow(clippy::not_unsafe_ptr_arg_deref)] // documented contract on schedule_once
pub fn schedule_once_delayed(
    func: unsafe extern "C" fn(*mut c_void, *mut c_void),
    arg: *mut c_void,
    delay_ns: u64,
) -> rilu_abi::Status {
    #[cfg(feature = "host-mock")]
    {
        let _ = delay_ns;
        // SAFETY: host-mock inline contract as in schedule_once.
        unsafe { func(core::ptr::null_mut(), arg) };
        rilu_abi::Status::OK
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: thread_call_allocate/setup per XNU contracts; the param
        // allocation outlives the callback by intentional leak.
        unsafe {
            let param = thread_call_allocate();
            if param.is_null() {
                return rilu_abi::Status::NO_MEMORY;
            }
            thread_call_setup(param, func, arg);
            let mut ticks: u64 = 0;
            nanoseconds_to_absolutetime(delay_ns, &raw mut ticks);
            let deadline = mach_absolute_time().saturating_add(ticks);
            thread_call_enter_delayed(param, deadline);
        }
        rilu_abi::Status::OK
    }
}

/// `true` once the root filesystem is mounted (`rootvnode` set).
/// Probe: `vnode_lookup("/")` succeeds only post-mountroot; pre-mount
/// namei fails ENOENT ("rootvnode is not set" in guest evidence).
/// Thread context only (may sleep in the lookup).
#[must_use]
pub fn root_ready() -> bool {
    #[cfg(feature = "host-mock")]
    {
        true
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: NULL template = running thread's context (Lilu pattern).
        let ctx = unsafe { vfs_context_create(core::ptr::null_mut()) };
        if ctx.is_null() {
            return false;
        }
        let mut vp: *mut c_void = core::ptr::null_mut();
        // SAFETY: "/" is a string literal; vp receives the root vnode
        // (iocount held) on success or stays null on failure.
        let err = unsafe { vnode_lookup(c"/".as_ptr(), 0, &raw mut vp, ctx) };
        let ready = err == 0 && !vp.is_null();
        if ready {
            // SAFETY: vp iocount from the successful lookup; dropped once.
            unsafe { vnode_put(vp) };
        }
        // SAFETY: ctx from vfs_context_create above; released once.
        unsafe { vfs_context_rele(ctx) };
        ready
    }
}

/// Host-mock FFI backing store (test-only bump heap; freed memory leaks by
/// design — tests are short-lived and bounded).
#[cfg(feature = "host-mock")]
mod host_mock {
    use core::cell::UnsafeCell;
    use core::ffi::{c_char, c_void};
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct Heap(UnsafeCell<[u8; 4 * 1024 * 1024]>);
    // SAFETY: bump allocation serializes through `off` fetch_add with
    // AcqRel ordering; each returned slice is disjoint.
    unsafe impl Sync for Heap {}
    static HEAP: Heap = Heap(UnsafeCell::new([0; 4 * 1024 * 1024]));
    static OFF: AtomicUsize = AtomicUsize::new(0);

    /// Mock `kern_os_malloc`: 16-byte-aligned bump allocation, null on OOM.
    #[must_use]
    pub fn kern_os_malloc(size: usize) -> *mut c_void {
        let want = match size.checked_add(15) {
            Some(v) => v & !15,
            None => usize::MAX,
        };
        let start = OFF.fetch_add(want, Ordering::AcqRel);
        if start
            .checked_add(want)
            .is_none_or(|end| end > 4 * 1024 * 1024)
        {
            return core::ptr::null_mut();
        }
        // SAFETY: the bump window [start, start+size) is exclusively ours.
        unsafe { HEAP.0.get().cast::<u8>().add(start) }.cast()
    }

    /// Mock `kern_os_free`: intentionally leaks (documented above).
    pub fn kern_os_free(_ptr: *mut c_void) {}

    /// Mock `IOLog`: discards output.
    ///
    /// # Safety
    /// Variadic C arguments are ignored; callers keep the real linkage
    /// contract (format pointer valid for the call).
    #[allow(non_snake_case)] // C ABI name
    pub unsafe extern "C" fn IOLog(_fmt: *const c_char, _: ...) {}

    /// Mock `panic`: spins forever (noreturn), as the real one never returns.
    ///
    /// # Safety
    /// Never returns; the format pointer is never dereferenced.
    pub unsafe extern "C" fn panic(_fmt: *const c_char, _: ...) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[cfg(feature = "host-mock")]
pub use host_mock::{IOLog, kern_os_free, kern_os_malloc, panic};

/// Header word stored immediately before every allocation interior.
pub const HDR: usize = size_of::<usize>();

/// Allocate `layout.size()` bytes with `layout.align()` alignment.
///
/// # Safety
/// The caller must be in a thread context where sleeping is allowed
/// (`kern_os_malloc` is `Z_WAITOK`), must not hold a spinlock or run a CPU
/// rendezvous, and must pair the result with [`free_aligned`] exactly once.
/// Returns null on overflow or OOM — never panics.
#[must_use]
// `align - 1` cannot underflow: Layout guarantees align is a non-zero
// power of two.
#[allow(clippy::arithmetic_side_effects)]
pub unsafe fn alloc_aligned(layout: core::alloc::Layout) -> *mut u8 {
    // SAFETY: align is a valid power of two (Layout invariant); the shift
    // arithmetic below is checked so an overflowing size becomes null.
    unsafe {
        let align = layout.align().max(size_of::<usize>());
        let Some(total) = layout
            .size()
            .checked_add(align)
            .and_then(|v| v.checked_add(HDR))
        else {
            return core::ptr::null_mut();
        };
        let base = kern_os_malloc(total).cast::<u8>();
        if base.is_null() {
            return core::ptr::null_mut();
        }
        let Some(start) = base.expose_provenance().checked_add(HDR) else {
            kern_os_free(base.cast());
            return core::ptr::null_mut();
        };
        // Round `start` up to `align` (a power of two by Layout invariant).
        let mask = align - 1;
        let Some(rounded) = start.checked_add(mask) else {
            kern_os_free(base.cast());
            return core::ptr::null_mut();
        };
        let aligned = rounded & !mask;
        if aligned == 0 {
            kern_os_free(base.cast());
            return core::ptr::null_mut();
        }
        let ptr: *mut u8 = core::ptr::with_exposed_provenance_mut(aligned);
        // SAFETY: `ptr - HDR` lies inside the fresh allocation (total sized
        // for header + alignment slack + payload). The header is written
        // unaligned so no alignment assumption beyond validity is needed.
        ptr.sub(HDR)
            .cast::<usize>()
            .write_unaligned(base.expose_provenance());
        ptr
    }
}

/// Free a pointer returned by [`alloc_aligned`].
///
/// # Safety
/// `ptr` must have come from [`alloc_aligned`], must not have been freed
/// already, and the interior allocation must still be live. Null is a no-op.
pub unsafe fn free_aligned(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: per the caller contract, the header word at `ptr - HDR` holds
    // the original `kern_os_malloc` base pointer.
    unsafe {
        let base_addr = ptr.sub(HDR).cast::<usize>().read_unaligned();
        let base = core::ptr::with_exposed_provenance_mut::<u8>(base_addr);
        kern_os_free(base.cast());
    }
}

/// Fallible kernel allocation usable as an `alloc::alloc::Allocator`.
///
/// Runtime paths must allocate through an explicit allocator value and
/// handle `Err(AllocError)` as `Status::NO_MEMORY`; infallible
/// `Vec::new`/`push` in kernel code is denied by lints (ADR-0007).
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelAlloc;

// SAFETY: allocate/deallocate pair exactly alloc_aligned/free_aligned;
// grow is allocate+copy+deallocate. Null from the kernel becomes Err.
unsafe impl core::alloc::Allocator for KernelAlloc {
    fn allocate(
        &self,
        layout: core::alloc::Layout,
    ) -> Result<NonNull<[u8]>, core::alloc::AllocError> {
        // SAFETY: thread-context contract is the caller's obligation; see
        // alloc_aligned. Null becomes Err, never a panic.
        let ptr = unsafe { alloc_aligned(layout) };
        NonNull::new(ptr)
            .map(|p| NonNull::slice_from_raw_parts(p, layout.size()))
            .ok_or(core::alloc::AllocError)
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, _layout: core::alloc::Layout) {
        // SAFETY: Allocator contract guarantees `ptr` came from allocate().
        unsafe { free_aligned(ptr.as_ptr()) };
    }

    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old_layout: core::alloc::Layout,
        new_layout: core::alloc::Layout,
    ) -> Result<NonNull<[u8]>, core::alloc::AllocError> {
        // SAFETY: allocate/deallocate pair per the Allocator contract; the
        // copy length is min(old, new) so neither side is overread.
        unsafe {
            let new = self.allocate(new_layout)?;
            core::ptr::copy_nonoverlapping(
                ptr.as_ptr(),
                new.as_ptr().cast(),
                old_layout.size().min(new_layout.size()),
            );
            self.deallocate(ptr, old_layout);
            Ok(new)
        }
    }
}

// ---- sync: short critical-section spinlock (const-constructible) -----------

/// Spinlock for brief, non-sleeping critical sections only. Holding it
/// across any call that may sleep (allocation, rendezvous, logging) is a
/// contract violation: the holder would deadlock other CPUs.
pub struct SpinLock<T> {
    locked: core::sync::atomic::AtomicBool,
    cell: core::cell::UnsafeCell<T>,
}

// SAFETY: every `&T`/`&mut T` handed out is produced by `lock()`, which
// holds the atomic spinlock for the guard's lifetime; the UnsafeCell is
// only dereferenced by the guard. T itself crosses threads only via lock().
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: moving the lock moves the cell; no other thread can hold a
// reference across the move (guards borrow the lock).
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Const-constructible lock wrapping `value` (usable in statics).
    pub const fn new(value: T) -> Self {
        Self {
            locked: core::sync::atomic::AtomicBool::new(false),
            cell: core::cell::UnsafeCell::new(value),
        }
    }

    /// Acquire the lock, spinning with `pause` until free.
    #[must_use]
    pub fn lock(&self) -> SpinGuard<'_, T> {
        use core::sync::atomic::Ordering;
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
            core::hint::spin_loop();
        }
        SpinGuard { lock: self }
    }
}

impl<T> core::fmt::Debug for SpinLock<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpinLock").finish_non_exhaustive()
    }
}

/// Guard returned by [`SpinLock::lock`]; unlocks on drop.
pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> core::ops::Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the spinlock is held for this guard's whole lifetime, so
        // no other thread can mutate the cell concurrently; aligned access
        // is guaranteed by UnsafeCell<T> being a valid T allocation.
        unsafe { &*self.lock.cell.get() }
    }
}

impl<T> core::ops::DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as Deref, plus &mut self guarantees exclusive guard access.
        unsafe { &mut *self.lock.cell.get() }
    }
}

impl<T> core::fmt::Debug for SpinGuard<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpinGuard").finish_non_exhaustive()
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock
            .locked
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

// ---- log / boot args / cpu ---------------------------------------------------

/// Log a message at `level` (0 error .. 4 trace) via `IOLog`.
/// The string is passed with precision (`%.*s`); no copy is made.
pub fn log_str(_level: u32, msg: &str) {
    let len = i32::try_from(msg.len()).unwrap_or(i32::MAX);
    // SAFETY: `msg` is a live &str for the call; IOLog reads exactly `len`
    // bytes via the precision specifier. The level is encoded by the caller
    // in the message (kernel IOLog has no levels; host prefixes instead).
    unsafe {
        IOLog(c"%.*s".as_ptr(), len, msg.as_ptr());
    }
}

/// Boot-arg presence/value lookup via `PE_parse_boot_argn`.
/// Returns `Some(len)` when present, `None` when absent. Length
/// semantics mirror XNU's raw output form: string values return
/// their byte length (NUL excluded); numeric values return 8 (the
/// little-endian `u64` written, even for small values like `1`).
/// `buf` must be writable for `buf.len()` bytes.
#[must_use]
pub fn boot_arg(name: &str, buf: &mut [u8]) -> Option<usize> {
    #[cfg(feature = "host-mock")]
    {
        let _ = (name, buf);
        None
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: name is a NUL-free &str from our own literals; append NUL by
        // using a fixed-size stack buffer copy with checked bounds.
        let mut fixed = [0u8; 64];
        let bytes = name.as_bytes();
        if bytes.len() >= fixed.len() || bytes.contains(&0) {
            return None;
        }
        fixed.get_mut(..bytes.len())?.copy_from_slice(bytes);
        let max_len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
        // SAFETY: `fixed` is a live NUL-terminated C string for the call;
        // `buf` is writable for `max_len` bytes (max_len passed by value).
        let found =
            unsafe { PE_parse_boot_argn(fixed.as_ptr().cast(), buf.as_mut_ptr().cast(), max_len) };
        if found == 0 {
            return None;
        }
        // Written form: NUL-terminated printable string, or a numeric
        // u64 (XNU getval chooses). Empty buffer = presence-only probe.
        let nul_at = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let printable = nul_at > 0
            && buf
                .get(..nul_at)
                .is_some_and(|s| s.iter().all(|&b| (0x20..=0x7e).contains(&b)));
        if printable {
            Some(nul_at)
        } else {
            Some(buf.len().min(8))
        }
    }
}

/// Number of CPUs (`mp_ncpus`), or 0 when unavailable.
#[must_use]
pub fn cpu_count() -> u32 {
    #[cfg(feature = "host-mock")]
    {
        1
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: `mp_ncpus` is a kernel-initialized read-only-after-boot
        // variable; a plain read of the aligned u32 is the XNU idiom.
        unsafe { core::ptr::addr_of!(mp_ncpus).read() }
    }
}

/// Monotonic absolute time in machine ticks (host-mock: always 0).
#[must_use]
pub fn now_ticks() -> u64 {
    #[cfg(feature = "host-mock")]
    {
        0
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: mach_absolute_time is a pure counter read.
        unsafe { mach_absolute_time() }
    }
}

// ---- data write-protect (CR0.WP) --------------------------------------------

#[cfg(not(feature = "host-mock"))]
fn read_cr0() -> u64 {
    let cr0: u64;
    // SAFETY: reading CR0 has no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
    }
    cr0
}

#[cfg(not(feature = "host-mock"))]
fn write_cr0(value: u64) {
    // SAFETY: caller guarantees `value` is a sane CR0 (derived from a
    // read-modify-write of the live CR0 with only WP bit 16 toggled).
    unsafe {
        core::arch::asm!("mov cr0, {}", in(reg) value, options(nomem, nostack));
    }
}

/// Run `f` with CR0.WP cleared, then restore and verify the original CR0.
/// **Data patches only** — text patches must use the CPU rendezvous.
pub fn with_writable<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(feature = "host-mock")]
    {
        f()
    }
    #[cfg(not(feature = "host-mock"))]
    {
        let original = read_cr0();
        write_cr0(original & !(1u64 << 16));
        let result = f();
        write_cr0(original);
        debug_assert_eq!(read_cr0(), original, "CR0 restore verify failed");
        result
    }
}

// ---- kernel memory (pristine MemoryAccess over raw kernel pointers) --------

/// Real kernel memory access. Addresses are absolute kernel virtual
/// addresses already validated by `rilu-hack` against image regions;
/// murky performs the raw copy. Data writes go through CR0.WP clearing.
#[derive(Debug, Clone, Copy)]
pub struct KernelMemory;

impl rilu_pristine::journal::MemoryAccess for KernelMemory {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), rilu_abi::Status> {
        if addr == 0 || out.is_empty() {
            return Err(rilu_abi::Status::INVALID_ARGUMENT);
        }
        // SAFETY: caller (hack) validated [addr, addr+len) lies inside a
        // mapped kernel/kext region; `out` is a valid writable slice.
        unsafe {
            core::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr(), out.len());
        }
        Ok(())
    }

    fn write_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), rilu_abi::Status> {
        if addr == 0 || bytes.is_empty() {
            return Err(rilu_abi::Status::INVALID_ARGUMENT);
        }
        with_writable(|| {
            // SAFETY: same region contract as read_bytes; WP cleared above.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
            }
        });
        Ok(())
    }
}

// ---- CPU quiesce for text patches (Lilu setKernelWriting pattern) ----------
//
// Lilu does NOT rendezvous text patches across CPUs: it disables
// interrupts on the writing CPU, clears CR0.WP, writes, and restores
// (`MachInfo::setKernelWriting`, kern_mach.cpp; the `cli`/`sti` pair
// mirrors its `setInterrupts`). Our earlier mp_cpus_call rendezvous
// hung the guest at plugin-registration time (guest-proven in this
// series), so quiesce here is the Lilu-faithful local variant.
// Residual risk (other CPUs could execute torn bytes if they call
// the target concurrently) matches Lilu's accepted semantics;
// patches normally land before the target runs. The write itself
// goes through KernelMemory::write_bytes (CR0.WP toggle per write).

/// Local quiesce guard: restores the interrupt flag on release/drop.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
struct LocalQuiesceGuard {
    restore_if: bool,
}

#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
impl rilu_pristine::journal::RendezvousGuard for LocalQuiesceGuard {
    fn release(&mut self) {
        if self.restore_if {
            // SAFETY: sti only re-enables interrupts we disabled at quiesce.
            unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
            self.restore_if = false;
        }
    }
}

#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
impl Drop for LocalQuiesceGuard {
    fn drop(&mut self) {
        rilu_pristine::journal::RendezvousGuard::release(self);
    }
}

/// Text-patch quiesce (see section header).
#[derive(Debug, Clone, Copy)]
pub struct CpuRendezvous;

/// Rendezvous state shared with the IPI action (leaked per
/// rendezvous: actions may still read it after release).
#[repr(C)]
#[cfg_attr(
    any(feature = "host-mock", not(target_arch = "x86_64")),
    allow(dead_code)
)]
struct RendezvousState {
    arrived: core::sync::atomic::AtomicUsize,
    released: core::sync::atomic::AtomicBool,
}

/// IPI action: park this CPU until the writer releases it.
/// Runs with interrupts disabled on the target CPU.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
extern "C" fn rendezvous_action(arg: *mut c_void) {
    if arg.is_null() {
        return;
    }
    // SAFETY: arg is the leaked RendezvousState from quiesce().
    let state = unsafe { &*(arg as *const RendezvousState) };
    state
        .arrived
        .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    while !state.released.load(core::sync::atomic::Ordering::Acquire) {
        // SAFETY: pause is a bare hint instruction, no operands.
        unsafe { core::arch::asm!("pause", options(nomem, nostack)) };
    }
}

/// Rendezvous guard: releasing sets the flag (parked CPUs
/// resume) and restores the local interrupt flag.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
struct RendezvousGuard {
    state: *mut RendezvousState,
    restore_if: bool,
    active: bool,
}

#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
impl rilu_pristine::journal::RendezvousGuard for RendezvousGuard {
    fn release(&mut self) {
        if self.active {
            // SAFETY: state is the leaked rendezvous state for
            // this acquire; actions only spin on `released`.
            unsafe {
                (*self.state)
                    .released
                    .store(true, core::sync::atomic::Ordering::Release);
            }
            self.active = false;
        }
        if self.restore_if {
            // SAFETY: sti only re-enables interrupts we disabled.
            unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
            self.restore_if = false;
        }
    }
}

#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
impl Drop for RendezvousGuard {
    fn drop(&mut self) {
        rilu_pristine::journal::RendezvousGuard::release(self);
    }
}

/// Rendezvous mode latch: 0 = undecided, 1 = local quiesce
/// (default), 2 = `mp_cpus_call` rendezvous (`rilu.rendezvous=1`).
#[cfg_attr(
    any(feature = "host-mock", not(target_arch = "x86_64")),
    allow(dead_code)
)]
static RENDEZVOUS_MODE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
/// Successful-rendezvous marker latch (once per boot).
#[cfg_attr(
    any(feature = "host-mock", not(target_arch = "x86_64")),
    allow(dead_code)
)]
static RENDEZVOUS_OK_LOGGED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Pre-SMP fallback marker latch (once per boot).
#[cfg_attr(
    any(feature = "host-mock", not(target_arch = "x86_64")),
    allow(dead_code)
)]
static RENDEZVOUS_NOSMP_LOGGED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Resolve the rendezvous mode from the `rilu.rendezvous` boot
/// arg (numeric 1 enables; anything else keeps local quiesce).
#[cfg(not(feature = "host-mock"))]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn rendezvous_mode_resolve() -> u8 {
    let mut buf = [0u8; 8];
    match boot_arg("rilu.rendezvous", &mut buf) {
        Some(n) if n > 0 => match buf.first() {
            Some(1 | b'1') => 2,
            _ => 1,
        },
        _ => 1,
    }
}

impl rilu_pristine::journal::TextRendezvous for CpuRendezvous {
    // Bounded quiesce state machine (local + rendezvous paths).
    #[allow(clippy::too_many_lines)]
    fn quiesce(
        &self,
    ) -> Result<alloc::boxed::Box<dyn rilu_pristine::journal::RendezvousGuard + '_>, rilu_abi::Status>
    {
        #[cfg(feature = "host-mock")]
        {
            // Single-threaded host model: nothing else can execute.
            Ok(alloc::boxed::Box::new(HostGuard))
        }
        #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
        {
            use rilu_abi::Status;
            // Resolve mode once (boot arg may vanish later).
            let mut mode = RENDEZVOUS_MODE.load(core::sync::atomic::Ordering::Acquire);
            if mode == 0 {
                mode = rendezvous_mode_resolve();
                RENDEZVOUS_MODE.store(mode, core::sync::atomic::Ordering::Release);
            }
            let prev_flags: u64;
            // SAFETY: pushf/pop reads RFLAGS; cli clears IF here.
            unsafe {
                core::arch::asm!(
                    "pushf",
                    "pop {prev}",
                    "cli",
                    prev = out(reg) prev_flags,
                    options(nomem, nostack)
                );
            };
            let restore_if = prev_flags & 0x200 != 0;
            if mode != 2 {
                return Ok(alloc::boxed::Box::new(LocalQuiesceGuard { restore_if })
                    as alloc::boxed::Box<
                        dyn rilu_pristine::journal::RendezvousGuard + '_,
                    >);
            }
            // Before SMP init, mp_cpus_call runs the action
            // inline on this CPU (mp.c `call_self` path) — a
            // blocking barrier would deadlock. Fall back to
            // local quiesce until rendezvous machinery is live.
            // SAFETY: smp_initialized is a kernel boolean flag.
            let smp_on = unsafe { core::ptr::addr_of!(smp_initialized).read() };
            if smp_on == 0 {
                if !RENDEZVOUS_NOSMP_LOGGED.swap(true, core::sync::atomic::Ordering::AcqRel) {
                    serial_write(b"RILU-RENDEZVOUS-NOSMP\n");
                }
                return Ok(alloc::boxed::Box::new(LocalQuiesceGuard { restore_if })
                    as alloc::boxed::Box<
                        dyn rilu_pristine::journal::RendezvousGuard + '_,
                    >);
            }
            // Rendezvous path: park other CPUs via NOSYNC IPI,
            // wait (bounded) for arrival, else fail closed.
            let ncpus = cpu_count();
            if !(1..64u32).contains(&ncpus) {
                if restore_if {
                    // SAFETY: sti pairs with the cli above.
                    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
                }
                return Err(Status::UNSUPPORTED);
            }
            let state_box = alloc::boxed::Box::new(RendezvousState {
                arrived: core::sync::atomic::AtomicUsize::new(0),
                released: core::sync::atomic::AtomicBool::new(false),
            });
            // Intentionally leaked: parked actions may still
            // read `released` after this guard drops.
            let state_ptr = alloc::boxed::Box::into_raw(state_box);
            // ALL mask: NOSYNC defers the local call (mp.c
            // `call_self` path), so the local action cannot run
            // inline and deadlock the barrier; `expected` counts
            // only remote arrivals.
            let others_mask: u64 = 1u64.checked_shl(ncpus).unwrap_or(0).wrapping_sub(1);
            // SAFETY: action signature per mp.c; state outlives
            // the actions (leaked). Mode 2 = NOSYNC.
            unsafe {
                mp_cpus_call(
                    others_mask,
                    2,
                    Some(rendezvous_action),
                    state_ptr.cast::<c_void>(),
                )
            };
            let expected = usize::try_from(ncpus.saturating_sub(1)).unwrap_or(0);
            let mut spins: u32 = 0;
            loop {
                // SAFETY: state_ptr is the leaked state above.
                let arrived = unsafe {
                    (*state_ptr)
                        .arrived
                        .load(core::sync::atomic::Ordering::Acquire)
                };
                if arrived >= expected {
                    break;
                }
                spins = spins.saturating_add(1);
                if spins > 2_000_000 {
                    // Fail closed: release parked CPUs, restore
                    // interrupts, report UNSUPPORTED (spec fallback).
                    // SAFETY: per state contract above.
                    unsafe {
                        (*state_ptr)
                            .released
                            .store(true, core::sync::atomic::Ordering::Release);
                    }
                    if restore_if {
                        // SAFETY: sti pairs with cli above.
                        unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
                    }
                    serial_write(b"RILU-RENDEZVOUS-TIMEOUT\n");
                    return Err(Status::UNSUPPORTED);
                }
                core::hint::spin_loop();
            }
            if !RENDEZVOUS_OK_LOGGED.swap(true, core::sync::atomic::Ordering::AcqRel) {
                serial_write(b"RILU-RENDEZVOUS-OK\n");
            }
            Ok(alloc::boxed::Box::new(RendezvousGuard {
                state: state_ptr,
                restore_if,
                active: true,
            })
                as alloc::boxed::Box<
                    dyn rilu_pristine::journal::RendezvousGuard + '_,
                >)
        }
        #[cfg(all(not(feature = "host-mock"), not(target_arch = "x86_64")))]
        {
            Err(rilu_abi::Status::UNSUPPORTED)
        }
    }
}

/// ADR-0014 spike precondition 1: prove executable kernel memory can
/// be allocated from a kext on this boot — `vm_allocate` a page in
/// `kernel_map`, write a 6-byte stub (`mov eax,42; ret`), protect
/// R+X, execute it, deallocate. Returns the stub's return value (42).
/// Thread context only (`vm_allocate` may sleep). Host-mock:
/// `UNSUPPORTED` (no firmware/kernel VM to prove against).
///
/// # Errors
/// `UNSUPPORTED` host-mock/non-`x86_64`/missing `kernel_map`, `IO` on
/// VM API failure or unexpected stub result.
pub fn exec_mem_spike() -> Result<u32, rilu_abi::Status> {
    #[cfg(feature = "host-mock")]
    {
        Err(rilu_abi::Status::UNSUPPORTED)
    }
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        use rilu_abi::Status;
        let page = alloc_exec_page()?;
        // SAFETY: page is a fresh writable 4096-byte allocation owned here.
        unsafe {
            core::ptr::copy_nonoverlapping([0xB8u8, 42, 0, 0, 0, 0xC3].as_ptr(), page.as_ptr(), 6);
        }
        if let Err(e) = protect_exec_page(page.as_ptr(), 1 | 4) {
            free_exec_page(page.as_ptr());
            return Err(e);
        }
        let f: unsafe extern "C" fn() -> u32 =
            // SAFETY: page holds our stub: mov eax,42; ret (6 bytes, R+X).
            unsafe { core::mem::transmute::<*mut u8, unsafe extern "C" fn() -> u32>(page.as_ptr()) };
        // SAFETY: stub is self-contained (no args, no memory access).
        let val = unsafe { f() };
        free_exec_page(page.as_ptr());
        if val == 42 { Ok(val) } else { Err(Status::IO) }
    }
    #[cfg(all(not(feature = "host-mock"), not(target_arch = "x86_64")))]
    {
        Err(rilu_abi::Status::UNSUPPORTED)
    }
}

/// Allocate one executable-capable page in `kernel_map`
/// (`vm_allocate` ANYWHERE; default protection RW). Caller owns the
/// page: write code, `protect_exec_page` to RX, `free_exec_page` when
/// done. Thread context only.
///
/// # Errors
/// `UNSUPPORTED` host-mock/missing `kernel_map`, `IO` on VM failure.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
pub fn alloc_exec_page() -> Result<core::ptr::NonNull<u8>, rilu_abi::Status> {
    use rilu_abi::Status;
    // SAFETY: kernel_map is the live kernel vm_map pointer variable.
    let map = unsafe { core::ptr::read(core::ptr::addr_of!(kernel_map)) };
    if map.is_null() {
        return Err(Status::UNSUPPORTED);
    }
    let mut addr: u64 = 0;
    // SAFETY: vm_allocate writes the chosen address through `addr`;
    // flags VM_FLAGS_ANYWHERE=1, size one x86_64 page.
    let kr = unsafe { vm_allocate(map, &raw mut addr, 4096, 1) };
    if kr != 0 || addr == 0 {
        return Err(Status::IO);
    }
    core::ptr::NonNull::new(addr as *mut u8).ok_or(Status::IO)
}

/// Set protections on an exec page (`prot`: `VM_PROT` bits 1=R,2=W,4=X;
/// `set_maximum`=0). Thread context only.
///
/// # Errors
/// `INVALID_ARGUMENT` null addr, `UNSUPPORTED` missing `kernel_map`,
/// `IO` on VM failure.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
pub fn protect_exec_page(addr: *mut u8, prot: i32) -> Result<(), rilu_abi::Status> {
    use rilu_abi::Status;
    if addr.is_null() {
        return Err(Status::INVALID_ARGUMENT);
    }
    // SAFETY: kernel_map live; addr/4096 describes a live allocation.
    let map = unsafe { core::ptr::read(core::ptr::addr_of!(kernel_map)) };
    if map.is_null() {
        return Err(Status::UNSUPPORTED);
    }
    // SAFETY: per contract above.
    let kr = unsafe { vm_protect(map, addr as u64, 4096, 0, prot) };
    if kr == 0 { Ok(()) } else { Err(Status::IO) }
}

/// Free an exec page from `alloc_exec_page`.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
pub fn free_exec_page(addr: *mut u8) {
    if addr.is_null() {
        return;
    }
    // SAFETY: kernel_map live; addr from a successful vm_allocate above.
    let map = unsafe { core::ptr::read(core::ptr::addr_of!(kernel_map)) };
    if !map.is_null() {
        // SAFETY: per contract above.
        unsafe { vm_deallocate(map, addr as u64, 4096) };
    }
}

/// Host-mock/non-`x86_64` exec page free: no-op (allocation always fails there).
#[cfg(any(feature = "host-mock", not(target_arch = "x86_64")))]
pub fn free_exec_page(addr: *mut u8) {
    let _ = addr;
}

/// Host-mock exec page allocation: always `UNSUPPORTED` (no kernel VM).
///
/// # Errors
/// Always `UNSUPPORTED` under host-mock.
#[cfg(feature = "host-mock")]
pub fn alloc_exec_page() -> Result<core::ptr::NonNull<u8>, rilu_abi::Status> {
    Err(rilu_abi::Status::UNSUPPORTED)
}

/// Build a hook trampoline page: original-trampoline (verbatim
/// prologue copy + `movabs/jmp` back) followed by the detour stub
/// calling `callback(arg, orig, a1..a6)` — see
/// `rilu_pristine::trampoline::build_trampoline_image` for the byte
/// layout. Returns `(page_addr, layout)`; caller owns the page
/// (free with `free_exec_page`). Thread context only.
///
/// # Errors
/// `UNSUPPORTED` host-mock/non-`x86_64`, `IO` on VM/protection
/// failure, planner statuses propagated.
pub fn build_trampoline(
    prologue_copy: &[u8],
    target_addr: u64,
    callback: u64,
    arg: u64,
) -> Result<(u64, rilu_pristine::trampoline::TrampolineLayout), rilu_abi::Status> {
    #[cfg(feature = "host-mock")]
    {
        let _ = (prologue_copy, target_addr, callback, arg);
        Err(rilu_abi::Status::UNSUPPORTED)
    }
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        let page = alloc_exec_page()?;
        let (img, layout) = match rilu_pristine::trampoline::build_trampoline_image(
            prologue_copy,
            page.as_ptr() as u64,
            target_addr,
            callback,
            arg,
            KernelAlloc,
        ) {
            Ok(v) => v,
            Err(e) => {
                free_exec_page(page.as_ptr());
                return Err(e);
            }
        };
        // SAFETY: page is a fresh writable 4096-byte allocation owned here;
        // img length is bounded by the planner (<= 32 + stub <= page).
        unsafe {
            core::ptr::copy_nonoverlapping(img.as_ptr(), page.as_ptr(), img.len());
        }
        if let Err(e) = protect_exec_page(page.as_ptr(), 1 | 4) {
            free_exec_page(page.as_ptr());
            return Err(e);
        }
        Ok((page.as_ptr() as u64, layout))
    }
    #[cfg(all(not(feature = "host-mock"), not(target_arch = "x86_64")))]
    {
        let _ = (prologue_copy, target_addr, callback, arg);
        Err(rilu_abi::Status::UNSUPPORTED)
    }
}

/// Resolved `_vn_getpath` address (set once in Phase A by `rilu-hack`
/// from the kernel symtab; 0 = unavailable). Resolved at runtime, not
/// linked: `_vn_getpath` is absent from Lilu's golden import set, so
/// the ADR-0011 manifest (golden-verified) cannot carry it, and a
/// direct import would also need an audit allowlist exception. The
/// symtab route matches the ADR-0014 hook-target pattern.
pub static VN_GETPATH_ADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Store the Phase-A-resolved `_vn_getpath` address (see
/// [`VN_GETPATH_ADDR`]).
pub fn store_vn_getpath(addr: u64) {
    VN_GETPATH_ADDR.store(
        usize::try_from(addr).unwrap_or(0),
        core::sync::atomic::Ordering::Release,
    );
}

/// Resolve a vnode's path into `buf` via the stored `vn_getpath`
/// (`int vn_getpath(vnode, char *buf, int *len)`; on success `*len`
/// includes the NUL terminator). Returns bytes written excluding the
/// NUL. `vp` is an opaque kernel vnode pointer received by a detour
/// stub; never dereferenced here beyond passing it to the KPI.
///
/// # Errors
/// `None` when unresolved (host-mock, Phase A miss), `vp` null, or
/// the KPI reports failure / an out-of-buffer length.
pub fn vnode_path(vp: usize, buf: &mut [u8]) -> Result<usize, rilu_abi::Status> {
    #[cfg(feature = "host-mock")]
    {
        let _ = (vp, buf);
        Err(rilu_abi::Status::UNSUPPORTED)
    }
    #[cfg(not(feature = "host-mock"))]
    {
        use rilu_abi::Status;
        if vp == 0 || buf.is_empty() {
            return Err(Status::INVALID_ARGUMENT);
        }
        let addr = VN_GETPATH_ADDR.load(core::sync::atomic::Ordering::Acquire);
        if addr == 0 {
            return Err(Status::NOT_FOUND);
        }
        let mut len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
        // SAFETY: addr was resolved from the kernel symtab as
        // `_vn_getpath` in Phase A and stored once before any plugin
        // callback can run; the transmuted signature matches the XNU
        // KPI (`sys/vnode.h`). buf is writable for `len` bytes.
        let f: unsafe extern "C" fn(*mut c_void, *mut u8, *mut i32) -> i32 = unsafe {
            core::mem::transmute::<usize, unsafe extern "C" fn(*mut c_void, *mut u8, *mut i32) -> i32>(
                addr,
            )
        };
        // SAFETY: per contract above; len points at a live i32.
        let ret = unsafe {
            f(
                core::ptr::with_exposed_provenance_mut(vp),
                buf.as_mut_ptr(),
                &raw mut len,
            )
        };
        if ret != 0 || len < 1 {
            return Err(Status::NOT_FOUND);
        }
        let written = usize::try_from(len).map_err(|_| Status::INVALID_ARGUMENT)?;
        // len includes the NUL; buffer must have held it.
        written
            .checked_sub(1)
            .filter(|n| *n < buf.len())
            .ok_or(Status::INVALID_ARGUMENT)
    }
}

#[cfg(feature = "host-mock")]
struct HostGuard;

#[cfg(feature = "host-mock")]
impl rilu_pristine::journal::RendezvousGuard for HostGuard {
    fn release(&mut self) {}
}

// ---- ABI boundary helpers (validated raw reads + callback calls) -------------

/// # Errors
/// `INVALID_ARGUMENT` for null or misaligned pointers.
///
/// Copy a `PluginDescriptorV1` by value after null/alignment validation.
/// The copy still contains raw `StrRef`/`SliceRef` views into plugin
/// memory; content validation happens via [`validated_slice`] before use.
///
/// # Safety
/// `ptr` must point to a live, readable, aligned `PluginDescriptorV1`
/// for the duration of the copy (the `register` ABI contract). Returns
/// `INVALID_ARGUMENT` for null or misaligned pointers instead.
#[allow(clippy::not_unsafe_ptr_arg_deref)] // documented contract below; murky is the unsafe boundary
pub fn copy_plugin_descriptor(
    ptr: *const rilu_abi::PluginDescriptorV1,
) -> Result<rilu_abi::PluginDescriptorV1, rilu_abi::Status> {
    if ptr.is_null()
        || !ptr
            .expose_provenance()
            .is_multiple_of(core::mem::align_of::<rilu_abi::PluginDescriptorV1>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract above; alignment checked; single
    // by-value read of a Copy struct.
    Ok(unsafe { ptr.read() })
}

/// Validate a raw (pointer, count) pair and borrow it as a slice.
/// Bounds: null-iff-zero, `count <= max_items`, byte size overflow-checked,
/// pointer aligned for `T`.
///
/// # Safety
/// The caller must guarantee `[ptr, ptr+count)` is a live, readable,
/// initialized allocation for the borrow's lifetime (plugin memory during
/// the `register`/sub-table call, per ABI contracts). This function only
/// checks shape metadata — it cannot prove liveness.
/// # Errors
/// `INVALID_ARGUMENT` on shape/alignment/overflow violations.
#[allow(clippy::not_unsafe_ptr_arg_deref)] // documented contract below
#[allow(clippy::integer_division)]
#[allow(clippy::arithmetic_side_effects)]
pub fn validated_slice<'a, T>(
    ptr: *const T,
    count: u64,
    max_items: u64,
) -> Result<&'a [T], rilu_abi::Status> {
    if ptr.is_null() != (count == 0) || count > max_items {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    if count == 0 {
        return Ok(&[]);
    }
    let elem = core::mem::size_of::<T>() as u64;
    if elem != 0 && count > u64::MAX / elem {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    let len = usize::try_from(count).map_err(|_| rilu_abi::Status::INVALID_ARGUMENT)?;
    if !ptr
        .expose_provenance()
        .is_multiple_of(core::mem::align_of::<T>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract; shape/alignment/overflow checked.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Mutable form of [`validated_slice`] for out-buffers.
///
/// # Safety
/// Same contract as [`validated_slice`], plus the range must be uniquely
/// writable for the borrow (no aliasing reads/writes during the call).
/// # Errors
/// `INVALID_ARGUMENT` on shape/alignment/overflow violations.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[allow(clippy::integer_division)]
#[allow(clippy::arithmetic_side_effects)]
pub fn validated_slice_mut<'a, T>(
    ptr: *mut T,
    count: u64,
    max_items: u64,
) -> Result<&'a mut [T], rilu_abi::Status> {
    if count == 0 {
        return if ptr.is_null() {
            Ok(&mut [])
        } else {
            Err(rilu_abi::Status::INVALID_ARGUMENT)
        };
    }
    let elem = core::mem::size_of::<T>() as u64;
    if ptr.is_null() || count > max_items || (elem != 0 && count > u64::MAX / elem) {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    let len = usize::try_from(count).map_err(|_| rilu_abi::Status::INVALID_ARGUMENT)?;
    if !ptr
        .expose_provenance()
        .is_multiple_of(core::mem::align_of::<T>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract; shape/alignment/overflow checked.
    Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

/// Generic by-value copy of a small `Copy` ABI struct after null/alignment
/// validation (see [`copy_plugin_descriptor`] for the contract).
/// # Errors
/// `INVALID_ARGUMENT` for null or misaligned pointers.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn copy_pod<T: Copy>(ptr: *const T) -> Result<T, rilu_abi::Status> {
    if ptr.is_null()
        || !ptr
            .expose_provenance()
            .is_multiple_of(core::mem::align_of::<T>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract (live, aligned T for the copy).
    Ok(unsafe { ptr.read() })
}

/// Callback address extraction (for storing fn pointers as `u64` in safe
/// registry records; murky performs the conversion back at call time).
#[must_use]
pub fn status_fn_addr(f: Option<unsafe extern "C" fn(u32) -> rilu_abi::Status>) -> u64 {
    match f {
        Some(g) => g as usize as u64,
        None => 0,
    }
}

/// See [`status_fn_addr`] for the `on_kext_loaded` signature.
#[must_use]
pub fn kext_loaded_fn_addr(
    f: Option<unsafe extern "C" fn(u32, *const rilu_abi::KextInfoV1) -> rilu_abi::Status>,
) -> u64 {
    match f {
        Some(g) => g as usize as u64,
        None => 0,
    }
}

/// See [`status_fn_addr`] for the `on_kext_unloaded` signature.
#[must_use]
pub fn kext_unloaded_fn_addr(f: Option<unsafe extern "C" fn(u32, u64) -> rilu_abi::Status>) -> u64 {
    match f {
        Some(g) => g as usize as u64,
        None => 0,
    }
}

/// Invoke an `on_patcher_ready`/`on_user_ready`/`on_stop` style callback
/// stored as an address (0 = absent ⇒ `OK` no-op... absent is represented
/// by the caller checking 0 first; here 0 returns `UNSUPPORTED`).
///
/// # Safety
/// `addr` must be 0 or a live ABI callback with signature
/// `unsafe extern "C" fn(u32) -> Status` from a registered plugin whose
/// kext remains loaded for the call.
#[must_use]
pub fn call_status_callback(addr: u64, token: u32) -> rilu_abi::Status {
    if addr == 0 {
        return rilu_abi::Status::UNSUPPORTED;
    }
    let f: unsafe extern "C" fn(u32) -> rilu_abi::Status =
        // SAFETY: caller contract on `addr`.
        unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(u32) -> rilu_abi::Status>(addr) };
    // SAFETY: caller contract on `addr`.
    unsafe { f(token) }
}

/// Invoke `on_kext_loaded`.
///
/// # Safety
/// Same contract as [`call_status_callback`]; `info` must be a live
/// `KextInfoV1` for the call (host-owned copies satisfy this).
#[must_use]
pub fn call_kext_loaded_callback(
    addr: u64,
    token: u32,
    info: &rilu_abi::KextInfoV1,
) -> rilu_abi::Status {
    if addr == 0 {
        return rilu_abi::Status::UNSUPPORTED;
    }
    let f: unsafe extern "C" fn(u32, *const rilu_abi::KextInfoV1) -> rilu_abi::Status =
        // SAFETY: caller contract on `addr`.
        unsafe {
            core::mem::transmute::<
                u64,
                unsafe extern "C" fn(u32, *const rilu_abi::KextInfoV1) -> rilu_abi::Status,
            >(addr)
        };
    // SAFETY: caller contract on `addr`; info is a live reference.
    unsafe { f(token, info) }
}

/// Generated IOKit C++ ABI manifest (direct-call declarations +
/// virtual-method documentation constants). Regenerated by
/// `hosts/rilu-cpp-abi-gen`; drift fails CI (`cargo xtask cpp-check`).
pub mod cpp_manifest;

/// `IOKit` C++ call wrappers over the generated manifest (ADR-0011).
/// No C/C++ source is linked into the kext: these call the kernel's
/// own `IOKit` implementations through Itanium-ABI symbols verified
/// against the golden Lilu import set. Virtual dispatch (vtable
/// slots) is experiment E6 and intentionally not exposed here.
pub mod cpp {
    use core::ffi::{c_char, c_void};

    /// `OSData::withBytes(data, len)` → retained `OSData*` (null on failure).
    ///
    /// # Safety
    /// `data` must point to `len` readable bytes for the call.
    #[must_use]
    pub unsafe fn osdata_with_bytes(data: *const c_void, len: u32) -> *mut c_void {
        #[cfg(feature = "host-mock")]
        {
            let _ = (data, len);
            core::ptr::null_mut()
        }
        #[cfg(not(feature = "host-mock"))]
        {
            // SAFETY: caller contract on `data`; withBytes copies the bytes.
            unsafe { super::cpp_manifest::osdata_with_bytes(data, len) }
        }
    }

    /// `IORegistryEntry::fromPath(path, plane)` → retained entry or null.
    /// The manifest's trailing params are the residual/fromEntry inputs
    /// (all null = root-of-plane offset-free lookup, the Lilu call shape);
    /// the entry comes back in rax as a pointer-sized `OSPtr` return.
    #[must_use]
    #[allow(clippy::not_unsafe_ptr_arg_deref)] // murky wrapper convention (see read_qword)
    pub fn ioregistry_from_path(path: *const i8, plane: *const c_void) -> *mut c_void {
        #[cfg(feature = "host-mock")]
        {
            let _ = (path, plane);
            core::ptr::null_mut()
        }
        #[cfg(not(feature = "host-mock"))]
        {
            // SAFETY: path is a caller NUL-terminated string for the call;
            // plane is a live plane object pointer (or null for prefix paths).
            unsafe {
                super::cpp_manifest::ioregistry_from_path(
                    path,
                    plane,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            }
        }
    }

    /// `IORegistryEntry::getRegistryRoot()` → root entry (static).
    #[must_use]
    pub fn registry_root() -> *mut c_void {
        #[cfg(feature = "host-mock")]
        {
            core::ptr::null_mut()
        }
        #[cfg(not(feature = "host-mock"))]
        {
            // SAFETY: static member call, no arguments.
            unsafe { super::cpp_manifest::ioregistry_root() }
        }
    }

    /// `IOService::serviceMatching(name, table)` → retained
    /// matching dictionary (new when `table` is null).
    ///
    /// # Safety
    /// `name` must be NUL-terminated for the call; `table` must
    /// be a live `OSDictionary` or null.
    #[must_use]
    pub unsafe fn ioservice_service_matching(
        name: *const c_char,
        table: *mut c_void,
    ) -> *mut c_void {
        #[cfg(feature = "host-mock")]
        {
            let _ = (name, table);
            core::ptr::null_mut()
        }
        #[cfg(not(feature = "host-mock"))]
        {
            // SAFETY: per caller contract above.
            unsafe { super::cpp_manifest::ioservice_service_matching(name, table) }
        }
    }
}

// ---- platform service backends ----------------------------------------------
//
// Policy (capabilities, allowlists, path rules, buffer semantics) lives
// in `rilu-hack::services`. The murky backends below are the kernel-IO
// edge. The vnode file backend follows Lilu's `kern_file.cpp` pattern
// (`vnode_lookup` + `uio_create`/`UIO_SYSSPACE` + `VNOP_READ`) and is
// guest-proven. The device backend performs Itanium vtable dispatch
// whose slot displacements were measured in the golden Lilu binary
// (experiment E6, see the slot consts below) — never guessed from
// headers. EFI/NVRAM still fail closed with `UNSUPPORTED` pending
// their own E6 proofs.

/// Itanium vtable byte displacements (from the vptr, = 16 + 8·slot),
/// measured at golden-Lilu call sites (`x86_64` slice disassembly):
/// `IORegistryEntry::getProperty(const char*)` (slot 85; seen at
/// `call [rax+0x2b8]` for keys "IOPCIConfigured"/"firmware-vendor"/"board-id").
#[cfg(not(feature = "host-mock"))]
const SLOT_GET_PROPERTY: usize = 0x2b8;
/// `OSData::getLength() const -> UInt32` (slot 38; `call [rax+0x140]`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSDATA_GET_LENGTH: usize = 0x140;
/// `OSData::getBytesNoCopy() const -> const void*` (slot 45; `call [rax+0x178]`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSDATA_GET_BYTES: usize = 0x178;
/// `OSObject::release() const` (slot 3; `call [rax+0x28]` on the
/// `fromPath` entry at function cleanup).
#[cfg(not(feature = "host-mock"))]
const SLOT_RELEASE: usize = 0x28;
/// `IORegistryEntry::setProperty(const char*, OSObject*) -> bool`
/// (slot 75; disp `0x268` verified at golden-Lilu call sites showing
/// the `setProperty(key, obj); obj->release()` pattern, and by
/// declaration-order distance from the anchored `getProperty` slot 85).
#[cfg(not(feature = "host-mock"))]
const SLOT_SET_PROPERTY: usize = 0x268;
/// `OSNumber::unsigned64BitValue() const -> UInt64` (slot 40; measured
/// `call [rax+0x150]` at Lilu's prelink-image address computation,
/// adjacent to the measured `unsigned32BitValue` slot 39 at disp
/// `0x148`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSNUMBER_VALUE64: usize = 0x150;
/// `OSString::getLength() const -> UInt32` (slot 36; disp `0x130` by
/// declaration-order distance from measured `isEqualTo(const char*)`
/// slot 41 at disp `0x158`, Lilu `kern_mach.cpp` `CFBundleIdentifier`
/// site: dict `getObject` -> `OSString` cast -> `call [rcx+0x158]`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSSTRING_GET_LENGTH: usize = 0x130;
/// `OSString::getCStringNoCopy() const -> const char*` (slot 39; disp
/// `0x148`, same anchored derivation as `SLOT_OSSTRING_GET_LENGTH`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSSTRING_GET_CSTR: usize = 0x148;
/// `OSString::isEqualTo(const char*) const -> bool` (slot 41; disp
/// `0x158`, measured at Lilu `kern_mach.cpp` `CFBundleIdentifier`
/// site and `WhateverGreen` `wrapCopyExistingServices` site).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSSTRING_IS_EQUAL: usize = 0x158;
/// `OSDictionary::getObject(const char*) -> OSObject*` (disp
/// `0x208`, measured at Lilu `kern_mach.cpp` `_PrelinkLinkKASLROffsets`
/// site: `lea rsi, string; call [rax+0x208]`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSDICT_GET_OBJECT_CSTR: usize = 0x208;
/// `OSDictionary::setObject(const OSString*, OSObject*) -> bool`
/// (disp `0x1c0`, measured at `WhateverGreen` 1.7.1
/// `wrapCopyExistingServices`: `mov rdx, accel; call [rcx+0x1c0]`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSDICT_SET_OBJECT: usize = 0x1c0;
/// `IOFramebuffer::getPixelInformation(mode, depth, aperture,
/// info) -> IOReturn` (disp `0x9e8`, measured at `WhateverGreen`
/// 1.7.1 `wrapFramebufferInit` call site `0x10d91`).
#[cfg(not(feature = "host-mock"))]
const SLOT_FB_GET_PIXEL_INFO: usize = 0x9e8;
/// `IOFramebuffer::getCurrentDisplayMode(mode, depth) -> IOReturn`
/// (disp `0x9f0`, measured at the adjacent `0x10d6c` call site).
#[cfg(not(feature = "host-mock"))]
const SLOT_FB_GET_CURRENT_MODE: usize = 0x9f0;
/// `IOPixelInformation` field offsets (activeWidth/Height at
/// `0x9C`/`0xA0` per the `WhateverGreen` compare sites against
/// the 0xAC-byte struct; `bytesPerRow`@0, `bitsPerPixel`@8).
#[cfg(not(feature = "host-mock"))]
const PIXINFO_ROWBYTES_OFF: usize = 0;
#[cfg(not(feature = "host-mock"))]
const PIXINFO_BITS_PER_PIXEL_OFF: usize = 8;
#[cfg(not(feature = "host-mock"))]
const PIXINFO_ACTIVE_WIDTH_OFF: usize = 0x9C;
#[cfg(not(feature = "host-mock"))]
const PIXINFO_ACTIVE_HEIGHT_OFF: usize = 0xA0;
/// `IOPixelInformation` size (`WhateverGreen` memsets 0xAC).
#[cfg(not(feature = "host-mock"))]
const PIXINFO_SIZE: usize = 0xAC;
/// `kIOFBSystemAperture` (`IOGraphicsTypes.h`).
#[cfg(not(feature = "host-mock"))]
const FB_SYSTEM_APERTURE: u32 = 0;
/// `OSDictionary::getObject(const OSString*) -> OSObject*`
/// (disp `0x1f8`, measured at `WhateverGreen` 1.7.1
/// `wrapCopyExistingServices`: `mov rsi, [gIONameMatchKey];
/// call [rax+0x1f8]`).
#[cfg(not(feature = "host-mock"))]
const SLOT_OSDICT_GET_OBJECT_OSSTRING: usize = 0x1f8;

/// Read the function pointer at `obj`'s vtable + `disp` and call it as
/// `fn(this, arg) -> usize`-shaped signatures via transmute at the
/// call sites below (each site documents its exact signature).
///
/// # Safety
/// `obj` must be a live `IOKit` object whose class vtable is at least
/// `disp + 8` bytes; `disp` must be a measured slot for that class.
#[cfg(not(feature = "host-mock"))]
#[allow(clippy::cast_ptr_alignment)] // vtable entries are 8-aligned by construction; read_unaligned used regardless
unsafe fn vcall_at(obj: *mut c_void, disp: usize) -> u64 {
    // SAFETY: per caller contract; vptr is the first qword of the object.
    unsafe {
        let vptr = core::ptr::read(obj.cast::<*const u8>());
        let slot = vptr.add(disp);
        core::ptr::read_unaligned(slot.cast::<u64>())
    }
}

/// Device backend over `IORegistry` (`fromPath` + measured vtable slots).
/// v1 returns byte properties (`OSData`) only; other object kinds fail
/// closed with `UNSUPPORTED` (verified by vptr comparison against a
/// freshly allocated `OSData` probe, no cast machinery needed).
/// Thread context: registry access may sleep.
#[derive(Debug, Clone, Copy)]
pub struct MurkyDeviceBackend;

#[cfg(not(feature = "host-mock"))]
fn murky_plane_lookup(path_c: &[u8], plane: *const c_void) -> *mut c_void {
    // SAFETY: path_c is NUL-terminated stack storage for the call.
    cpp::ioregistry_from_path(path_c.as_ptr().cast::<i8>(), plane)
}

#[cfg(not(feature = "host-mock"))]
fn murky_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    let f: unsafe extern "C" fn(*mut c_void) =
        // SAFETY: slot 3 measured as OSObject::release() in Lilu; obj is a
        // live retained IOKit object (fromPath/OSData::withBytes).
        unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(*mut c_void)>(vcall_at(obj, SLOT_RELEASE)) };
    // SAFETY: per the slot contract above.
    unsafe { f(obj) };
}

/// Current display-mode pixel geometry for an
/// `IOFramebuffer` handle: `(active_width, active_height,
/// bits_per_pixel, bytes_per_row)`, or `None` when either
/// query fails (the `-gfxrst` mode-match gate fails closed).
#[must_use]
pub fn fb_pixel_info(this: usize) -> Option<(u32, u32, u32, u32)> {
    #[cfg(not(feature = "host-mock"))]
    {
        if this == 0 {
            return None;
        }
        let mut mode: u32 = 0;
        let mut depth: u32 = 0;
        // SAFETY: slot measured as getCurrentDisplayMode in
        // WhateverGreen; this is a live IOFramebuffer.
        let query_mode: unsafe extern "C" fn(usize, *mut u32, *mut u32) -> i32 = unsafe {
            core::mem::transmute::<u64, unsafe extern "C" fn(usize, *mut u32, *mut u32) -> i32>(
                vcall_at(this as *mut c_void, SLOT_FB_GET_CURRENT_MODE),
            )
        };
        // SAFETY: slot measured as getCurrentDisplayMode in
        // WhateverGreen; this is a live IOFramebuffer.
        let rc = unsafe { query_mode(this, &raw mut mode, &raw mut depth) };
        if rc != 0 {
            return None;
        }
        let mut info = [0u8; PIXINFO_SIZE];
        // SAFETY: slot measured as getPixelInformation in
        // WhateverGreen; buffer is PIXINFO_SIZE bytes.
        let query_info: unsafe extern "C" fn(usize, u32, u32, u32, *mut u8) -> i32 = unsafe {
            core::mem::transmute::<u64, unsafe extern "C" fn(usize, u32, u32, u32, *mut u8) -> i32>(
                vcall_at(this as *mut c_void, SLOT_FB_GET_PIXEL_INFO),
            )
        };
        // SAFETY: per slot contract above; info buffer is
        // PIXINFO_SIZE bytes on the stack for the call.
        let rc2 = unsafe { query_info(this, mode, depth, FB_SYSTEM_APERTURE, info.as_mut_ptr()) };
        if rc2 != 0 {
            return None;
        }
        let field = |off: usize| -> u32 {
            match info
                .get(off..off.saturating_add(4))
                .and_then(|b| b.try_into().ok())
            {
                Some(raw) => u32::from_le_bytes(raw),
                None => 0,
            }
        };
        Some((
            field(PIXINFO_ACTIVE_WIDTH_OFF),
            field(PIXINFO_ACTIVE_HEIGHT_OFF),
            field(PIXINFO_BITS_PER_PIXEL_OFF),
            field(PIXINFO_ROWBYTES_OFF),
        ))
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = this;
        None
    }
}

/// Release an `IOKit` object by `usize` handle (0 = no-op).
/// # Errors
/// Never fails; null handles are ignored.
pub fn os_release(obj: usize) {
    #[cfg(not(feature = "host-mock"))]
    {
        murky_release(obj as *mut c_void);
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = obj;
    }
}

/// `OSString::withCString` retained object by usize handle (0 on failure).
#[must_use]
pub fn osstring_from_cstr(s: &core::ffi::CStr) -> usize {
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: s is NUL-terminated caller storage for the call;
        // withCString copies and returns a retained object or null.
        let created = unsafe { osstring_with_cstring(s.as_ptr()) };
        created as usize
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = s;
        0
    }
}

/// `OSString::isEqualTo(const char*)` on a handle (false on null).
#[must_use]
pub fn osstring_equals_cstr(obj: usize, s: &core::ffi::CStr) -> bool {
    #[cfg(not(feature = "host-mock"))]
    {
        if obj == 0 {
            return false;
        }
        // SAFETY: slot 41 measured as OSString::isEqualTo in Lilu/WEG;
        // obj is a live OSString (IONameMatch convention).
        let f: unsafe extern "C" fn(*mut c_void, *const c_char) -> u8 = unsafe {
            core::mem::transmute::<u64, unsafe extern "C" fn(*mut c_void, *const c_char) -> u8>(
                vcall_at(obj as *mut c_void, SLOT_OSSTRING_IS_EQUAL),
            )
        };
        // SAFETY: obj is a live OSString (IONameMatch convention);
        // s is NUL-terminated for the call.
        unsafe { f(obj as *mut c_void, s.as_ptr()) != 0 }
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = (obj, s);
        false
    }
}

/// `OSDictionary::getObject(const char*)` by handle (0 on miss).
#[must_use]
pub fn dict_get_object_cstr(dict: usize, key: &core::ffi::CStr) -> usize {
    #[cfg(not(feature = "host-mock"))]
    {
        if dict == 0 {
            return 0;
        }
        // SAFETY: slot measured as OSDictionary::getObject(const char*)
        // in Lilu; dict is a live OSDictionary.
        let f: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void = unsafe {
            core::mem::transmute::<
                u64,
                unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
            >(vcall_at(dict as *mut c_void, SLOT_OSDICT_GET_OBJECT_CSTR))
        };
        // SAFETY: dict is a live OSDictionary; key is NUL-terminated.
        unsafe { f(dict as *mut c_void, key.as_ptr()) as usize }
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = (dict, key);
        0
    }
}

/// `OSDictionary::getObject(const OSString*)` by handle
/// (matching-dict lookup with symbol keys; 0 on miss).
#[must_use]
pub fn dict_get_object_osstring(dict: usize, key: usize) -> usize {
    #[cfg(not(feature = "host-mock"))]
    {
        if dict == 0 || key == 0 {
            return 0;
        }
        // SAFETY: slot measured as OSDictionary::getObject(const
        // OSString*) in WhateverGreen; dict/key are live objects.
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void = unsafe {
            core::mem::transmute::<u64, unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void>(
                vcall_at(dict as *mut c_void, SLOT_OSDICT_GET_OBJECT_OSSTRING),
            )
        };
        // SAFETY: dict/key are live IOKit objects; key is the
        // interned gIONameMatchKey symbol (or any OSString).
        unsafe { f(dict as *mut c_void, key as *mut c_void) as usize }
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = (dict, key);
        0
    }
}

/// `OSDictionary::setObject(const OSString*, OSObject*) -> bool`.
#[must_use]
pub fn dict_set_object(dict: usize, key: usize, val: usize) -> bool {
    #[cfg(not(feature = "host-mock"))]
    {
        if dict == 0 || key == 0 || val == 0 {
            return false;
        }
        // SAFETY: slot measured as OSDictionary::setObject in
        // WhateverGreen; dict/key/val are live retained objects.
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> u8 = unsafe {
            core::mem::transmute::<
                u64,
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> u8,
            >(vcall_at(dict as *mut c_void, SLOT_OSDICT_SET_OBJECT))
        };
        // SAFETY: dict/key/val are live retained IOKit objects;
        // setObject retains key+val per IOKit contract.
        unsafe { f(dict as *mut c_void, key as *mut c_void, val as *mut c_void) != 0 }
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = (dict, key, val);
        false
    }
}

/// `IOService::serviceMatching(name, NULL)` retained dictionary
/// handle (0 on failure). Creates a matching dictionary.
#[must_use]
pub fn ioservice_service_matching(name: &core::ffi::CStr) -> usize {
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: name is NUL-terminated for the call; table NULL
        // per header contract creates a new retained dictionary.
        let created =
            unsafe { cpp::ioservice_service_matching(name.as_ptr(), core::ptr::null_mut()) };
        created as usize
    }
    #[cfg(feature = "host-mock")]
    {
        let _ = name;
        0
    }
}

impl rilu_pristine::services::DeviceBackend for MurkyDeviceBackend {
    fn property(
        &self,
        device_path: &str,
        key: &str,
        out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        #[cfg(feature = "host-mock")]
        {
            let _ = (device_path, key, out);
            Err(rilu_abi::Status::UNSUPPORTED)
        }
        #[cfg(not(feature = "host-mock"))]
        {
            murky_device_property_inner(device_path, key, out)
        }
    }

    fn set_property(
        &self,
        device_path: &str,
        key: &str,
        kind: u32,
        value: &[u8],
        number: u64,
    ) -> Result<(), rilu_abi::Status> {
        #[cfg(feature = "host-mock")]
        {
            let _ = (device_path, key, kind, value, number);
            Err(rilu_abi::Status::UNSUPPORTED)
        }
        #[cfg(not(feature = "host-mock"))]
        {
            murky_device_set_property_inner(device_path, key, kind, value, number)
        }
    }
}

/// Inner device-property write (ABI 1.5): create the value object
/// by kind, `setProperty` (measured slot `0x268`, same call shape
/// as the guest-proven NVRAM write), release our references.
/// BOOL singletons are deliberately not released after the call
/// (immortal refcount hygiene — see the read dispatch).
/// Thread context: registry access may sleep.
#[cfg(not(feature = "host-mock"))]
#[allow(clippy::too_many_lines)] // one lookup+create+set sequence; splitting hides lifetimes
fn murky_device_set_property_inner(
    device_path: &str,
    key: &str,
    kind: u32,
    value: &[u8],
    number: u64,
) -> Result<(), rilu_abi::Status> {
    use rilu_abi::Status;
    let (dt_first, path_part): (bool, &str) =
        if let Some(rest) = device_path.strip_prefix("IODeviceTree:") {
            (true, rest)
        } else if let Some(rest) = device_path.strip_prefix("IOService:") {
            (false, rest)
        } else {
            (false, device_path)
        };
    let mut cpath = [0u8; 257];
    let pb = path_part.as_bytes();
    if pb.len() > 256 || pb.contains(&0) {
        return Err(Status::INVALID_ARGUMENT);
    }
    if let Some(dst) = cpath.get_mut(..pb.len()) {
        dst.copy_from_slice(pb);
    }
    let mut ckey = [0u8; 257];
    let kb = key.as_bytes();
    if kb.len() > 256 || kb.contains(&0) {
        return Err(Status::INVALID_ARGUMENT);
    }
    if let Some(dst) = ckey.get_mut(..kb.len()) {
        dst.copy_from_slice(kb);
    }
    // Value object by kind. The STRING backing store lives until
    // after the setProperty call (declared before the lookup so
    // drop order keeps it alive on every path).
    let mut string_bytes: alloc::vec::Vec<u8, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
    let mut release_value = true;
    let obj: *mut c_void = match kind {
        rilu_abi::DEVICE_VALUE_DATA => {
            let len_u32 = u32::try_from(value.len()).map_err(|_| Status::INVALID_ARGUMENT)?;
            // SAFETY: withBytes copies `value` (live for the call).
            let created =
                unsafe { cpp::osdata_with_bytes(value.as_ptr().cast::<c_void>(), len_u32) };
            if created.is_null() {
                let _ = &string_bytes;
                return Err(Status::IO);
            }
            created
        }
        rilu_abi::DEVICE_VALUE_STRING => {
            if value.contains(&0) {
                return Err(Status::INVALID_ARGUMENT);
            }
            string_bytes
                .try_reserve_exact(value.len().saturating_add(1))
                .map_err(|_| Status::NO_MEMORY)?;
            string_bytes.extend_from_slice(value);
            string_bytes.push(0);
            // SAFETY: withCString copies the string; buffer is
            // NUL-terminated above and outlives the call.
            let created = unsafe { osstring_with_cstring(string_bytes.as_ptr().cast::<c_char>()) };
            if created.is_null() {
                return Err(Status::IO);
            }
            created
        }
        rilu_abi::DEVICE_VALUE_NUMBER => {
            // SAFETY: scalar arguments only; returns retained OSNumber or null.
            let created = unsafe { osnumber_with_number(number, 64) };
            if created.is_null() {
                return Err(Status::IO);
            }
            created
        }
        rilu_abi::DEVICE_VALUE_BOOL => {
            // SAFETY: scalar argument only; kOSBoolean singleton.
            let created = unsafe { osboolean_with_boolean(number != 0) };
            if created.is_null() {
                return Err(Status::IO);
            }
            release_value = false;
            created
        }
        _ => return Err(Status::INVALID_ARGUMENT),
    };
    // SAFETY: plane globals are live pointer variables; read them
    // for the lookup calls below.
    let (svc_plane, dt_plane) = unsafe {
        (
            core::ptr::read(core::ptr::addr_of!(gIOServicePlane)),
            core::ptr::read(core::ptr::addr_of!(gIODTPlane)),
        )
    };
    let (first, second) = if dt_first {
        (dt_plane, svc_plane)
    } else {
        (svc_plane, dt_plane)
    };
    let mut entry = murky_plane_lookup(&cpath, first);
    if entry.is_null() {
        entry = murky_plane_lookup(&cpath, second);
    }
    if entry.is_null() {
        if release_value {
            murky_release(obj);
        }
        return Err(Status::NOT_FOUND);
    }
    let set_prop: unsafe extern "C" fn(*mut c_void, *const i8, *mut c_void) -> bool =
        // SAFETY: slot 0x268 measured as setProperty(const char*, OSObject*).
        unsafe {
            core::mem::transmute::<
                u64,
                unsafe extern "C" fn(*mut c_void, *const i8, *mut c_void) -> bool,
            >(vcall_at(entry, SLOT_SET_PROPERTY))
        };
    // SAFETY: entry retained from fromPath; ckey NUL-terminated stack
    // storage; obj is a live retained value object for the call.
    let ok = unsafe { set_prop(entry, ckey.as_ptr().cast::<i8>(), obj) };
    murky_release(entry);
    if release_value {
        murky_release(obj);
    }
    if ok { Ok(()) } else { Err(Status::IO) }
}

/// Inner device-property sequence with plane/entry/prop lifetimes managed here.
#[cfg(not(feature = "host-mock"))]
#[allow(clippy::too_many_lines)] // one lookup+dispatch sequence; splitting hides entry lifetime
fn murky_device_property_inner(
    device_path: &str,
    key: &str,
    out: &mut [u8],
) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
    {
        use rilu_abi::Status;
        // Optional "Plane:path" prefix selects the plane; default is
        // IOService with IODeviceTree fallback (v1 selection rule).
        let (dt_first, path_part): (bool, &str) =
            if let Some(rest) = device_path.strip_prefix("IODeviceTree:") {
                (true, rest)
            } else if let Some(rest) = device_path.strip_prefix("IOService:") {
                (false, rest)
            } else {
                (false, device_path)
            };
        let mut cpath = [0u8; 257];
        let pb = path_part.as_bytes();
        if pb.len() > 256 || pb.contains(&0) {
            return Err(Status::INVALID_ARGUMENT);
        }
        if let Some(dst) = cpath.get_mut(..pb.len()) {
            dst.copy_from_slice(pb);
        }
        let mut ckey = [0u8; 257];
        let kb = key.as_bytes();
        if kb.len() > 256 || kb.contains(&0) {
            return Err(Status::INVALID_ARGUMENT);
        }
        if let Some(dst) = ckey.get_mut(..kb.len()) {
            dst.copy_from_slice(kb);
        }
        // SAFETY: plane globals are live pointer variables; read them
        // for the lookup calls below.
        let (svc_plane, dt_plane) = unsafe {
            (
                core::ptr::read(core::ptr::addr_of!(gIOServicePlane)),
                core::ptr::read(core::ptr::addr_of!(gIODTPlane)),
            )
        };
        let (first, second) = if dt_first {
            (dt_plane, svc_plane)
        } else {
            (svc_plane, dt_plane)
        };
        let mut entry = murky_plane_lookup(&cpath, first);
        if entry.is_null() {
            entry = murky_plane_lookup(&cpath, second);
        }
        if entry.is_null() {
            return Err(Status::NOT_FOUND);
        }
        // getProperty(key) via measured slot 85.
        let get_prop: unsafe extern "C" fn(*mut c_void, *const i8) -> *mut c_void =
                // SAFETY: slot 0x2b8 measured in golden Lilu for this signature.
                unsafe {
                    core::mem::transmute::<
                        u64,
                        unsafe extern "C" fn(*mut c_void, *const i8) -> *mut c_void,
                    >(vcall_at(entry, SLOT_GET_PROPERTY))
                };
        // SAFETY: entry is a live retained registry entry; ckey is
        // NUL-terminated stack storage for the call.
        let prop = unsafe { get_prop(entry, ckey.as_ptr().cast::<i8>()) };
        if prop.is_null() {
            murky_release(entry);
            return Err(Status::NOT_FOUND);
        }
        // Kind verification by vptr comparison against fresh probes:
        // OSData (existing path), then OSString, then OSNumber/OSBoolean
        // (8-byte little-endian value semantics). Other kinds fail closed.
        // SAFETY: prop is a live OSObject owned by entry; first qword is the vptr.
        let prop_vptr = unsafe { core::ptr::read(prop.cast::<*const u8>()) };
        let probe_src = [0u8; 1];
        // SAFETY: probe_src lives for the call; withBytes copies it.
        let probe = unsafe { cpp::osdata_with_bytes(probe_src.as_ptr().cast::<c_void>(), 1) };
        if probe.is_null() {
            murky_release(entry);
            return Err(Status::IO);
        }
        // SAFETY: probe is a live OSObject; first qword is the vptr.
        let data_vptr = unsafe { core::ptr::read(probe.cast::<*const u8>()) };
        murky_release(probe);
        if prop_vptr == data_vptr {
            let get_len: unsafe extern "C" fn(*mut c_void) -> u32 =
                // SAFETY: slot 0x140 measured as OSData::getLength.
                unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(*mut c_void) -> u32>(vcall_at(prop, SLOT_OSDATA_GET_LENGTH)) };
            // SAFETY: prop verified OSData above and owned by entry (alive).
            let len = unsafe { get_len(prop) };
            let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
            if len_usize > out.len() {
                murky_release(entry);
                return Ok(rilu_pristine::services::BackendRead::TooSmall(len_usize));
            }
            let get_bytes: unsafe extern "C" fn(*mut c_void) -> *const u8 =
                // SAFETY: slot 0x178 measured as OSData::getBytesNoCopy.
                unsafe {
                    core::mem::transmute::<
                        u64,
                        unsafe extern "C" fn(*mut c_void) -> *const u8,
                    >(vcall_at(prop, SLOT_OSDATA_GET_BYTES))
                };
            // SAFETY: prop verified OSData; bytes owned by prop/entry.
            let bytes = unsafe { get_bytes(prop) };
            if bytes.is_null() && len_usize > 0 {
                murky_release(entry);
                return Err(Status::IO);
            }
            if len_usize > 0 {
                // SAFETY: bytes points to len readable bytes owned by prop;
                // out is the caller's live writable buffer; copy before
                // releasing the entry that owns prop.
                unsafe { core::ptr::copy_nonoverlapping(bytes, out.as_mut_ptr(), len_usize) };
            }
            murky_release(entry);
            return Ok(rilu_pristine::services::BackendRead::Done(len_usize));
        }
        // OSString probe + read path.
        // SAFETY: c"p" is a static NUL-terminated literal for the call.
        let sprobe = unsafe { osstring_with_cstring(c"p".as_ptr()) };
        if !sprobe.is_null() {
            // SAFETY: sprobe is a live OSObject; first qword is the vptr.
            let svptr = unsafe { core::ptr::read(sprobe.cast::<*const u8>()) };
            murky_release(sprobe);
            if prop_vptr == svptr {
                let get_slen: unsafe extern "C" fn(*mut c_void) -> u32 =
                    // SAFETY: slot 0x130 derived OSString::getLength (see const doc).
                    unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(*mut c_void) -> u32>(vcall_at(prop, SLOT_OSSTRING_GET_LENGTH)) };
                // SAFETY: prop verified OSString above and owned by entry.
                let slen = unsafe { get_slen(prop) };
                let slen_usize = usize::try_from(slen).unwrap_or(usize::MAX);
                if slen_usize > out.len() {
                    murky_release(entry);
                    return Ok(rilu_pristine::services::BackendRead::TooSmall(slen_usize));
                }
                let get_cstr: unsafe extern "C" fn(*mut c_void) -> *const u8 =
                    // SAFETY: slot 0x148 derived OSString::getCStringNoCopy.
                    unsafe {
                        core::mem::transmute::<
                            u64,
                            unsafe extern "C" fn(*mut c_void) -> *const u8,
                        >(vcall_at(prop, SLOT_OSSTRING_GET_CSTR))
                    };
                // SAFETY: prop verified OSString; C string owned by prop/entry.
                let cbytes = unsafe { get_cstr(prop) };
                if cbytes.is_null() && slen_usize > 0 {
                    murky_release(entry);
                    return Err(Status::IO);
                }
                if slen_usize > 0 {
                    // SAFETY: cbytes points to slen readable bytes owned by
                    // prop; copy before releasing the owning entry.
                    unsafe { core::ptr::copy_nonoverlapping(cbytes, out.as_mut_ptr(), slen_usize) };
                }
                murky_release(entry);
                return Ok(rilu_pristine::services::BackendRead::Done(slen_usize));
            }
        }
        // OSNumber / OSBoolean probes: value64 slot is inherited at the
        // same index in both vtables (OSBoolean derives OSNumber).
        let mut is_number = false;
        // SAFETY: scalar arguments only; returns retained OSNumber or null.
        let nprobe = unsafe { osnumber_with_number(1, 64) };
        if !nprobe.is_null() {
            // SAFETY: nprobe is a live OSObject; first qword is the vptr.
            let nvptr = unsafe { core::ptr::read(nprobe.cast::<*const u8>()) };
            murky_release(nprobe);
            is_number = nvptr == prop_vptr;
        }
        // OSBoolean singleton identity/value: withBoolean returns
        // the kOSBooleanTrue/kOSBooleanFalse immortals. Their
        // probes are deliberately NOT released (releasing can drop
        // an immortal's refcount toward destruction — guest-crash
        // suspect on first dispatch), and their value is read by
        // pointer identity rather than a virtual call: the
        // inherited unsigned64BitValue slot call on a singleton
        // crashed the guest (DB-VAL64 localized).
        let mut bool_value: Option<u64> = None;
        if !is_number {
            // SAFETY: scalar argument only; returns retained OSBoolean or null.
            let btrue = unsafe { osboolean_with_boolean(true) };
            if !btrue.is_null() {
                // SAFETY: btrue is a live OSObject; first qword is the vptr.
                let bvptr = unsafe { core::ptr::read(btrue.cast::<*const u8>()) };
                if bvptr == prop_vptr {
                    if prop == btrue {
                        bool_value = Some(1);
                    } else {
                        // SAFETY: scalar argument only; kOSBooleanFalse singleton.
                        let bfalse = unsafe { osboolean_with_boolean(false) };
                        if !bfalse.is_null() && prop == bfalse {
                            bool_value = Some(0);
                        } else {
                            // Non-singleton OSBoolean (deserialization
                            // exotic): fall through to the slot call.
                            is_number = true;
                        }
                    }
                }
            }
        }
        if let Some(val) = bool_value {
            murky_release(entry);
            if out.len() < 8 {
                return Ok(rilu_pristine::services::BackendRead::TooSmall(8));
            }
            if let Some(dst) = out.get_mut(..8) {
                dst.copy_from_slice(&val.to_le_bytes());
            }
            return Ok(rilu_pristine::services::BackendRead::Done(8));
        }
        if is_number {
            let get64: unsafe extern "C" fn(*mut c_void) -> u64 =
                // SAFETY: slot 0x150 measured OSNumber::unsigned64BitValue.
                unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(*mut c_void) -> u64>(vcall_at(prop, SLOT_OSNUMBER_VALUE64)) };
            // SAFETY: prop verified OSNumber/OSBoolean above and owned by entry.
            let val = unsafe { get64(prop) };
            murky_release(entry);
            if out.len() < 8 {
                return Ok(rilu_pristine::services::BackendRead::TooSmall(8));
            }
            if let Some(dst) = out.get_mut(..8) {
                dst.copy_from_slice(&val.to_le_bytes());
            }
            return Ok(rilu_pristine::services::BackendRead::Done(8));
        }
        murky_release(entry);
        Err(Status::UNSUPPORTED)
    }
}

// EFI runtime-services call trampoline: a faithful port of Lilu's
// `performEfiCallAsm64` (`kern_efi_trampoline_x86_64.s`) to Intel
// syntax — loads MS-x64 argument registers from `pal_efi_registers`,
// copies the stack-argument block, calls the firmware function, and
// stores `rax` (status) back. No CR3/GDT switch: XNU keeps the EFI
// runtime region mapped in kernel space (`gPEEFIRuntimeServices`).
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
core::arch::global_asm!(
    ".globl _riluEfiCallAsm64",
    "_riluEfiCallAsm64:",
    "push rbp",
    "mov rbp, rsp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rsi",
    "push rcx",
    "sub rsp, 8",
    "sub rsp, rcx",
    "xor r8, r8",
    "1:",
    "mov rax, qword ptr [rdx + r8]",
    "mov qword ptr [rsp + r8], rax",
    "add r8, 8",
    "cmp r8, rcx",
    "jne 1b",
    "mov rcx, qword ptr [rsi]",
    "mov rdx, qword ptr [rsi + 8]",
    "mov r8, qword ptr [rsi + 16]",
    "mov r9, qword ptr [rsi + 24]",
    "mov rax, qword ptr [rsi + 32]",
    "call rdi",
    "mov rsi, qword ptr [rbp - 48]",
    "mov qword ptr [rsi + 32], rax",
    "mov rcx, qword ptr [rbp - 56]",
    "add rsp, rcx",
    "add rsp, 8",
    "pop rcx",
    "pop rsi",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "leave",
    "ret",
);

#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
unsafe extern "C" {
    /// MS-x64-ABI firmware call shim (see trampoline above).
    fn riluEfiCallAsm64(
        func: u64,
        regs: *mut EfiRegs,
        stack_contents: *const u64,
        stack_size: usize,
    );
}

/// `pal_efi_registers` layout (Lilu `kern_efi.cpp`).
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
#[repr(C)]
struct EfiRegs {
    rcx: u64,
    rdx: u64,
    r8: u64,
    r9: u64,
    rax: u64,
}

/// Serializes firmware runtime calls from our side (`AppleEFIRuntime`
/// takes its own lock; Lilu accepts the same residual race — see its
/// `get()` comment. We at least never call firmware concurrently
/// with ourselves).
#[cfg(not(feature = "host-mock"))]
static EFI_LOCK: SpinLock<()> = SpinLock::new(());

/// EFI status codes (UEFI spec: error bit | code).
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
const EFI_BUFFER_TOO_SMALL: u64 = 0x8000_0000_0000_0005;
/// See `EFI_BUFFER_TOO_SMALL`.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
const EFI_NOT_FOUND: u64 = 0x8000_0000_0000_000E;
/// `EFI_RUNTIME_SERVICES.GetVariable` byte offset (24-byte table
/// header + 6 preceding function pointers, `pexpert/i386/efi.h`).
#[cfg(not(feature = "host-mock"))]
const EFI_GET_VARIABLE_OFFSET: usize = 72;
/// `EFI_GLOBAL_VARIABLE_GUID` (8BE4DF61-93CA-11D2-AA0D-00E098032B8C),
/// little-endian field encoding.
#[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
const EFI_GLOBAL_VARIABLE_GUID: [u8; 16] = [
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C,
];

/// EFI backend over the firmware runtime-services table (read-only).
/// Thread context only: the trampoline switches to the firmware
/// calling convention on the caller's stack; callers hold no spinlock
/// (our own `EFI_LOCK` serializes firmware entry).
#[derive(Debug, Clone, Copy)]
pub struct MurkyEfiBackend;

impl rilu_pristine::services::EfiBackend for MurkyEfiBackend {
    fn variable(
        &self,
        name: &str,
        out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        #[cfg(feature = "host-mock")]
        {
            let _ = (name, out);
            Err(rilu_abi::Status::UNSUPPORTED)
        }
        #[cfg(not(feature = "host-mock"))]
        {
            murky_efi_variable(name, out)
        }
    }
}

/// Inner EFI variable read (real kernel path).
#[cfg(not(feature = "host-mock"))]
fn murky_efi_variable(
    name: &str,
    out: &mut [u8],
) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
    use rilu_abi::Status;
    // SAFETY: EFI globals are kernel-owned pointer variables; null when
    // the boot did not come up through EFI (or pre-ExitBootServices setup).
    let (system_table, runtime) = unsafe {
        (
            core::ptr::read(core::ptr::addr_of!(gPEEFISystemTable)),
            core::ptr::read(core::ptr::addr_of!(gPEEFIRuntimeServices)),
        )
    };
    if system_table.is_null() || runtime.is_null() {
        return Err(Status::UNSUPPORTED);
    }
    // SAFETY: runtime is the live EFI_RUNTIME_SERVICES table; GetVariable
    // is the pointer at byte offset 72 (header-verified in efi.h).
    let func = unsafe {
        core::ptr::read_unaligned(
            runtime
                .cast::<u8>()
                .add(EFI_GET_VARIABLE_OFFSET)
                .cast::<u64>(),
        )
    };
    if func == 0 {
        return Err(Status::UNSUPPORTED);
    }
    // Name -> UTF-16LE (with surrogate pairs), bounded.
    let mut name16 = [0u16; 130];
    let mut units = 0usize;
    for ch in name.chars() {
        let cp = ch as u32;
        let pair: [u32; 2] = if cp < 0x1_0000 {
            [cp, u32::MAX]
        } else {
            let v = cp.saturating_sub(0x1_0000);
            [
                0xD800u32.saturating_add(v >> 10),
                0xDC00u32.saturating_add(v & 0x3FF),
            ]
        };
        for unit in pair {
            if unit == u32::MAX {
                continue;
            }
            let Some(slot) = name16.get_mut(units) else {
                return Err(Status::INVALID_ARGUMENT);
            };
            *slot = u16::try_from(unit).unwrap_or(0);
            units = units.saturating_add(1);
        }
    }
    let _guard = EFI_LOCK.lock();
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = &out;
        Err(Status::UNSUPPORTED)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut attr: u32 = 0;
        let mut size = u64::try_from(out.len()).unwrap_or(u64::MAX);
        let mut regs = EfiRegs {
            rcx: name16.as_ptr() as u64,
            rdx: EFI_GLOBAL_VARIABLE_GUID.as_ptr() as u64,
            r8: core::ptr::addr_of_mut!(attr) as u64,
            r9: core::ptr::addr_of_mut!(size) as u64,
            rax: 0,
        };
        let stack_args: [u64; 6] = [0, 0, 0, 0, out.as_mut_ptr() as u64, 0];
        // SAFETY: func is firmware GetVariable in the mapped runtime table;
        // regs/stack_args point to live stack storage for the call; the
        // trampoline preserves callee-saved registers and restores rsp.
        // Firmware writes status into regs.rax (trampoline stores it back).
        unsafe {
            riluEfiCallAsm64(
                func,
                &raw mut regs,
                stack_args.as_ptr(),
                core::mem::size_of_val(&stack_args),
            );
        }
        match regs.rax {
            0 => {
                let written = usize::try_from(size).unwrap_or(usize::MAX);
                if written > out.len() {
                    Ok(rilu_pristine::services::BackendRead::TooSmall(written))
                } else {
                    Ok(rilu_pristine::services::BackendRead::Done(written))
                }
            }
            EFI_BUFFER_TOO_SMALL => {
                let required = usize::try_from(size).unwrap_or(usize::MAX);
                Ok(rilu_pristine::services::BackendRead::TooSmall(required))
            }
            EFI_NOT_FOUND => Err(Status::NOT_FOUND),
            _ => Err(Status::IO),
        }
    }
}

/// NVRAM backend over the IODTNVRAM entry (`/options` in the
/// `IODeviceTree` plane, Lilu `kern_nvram.cpp` pattern): variables are
/// `OSData` properties of that entry, read through the same measured
/// vtable machinery as the device backend. Falls back to `/chosen`
/// (guest evidence: `OpenCore` preloads variables there while
/// `/options` is unpopulated at Phase B). Writes use the measured
/// `setProperty` slot (disp `0x268`); the policy gate
/// (`rilu.nvram=1` + allowlist) is enforced in `rilu-hack` above.
#[derive(Debug, Clone, Copy)]
pub struct MurkyNvramBackend;

impl rilu_pristine::services::NvramBackend for MurkyNvramBackend {
    fn get(
        &self,
        name: &str,
        out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        #[cfg(feature = "host-mock")]
        {
            let _ = (name, out);
            Err(rilu_abi::Status::UNSUPPORTED)
        }
        #[cfg(not(feature = "host-mock"))]
        {
            // /options is the platform source (real HW); /chosen is the
            // boot preloader's mirror (OpenCore VM evidence: /options
            // unpopulated at Phase B, /chosen boot-args present).
            match murky_device_property_inner("IODeviceTree:/options", name, out) {
                // NOT_FOUND: var/entry absent there. UNSUPPORTED: present
                // but non-OSData on /options (guest evidence: string-typed
                // boot-args prop) — /chosen carries the OSData mirror.
                Err(rilu_abi::Status::NOT_FOUND | rilu_abi::Status::UNSUPPORTED) => {
                    murky_device_property_inner("IODeviceTree:/chosen", name, out)
                }
                other => other,
            }
        }
    }
    fn set(&self, name: &str, value: &[u8]) -> Result<(), rilu_abi::Status> {
        #[cfg(feature = "host-mock")]
        {
            let _ = (name, value);
            Err(rilu_abi::Status::UNSUPPORTED)
        }
        #[cfg(not(feature = "host-mock"))]
        {
            murky_nvram_set(name, value)
        }
    }
}

/// Inner NVRAM write: `OSData::withBytes(value)` →
/// `entry->setProperty(name, data)` on `/options` (fallback
/// `/chosen`), the Lilu `NVStorage::write` shape. Thread context.
#[cfg(not(feature = "host-mock"))]
fn murky_nvram_set(name: &str, value: &[u8]) -> Result<(), rilu_abi::Status> {
    use rilu_abi::Status;
    // SAFETY: plane global read per device-backend contract.
    let dt_plane = unsafe { core::ptr::read(core::ptr::addr_of!(gIODTPlane)) };
    if dt_plane.is_null() {
        return Err(Status::UNSUPPORTED);
    }
    let mut ckey = [0u8; 257];
    let kb = name.as_bytes();
    if kb.len() > 256 || kb.contains(&0) {
        return Err(Status::INVALID_ARGUMENT);
    }
    if let Some(dst) = ckey.get_mut(..kb.len()) {
        dst.copy_from_slice(kb);
    }
    let len_u32 = u32::try_from(value.len()).map_err(|_| Status::INVALID_ARGUMENT)?;
    // SAFETY: withBytes copies `value` (live for the call); returns a
    // retained OSData (released below on every path).
    let data = unsafe { cpp::osdata_with_bytes(value.as_ptr().cast::<c_void>(), len_u32) };
    if data.is_null() {
        return Err(Status::IO);
    }
    let mut entry_seen = false;
    let mut ok = false;
    // /options is the platform source (Lilu NVStorage::write shape);
    // guest evidence: its setProperty refused boot-args (returned
    // false) in the OpenCore VM while /chosen accepts the write.
    for path in [b"/options\0".as_slice(), b"/chosen\0".as_slice()] {
        let entry = murky_plane_lookup(path, dt_plane);
        if entry.is_null() {
            continue;
        }
        entry_seen = true;
        let set_prop: unsafe extern "C" fn(*mut c_void, *const i8, *mut c_void) -> bool =
            // SAFETY: slot 0x268 measured as setProperty(const char*, OSObject*).
            unsafe {
                core::mem::transmute::<
                    u64,
                    unsafe extern "C" fn(*mut c_void, *const i8, *mut c_void) -> bool,
                >(vcall_at(entry, SLOT_SET_PROPERTY))
            };
        // SAFETY: entry retained from fromPath; ckey NUL-terminated stack
        // storage; data is a live retained OSData for the call.
        ok = unsafe { set_prop(entry, ckey.as_ptr().cast::<i8>(), data) };
        murky_release(entry);
        if ok {
            break;
        }
    }
    murky_release(data);
    if ok {
        Ok(())
    } else if entry_seen {
        Err(Status::IO)
    } else {
        Err(Status::NOT_FOUND)
    }
}

/// File backend over the vnode KPI (Lilu `kern_file.cpp` pattern).
///
/// Thread context only: `vnode_lookup`/`VNOP_READ` may sleep. Callers
/// (hack service layer) hold no spinlock across this call. The relative
/// config-root path is resolved against `/` here — the policy layer has
/// already forbidden `..`/absolute escapes, so the join cannot escape
/// the root.
#[derive(Debug, Clone, Copy)]
pub struct MurkyFileBackend;

/// Map a BSD errno from the vnode KPI to an ABI `Status`.
#[cfg(not(feature = "host-mock"))]
fn errno_status(errno: i32) -> rilu_abi::Status {
    match errno {
        // ENOENT / ENOTDIR: missing file or missing path component.
        2 | 20 => rilu_abi::Status::NOT_FOUND,
        _ => rilu_abi::Status::IO,
    }
}

/// Read up to `dest.len()` bytes at `offset` via a fresh kernel `uio`.
/// Returns the byte count (short at EOF). Thread context only (may sleep).
#[cfg(not(feature = "host-mock"))]
fn vfs_read_at(
    vp: *mut c_void,
    ctx: *mut c_void,
    offset: i64,
    dest: *mut u8,
    len: usize,
) -> Result<usize, rilu_abi::Status> {
    use rilu_abi::Status;
    if len == 0 {
        return Ok(0);
    }
    // SAFETY: UIO_SYSSPACE (2) + UIO_READ (0) per bsd/sys/uio.h; fresh
    // one-iovec vector for this read.
    let uio = unsafe { uio_create(1, offset, 2, 0) };
    if uio.is_null() {
        return Err(Status::NO_MEMORY);
    }
    // SAFETY: dest..dest+len is the caller's live writable buffer for the
    // call; uio_addiov records it for VNOP_READ consumption below.
    let err = unsafe { uio_addiov(uio, dest as usize as u64, len as u64) };
    if err != 0 {
        // SAFETY: uio from uio_create above, freed exactly once here.
        unsafe { uio_free(uio) };
        return Err(errno_status(err));
    }
    let mut failure: Option<Status> = None;
    // SAFETY: uio from uio_create above; resid is a plain query.
    let mut resid = unsafe { uio_resid(uio) };
    while resid > 0 {
        // SAFETY: vp is a looked-up vnode (iocount held by caller), uio is
        // live and owned here, ctx is the caller's fresh vfs context.
        let err = unsafe { VNOP_READ(vp, uio, 0, ctx) };
        if err != 0 {
            failure = Some(errno_status(err));
            break;
        }
        // SAFETY: uio still live; query residual after the read.
        let next = unsafe { uio_resid(uio) };
        if next < 0 {
            failure = Some(Status::IO);
            break;
        }
        if next == resid {
            break; // EOF / no progress: short read.
        }
        resid = next;
    }
    // SAFETY: uio from uio_create above, freed exactly once on every path.
    unsafe { uio_free(uio) };
    if let Some(e) = failure {
        return Err(e);
    }
    // SAFETY: resid is within [0, len] by uio contract (initially len,
    // only decreased by VNOP_READ); checked conversion guards the rest.
    let done = i64::try_from(len)
        .ok()
        .and_then(|total| total.checked_sub(resid))
        .and_then(|d| usize::try_from(d).ok())
        .ok_or(Status::IO)?;
    Ok(done)
}

/// Host-mock stub for [`read_file_at`].
/// # Errors
/// Always `UNSUPPORTED` under host-mock.
#[cfg(feature = "host-mock")]
pub fn read_file_at(
    _path: &core::ffi::CStr,
    _offset: i64,
    _out: &mut [u8],
) -> Result<usize, rilu_abi::Status> {
    Err(rilu_abi::Status::UNSUPPORTED)
}

/// Read up to `out.len()` bytes at `offset` from an absolute path
/// via the vnode KPI. Thread context only (may sleep). Returns
/// bytes read (short at EOF). Groundwork for dyld cache parsing
/// (ABI 1.1): internal host use, not exposed to plugins directly.
/// # Errors
/// `INVALID_ARGUMENT` (negative offset), `NOT_FOUND`/`IO` from
/// the vnode KPI, `NO_MEMORY` (uio creation).
#[cfg(not(feature = "host-mock"))]
pub fn read_file_at(
    path: &core::ffi::CStr,
    offset: i64,
    out: &mut [u8],
) -> Result<usize, rilu_abi::Status> {
    use rilu_abi::Status;
    if offset < 0 {
        return Err(Status::INVALID_ARGUMENT);
    }
    // SAFETY: NULL template = running thread's context (Lilu pattern).
    let ctx = unsafe { vfs_context_create(core::ptr::null_mut()) };
    if ctx.is_null() {
        return Err(Status::IO);
    }
    let mut vp: *mut c_void = core::ptr::null_mut();
    // SAFETY: path is caller-provided NUL-terminated storage valid for
    // the call; vp receives a looked-up vnode (iocount) on success.
    let err = unsafe { vnode_lookup(path.as_ptr(), 0, &raw mut vp, ctx) };
    if err != 0 || vp.is_null() {
        // SAFETY: ctx from vfs_context_create above; released once.
        unsafe { vfs_context_rele(ctx) };
        return Err(if err != 0 {
            errno_status(err)
        } else {
            Status::IO
        });
    }
    let result = vfs_read_at(vp, ctx, offset, out.as_mut_ptr(), out.len());
    // SAFETY: vp iocount from the successful lookup; dropped once.
    unsafe { vnode_put(vp) };
    // SAFETY: ctx from vfs_context_create above; released once after
    // the vnode drop (Lilu ordering).
    unsafe { vfs_context_rele(ctx) };
    result
}

impl rilu_pristine::services::FileBackend for MurkyFileBackend {
    fn read(
        &self,
        path: &str,
        out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        #[cfg(feature = "host-mock")]
        {
            let _ = (path, out);
            Err(rilu_abi::Status::UNSUPPORTED)
        }
        #[cfg(not(feature = "host-mock"))]
        {
            use rilu_abi::Status;
            // Join onto `/` in a bounded stack buffer (policy already
            // bounds the path at 256 bytes and forbids NUL/`..`).
            let mut cpath = [0u8; 258];
            if let Some(first) = cpath.first_mut() {
                *first = b'/';
            }
            let bytes = path.as_bytes();
            if bytes.len() > 256 || bytes.contains(&0) {
                return Err(Status::INVALID_ARGUMENT);
            }
            let Some(dst) = cpath.get_mut(1..1usize.checked_add(bytes.len()).unwrap_or(0)) else {
                return Err(Status::INVALID_ARGUMENT);
            };
            dst.copy_from_slice(bytes);
            // SAFETY: NULL template = running thread's context (Lilu pattern).
            let ctx = unsafe { vfs_context_create(core::ptr::null_mut()) };
            if ctx.is_null() {
                return Err(Status::IO);
            }
            let mut vp: *mut c_void = core::ptr::null_mut();
            // SAFETY: cpath is NUL-terminated stack storage for the call;
            // vp receives a looked-up vnode (iocount) or stays null.
            let err = unsafe { vnode_lookup(cpath.as_ptr().cast::<c_char>(), 0, &raw mut vp, ctx) };
            if err != 0 || vp.is_null() {
                // SAFETY: ctx from vfs_context_create above; released once.
                unsafe { vfs_context_rele(ctx) };
                return Err(if err != 0 {
                    errno_status(err)
                } else {
                    Status::IO
                });
            }
            let result = murky_file_read_inner(vp, ctx, out);
            // SAFETY: vp iocount from the successful lookup; dropped once.
            unsafe { vnode_put(vp) };
            // SAFETY: ctx from vfs_context_create above; released once,
            // after the vnode drop (Lilu ordering).
            unsafe { vfs_context_rele(ctx) };
            result
        }
    }
}

/// Inner read sequence for [`MurkyFileBackend`] with vnode/context held.
#[cfg(not(feature = "host-mock"))]
fn murky_file_read_inner(
    vp: *mut c_void,
    ctx: *mut c_void,
    out: &mut [u8],
) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
    use rilu_abi::Status;
    let n = vfs_read_at(vp, ctx, 0, out.as_mut_ptr(), out.len())?;
    if n < out.len() {
        return Ok(rilu_pristine::services::BackendRead::Done(n));
    }
    // Buffer full (or empty): probe one more byte to distinguish an exact
    // fit from a too-small buffer.
    let mut probe = [0u8; 1];
    let extra = vfs_read_at(
        vp,
        ctx,
        i64::try_from(out.len()).unwrap_or(i64::MAX),
        probe.as_mut_ptr(),
        1,
    )?;
    if extra == 0 {
        return Ok(rilu_pristine::services::BackendRead::Done(n));
    }
    // File is larger than the buffer: count its exact size by chunked
    // reads (bounded scratch, bounded total) and report TooSmall.
    let mut total = u64::try_from(out.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut scratch: alloc::vec::Vec<u8, KernelAlloc> = alloc::vec::Vec::new_in(KernelAlloc);
    scratch
        .try_reserve_exact(64 * 1024)
        .map_err(|_| Status::NO_MEMORY)?;
    scratch.resize(64 * 1024, 0);
    loop {
        let offset = i64::try_from(total).map_err(|_| Status::IO)?;
        let got = vfs_read_at(vp, ctx, offset, scratch.as_mut_ptr(), scratch.len())?;
        if got == 0 {
            break;
        }
        total = total
            .checked_add(u64::try_from(got).unwrap_or(0))
            .ok_or(Status::IO)?;
        if total > 256 * 1024 * 1024 {
            break; // lower-bound required size; avoids unbounded counting
        }
    }
    Ok(rilu_pristine::services::BackendRead::TooSmall(
        usize::try_from(total).unwrap_or(usize::MAX),
    ))
}

/// Invoke `on_kext_unloaded` (signature `(u32, u64) -> Status`).
///
/// # Safety
/// Same station contract as [`call_status_callback`].
#[must_use]
pub fn call_kext_unloaded_callback(addr: u64, token: u32, kext_id: u64) -> rilu_abi::Status {
    if addr == 0 {
        return rilu_abi::Status::UNSUPPORTED;
    }
    let f: unsafe extern "C" fn(u32, u64) -> rilu_abi::Status =
        // SAFETY: caller contract on `addr`.
        unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(u32, u64) -> rilu_abi::Status>(addr) };
    // SAFETY: caller contract on `addr`.
    unsafe { f(token, kext_id) }
}

// ---- COM1 serial marker (VM evidence channel) --------------------------------

/// Write bytes to COM1 (0x3f8) if the UART is present.
/// No-op on host-mock and non-`x86_64` hosts (the kext target is `x86_64`).
pub fn serial_write(bytes: &[u8]) {
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        // SAFETY: port I/O to the well-known COM1 base; THR-empty polling
        // via LSR guarantees we never write over unread data. Bounded spins.
        unsafe {
            for &b in bytes {
                let mut spins = 0u32;
                loop {
                    let lsr: u32;
                    core::arch::asm!("in al, dx", in("dx") 0x3fd_u16, out("eax") lsr, options(nomem, nostack));
                    if lsr & 0x20 != 0 || spins > 100_000 {
                        break;
                    }
                    core::hint::spin_loop();
                    spins = spins.wrapping_add(1);
                }
                core::arch::asm!("out dx, al", in("dx") 0x3f8_u16, in("eax") u32::from(b), options(nomem, nostack));
            }
        }
    }
    #[cfg(not(all(not(feature = "host-mock"), target_arch = "x86_64")))]
    {
        let _ = bytes;
    }
}

/// Address of the kernel's `_kmod` list-head variable (in kernel data,
/// mapped and readable; used as the scan anchor for the kernel header).
#[must_use]
pub fn kmod_var_addr() -> u64 {
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        core::ptr::addr_of!(kmod).expose_provenance() as u64
    }
    #[cfg(not(all(not(feature = "host-mock"), target_arch = "x86_64")))]
    {
        0
    }
}

/// Caller contract: `addr` must be a mapped, readable kernel address.
/// (Safe wrapper by murky-boundary convention; see `validated_slice`.)
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[must_use]
pub fn read_qword(addr: u64) -> u64 {
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        // SAFETY: per caller contract.
        unsafe { core::ptr::read_volatile(addr as *const u64) }
    }
    #[cfg(not(all(not(feature = "host-mock"), target_arch = "x86_64")))]
    {
        let _ = addr;
        0
    }
}
