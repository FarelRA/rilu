//! Rilu plugin ABI v1 — leaf C-layout types.
//!
//! Normative source: `docs/src/reference/abi.md` (ADR-0002, ADR-0010). If this
//! crate and that document disagree, the document wins until both are fixed
//! and the version is bumped.
//!
//! This crate is `no_std`, contains no `unsafe`, and has no dependencies. It
//! only defines layouts, constants, and pure scalar validation that never
//! dereferences a [`StrRef`]/[`SliceRef`] pointer: constructing a slice from
//! a raw pointer is the caller's audited `unsafe` step (see `rilu-murky` and
//! `rilu-plugin-sys`), so byte-content validation lives on the kernel side.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// ABI major version. A major mismatch is a link/load failure (the plugin
/// imports `RILU_HOST_API_V2`, which a v1 host does not export).
pub const RILU_ABI_MAJOR: u16 = 1;
/// ABI minor version. Append-only within 1.x.
pub const RILU_ABI_MINOR: u16 = 12;

/// The ABI version this crate describes.
pub const RILU_ABI_VERSION: AbiVersion = AbiVersion {
    major: RILU_ABI_MAJOR,
    minor: RILU_ABI_MINOR,
};

/// Maximum bytes in a manifest string (`abi.md` §2.1).
pub const MAX_STR: u64 = 4096;
/// Maximum bytes in a boot-arg name (`abi.md` §2.1).
pub const MAX_BOOT_ARG_NAME: u64 = 256;
/// Maximum declared kext dependencies (`abi.md` §2.2).
pub const MAX_DEPENDENCIES: u64 = 64;
/// Maximum disable args (`abi.md` §2.2).
pub const MAX_DISABLE_ARGS: u64 = 16;
/// Maximum expected/replacement patch bytes (`abi.md` §2.2).
pub const MAX_PATCH_BYTES: u64 = 4096;

/// Device property value kinds for `DeviceApiV1::set_property`
/// (@since 1.5): `DATA` (`OSData` bytes in the slice), `STRING`
/// (`OSString` from slice bytes), `NUMBER` (`number` arg, 64-bit),
/// `BOOL` (`number != 0`, `OSBoolean` singleton).
pub const DEVICE_VALUE_DATA: u32 = 0;
/// See [`DEVICE_VALUE_DATA`].
pub const DEVICE_VALUE_STRING: u32 = 1;
/// See [`DEVICE_VALUE_DATA`].
pub const DEVICE_VALUE_NUMBER: u32 = 2;
/// See [`DEVICE_VALUE_DATA`].
pub const DEVICE_VALUE_BOOL: u32 = 3;
/// Maximum byte payload for a device property write (ABI 1.5).
pub const MAX_DEVICE_VALUE_BYTES: u64 = 4096;
/// Maximum patch description bytes (`abi.md` §7.5).
pub const MAX_PATCH_DESCRIPTION: u64 = 128;

/// XNU `kmod_info_t` version (`mach/kmod.h`).
pub const KMOD_INFO_VERSION: i32 = 1;
/// `kern_return_t` success.
pub const KERN_SUCCESS: i32 = 0;
/// `kern_return_t` failure: `kmod_stop` refuses unload with live patches.
pub const KERN_FAILURE: i32 = 5;

// ---- Capability bits (abi.md §6) -------------------------------------------

/// Patch kernel text/data.
pub const CAP_KERNEL_PATCH: u64 = 1 << 0;
/// Patch kext text/data.
pub const CAP_KEXT_PATCH: u64 = 1 << 1;
/// Receive declared kext load/unload events.
pub const CAP_KEXT_WATCH: u64 = 1 << 2;
/// Resolve symbols and perform bounded reads.
pub const CAP_SYMBOL_READ: u64 = 1 << 3;
/// Reserved for ABI 1.1 (user patching). Requesting it in v1: `UNSUPPORTED`.
pub const CAP_USER_PATCH_RESERVED: u64 = 1 << 4;
/// Reserved for ABI 1.1 (process events). Requesting it in v1: `UNSUPPORTED`.
pub const CAP_PROCESS_EVENTS_RESERVED: u64 = 1 << 5;
/// Read `IORegistry` device properties.
pub const CAP_DEVICE_INFO: u64 = 1 << 6;
/// Read-only EFI runtime variables.
pub const CAP_EFI_RUNTIME: u64 = 1 << 7;
/// Read allowlisted NVRAM variables.
pub const CAP_NVRAM_READ: u64 = 1 << 8;
/// Write allowlisted NVRAM variables (also needs `rilu.nvram=1` policy).
pub const CAP_NVRAM_WRITE: u64 = 1 << 9;
/// Read files from the Rilu config root (1 MiB max).
pub const CAP_FILE_READ: u64 = 1 << 10;
/// Read boot arguments.
pub const CAP_BOOT_ARGS: u64 = 1 << 11;

/// Every capability bit defined in ABI 1.0 (bits 0–11). Bits 12–63 are
/// reserved; setting one is `INVALID_ARGUMENT`.
pub const CAP_KNOWN_MASK: u64 = (1 << 12) - 1;
/// Capabilities a v1 host implements (bits 4/5 are reserved for ABI 1.1).
pub const CAP_V1_IMPLEMENTED_MASK: u64 =
    CAP_KNOWN_MASK & !CAP_USER_PATCH_RESERVED & !CAP_PROCESS_EVENTS_RESERVED;

/// Run mode: normal boot.
pub const RUN_MODE_NORMAL: u32 = 1;
/// Run mode: recovery/installer.
pub const RUN_MODE_RECOVERY: u32 = 2;
/// Run mode: safe mode.
pub const RUN_MODE_SAFE: u32 = 4;
/// All run-mode bits defined in ABI 1.0.
pub const RUN_MODES_KNOWN_MASK: u32 = RUN_MODE_NORMAL | RUN_MODE_RECOVERY | RUN_MODE_SAFE;

/// `KextDependencyV1::flags` bit 0: dependency is required.
pub const DEP_REQUIRED: u32 = 1 << 0;
/// `KextDependencyV1::flags` bit 1: host must verify the expected UUID.
pub const DEP_REQUIRE_UUID: u32 = 1 << 1;
/// `KextDependencyV1::flags` bit 2: watch for unload.
pub const DEP_WATCH_UNLOAD: u32 = 1 << 2;
/// All dependency flag bits defined in ABI 1.0.
pub const DEP_KNOWN_MASK: u32 = DEP_REQUIRED | DEP_REQUIRE_UUID | DEP_WATCH_UNLOAD;

/// `PatchRequestV1::kind` 0: byte replacement.
pub const PATCH_KIND_BYTES: u32 = 0;
/// `PatchRequestV1::kind` 1: pointer-to-symbol (8-byte data).
pub const PATCH_KIND_POINTER: u32 = 1;
/// `PatchRequestV1::kind` 2: 5-byte relative jump to a symbol.
pub const PATCH_KIND_JUMP: u32 = 2;
/// `PatchRequestV1::kind` 3: NOP fill.
pub const PATCH_KIND_NOP: u32 = 3;
/// `PatchRequestV1::kind` 4: single-byte fill.
pub const PATCH_KIND_FILL: u32 = 4;

/// `PatchRequestV1::target_kind` 0: target is a resolved symbol.
pub const PATCH_TARGET_SYMBOL: u32 = 0;
/// `PatchRequestV1::target_kind` 1: target is in a kext (`KextId`).
pub const PATCH_TARGET_KEXT: u32 = 1;

/// Log level: error.
pub const LEVEL_ERROR: u32 = 0;
/// Log level: warning.
pub const LEVEL_WARN: u32 = 1;
/// Log level: info.
pub const LEVEL_INFO: u32 = 2;
/// Log level: debug.
pub const LEVEL_DEBUG: u32 = 3;
/// Log level: trace.
pub const LEVEL_TRACE: u32 = 4;

/// XNU `kmod_info_t` layout (`mach/kmod.h` uses `#pragma pack(4)`).
/// `address`/`size`/`hdr_size` are overwritten by `kxld` at load
/// (`kxld_object.c: populate_kmod_info`); the real-kext convention is
/// `reference_count = -1` and zeroed address fields.
#[repr(C, packed(4))]
#[derive(Debug)]
pub struct KmodInfo {
    /// Next kmod in the kernel list (owned by XNU after load).
    pub next: *mut KmodInfo,
    /// Must be [`KMOD_INFO_VERSION`].
    pub info_version: i32,
    /// Kmod id (0 until assigned by the kernel).
    pub id: u32,
    /// NUL-terminated kext name.
    pub name: [u8; 64],
    /// NUL-terminated kext version.
    pub version: [u8; 64],
    /// Reference count (-1 is the real-kext convention).
    pub reference_count: i32,
    /// Reference list (unused, null).
    pub reference_list: *mut core::ffi::c_void,
    /// Load address (written by `kxld`).
    pub address: usize,
    /// Load size (written by `kxld`).
    pub size: usize,
    /// Header size (written by `kxld`).
    pub hdr_size: usize,
    /// Start function.
    pub start: unsafe extern "C" fn(*mut KmodInfo, *mut core::ffi::c_void) -> i32,
    /// Stop function.
    pub stop: unsafe extern "C" fn(*mut KmodInfo, *mut core::ffi::c_void) -> i32,
}

/// Semantic ABI version (`@since 1.0`, append-only shape).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AbiVersion {
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
}

impl AbiVersion {
    /// Host acceptance rule (`abi.md` §3): same major, plugin minor not newer
    /// than the host's.
    #[must_use]
    pub const fn is_compatible_with(self, host: AbiVersion) -> bool {
        self.major == host.major && self.minor <= host.minor
    }
}

/// Common prefix of every sub-table (`abi.md` §7).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableHeader {
    /// Full table size in bytes (@since 1.0).
    pub size: u32,
    /// Table ABI version (@since 1.0).
    pub abi: AbiVersion,
}

/// Non-owning UTF-8 view, not NUL-terminated (`@since 1.0`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StrRef {
    /// Pointer to bytes; null exactly when `len == 0`.
    pub ptr: *const u8,
    /// Byte length.
    pub len: u64,
}

impl StrRef {
    /// The canonical empty string `{ null, 0 }`.
    pub const EMPTY: Self = Self {
        ptr: core::ptr::null(),
        len: 0,
    };

    /// `true` when this is the canonical empty shape.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.ptr.is_null()
    }

    /// Shape check that never dereferences `ptr`: null-iff-empty and the
    /// length bound. Byte-content validation is the kernel side's job after
    /// it constructs a slice (`abi.md` §2.1).
    #[must_use]
    pub const fn shape_valid(self, max_len: u64) -> bool {
        self.ptr.is_null() == (self.len == 0) && self.len <= max_len
    }
}

/// Non-owning slice view; `len` is an element count, not bytes (`@since 1.0`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SliceRef<T> {
    /// Pointer to elements; null exactly when `len == 0`.
    pub ptr: *const T,
    /// Element count.
    pub len: u64,
}

impl<T> SliceRef<T> {
    /// The canonical empty slice `{ null, 0 }`.
    pub const EMPTY: Self = Self {
        ptr: core::ptr::null(),
        len: 0,
    };

    /// Shape check that never dereferences `ptr`: null-iff-empty, the item
    /// bound, and `len * size_of::<T>()` must not overflow.
    // Literal divisors only, in an overflow guard: the division itself
    // cannot overflow or divide by zero.
    #[allow(clippy::integer_division)]
    #[must_use]
    pub const fn shape_valid(self, max_items: u64) -> bool {
        if self.ptr.is_null() != (self.len == 0) || self.len > max_items {
            return false;
        }
        // Overflow check without arithmetic side effects or casts. Only the
        // element sizes that occur in ABI 1.0 are accepted; anything else
        // fails closed.
        match core::mem::size_of::<T>() {
            0 | 1 => true,
            2 => self.len <= u64::MAX / 2,
            4 => self.len <= u64::MAX / 4,
            8 => self.len <= u64::MAX / 8,
            16 => self.len <= u64::MAX / 16,
            64 => self.len <= u64::MAX / 64,
            _ => false,
        }
    }
}

/// Status code (`@since 1.0`). A transparent newtype, never an enum: unknown
/// values from a newer plugin must not be UB (`abi.md` §3).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status(pub u32);

impl Status {
    /// Success.
    pub const OK: Self = Self(0);
    /// Null/length/UTF-8/alignment/size violation.
    pub const INVALID_ARGUMENT: Self = Self(1);
    /// Capability/function not compiled in or not available.
    pub const UNSUPPORTED: Self = Self(2);
    /// Symbol/kext/image/file/variable not found.
    pub const NOT_FOUND: Self = Self(3);
    /// Allocation failed.
    pub const NO_MEMORY: Self = Self(4);
    /// Lock/reentrancy/live patches prevent the operation.
    pub const BUSY: Self = Self(5);
    /// Callback ran in an unsupported context.
    pub const WRONG_CONTEXT: Self = Self(6);
    /// Registration window closed.
    pub const TOO_LATE: Self = Self(7);
    /// ABI/OS/kext version mismatch.
    pub const INCOMPATIBLE: Self = Self(8);
    /// Boot arg/policy disabled the plugin or capability.
    pub const DISABLED: Self = Self(9);
    /// Expected bytes/UUID/version did not match.
    pub const MISMATCH: Self = Self(10);
    /// File/EFI/NVRAM/device I/O failed.
    pub const IO: Self = Self(11);
    /// Host bug; safe fallback taken.
    pub const INTERNAL: Self = Self(12);

    /// Wrap a raw code (unknown values are preserved, never transmuted).
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Raw code.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// `true` unless this is [`Status::OK`].
    #[must_use]
    pub const fn is_error(self) -> bool {
        self.0 != 0
    }
}

/// Opaque host handle for a resolved symbol (not an address, `@since 1.0`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SymbolId(pub u64);

/// Opaque host handle for a loaded kext (not an address, `@since 1.0`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KextId(pub u64);

/// Host-assigned patch identifier (@since 1.0).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PatchId(pub u32);

/// Host-assigned plugin token, never reused in a boot (@since 1.0).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PluginToken(pub u32);

/// Marketing + Darwin version reported by `KernelApiV1::os_version` (@since 1.0).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OsVersion {
    /// Marketing major.
    pub major: u16,
    /// Marketing minor.
    pub minor: u16,
    /// Marketing patch.
    pub patch: u16,
    /// Darwin major.
    pub darwin_major: u16,
}

/// Kext version (four `u32`s, 16 bytes, @since 1.0).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KextVersion {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
    /// Patch.
    pub patch: u32,
    /// Build.
    pub build: u32,
}

/// Copied kext identity delivered to `on_kext_loaded` (@since 1.0).
/// Deliberately contains no raw address; `kext_id` is opaque.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KextInfoV1 {
    /// Struct size (80 in 1.0).
    pub size: u32,
    /// Struct ABI.
    pub abi: AbiVersion,
    /// Diagnostic load tag.
    pub load_tag: u32,
    /// Loaded image size in bytes.
    pub size_bytes: u64,
    /// Opaque `KextId` (offset 24).
    pub kext_id: u64,
    /// Bundle identifier (host-owned for the callback duration).
    pub identifier: StrRef,
    /// Version string.
    pub version: StrRef,
    /// `LC_UUID` bytes.
    pub uuid: [u8; 16],
}

/// Declared kext dependency (@since 1.0). The expected UUID is checked by
/// the host before `on_kext_loaded` is called.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KextDependencyV1 {
    /// Struct size (64 in 1.0); a smaller entry is `INVALID_ARGUMENT`.
    pub size: u32,
    /// Struct ABI.
    pub abi: AbiVersion,
    /// Bits: `DEP_REQUIRED`, `DEP_REQUIRE_UUID`, `DEP_WATCH_UNLOAD`.
    pub flags: u32,
    /// Reserved, must be 0.
    pub reserved: u32,
    /// Exact bundle identifier.
    pub identifier: StrRef,
    /// Minimum `SemVer`, or empty for "any".
    pub min_version: StrRef,
    /// Expected `LC_UUID` when `DEP_REQUIRE_UUID` is set (offset 48).
    pub uuid: [u8; 16],
}

impl KextDependencyV1 {
    /// Scalar validation that never dereferences string pointers.
    #[must_use]
    pub const fn validate_scalars(self) -> Status {
        if self.size < 64 {
            return Status::INVALID_ARGUMENT;
        }
        if self.flags & !DEP_KNOWN_MASK != 0 || self.reserved != 0 {
            return Status::INVALID_ARGUMENT;
        }
        if !self.identifier.shape_valid(MAX_STR) || self.identifier.len == 0 {
            return Status::INVALID_ARGUMENT;
        }
        if !self.min_version.shape_valid(MAX_STR) {
            return Status::INVALID_ARGUMENT;
        }
        if self.flags & DEP_REQUIRE_UUID != 0 {
            let any_nonzero =
                !matches!(self.uuid, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            if !any_nonzero {
                return Status::INVALID_ARGUMENT;
            }
        }
        Status::OK
    }
}

/// Exec event payload, reserved for ABI 1.1; never delivered in v1.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessEventV1 {
    /// Struct size (48 in 1.0).
    pub size: u32,
    /// Struct ABI.
    pub abi: AbiVersion,
    /// Process id.
    pub pid: u32,
    /// Bit 0: restricted image. Bit 1: replacement exec.
    pub flags: u32,
    /// Image UUID.
    pub image_uuid: [u8; 16],
    /// Resolved executable path (valid only for the callback).
    pub path: StrRef,
}

/// The six optional plugin callbacks (@since 1.0). A null callback is absent.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PluginCallbacksV1 {
    /// Struct size (56 in 1.0).
    pub size: u32,
    /// Struct ABI.
    pub abi: AbiVersion,
    /// Called once after Phase A is ready.
    pub on_patcher_ready: Option<unsafe extern "C" fn(u32) -> Status>,
    /// Called for each loaded declared dependency.
    pub on_kext_loaded: Option<unsafe extern "C" fn(u32, *const KextInfoV1) -> Status>,
    /// Called when a declared dependency unloads (opaque `KextId`).
    pub on_kext_unloaded: Option<unsafe extern "C" fn(u32, u64) -> Status>,
    /// Called once after Phase B.
    pub on_user_ready: Option<unsafe extern "C" fn(u32) -> Status>,
    /// Reserved for ABI 1.1; never called in v1.
    pub on_process_exec: Option<unsafe extern "C" fn(u32, *const ProcessEventV1) -> Status>,
    /// Called exactly once before unregister.
    pub on_stop: Option<unsafe extern "C" fn(u32) -> Status>,
}

/// The plugin manifest (@since 1.0).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PluginDescriptorV1 {
    /// Struct size; must be at least the v1 size (184).
    pub size: u32,
    /// ABI the plugin was built against.
    pub abi: AbiVersion,
    /// Reserved, must be 0 in 1.0 (unknown flags: `INVALID_ARGUMENT`).
    pub flags: u32,
    /// Requested capability bits (`abi.md` §6).
    pub capabilities: u64,
    /// Packed `0xMM_mm_pp`; 0 = unbounded.
    pub min_host: u32,
    /// Packed `0xMM_mm_pp`; 0 = unbounded.
    pub max_host: u32,
    /// Packed marketing version; compares against the running macOS.
    pub min_macos: u32,
    /// Packed marketing version; 0 = unbounded.
    pub max_macos: u32,
    /// Run-mode bitmask (1 normal, 2 recovery, 4 safe).
    pub run_modes: u32,
    /// Reverse-DNS identifier, ASCII, 1–128 chars.
    pub identifier: StrRef,
    /// Human-readable name, UTF-8, 1–64 chars.
    pub name: StrRef,
    /// `SemVer`, 1–64 chars.
    pub version: StrRef,
    /// Up to [`MAX_DEPENDENCIES`] entries.
    pub dependencies: SliceRef<KextDependencyV1>,
    /// Up to [`MAX_DISABLE_ARGS`] boot-arg names; any present ⇒ inert.
    pub disable_args: SliceRef<StrRef>,
    /// Callback table.
    pub callbacks: PluginCallbacksV1,
}

impl PluginDescriptorV1 {
    /// Scalar validation that never dereferences string/slice pointers.
    /// Byte contents (UTF-8, hex UUID form) are validated by the host after
    /// it audited-constructs slices from these views.
    #[must_use]
    pub const fn validate_scalars(self) -> Status {
        // 184 is asserted against size_of::<PluginDescriptorV1>() below.
        if self.size < 184 {
            return Status::INVALID_ARGUMENT;
        }
        if self.flags != 0 {
            return Status::INVALID_ARGUMENT;
        }
        if self.capabilities & !CAP_KNOWN_MASK != 0 {
            return Status::INVALID_ARGUMENT;
        }
        if self.run_modes & !RUN_MODES_KNOWN_MASK != 0 || self.run_modes == 0 {
            return Status::INVALID_ARGUMENT;
        }
        if !self.identifier.shape_valid(128) || self.identifier.len == 0 {
            return Status::INVALID_ARGUMENT;
        }
        if !self.name.shape_valid(64) || self.name.len == 0 {
            return Status::INVALID_ARGUMENT;
        }
        if !self.version.shape_valid(64) || self.version.len == 0 {
            return Status::INVALID_ARGUMENT;
        }
        if !self.dependencies.shape_valid(MAX_DEPENDENCIES) {
            return Status::INVALID_ARGUMENT;
        }
        if !self.disable_args.shape_valid(MAX_DISABLE_ARGS) {
            return Status::INVALID_ARGUMENT;
        }
        Status::OK
    }

    /// Capabilities this descriptor asks for that a v1 host does not
    /// implement (including the ABI 1.1 reserved bits 4/5). Non-zero means
    /// registration must fail closed with `UNSUPPORTED`.
    #[must_use]
    pub const fn unsupported_capabilities(self) -> u64 {
        self.capabilities & !CAP_V1_IMPLEMENTED_MASK
    }
}

/// Out-parameter for `register` (@since 1.0).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RegisterResultV1 {
    /// Registration status (the return value wins on disagreement).
    pub status: Status,
    /// Host-assigned token; valid only on success.
    pub token: u32,
    /// Granted capability bits.
    pub granted_capabilities: u64,
    /// Host packed version `0xMM_mm_pp`.
    pub host_version: u32,
    /// Host ABI.
    pub host_abi: AbiVersion,
}

/// Capability sub-table (size 16, @since 1.0).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CapabilityApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// 1 when the plugin's granted set contains the capability bit.
    pub has: Option<unsafe extern "C" fn(u32, u64) -> u8>,
}

/// Kernel sub-table (size 32, @since 1.0).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Writes the running OS version.
    pub os_version: Option<unsafe extern "C" fn(*mut OsVersion) -> Status>,
    /// Active run-mode bitmask.
    pub run_mode: Option<unsafe extern "C" fn() -> u32>,
    /// 1 on macOS 11+.
    pub kernel_collection: Option<unsafe extern "C" fn() -> u8>,
}

/// Symbol sub-table (size 40, @since 1.0).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SymbolApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Resolve the first live name in kernel/allowed regions.
    pub resolve: Option<unsafe extern "C" fn(u32, SliceRef<StrRef>, *mut u64) -> Status>,
    /// Resolve restricted to one `KextId` (offset 16); the only
    /// kext-scoped resolver.
    pub resolve_in_kext:
        Option<unsafe extern "C" fn(u32, u64, SliceRef<StrRef>, *mut u64) -> Status>,
    /// Bounded copy from `symbol + offset` into `out` (never a raw address).
    pub read: Option<unsafe extern "C" fn(u32, u64, u64, *mut u8, u64) -> Status>,
    /// Symbol size, or 0 if unknown.
    pub symbol_size: Option<unsafe extern "C" fn(u32, u64, *mut u64) -> Status>,
    /// Single-byte write at `symbol + offset` (@since 1.12):
    /// host-mediated flag juggling (e.g. verbose-boot byte);
    /// bounds-checked against the symbol region like `read`.
    pub write_byte: Option<unsafe extern "C" fn(u32, u64, u64, u8) -> Status>,
}

/// Declarative patch request (@since 1.0). Plugins describe patches; the
/// host performs them. No raw addresses cross this boundary.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PatchRequestV1 {
    /// Struct size (104 in 1.0).
    pub size: u32,
    /// Struct ABI.
    pub abi: AbiVersion,
    /// `PATCH_KIND_*` (offset 8).
    pub kind: u32,
    /// Reserved, must be 0.
    pub flags: u32,
    /// `PATCH_TARGET_SYMBOL` or `PATCH_TARGET_KEXT`.
    pub target_kind: u32,
    /// Reserved, must be 0.
    pub reserved0: u32,
    /// `SymbolId` target (offset 24).
    pub symbol: u64,
    /// `KextId` target for kext patches.
    pub kext: u64,
    /// Byte offset from the target symbol.
    pub offset: u64,
    /// Expected current bytes (offset 48).
    pub expected: SliceRef<u8>,
    /// Replacement bytes (offset 64); empty for `PATCH_KIND_NOP`.
    pub replacement: SliceRef<u8>,
    /// Replacement `SymbolId` for pointer/jump kinds (offset 80).
    pub replacement_symbol: u64,
    /// Human-readable description, max 128 bytes (offset 88).
    pub description: StrRef,
}

impl PatchRequestV1 {
    /// Scalar validation that never dereferences byte pointers. Per-kind
    /// length rules that need the descriptor's own fields are checked here;
    /// expected-bytes equality is the host's transactional job at write time.
    #[must_use]
    pub const fn validate_scalars(self) -> Status {
        // 104 is asserted against size_of::<PatchRequestV1>() below.
        if self.size < 104 || self.flags != 0 || self.reserved0 != 0 {
            return Status::INVALID_ARGUMENT;
        }
        if self.kind > PATCH_KIND_FILL || self.target_kind > PATCH_TARGET_KEXT {
            return Status::INVALID_ARGUMENT;
        }
        if !self.expected.shape_valid(MAX_PATCH_BYTES) {
            return Status::INVALID_ARGUMENT;
        }
        if !self.replacement.shape_valid(MAX_PATCH_BYTES) {
            return Status::INVALID_ARGUMENT;
        }
        if !self.description.shape_valid(MAX_PATCH_DESCRIPTION) {
            return Status::INVALID_ARGUMENT;
        }
        match self.kind {
            PATCH_KIND_BYTES => {
                if self.expected.len == 0 || self.expected.len != self.replacement.len {
                    return Status::INVALID_ARGUMENT;
                }
            }
            PATCH_KIND_POINTER => {
                if self.expected.len != 8 {
                    return Status::INVALID_ARGUMENT;
                }
            }
            PATCH_KIND_JUMP => {
                if self.expected.len < 5 {
                    return Status::INVALID_ARGUMENT;
                }
            }
            PATCH_KIND_NOP => {
                if self.expected.len == 0 || self.replacement.len != 0 {
                    return Status::INVALID_ARGUMENT;
                }
            }
            PATCH_KIND_FILL => {
                if self.expected.len == 0 || self.replacement.len != 1 {
                    return Status::INVALID_ARGUMENT;
                }
            }
            _ => return Status::INVALID_ARGUMENT,
        }
        Status::OK
    }
}

/// Patch sub-table (size 40, @since 1.0; lookup @since 1.4).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PatchApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Validate and commit a patch, returning a `PatchId`.
    pub apply: Option<unsafe extern "C" fn(u32, *const PatchRequestV1, *mut u32) -> Status>,
    /// Revert one patch.
    pub revert: Option<unsafe extern "C" fn(u32, u32) -> Status>,
    /// Revert all of the plugin's patches in reverse order.
    pub revert_all: Option<unsafe extern "C" fn(u32) -> Status>,
    /// Replace occurrences of `find` in a delivered kext's loaded
    /// image with equal-length `repl` (journaled like any byte
    /// patch; Lilu `applyLookupPatch` equivalent, @since 1.4).
    /// `count` caps replacements (`0` = all, hard cap 64);
    /// `kext` is the stable id from a delivered `KextInfo`.
    pub lookup: Option<unsafe extern "C" fn(u32, u64, SliceRef<u8>, SliceRef<u8>, u32) -> Status>,
}

/// Kext sub-table (size 32, @since 1.0). Only declared dependencies visible.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KextApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Version of a declared dependency by identifier.
    pub version: Option<unsafe extern "C" fn(u32, StrRef, *mut KextVersion) -> Status>,
    /// Whether a declared dependency is loaded.
    pub is_loaded: Option<unsafe extern "C" fn(u32, StrRef) -> u8>,
    /// 16-byte UUID of a declared dependency.
    pub uuid: Option<unsafe extern "C" fn(u32, StrRef, *mut u8) -> Status>,
}

/// User patch request, reserved for ABI 1.1; v1 returns `UNSUPPORTED`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UserPatchRequestV1 {
    /// Struct size (104 in 1.0).
    pub size: u32,
    /// Struct ABI.
    pub abi: AbiVersion,
    /// Target image UUID.
    pub image_uuid: [u8; 16],
    /// Reserved flags.
    pub flags: u32,
    /// Image name.
    pub image_name: StrRef,
    /// Segment name.
    pub segment: StrRef,
    /// Byte offset.
    pub offset: u64,
    /// Expected bytes.
    pub expected: SliceRef<u8>,
    /// Replacement bytes.
    pub replacement: SliceRef<u8>,
}

/// User sub-table (size 24, reserved for ABI 1.1; v1 always `UNSUPPORTED`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UserApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Reserved; returns `UNSUPPORTED` in v1.
    pub patch: Option<unsafe extern "C" fn(u32, *const UserPatchRequestV1, *mut u32) -> Status>,
    /// Reserved; returns `UNSUPPORTED` in v1.
    pub revert: Option<unsafe extern "C" fn(u32, u32) -> Status>,
    /// Deterministic shared-cache slide read (@since 1.8, ABI 1.1
    /// groundwork): resolves the 64-bit shared region from the
    /// kernel queue and reports its slide (typically 0 on Intel).
    pub shared_cache_slide: Option<unsafe extern "C" fn(u32, *mut u32) -> Status>,
    /// Dyld shared cache header/module summary (@since 1.9, ABI 1.1
    /// groundwork): parses the cache file header + mappings and
    /// resolves the libsystem `__TEXT` range by install path.
    /// # Errors
    /// `UNSUPPORTED` without `DEVICE_INFO`, `NOT_FOUND` when the
    /// cache file or target image is absent, `IO` on read/parse
    /// failure.
    pub shared_cache_info: Option<unsafe extern "C" fn(u32, *mut SharedCacheInfoV1) -> Status>,
}

/// Shared-cache summary returned by
/// [`UserApiV1::shared_cache_info`] (@since 1.9).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedCacheInfoV1 {
    /// Struct size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Number of mappings in the cache file header.
    pub mapping_count: u32,
    /// Number of image-text entries.
    pub images_count: u32,
    /// Unslid address of dyld's mach header in cache.
    pub dyld_in_cache_mh: u64,
    /// File offset of the code-signature blob.
    pub code_signature_offset: u64,
    /// Unslid load address of libsystem `__TEXT`.
    pub libsystem_load_address: u64,
    /// libsystem `__TEXT` segment size.
    pub libsystem_text_size: u32,
    /// Reserved padding (zero).
    pub reserved: u32,
    /// Cache-file offset of libsystem `__TEXT` (@since 1.10):
    /// load address translated through the covering mapping.
    pub libsystem_file_offset: u64,
    /// `1` when the Mach-O magic at `libsystem_file_offset` was
    /// verified (`MH_MAGIC_64`), else `0` (@since 1.10).
    pub header_magic_ok: u32,
    /// Reserved padding (zero).
    pub reserved2: u32,
}

/// Device sub-table (size 32, @since 1.0; `set_property` @since 1.5;
/// `fb_capture` @since 1.7).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DeviceApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// `IORegistry` property read; too-small buffer ⇒ `INVALID_ARGUMENT`
    /// with the required length in `out_len`.
    pub get_property:
        Option<unsafe extern "C" fn(u32, StrRef, StrRef, *mut u8, *mut u64) -> Status>,
    /// `IORegistry` property write (@since 1.5): `kind` selects the
    /// value encoding (`DEVICE_VALUE_*`); `value` carries DATA/STRING
    /// bytes (empty for NUMBER/BOOL), `number` carries NUMBER/BOOL.
    pub set_property:
        Option<unsafe extern "C" fn(u32, StrRef, StrRef, u32, SliceRef<u8>, u64) -> Status>,
    /// Snapshot the boot console framebuffer (`_vinfo` contents)
    /// into host-owned storage and report its byte length via
    /// `out_len` (@since 1.7, `-gfxrst` COPY phase 1).
    pub fb_capture: Option<unsafe extern "C" fn(u32, *mut u64) -> Status>,
    /// `copyExistingServices` accelerator modernisation (@since
    /// 1.11): rewrites a `Gen6Accelerator` name-match in the
    /// matching dictionary to `IntelAccelerator` under the
    /// matched-state gate; writes `1` to `out` iff rewritten,
    /// else `0`. `dict` is the matching `OSDictionary` handle.
    pub ces_modernise: Option<unsafe extern "C" fn(u32, usize, u32, u32, *mut u32) -> Status>,
}

/// EFI sub-table (size 16, @since 1.0): read-only variables.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Read an EFI runtime variable.
    pub get_variable: Option<unsafe extern "C" fn(u32, StrRef, *mut u8, *mut u64) -> Status>,
}

/// NVRAM sub-table (size 24, @since 1.0): allowlist + `rilu.nvram=1` for writes.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NvramApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Read an allowlisted variable.
    pub get: Option<unsafe extern "C" fn(u32, StrRef, *mut u8, *mut u64) -> Status>,
    /// Write an allowlisted variable.
    pub set: Option<unsafe extern "C" fn(u32, StrRef, SliceRef<u8>) -> Status>,
}

/// File sub-table (size 16, @since 1.0): config-root reads, 1 MiB max.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Read a config-root file.
    pub read: Option<unsafe extern "C" fn(u32, StrRef, *mut u8, *mut u64) -> Status>,
}

/// Hook sub-table (size 56, @since 1.2, ADR-0014): curated typed hooks
/// with call-original trampolines. `hook_id` indexes the host's curated
/// registry (manifest order); `callback`/`arg` are the plugin's raw
/// function pointer + opaque argument (host/SDK plumbing, never raw
/// addresses from the author crate — see plugin handbook).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HookApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Create (disabled) hook handle for registry id `hook_id`.
    pub create: Option<unsafe extern "C" fn(u32, u32, usize, usize, *mut u32) -> Status>,
    /// Enable a hook (install detour).
    pub enable: Option<unsafe extern "C" fn(u32, u32) -> Status>,
    /// Disable a hook (restore original entry; trampoline retained).
    pub disable: Option<unsafe extern "C" fn(u32, u32) -> Status>,
    /// Remove a hook (disable + free trampoline + drop record).
    pub remove: Option<unsafe extern "C" fn(u32, u32) -> Status>,
    /// Resolve a vnode's path (`vn_getpath` KPI) into `buf`
    /// (@since 1.3, `RestrictEvents` migration): returns bytes written
    /// excluding the NUL terminator, or a negative `Status` value.
    /// `vp` is the opaque `usize` the detour stub received for its
    /// first argument; authors never dereference it (the SDK shim
    /// resolves the path before invoking the typed callback).
    pub vnode_path: Option<unsafe extern "C" fn(usize, *mut u8, u32) -> i64>,
    /// Create (disabled) hook for a kext-scoped curated target
    /// (`KEXT_HOOK_TARGETS[kext_hook_id]`) inside delivered kext
    /// `kext_id` (@since 1.6).
    pub create_in_kext:
        Option<unsafe extern "C" fn(u32, u64, u32, usize, usize, *mut u32) -> Status>,
}

/// Boot sub-table (size 16, @since 1.0): boot-arg reads, 256 bytes max.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BootApiV1 {
    /// Table size.
    pub size: u32,
    /// Table ABI.
    pub abi: AbiVersion,
    /// Read a boot arg by name.
    pub get: Option<unsafe extern "C" fn(u32, StrRef, *mut u8, *mut u64) -> Status>,
}

/// Root host table (size 152 since 1.2; 144 in 1.0). Plugins must check `size` and Plugins must check `size` and
/// `abi.major` before reading any field past the 8-byte header
/// (`TableHeader` bootstrap, `abi.md` §3.1).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HostApiV1 {
    /// Full table size (152 since 1.2; 144 in 1.0).
    pub size: u32,
    /// Host ABI.
    pub abi: AbiVersion,
    /// Packed host version `0xMM_mm_pp`.
    pub host_version: u32,
    /// Informational build id (never parse for compatibility).
    pub build_id: StrRef,
    /// Required log sink.
    pub log: unsafe extern "C" fn(u32, StrRef),
    /// Required registration entry point.
    pub register: unsafe extern "C" fn(*const PluginDescriptorV1, *mut RegisterResultV1) -> Status,
    /// Required unregister entry point.
    pub unregister: unsafe extern "C" fn(u32) -> Status,
    /// Capability sub-table, or null when not compiled in.
    pub capabilities: *const CapabilityApiV1,
    /// Kernel sub-table, or null.
    pub kernel: *const KernelApiV1,
    /// Symbol sub-table, or null.
    pub symbols: *const SymbolApiV1,
    /// Patch sub-table, or null.
    pub patches: *const PatchApiV1,
    /// Kext sub-table, or null.
    pub kexts: *const KextApiV1,
    /// User sub-table, or null (reserved for ABI 1.1).
    pub user: *const UserApiV1,
    /// Device sub-table, or null.
    pub device: *const DeviceApiV1,
    /// EFI sub-table, or null.
    pub efi: *const EfiApiV1,
    /// NVRAM sub-table, or null.
    pub nvram: *const NvramApiV1,
    /// File sub-table, or null.
    pub files: *const FileApiV1,
    /// Boot sub-table, or null.
    pub boot: *const BootApiV1,
    /// Hook sub-table (since 1.2; null on 1.0/1.1 hosts), or null.
    pub hooks: *const HookApiV1,
}

// Layout gate (abi.md §9.1). A compile failure here is the feature: it stops
// an accidental layout change before it can ship. Independent C oracle:
// tests/abi-c/layout.c, compared by `cargo xtask abi-check`.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(RILU_ABI_MAJOR == 1 && RILU_ABI_MINOR == 12);
    assert!(size_of::<KmodInfo>() == 196);
    assert!(align_of::<KmodInfo>() == 4);
    assert!(offset_of!(KmodInfo, start) == 180);
    assert!(offset_of!(KmodInfo, stop) == 188);

    assert!(size_of::<AbiVersion>() == 4);
    assert!(size_of::<TableHeader>() == 8);
    assert!(size_of::<StrRef>() == 16);
    assert!(size_of::<SliceRef<u8>>() == 16);
    assert!(size_of::<Status>() == 4);
    assert!(size_of::<SymbolId>() == 8);
    assert!(size_of::<KextId>() == 8);
    assert!(size_of::<PatchId>() == 4);
    assert!(size_of::<PluginToken>() == 4);
    assert!(size_of::<OsVersion>() == 8);
    assert!(size_of::<KextVersion>() == 16);

    assert!(size_of::<KextInfoV1>() == 80);
    assert!(offset_of!(KextInfoV1, kext_id) == 24);
    assert!(offset_of!(KextInfoV1, identifier) == 32);
    assert!(offset_of!(KextInfoV1, version) == 48);
    assert!(offset_of!(KextInfoV1, uuid) == 64);

    assert!(size_of::<KextDependencyV1>() == 64);
    assert!(offset_of!(KextDependencyV1, identifier) == 16);
    assert!(offset_of!(KextDependencyV1, min_version) == 32);
    assert!(offset_of!(KextDependencyV1, uuid) == 48);

    assert!(size_of::<ProcessEventV1>() == 48);
    assert!(size_of::<PluginCallbacksV1>() == 56);
    assert!(offset_of!(PluginCallbacksV1, on_stop) == 48);

    assert!(size_of::<PluginDescriptorV1>() == 184);
    assert!(offset_of!(PluginDescriptorV1, capabilities) == 16);
    assert!(offset_of!(PluginDescriptorV1, min_host) == 24);
    assert!(offset_of!(PluginDescriptorV1, min_macos) == 32);
    assert!(offset_of!(PluginDescriptorV1, run_modes) == 40);
    assert!(offset_of!(PluginDescriptorV1, identifier) == 48);
    assert!(offset_of!(PluginDescriptorV1, dependencies) == 96);
    assert!(offset_of!(PluginDescriptorV1, disable_args) == 112);
    assert!(offset_of!(PluginDescriptorV1, callbacks) == 128);

    assert!(size_of::<RegisterResultV1>() == 24);
    assert!(offset_of!(RegisterResultV1, token) == 4);
    assert!(offset_of!(RegisterResultV1, granted_capabilities) == 8);

    assert!(size_of::<CapabilityApiV1>() == 16);
    assert!(size_of::<KernelApiV1>() == 32);
    assert!(offset_of!(KernelApiV1, kernel_collection) == 24);
    assert!(size_of::<SymbolApiV1>() == 48);
    assert!(offset_of!(SymbolApiV1, resolve) == 8);
    assert!(offset_of!(SymbolApiV1, resolve_in_kext) == 16);
    assert!(offset_of!(SymbolApiV1, read) == 24);
    assert!(offset_of!(SymbolApiV1, symbol_size) == 32);
    assert!(size_of::<PatchApiV1>() == 40);
    assert!(size_of::<KextApiV1>() == 32);
    assert!(size_of::<UserApiV1>() == 40);
    assert!(size_of::<SharedCacheInfoV1>() == 64);
    assert!(size_of::<DeviceApiV1>() == 40);
    assert!(size_of::<EfiApiV1>() == 16);
    assert!(size_of::<NvramApiV1>() == 24);
    assert!(size_of::<FileApiV1>() == 16);
    assert!(size_of::<BootApiV1>() == 16);
    assert!(size_of::<HookApiV1>() == 56);

    assert!(size_of::<HostApiV1>() == 152);
    assert!(offset_of!(HostApiV1, hooks) == 144);
    assert!(align_of::<HostApiV1>() == 8);
    assert!(offset_of!(HostApiV1, build_id) == 16);
    assert!(offset_of!(HostApiV1, log) == 32);
    assert!(offset_of!(HostApiV1, register) == 40);
    assert!(offset_of!(HostApiV1, unregister) == 48);
    assert!(offset_of!(HostApiV1, capabilities) == 56);
    assert!(offset_of!(HostApiV1, kernel) == 64);
    assert!(offset_of!(HostApiV1, symbols) == 72);
    assert!(offset_of!(HostApiV1, patches) == 80);
    assert!(offset_of!(HostApiV1, kexts) == 88);
    assert!(offset_of!(HostApiV1, user) == 96);
    assert!(offset_of!(HostApiV1, device) == 104);
    assert!(offset_of!(HostApiV1, efi) == 112);
    assert!(offset_of!(HostApiV1, nvram) == 120);
    assert!(offset_of!(HostApiV1, files) == 128);
    assert!(offset_of!(HostApiV1, boot) == 136);

    assert!(size_of::<PatchRequestV1>() == 104);
    assert!(offset_of!(PatchRequestV1, kind) == 8);
    assert!(offset_of!(PatchRequestV1, flags) == 12);
    assert!(offset_of!(PatchRequestV1, target_kind) == 16);
    assert!(offset_of!(PatchRequestV1, symbol) == 24);
    assert!(offset_of!(PatchRequestV1, kext) == 32);
    assert!(offset_of!(PatchRequestV1, offset) == 40);
    assert!(offset_of!(PatchRequestV1, expected) == 48);
    assert!(offset_of!(PatchRequestV1, replacement) == 64);
    assert!(offset_of!(PatchRequestV1, replacement_symbol) == 80);
    assert!(offset_of!(PatchRequestV1, description) == 88);

    assert!(size_of::<UserPatchRequestV1>() == 104);
    assert!(offset_of!(UserPatchRequestV1, flags) == 24);
    assert!(offset_of!(UserPatchRequestV1, image_name) == 32);
};

#[cfg(test)]
mod tests {
    use super::*;

    static DUMMY: u8 = 0;

    #[test]
    fn layout_gate() {
        assert_eq!(core::mem::size_of::<HostApiV1>(), 152);
        assert_eq!(core::mem::size_of::<PluginDescriptorV1>(), 184);
        assert_eq!(core::mem::size_of::<PatchRequestV1>(), 104);
        assert_eq!(core::mem::size_of::<KextInfoV1>(), 80);
        assert_eq!(core::mem::size_of::<KextDependencyV1>(), 64);
        assert_eq!(core::mem::size_of::<SymbolApiV1>(), 48);
    }

    #[test]
    fn abi_compatibility_matrix() {
        let host = AbiVersion {
            major: 1,
            minor: 12,
        };
        assert!(AbiVersion { major: 1, minor: 0 }.is_compatible_with(host));
        assert!(
            AbiVersion {
                major: 1,
                minor: 12
            }
            .is_compatible_with(host)
        );
        assert!(
            !AbiVersion {
                major: 1,
                minor: 13
            }
            .is_compatible_with(host)
        );
        assert!(!AbiVersion { major: 2, minor: 0 }.is_compatible_with(host));
        assert!(!AbiVersion { major: 0, minor: 9 }.is_compatible_with(host));
    }

    #[test]
    fn strref_shape_rejects_nonnull_pointer_with_zero_len() {
        let bad = StrRef {
            ptr: core::ptr::addr_of!(DUMMY),
            len: 0,
        };
        assert!(!bad.shape_valid(16));
        let bad2 = StrRef {
            ptr: core::ptr::null(),
            len: 3,
        };
        assert!(!bad2.shape_valid(16));
        assert!(StrRef::EMPTY.shape_valid(16));
    }

    #[test]
    fn descriptor_scalars_reject_reserved_capability_bits() {
        let desc = PluginDescriptorV1 {
            size: 184,
            abi: RILU_ABI_VERSION,
            flags: 0,
            capabilities: 1u64 << 40,
            min_host: 0,
            max_host: 0,
            min_macos: 0,
            max_macos: 0,
            run_modes: RUN_MODE_NORMAL,
            identifier: StrRef {
                ptr: core::ptr::addr_of!(DUMMY),
                len: 4,
            },
            name: StrRef {
                ptr: core::ptr::addr_of!(DUMMY),
                len: 4,
            },
            version: StrRef {
                ptr: core::ptr::addr_of!(DUMMY),
                len: 4,
            },
            dependencies: SliceRef::EMPTY,
            disable_args: SliceRef::EMPTY,
            callbacks: PluginCallbacksV1 {
                size: 56,
                abi: RILU_ABI_VERSION,
                on_patcher_ready: None,
                on_kext_loaded: None,
                on_kext_unloaded: None,
                on_user_ready: None,
                on_process_exec: None,
                on_stop: None,
            },
        };
        assert_eq!(desc.validate_scalars(), Status::INVALID_ARGUMENT);
    }

    #[test]
    fn dependency_requires_nonzero_uuid_when_flagged() {
        let dep = KextDependencyV1 {
            size: 64,
            abi: RILU_ABI_VERSION,
            flags: DEP_REQUIRE_UUID,
            reserved: 0,
            identifier: StrRef {
                ptr: core::ptr::addr_of!(DUMMY),
                len: 4,
            },
            min_version: StrRef::EMPTY,
            uuid: [0u8; 16],
        };
        assert_eq!(dep.validate_scalars(), Status::INVALID_ARGUMENT);
    }

    #[test]
    fn unsupported_capabilities_flags_reserved_bits() {
        assert_eq!(
            CAP_V1_IMPLEMENTED_MASK & (CAP_USER_PATCH_RESERVED | CAP_PROCESS_EVENTS_RESERVED),
            0
        );
        assert_eq!(CAP_KNOWN_MASK.count_ones(), 12);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Bounded proof: scalar validation never panics on arbitrary fields
    /// (it never dereferences string/slice pointers by construction).
    #[kani::proof]
    fn descriptor_validation_no_panic() {
        let desc = PluginDescriptorV1 {
            size: kani::any(),
            abi: AbiVersion {
                major: kani::any(),
                minor: kani::any(),
            },
            flags: kani::any(),
            capabilities: kani::any(),
            min_host: kani::any(),
            max_host: kani::any(),
            min_macos: kani::any(),
            max_macos: kani::any(),
            run_modes: kani::any(),
            identifier: StrRef {
                ptr: core::ptr::null(),
                len: kani::any(),
            },
            name: StrRef {
                ptr: core::ptr::null(),
                len: kani::any(),
            },
            version: StrRef {
                ptr: core::ptr::null(),
                len: kani::any(),
            },
            dependencies: SliceRef {
                ptr: core::ptr::null(),
                len: kani::any(),
            },
            disable_args: SliceRef {
                ptr: core::ptr::null(),
                len: kani::any(),
            },
            callbacks: PluginCallbacksV1 {
                size: kani::any(),
                abi: AbiVersion {
                    major: kani::any(),
                    minor: kani::any(),
                },
                on_patcher_ready: None,
                on_kext_loaded: None,
                on_kext_unloaded: None,
                on_user_ready: None,
                on_process_exec: None,
                on_stop: None,
            },
        };
        let _ = desc.validate_scalars();
        let _ = desc.unsupported_capabilities();
    }
}
