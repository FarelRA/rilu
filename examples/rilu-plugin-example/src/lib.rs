//! Reference Rilu plugin (author crate).
//!
//! Pristine safe Rust: `#![forbid(unsafe_code)]`, depends only on
//! `rilu-plugin`. Entry code lives in the generated
//! `rilu-plugin-example-kext` glue crate; never add it here.
//!
//! Behavior: on `on_patcher_ready`, resolve `_version`, flip its first
//! byte via a declarative bytes patch (`PLUGIN-PATCHED`), and revert it
//! in `on_user_ready` (`PLUGIN-REVERTED`) — a benign, reversible guest
//! proof. All failures are `Status` errors; the host reverts and
//! quarantines.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rilu_plugin::prelude::*;

/// Positive file-read probe paths, with the success /
/// larger-than-buffer serial markers for each. All four verified
/// present on the Tahoe recovery rootfs (`dev/null` reads EOF;
/// the rest exceed the 64-byte probe buffer and exercise the exact
/// `TooSmall` size count).
const FILE_CANDIDATES: [(&str, &str, &str); 4] = [
    ("dev/null", "PLUGIN-FILEREAD-C0OK", "PLUGIN-FILEREAD-C0BIG"),
    ("bin/ls", "PLUGIN-FILEREAD-C1OK", "PLUGIN-FILEREAD-C1BIG"),
    (
        "System/Library/CoreServices/SystemVersion.plist",
        "PLUGIN-FILEREAD-C2OK",
        "PLUGIN-FILEREAD-C2BIG",
    ),
    ("bin/sh", "PLUGIN-FILEREAD-C3OK", "PLUGIN-FILEREAD-C3BIG"),
];

/// Example plugin state.
#[derive(Debug, Default)]
pub struct Example {
    hook: Option<HookHandle>,
    slide_hook: Option<HookHandle>,
    /// Packed one-shot latches (bits below).
    flags: u32,
}

/// Example latch bits.
const F_PATCHED: u32 = 1 << 0;
/// Slide read succeeded.
const F_SLIDE_DONE: u32 = 1 << 1;
/// Slide `NOT_FOUND` already logged.
const F_SLIDE_NF_LOGGED: u32 = 1 << 2;
/// Cache info read succeeded.
const F_CACHE_DONE: u32 = 1 << 3;
/// Cache failure already logged.
const F_CACHE_FAIL_LOGGED: u32 = 1 << 4;

/// `vm_shared_region_slide` count-and-call-original hook
/// (ABI 1.1 groundwork: slide capture in the shim).
#[allow(clippy::too_many_arguments)] // mirrors the target signature
fn slide_cb(
    _arg: usize,
    orig: VmSharedRegionSlideOrig<'_>,
    slide: u32,
    entry_start: u64,
    entry_size: u64,
    slide_start: u64,
    slide_size: u64,
    slid_mapping: u64,
    sr_file_control: usize,
    prot: u32,
) -> i32 {
    orig(
        slide,
        entry_start,
        entry_size,
        slide_start,
        slide_size,
        slid_mapping,
        sr_file_control,
        prot,
    )
}

/// `cs_validate_range` count-and-call-original hook (ADR-0014 proof):
/// forwards to the original implementation unchanged.
#[allow(clippy::too_many_arguments)] // mirrors the target signature
fn cs_range_cb(
    _arg: usize,
    orig: CsValidateRangeOrig<'_>,
    blobs: usize,
    pager: usize,
    offset: u64,
    data: usize,
    size: usize,
    tainted: *mut u32,
) -> u32 {
    orig(blobs, pager, offset, data, size, tainted)
}

#[rilu_plugin(
    id = "dev.rilu.plugin.example",
    name = "Example",
    capabilities = "kernel_patch, symbol_read, boot_args, file_read, device_info, nvram_read, nvram_write, efi_runtime",
    deps = [
        ("com.apple.driver.AppleACPIPlatform", "", ""),
        ("com.apple.iokit.IOPCIFamily", "", ""),
        ("com.apple.filesystems.apfs", "", ""),
        ("com.apple.driver.AppleGraphicsControl", "", ""),
    ],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
    disable_args = ["rilu.exampleoff"],
)]
impl Plugin for Example {
    fn init(_ctx: &Context<'_>) -> Result<Self> {
        Ok(Self::default())
    }

    fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        // Shared-cache slide capture hook (ABI 1.1 groundwork).
        match ctx.hook_vm_shared_region_slide(slide_cb, 0) {
            Ok(handle) => match ctx.hook_enable(handle) {
                Ok(()) => {
                    self.slide_hook = Some(handle);
                    ctx.log_info("PLUGIN-SLIDE-ARMED");
                }
                Err(_) => ctx.log_info("PLUGIN-SLIDE-ARMFAIL"),
            },
            Err(_) => ctx.log_info("PLUGIN-SLIDE-ARMFAIL"),
        }
        // Typed-hook proof (ADR-0014): arm cs_validate_range count-and-
        // call-original. Shim logs HOOK-FIRED on first invocation.
        match ctx.hook_cs_validate_range(cs_range_cb, 0) {
            Ok(handle) => match ctx.hook_enable(handle) {
                Ok(()) => {
                    self.hook = Some(handle);
                    ctx.log_info("PLUGIN-HOOK-ARMED");
                }
                Err(Status::INVALID_ARGUMENT) => ctx.log_info("PLUGIN-HOOK-ARMFAIL-INV"),
                Err(Status::MISMATCH) => ctx.log_info("PLUGIN-HOOK-ARMFAIL-MISMATCH"),
                Err(Status::UNSUPPORTED) => ctx.log_info("PLUGIN-HOOK-ARMFAIL-UNS"),
                Err(_) => ctx.log_info("PLUGIN-HOOK-ARMFAIL-OTHER"),
            },
            Err(_) => ctx.log_info("PLUGIN-HOOK-FAIL"),
        }
        let version_sym = ctx.symbol(&["_version"])?;
        let mut expected = [0u8; 1];
        ctx.read(version_sym, 0, &mut expected)?;
        let replacement = [expected.first().copied().unwrap_or(0).wrapping_add(1)];
        ctx.patch(
            Patch::bytes(version_sym, 0, &expected, &replacement)
                .description("example: guest patch proof on _version[0]"),
        )?;
        self.flags |= F_PATCHED;
        ctx.log_info("PLUGIN-PATCHED");
        Ok(())
    }

    fn on_user_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        if self.flags & F_PATCHED != 0 {
            ctx.revert_all()?;
            self.flags &= !F_PATCHED;
            // Written twice: single serial writes are occasionally
            // garbled by concurrent writers (guest-proven).
            ctx.log_info("PLUGIN-REVERTED");
            ctx.log_info("PLUGIN-REVERTED");
        }
        // File-backend guest proof (M3): a missing path must fail closed
        // with NOT_FOUND; an existing path must read successfully.
        let mut buf = [0u8; 64];
        match ctx.file_read("rilu-definitely-missing-9f3a", &mut buf) {
            Err(Status::NOT_FOUND) => ctx.log_info("PLUGIN-FILEREAD-MISSING"),
            Err(_) => ctx.log_info("PLUGIN-FILEREAD-MISSING-WRONGSTATUS"),
            Ok(_) => ctx.log_info("PLUGIN-FILEREAD-MISSING-UNEXPECTED-OK"),
        }
        // Positive probe below (FILE_CANDIDATES): any hit (Ok, or
        // INVALID_ARGUMENT = file larger than the 64-byte buffer) proves
        // lookup+open+read plumbing.
        let mut found = false;
        for (candidate, ok_marker, big_marker) in FILE_CANDIDATES {
            match ctx.file_read(candidate, &mut buf) {
                Ok(_) => {
                    ctx.log_info(ok_marker);
                    found = true;
                }
                Err(Status::INVALID_ARGUMENT) => {
                    ctx.log_info(big_marker);
                    found = true;
                }
                Err(_) => {}
            }
        }
        if found {
            ctx.log_info("PLUGIN-FILEREAD-OK");
        } else {
            ctx.log_info("PLUGIN-FILEREAD-NOTFOUND-ALL");
        }
        // Device-backend guest proof (M3/E6): Lilu's /efi DT-plane pattern.
        // Positive: firmware-vendor OSData on the /efi entry. Negative:
        // missing key on the same entry must fail with NOT_FOUND.
        let mut devbuf = [0u8; 64];
        match ctx.device_property("/efi", "firmware-vendor", &mut devbuf) {
            Ok(_) => ctx.log_info("PLUGIN-DEV-OK"),
            Err(Status::INVALID_ARGUMENT) => ctx.log_info("PLUGIN-DEV-BIG"),
            Err(_) => ctx.log_info("PLUGIN-DEV-MISS"),
        }
        match ctx.device_property("/efi", "rilu-missing-key-9f3a", &mut devbuf) {
            Err(Status::NOT_FOUND) => ctx.log_info("PLUGIN-DEV-MISSING"),
            Err(_) => ctx.log_info("PLUGIN-DEV-MISSING-WRONGSTATUS"),
            Ok(_) => ctx.log_info("PLUGIN-DEV-MISSING-UNEXPECTED-OK"),
        }
        Self::device_discovery(ctx);
        // NVRAM-read guest proof (M3): allowlisted variables exist on
        // the VM (boot-args is set by OpenCore); a non-allowlisted name
        // must fail closed with NOT_FOUND at the policy layer.
        let mut nvbuf = [0u8; 64];
        let mut nv_found = false;
        for var in ["boot-args", "prev-lang:kbd"] {
            match ctx.nvram_get(var, &mut nvbuf) {
                Ok(_) => {
                    ctx.log_info("PLUGIN-NVRAM-OK");
                    nv_found = true;
                    break;
                }
                Err(Status::INVALID_ARGUMENT) => {
                    ctx.log_info("PLUGIN-NVRAM-BIG");
                    nv_found = true;
                    break;
                }
                Err(_) => {}
            }
        }
        if !nv_found {
            ctx.log_info("PLUGIN-NVRAM-NOTFOUND-ALL");
        }
        match ctx.nvram_get("rilu-missing-var-9f3a", &mut nvbuf) {
            Err(Status::NOT_FOUND) => ctx.log_info("PLUGIN-NVRAM-MISSING"),
            Err(_) => ctx.log_info("PLUGIN-NVRAM-MISSING-WRONGSTATUS"),
            Ok(_) => ctx.log_info("PLUGIN-NVRAM-MISSING-UNEXPECTED-OK"),
        }
        Self::nvram_write_probe(ctx);
        // EFI guest proof (M3/E6): ConOut/Timeout are global-namespace
        // variables the OVMF store carries even with no boot entries
        // (fresh-store BootOrder is absent; guest discovery evidence).
        let mut efibuf = [0u8; 64];
        let mut efi_found = false;
        for var in ["ConOut", "Timeout", "BootOrder"] {
            match ctx.efi_variable(var, &mut efibuf) {
                Ok(_) => {
                    ctx.log_info("PLUGIN-EFI-OK");
                    efi_found = true;
                    break;
                }
                Err(Status::INVALID_ARGUMENT) => {
                    ctx.log_info("PLUGIN-EFI-BIG");
                    efi_found = true;
                    break;
                }
                Err(_) => {}
            }
        }
        if !efi_found {
            ctx.log_info("PLUGIN-EFI-MISS");
        }
        match ctx.efi_variable("RiluMissingVar9f3a", &mut efibuf) {
            Err(Status::NOT_FOUND) => ctx.log_info("PLUGIN-EFI-MISSING"),
            Err(_) => ctx.log_info("PLUGIN-EFI-MISSING-WRONGSTATUS"),
            Ok(_) => ctx.log_info("PLUGIN-EFI-MISSING-UNEXPECTED-OK"),
        }
        Ok(())
    }

    fn on_kext_loaded(&mut self, ctx: &mut Context<'_>, kext: &KextInfo<'_>) -> Result<()> {
        // Kext-load guest proof (M1 criterion): the host verified the
        // dependency (UUID included, see registry) before this call.
        // Serial mirror carries the bundle identifier verbatim.
        ctx.log_info(kext.identifier());
        // Deterministic slide read (ABI 1.8): Phase-B context, by
        // which time the 64-bit shared region is queued (Phase-A
        // registration precedes first cache mapping).
        if self.flags & F_SLIDE_DONE == 0 {
            match ctx.shared_cache_slide() {
                Ok(_) => {
                    self.flags |= F_SLIDE_DONE;
                    ctx.log_info("PLUGIN-SLIDE-READ-OK");
                }
                Err(Status::NOT_FOUND) => {
                    if self.flags & F_SLIDE_NF_LOGGED == 0 {
                        self.flags |= F_SLIDE_NF_LOGGED;
                        ctx.log_info("PLUGIN-SLIDE-READFAIL-NF");
                    }
                }
                Err(Status::UNSUPPORTED) => ctx.log_info("PLUGIN-SLIDE-READFAIL-UNS"),
                Err(Status::INVALID_ARGUMENT) => {
                    ctx.log_info("PLUGIN-SLIDE-READFAIL-INV");
                }
                Err(_) => ctx.log_info("PLUGIN-SLIDE-READFAIL-OTHER"),
            }
        }
        // Dyld cache header/module summary (ABI 1.9): retry until
        // the cache file read + parse succeeds.
        if self.flags & F_CACHE_DONE == 0 {
            match ctx.shared_cache_info() {
                Ok(info) if info.libsystem_load_address != 0 && info.mapping_count > 0 => {
                    self.flags |= F_CACHE_DONE;
                    ctx.log_info("PLUGIN-CACHE-OK");
                    if info.header_magic_ok && info.libsystem_file_offset != 0 {
                        ctx.log_info("PLUGIN-CACHE-XLATE-OK");
                    }
                }
                Ok(_) => {
                    if self.flags & F_CACHE_FAIL_LOGGED == 0 {
                        self.flags |= F_CACHE_FAIL_LOGGED;
                        ctx.log_info("PLUGIN-CACHE-READFAIL-EMPTY");
                    }
                }
                Err(Status::NOT_FOUND) => {
                    if self.flags & F_CACHE_FAIL_LOGGED == 0 {
                        self.flags |= F_CACHE_FAIL_LOGGED;
                        ctx.log_info("PLUGIN-CACHE-READFAIL-NF");
                    }
                }
                Err(_) => {
                    if self.flags & F_CACHE_FAIL_LOGGED == 0 {
                        self.flags |= F_CACHE_FAIL_LOGGED;
                        ctx.log_info("PLUGIN-CACHE-READFAIL-IO");
                    }
                }
            }
        }
        if kext.uuid().iter().any(|b| *b != 0) {
            ctx.log_info("PLUGIN-KEVT-UUIDNZ");
        }
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        if let Some(handle) = self.slide_hook.take() {
            ctx.hook_remove(handle)?;
        }
        if let Some(handle) = self.hook.take() {
            ctx.hook_remove(handle)?;
        }
        ctx.revert_all()
    }
}

impl Example {
    fn device_discovery(ctx: &mut Context<'_>) {
        // Kind proofs (M3): OSString via /options boot-args (string-typed
        // in the guest), OSNumber via /efi firmware-revision, OSBoolean
        // via IOPCIConfigured/IOConsoleLocked below (late PCI/platform
        // state; the host poll loop retries after Phase B).
        let mut devbuf = [0u8; 64];
        match ctx.device_property("IODeviceTree:/options", "boot-args", &mut devbuf) {
            Ok(_) => ctx.log_info("PLUGIN-DEVSTR-OK"),
            Err(Status::INVALID_ARGUMENT) => ctx.log_info("PLUGIN-DEVSTR-BIG"),
            Err(_) => ctx.log_info("PLUGIN-DEVSTR-MISS"),
        }
        match ctx.device_property("IODeviceTree:/efi", "firmware-revision", &mut devbuf) {
            Ok(_) => ctx.log_info("PLUGIN-DEVNUM-OK"),
            Err(Status::INVALID_ARGUMENT) => ctx.log_info("PLUGIN-DEVNUM-BIG"),
            Err(_) => ctx.log_info("PLUGIN-DEVNUM-MISS"),
        }
        // OSBoolean kind probe (M3/E6 follow-up): IOPCIConfigured on
        // the PCI root bridge (the property Lilu polls), plus
        // IOConsoleLocked on the platform expert. Either resolving
        // proves the OSBoolean device kind through the SDK; the
        // host poll loop (RILU-OSBOOL-OK) covers later availability.
        let mut bool_found = false;
        for (path, key) in [
            ("IOService:/AppleACPIPlatformExpert/PCI0", "IOPCIConfigured"),
            ("/AppleACPIPlatformExpert/PCI0", "IOPCIConfigured"),
            ("IOService:/AppleACPIPlatformExpert", "IOConsoleLocked"),
        ] {
            match ctx.device_property(path, key, &mut devbuf) {
                Ok(_) | Err(Status::INVALID_ARGUMENT) => {
                    bool_found = true;
                }
                Err(_) => {}
            }
        }
        if bool_found {
            ctx.log_info("PLUGIN-OSBOOL-OK");
        } else {
            ctx.log_info("PLUGIN-OSBOOL-MISS");
        }
        // Device-write kind coverage (ABI 1.5): String/Number/Bool
        // round-trips on the PCI0 entry (Data proven by WEG-FB).
        // Writes persist for the boot (no unset primitive in v1).
        let pci0 = "IOService:/AppleACPIPlatformExpert/PCI0";
        let mut kinds_ok = true;
        let str_ok = ctx
            .device_set_property(pci0, "rilu-test-str", DeviceValue::Str("rilu"))
            .is_ok()
            && matches!(ctx.device_property(pci0, "rilu-test-str", &mut devbuf), Ok(n) if devbuf.get(..n) == Some(b"rilu".as_slice()));
        if str_ok {
            ctx.log_info("PLUGIN-DEVSET-STR-OK");
        } else {
            kinds_ok = false;
            ctx.log_info("PLUGIN-DEVSET-STR-FAIL");
        }
        let num_ok = ctx
            .device_set_property(
                pci0,
                "rilu-test-num",
                DeviceValue::Number(0x1122_3344_5566_7788),
            )
            .is_ok()
            && matches!(ctx.device_property(pci0, "rilu-test-num", &mut devbuf), Ok(n) if devbuf.get(..n) == Some(0x1122_3344_5566_7788u64.to_le_bytes().as_slice()));
        if num_ok {
            ctx.log_info("PLUGIN-DEVSET-NUM-OK");
        } else {
            kinds_ok = false;
            ctx.log_info("PLUGIN-DEVSET-NUM-FAIL");
        }
        let bool_ok = ctx
            .device_set_property(pci0, "rilu-test-bool", DeviceValue::Bool(true))
            .is_ok()
            && matches!(ctx.device_property(pci0, "rilu-test-bool", &mut devbuf), Ok(n) if devbuf.get(..n) == Some(1u64.to_le_bytes().as_slice()));
        if bool_ok {
            ctx.log_info("PLUGIN-DEVSET-BOOL-OK");
        } else {
            kinds_ok = false;
            ctx.log_info("PLUGIN-DEVSET-BOOL-FAIL");
        }
        if kinds_ok {
            ctx.log_info("PLUGIN-DEVSET-KINDS-OK");
        }
    }

    fn nvram_write_probe(ctx: &mut Context<'_>) {
        // Idempotent rewrite of the value just read (boot-args unchanged).
        let mut wbuf = [0u8; 128];
        match ctx.nvram_get("boot-args", &mut wbuf) {
            Ok(n) => {
                let value = wbuf.get(..n).unwrap_or(&[]);
                match ctx.nvram_set("boot-args", value) {
                    Ok(()) => ctx.log_info("PLUGIN-NVWRITE-OK"),
                    Err(Status::DISABLED) => {
                        // Duplicated: single serial writes garble (guest-proven).
                        ctx.log_info("PLUGIN-NVWRITE-DISABLED");
                        ctx.log_info("PLUGIN-NVWRITE-DISABLED");
                    }
                    Err(_) => ctx.log_info("PLUGIN-NVWRITE-ERR"),
                }
            }
            Err(_) => ctx.log_info("PLUGIN-NVWRITE-READFAIL"),
        }
        match ctx.nvram_set("rilu-missing-var-9f3a", b"x") {
            Err(Status::NOT_FOUND) => {
                ctx.log_info("PLUGIN-NVWRITE-MISSING");
                ctx.log_info("PLUGIN-NVWRITE-MISSING");
            }
            Err(_) => ctx.log_info("PLUGIN-NVWRITE-MISSING-WRONGSTATUS"),
            Ok(()) => ctx.log_info("PLUGIN-NVWRITE-MISSING-UNEXPECTED-OK"),
        }
    }
}
