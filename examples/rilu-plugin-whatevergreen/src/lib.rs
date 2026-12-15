//! `WhateverGreen` — a Rilu plugin (author crate).
//!
//! M5 graphics migration (first subset): a port of
//! acidanthera/WhateverGreen's `agdpmod` graphics-policy lookup
//! patches to the Rilu SDK. The original applies Lilu
//! `applyLookupPatch` edits inside
//! `com.apple.driver.AppleGraphicsDevicePolicy` when the
//! `agdpmod=` boot arg requests them:
//!
//! - `pikera`: `"board-id\0"` → `"board-ix\0"` (9 bytes, first
//!   occurrence), defeating `AGDPolicy`'s board-id check.
//! - `vit9696`: `BA 05 00 00 00` → `BA 00 00 00 00` (`mov edx,5`
//!   → `mov edx,0`, first occurrence).
//!
//! The Rilu equivalent is the ABI 1.4 lookup primitive
//! (`Context::lookup_patch_kext`): host-side first-occurrence
//! scan of the delivered kext image + journaled same-length
//! replacement, rolled back by `revert_all` on stop.
//!
//! Documented deltas from the Lilu original (kernel half only):
//! - Only the `agdpmod` lookup patches are ported. The remaining
//!   `WhateverGreen` surface needs mechanisms Rilu v1 lacks:
//!   framebuffer/IGPU/NVidia/AMD device-property injection
//!   (no device-write API), call-original hooks on kext-provided
//!   `IOService` methods (hook registry is kernel-symtab-scoped),
//!   EDID/i2c/AUX transactions, GuC/CDF/backlight subsystems,
//!   and `-weg` device-rename property edits.
//! - `agdpmod` is read from boot args only; the device-property
//!   fallback (`processKernel` reading external-GPU `agdpmod`
//!   properties) needs the missing device-write/readback surface
//!   for arbitrary properties.
//! - `detect`/`ignore`/`cfgmap` modes are not ported (`cfgmap`
//!   panics in the original on modern macOS anyway).
//! - Route subset (ABI 1.6): `IOFramebuffer::initFB` hooked with
//!   count-and-call-original semantics, plus `-gfxrst` COPY
//!   capture+copy-back in the shim (console FB snapshot before
//!   orig, restored into the VRAM map after; `fVramMap` offset and
//!   virtual-address slot measured from the Tahoe
//!   `IOGraphicsFamily` binary) and ZEROFILL mode, and
//!   `IOService::copyExistingServices` hooked count-and-call-
//!   original (the GPU-service filtering of
//!   `wrapCopyExistingServices` is not ported).
//!
//! This crate is pristine safe Rust: `#![forbid(unsafe_code)]`,
//! depends only on `rilu-plugin`. Entry code lives in the
//! generated `rilu-plugin-whatevergreen-kext` glue crate; never
//! add it here.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rilu_plugin::prelude::*;

/// `AppleGraphicsDevicePolicy` bundle identifier (lookup target).
const AGD_POLICY_ID: &str = "com.apple.driver.AppleGraphicsDevicePolicy";
/// `AppleGraphicsControl` bundle identifier (load-order witness).
const AGC_ID: &str = "com.apple.driver.AppleGraphicsControl";

/// `pikera` find bytes (`"board-id"` with NUL, `sizeof` form).
const PIKERA_FIND: &[u8] = b"board-id\0";
/// `pikera` replacement bytes (equal length).
const PIKERA_REPL: &[u8] = b"board-ix\0";
/// `vit9696` find bytes (`mov edx, 5`).
const VIT_FIND: &[u8] = &[0xBA, 0x05, 0x00, 0x00, 0x00];
/// `vit9696` replacement bytes (`mov edx, 0`).
const VIT_REPL: &[u8] = &[0xBA, 0x00, 0x00, 0x00, 0x00];

/// `true` when `haystack` contains `needle` (byte substring).
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// `IOGraphicsFamily` bundle identifier (initFB hook scope).
const IOGRAPHICS_ID: &str = "com.apple.iokit.IOGraphicsFamily";

/// `IOFramebuffer::initFB` count-and-call-original hook.
#[allow(clippy::too_many_arguments)] // mirrors the shim callback signature
fn fbinit_cb(_arg: usize, orig: IoFramebufferInitFbOrig<'_>, _this: usize) -> i32 {
    orig()
}

/// `IOService::copyExistingServices` count-and-call-original hook.
#[allow(clippy::too_many_arguments)] // mirrors the shim callback signature
fn ces_cb(
    _arg: usize,
    orig: CopyExistingServicesOrig<'_>,
    _service: usize,
    dict: usize,
    options: u32,
    max_count: u32,
) -> usize {
    orig(dict, options, max_count)
}

/// `WhateverGreen` plugin state (packed flags: bit0 pikera,
/// bit1 vit9696, bit2 pikera applied, bit3 vit9696 applied).
#[derive(Debug, Default)]
pub struct WhateverGreen {
    mode: u8,
    fbinit_hook: Option<HookHandle>,
    ces_hook: Option<HookHandle>,
    /// `igfxonlnfbs` framebuffer index list (8 bytes, WEG order;
    /// consumed by the future getDisplayStatus hook).
    #[allow(dead_code)]
    onln_fbs: [u8; 8],
    /// `igfxonlnfbs` was supplied (customised list).
    onln_customised: bool,
}

impl WhateverGreen {
    fn pikera(&self) -> bool {
        self.mode & 1 != 0
    }
    fn vit9696(&self) -> bool {
        self.mode & 2 != 0
    }
    fn pikera_done(&self) -> bool {
        self.mode & 4 != 0
    }
    fn vit_done(&self) -> bool {
        self.mode & 8 != 0
    }
    /// `igfxsnb=1` modernise flag (mode bit 6).
    fn modernise(&self) -> bool {
        self.mode & (1 << 6) != 0
    }

    /// `igfxonln` force-online flag (mode bit 7).
    fn onln(&self) -> bool {
        self.mode & (1 << 7) != 0
    }

    fn gfxrst(&self) -> u32 {
        u32::from((self.mode >> 4) & 3)
    }
}

/// `-igfxonln` parsing parity (`ForceOnlineDisplay::processKernel`):
/// enabled iff the numeric arg is present and nonzero (the
/// device-property fallback is not ported); the framebuffer
/// list is decoded only when enabled (WEG checks `enabled`
/// first), as little-endian bytes of the u64 mask.
#[must_use]
fn parse_onln(onln: Option<u32>, fbs: Option<u64>) -> (bool, [u8; 8], bool) {
    let enabled = matches!(onln, Some(v) if v != 0);
    let mut list = [0u8; 8];
    let mut customised = false;
    if enabled && let Some(v) = fbs {
        for (i, slot) in list.iter_mut().enumerate() {
            let shift = u32::try_from(i).unwrap_or(0).saturating_mul(8);
            *slot = u8::try_from((v >> shift) & 0xFF).unwrap_or(0);
        }
        customised = true;
    }
    (enabled, list, customised)
}

#[rilu_plugin(
    id = "dev.rilu.plugin.whatevergreen",
    name = "WhateverGreen",
    capabilities = "kernel_patch, kext_patch, boot_args, device_info, symbol_read",
    deps = [
        ("com.apple.driver.AppleGraphicsDevicePolicy", "", ""),
        ("com.apple.driver.AppleGraphicsControl", "", ""),
        ("com.apple.iokit.IOGraphicsFamily", "", ""),
    ],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
)]
impl Plugin for WhateverGreen {
    fn init(ctx: &Context<'_>) -> Result<Self> {
        // agdpmod parsing (boot args only; see module deltas).
        let mut buf = [0u8; 128];
        let value: &[u8] = match ctx.boot_arg("agdpmod", &mut buf) {
            Ok(n) => buf.get(..n.min(buf.len())).unwrap_or(&[]),
            Err(_) => &[],
        };
        let mut mode = 0u8;
        if contains(value, b"pikera") {
            mode |= 1;
        }
        if contains(value, b"vit9696") {
            mode |= 2;
        }
        // gfxrst numeric boot arg (2 = COPY capture+restore phase 1
        // in shim; 3 = ZEROFILL reserved; 0/1/other = off). Numeric
        // boot args arrive as u64 little-endian from the backend.
        let mut nbuf = [0u8; 8];
        let gfxrst = match ctx.boot_arg("gfxrst", &mut nbuf) {
            Ok(n) if n >= 4 => u32::from_le_bytes(
                nbuf.get(..4)
                    .and_then(|b| b.try_into().ok())
                    .unwrap_or([0; 4]),
            ),
            _ => 0,
        };
        mode |= u8::try_from(gfxrst.min(3)).unwrap_or(0) << 4;
        // igfxsnb numeric boot arg (1 = moderniseAccelerator:
        // Gen6Accelerator -> IntelAccelerator CES rewrite).
        let mut sbuf = [0u8; 8];
        if let Ok(n) = ctx.boot_arg("igfxsnb", &mut sbuf)
            && let Some(first) = sbuf.first().filter(|_| n > 0)
            && matches!(first, 1 | b'1')
        {
            mode |= 1 << 6;
        }
        // igfxonln / igfxonlnfbs parsing (ForceOnlineDisplay):
        // numeric boot args arrive as raw u64/u32 LE.
        let mut obuf = [0u8; 8];
        let onln_arg = match ctx.boot_arg("igfxonln", &mut obuf) {
            Ok(n) if n >= 4 => obuf
                .get(..4)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes),
            _ => None,
        };
        let mut fbuf = [0u8; 8];
        let fbs_arg = match ctx.boot_arg("igfxonlnfbs", &mut fbuf) {
            Ok(n) if n >= 8 => fbuf
                .get(..8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes),
            _ => None,
        };
        let (onln_enabled, onln_fbs, onln_customised) = parse_onln(onln_arg, fbs_arg);
        if onln_enabled {
            mode |= 1 << 7;
        }
        Ok(Self {
            mode,
            fbinit_hook: None,
            ces_hook: None,
            onln_fbs,
            onln_customised,
        })
    }

    fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        // copyExistingServices route subset (kernel scope): armed
        // Phase A so driver-matching calls after boot fire it.
        if self.modernise() {
            ctx.log_info("WEG-CES-MODERNISE");
        }
        if self.onln() {
            ctx.log_info("WEG-ONLN-ARMED");
            if self.onln_customised {
                ctx.log_info("WEG-ONLN-CUSTOMISED");
            }
        }
        match ctx.hook_copy_existing_services(ces_cb, usize::from(self.modernise())) {
            Ok(handle) => match ctx.hook_enable(handle) {
                Ok(()) => {
                    self.ces_hook = Some(handle);
                    ctx.log_info("WEG-CES-ARMED");
                }
                Err(_) => ctx.log_info("WEG-CES-ARMFAIL"),
            },
            Err(_) => ctx.log_info("WEG-CES-ARMFAIL"),
        }
        Ok(())
    }

    fn on_kext_loaded(&mut self, ctx: &mut Context<'_>, kext: &KextInfo<'_>) -> Result<()> {
        if kext.identifier() == IOGRAPHICS_ID {
            // initFB route subset (kext scope): count-and-call-original.
            if self.fbinit_hook.is_none() {
                let packed_arg = usize::try_from(ctx.token()).unwrap_or(0)
                    | ((usize::try_from(self.gfxrst()).unwrap_or(0)) << 32);
                let armed = ctx
                    .hook_ioframebuffer_initfb(kext.id(), fbinit_cb, packed_arg)
                    .and_then(|handle| {
                        ctx.hook_enable(handle).map(|()| {
                            self.fbinit_hook = Some(handle);
                        })
                    });
                match armed {
                    Ok(()) => ctx.log_info("WEG-FBINIT-ARMED"),
                    Err(_) => ctx.log_info("WEG-FBINIT-ARMFAIL"),
                }
            }
            return Ok(());
        }
        if kext.identifier() == AGC_ID {
            ctx.log_info("WEG-AGC-SEEN");
            return Ok(());
        }
        if kext.identifier() != AGD_POLICY_ID {
            return Ok(());
        }
        // Mirrors processGraphicsPolicyMods: vit9696 first, then
        // pikera (independent flags; both may apply).
        if self.vit9696() && !self.vit_done() {
            self.mode |= 8;
            match ctx.lookup_patch_kext(kext.id(), VIT_FIND, VIT_REPL, 1) {
                Ok(()) => ctx.log_info("WEG-AGDP-VIT-PATCHED"),
                Err(Status::NOT_FOUND) => ctx.log_info("WEG-AGDP-VIT-NOTFOUND"),
                Err(_) => ctx.log_info("WEG-AGDP-VIT-FAIL"),
            }
        }
        if self.pikera() && !self.pikera_done() {
            self.mode |= 4;
            match ctx.lookup_patch_kext(kext.id(), PIKERA_FIND, PIKERA_REPL, 1) {
                Ok(()) => ctx.log_info("WEG-AGDP-PATCHED"),
                Err(Status::NOT_FOUND) => ctx.log_info("WEG-AGDP-NOTFOUND"),
                Err(_) => ctx.log_info("WEG-AGDP-FAIL"),
            }
        }
        if !self.pikera() && !self.vit9696() {
            ctx.log_info("WEG-AGDP-SKIP");
        }
        Ok(())
    }

    fn on_user_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        // Framebuffer property injection subset (mechanism proof):
        // `AAPL,ig-platform-id` (Coffee Lake GT2 value) written on
        // the PCI root entry and read back — the same setProperty
        // shape WhateverGreen uses for IGPU framebuffer injection.
        // The VM has no IGPU; the write lands on the PCI0 entry
        // proven present by the OSBoolean probe, so this proves
        // the mechanism, not IGPU semantics.
        const FB_PATH: &str = "IOService:/AppleACPIPlatformExpert/PCI0";
        const FB_PLATFORM_ID: [u8; 4] = [0x00, 0x00, 0x1B, 0x59];
        match ctx.device_set_property(
            FB_PATH,
            "AAPL,ig-platform-id",
            DeviceValue::Data(&FB_PLATFORM_ID),
        ) {
            Ok(()) => {
                ctx.log_info("WEG-FB-INJECTED");
                let mut buf = [0u8; 16];
                match ctx.device_property(FB_PATH, "AAPL,ig-platform-id", &mut buf) {
                    Ok(n) if buf.get(..n) == Some(FB_PLATFORM_ID.as_slice()) => {
                        ctx.log_info("WEG-FB-VERIFIED");
                    }
                    _ => ctx.log_info("WEG-FB-MISMATCH"),
                }
            }
            Err(_) => ctx.log_info("WEG-FB-FAIL"),
        }
        // -gfxrst capture/copy-back runs shim-side inside the
        // initFB hook (packed arg); here we only mark the skip path.
        if self.gfxrst() != 2 {
            ctx.log_info("WEG-GFXRST-SKIP");
        }
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        if let Some(handle) = self.fbinit_hook.take() {
            ctx.hook_remove(handle)?;
        }
        if let Some(handle) = self.ces_hook.take() {
            ctx.hook_remove(handle)?;
        }
        ctx.revert_all()
    }
}

#[cfg(test)]
mod tests {
    use super::parse_onln;

    #[test]
    fn onln_absent() {
        assert_eq!(parse_onln(None, None), (false, [0; 8], false));
        assert_eq!(parse_onln(None, Some(0x0102)), (false, [0; 8], false));
    }

    #[test]
    fn onln_zero_disables() {
        assert_eq!(parse_onln(Some(0), Some(0x0102)), (false, [0; 8], false));
    }

    #[test]
    fn onln_enabled_no_list() {
        assert_eq!(parse_onln(Some(1), None), (true, [0; 8], false));
    }

    #[test]
    fn onln_enabled_with_list() {
        let (en, list, cust) = parse_onln(Some(1), Some(0x0807_0605_0403_0201));
        assert!(en && cust);
        assert_eq!(list, [1, 2, 3, 4, 5, 6, 7, 8]);
    }
}
