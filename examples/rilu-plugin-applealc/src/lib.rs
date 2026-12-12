//! `AppleALC` — a Rilu plugin (author crate).
//!
//! M5 audio migration (first subset): a port of
//! acidanthera/AppleALC's `eraseRedundantLogs` lookup patch to
//! the Rilu SDK. The original zeroes the `"Sound as"` log-assert
//! prefix (8 bytes → NULs) inside the Apple HDA kexts at patcher
//! load: up to 3 occurrences in `AppleHDAController`, up to 2 in
//! `AppleHDA`. The Rilu equivalent is the ABI 1.4 lookup
//! primitive (`Context::lookup_patch_kext` with count), applied
//! on each kext's delivered load event and rolled back by
//! `revert_all` on stop.
//!
//! Documented deltas from the Lilu original (kernel half only):
//! - Codec/controller enumeration, layout-id selection and
//!   injection (`alcid` → `layout-id` property write on HDEF)
//!   need a device-property write API Rilu v1 lacks.
//! - All `routeMultiple` hooks (`AppleHDAController::start`,
//!   probe/power/pin-config callbacks, entitlement forcing) need
//!   call-original hooks on kext-provided `IOService` methods; the
//!   typed-hook registry is kernel-symtab-scoped in v1.
//! - Pin-config/headphone/resource-table patching and the
//!   userspace `AppleALC` helper + `ALCUserClient` are not
//!   ported (M3b user-patcher territory).
//! - In the QEMU VM the codec is virtual; `AppleHDA` (audio
//!   engine) may not load without a matching codec, so only the
//!   controller erasure is harness-required (see crate docs in
//!   `tests/vm/manual-test.sh`).
//!
//! This crate is pristine safe Rust: `#![forbid(unsafe_code)]`,
//! depends only on `rilu-plugin`. Entry code lives in the
//! generated `rilu-plugin-applealc-kext` glue crate; never add
//! it here.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rilu_plugin::prelude::*;

/// `AppleHDAController` bundle identifier.
const HDA_CONTROLLER_ID: &str = "com.apple.driver.AppleHDAController";
/// `AppleHDA` bundle identifier.
const HDA_ID: &str = "com.apple.driver.AppleHDA";

/// Log-assert prefix erased by the original (`"Sound as"`).
const LOG_FIND: &[u8] = b"Sound as";
/// Replacement: 8 NUL bytes (equal length).
const LOG_ERASED: &[u8] = &[0x00; 8];
/// Occurrence cap in `AppleHDAController` (original `count = 3`).
const LOG_COUNT_CONTROLLER: u32 = 3;
/// Occurrence cap in `AppleHDA` (original `count = 2`).
const LOG_COUNT_HDA: u32 = 2;

/// `AppleALC` plugin state.
#[allow(non_camel_case_types)] // acronym name mirrors the original product
#[derive(Debug, Default)]
pub struct AppleALC {
    erased_controller: bool,
    erased_hda: bool,
}

#[rilu_plugin(
    id = "dev.rilu.plugin.applealc",
    name = "AppleALC",
    capabilities = "kext_patch",
    deps = [
        ("com.apple.driver.AppleHDAController", "", ""),
        ("com.apple.driver.AppleHDA", "", ""),
    ],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
    disable_args = ["-alcoff"],
)]
impl Plugin for AppleALC {
    fn init(_ctx: &Context<'_>) -> Result<Self> {
        Ok(Self::default())
    }

    fn on_kext_loaded(&mut self, ctx: &mut Context<'_>, kext: &KextInfo<'_>) -> Result<()> {
        let (count, done, ok_marker, nf_marker, fail_marker) =
            if kext.identifier() == HDA_CONTROLLER_ID {
                (
                    LOG_COUNT_CONTROLLER,
                    &mut self.erased_controller,
                    "ALC-LOG-C-OK",
                    "ALC-LOG-C-NOTFOUND",
                    "ALC-LOG-C-FAIL",
                )
            } else if kext.identifier() == HDA_ID {
                (
                    LOG_COUNT_HDA,
                    &mut self.erased_hda,
                    "ALC-LOG-H-OK",
                    "ALC-LOG-H-NOTFOUND",
                    "ALC-LOG-H-FAIL",
                )
            } else {
                return Ok(());
            };
        if *done {
            return Ok(());
        }
        *done = true;
        match ctx.lookup_patch_kext(kext.id(), LOG_FIND, LOG_ERASED, count) {
            Ok(()) => ctx.log_info(ok_marker),
            Err(Status::NOT_FOUND) => ctx.log_info(nf_marker),
            Err(_) => ctx.log_info(fail_marker),
        }
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.revert_all()
    }
}
