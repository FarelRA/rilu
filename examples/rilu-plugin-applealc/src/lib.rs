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
//! - Live erasure is not guest-proven in the QEMU recovery VM:
//!   `AppleHDAController` never enumerates there (guest-proven:
//!   no HDA-family kext in the poll enumeration even with an
//!   `intel-hda` device attached; the HDEF entry itself resolves
//!   in the registry but refuses `setProperty` writes in this VM
//!   — `ALC-LAYOUT-FAIL` on every plane spelling; macOS 26 also
//!   dropped `AppleHDA.kext`).
//!   The multi-occurrence scan is host-tested (pristine
//!   `find_all_subslice`) and the single-occurrence lookup path
//!   is guest-proven by `WhateverGreen`; treat live erasure as
//!   hardware-parity until a VM with a loading HDA controller
//!   proves it (harness does not require ALC markers).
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
    capabilities = "kext_patch, device_info",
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

    fn on_user_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        // layout-id injection attempt (ALC's core mechanism shape):
        // write `layout-id` OSNumber on the HDEF controller entry.
        // The recovery VM exposes no registry-visible HDEF device
        // (guest-proven limitation — see crate header), so the
        // expected VM outcome is ALC-LAYOUT-NOTFOUND; INJECTED
        // proves the write on any VM where HDEF enumerates.
        let mut outcome = "ALC-LAYOUT-NOTFOUND";
        // DIAG: per-candidate outcome markers (C0/C1/C2 x NF/IO/OK).
        for (idx, path) in [
            "IOService:/AppleACPIPlatformExpert/PCI0/HDEF@1f,3",
            "/AppleACPIPlatformExpert/PCI0/HDEF@1f,3",
            "IODeviceTree:/AppleACPIPlatformExpert/PCI0/HDEF@1f,3",
        ]
        .iter()
        .enumerate()
        {
            let st = ctx.device_set_property(path, "layout-id", DeviceValue::Number(1));
            match (idx, st) {
                (0, Err(Status::NOT_FOUND)) => ctx.log_info("ALC-LAY-C0-NF"),
                (0, Err(_)) => ctx.log_info("ALC-LAY-C0-ERR"),
                (0, Ok(())) => ctx.log_info("ALC-LAY-C0-OK"),
                (1, Err(Status::NOT_FOUND)) => ctx.log_info("ALC-LAY-C1-NF"),
                (1, Err(_)) => ctx.log_info("ALC-LAY-C1-ERR"),
                (1, Ok(())) => ctx.log_info("ALC-LAY-C1-OK"),
                (2, Err(Status::NOT_FOUND)) => ctx.log_info("ALC-LAY-C2-NF"),
                (2, Err(_)) => ctx.log_info("ALC-LAY-C2-ERR"),
                (_, Ok(())) => ctx.log_info("ALC-LAY-C2-OK"),
                _ => {}
            }
            match st {
                Ok(()) => {
                    outcome = "ALC-LAYOUT-INJECTED";
                    break;
                }
                Err(Status::NOT_FOUND) => {}
                Err(_) => {
                    outcome = "ALC-LAYOUT-FAIL";
                }
            }
        }
        ctx.log_info(outcome);
        return Ok(());
        #[allow(unreachable_code)]
        for path in [
            "IOService:/AppleACPIPlatformExpert/PCI0/HDEF@1f,3",
            "/AppleACPIPlatformExpert/PCI0/HDEF@1f,3",
            "IODeviceTree:/AppleACPIPlatformExpert/PCI0/HDEF@1f,3",
        ] {
            match ctx.device_set_property(path, "layout-id", DeviceValue::Number(1)) {
                Ok(()) => {
                    outcome = "ALC-LAYOUT-INJECTED";
                    break;
                }
                Err(Status::NOT_FOUND) => {}
                Err(_) => {
                    // Entry exists somewhere but refuses the write
                    // (guest-proven shape, cf. /options NVRAM): keep
                    // trying other plane spellings before FAIL.
                    outcome = "ALC-LAYOUT-FAIL";
                }
            }
        }
        ctx.log_info(outcome);
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.revert_all()
    }
}
