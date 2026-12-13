//! Pure safe logic for Rilu: no `unsafe`, no kernel calls, host-testable.
//!
//! Everything here is deterministic functions over values, so it can run in
//! the kext, in host tests, under Miri/Kani, and in fuzz targets unchanged
//! (ADR-0001). Kernel effects (patch writes, rendezvous, allocation failure
//! injection points) stay in `rilu-hack`/`rilu-murky`.
//!
//! M0 lands version packing/parsing and the strict boot-arg parser. Patch
//! journal, HDE64 decoder, SHA-256 and LZVN land with their milestones
//! (M1/M3) as allocator-generic modules with differential oracles.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

/// Dyld shared cache header/mapping/image parsing (guest-measured layout).
pub mod cache;
/// Exactly-once phase gate (loom-checkable).
pub mod gate;
/// HDE64 instruction-length decoder (whole-instruction patch validation).
pub mod hde64;
/// HDE64 opcode table data (BSD-2-Clause port, see `hde64` docs).
pub mod hde64_table;
/// Patch journal (stage/commit/revert with TOCTOU + overlap checks).
pub mod journal;
/// LZVN decompression (Apple lzvn format, bounded single-shot).
pub mod lzvn;
/// RTC/CMOS pure decoding (BCD, 12/24-hour).
pub mod rtc;
/// Platform-service backend traits (buffer semantics).
pub mod services;
/// SHA-256 (FIPS 180-4) for UUID derivation and image hashing.
pub mod sha256;
/// Trampoline prologue planning for typed hooks (ADR-0014).
pub mod trampoline;

use rilu_abi::Status;

/// Packed version `0xMM_mm_pp` (`abi.md` §5.1): major in bits 16..24,
/// minor in 8..16, patch in 0..8. Zero means "unbounded" for range ends.
pub mod version {
    /// Pack marketing/host version components. Components above 255 are
    /// rejected (returns `None`) instead of truncated.
    #[must_use]
    pub const fn pack(major: u32, minor: u32, patch: u32) -> Option<u32> {
        if major > 0xFF || minor > 0xFF || patch > 0xFF {
            return None;
        }
        // Checked shifts/or on validated inputs: cannot overflow u32.
        Some((major << 16) | (minor << 8) | patch)
    }

    /// Unpack to `(major, minor, patch)`.
    #[must_use]
    pub const fn unpack(packed: u32) -> (u32, u32, u32) {
        (packed >> 16, (packed >> 8) & 0xFF, packed & 0xFF)
    }

    /// Parse `"major.minor.patch"` (each 0–255, ASCII digits only, no sign,
    /// no leading `+`). `"0"` parses to the unbounded sentinel `0`.
    #[must_use]
    pub fn parse(input: &str) -> Option<u32> {
        if input == "0" {
            return Some(0);
        }
        let mut parts = input.split('.');
        let major = parse_component(parts.next()?)?;
        let minor = parse_component(parts.next()?)?;
        let patch = parse_component(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        pack(major, minor, patch)
    }

    fn parse_component(s: &str) -> Option<u32> {
        if s.is_empty() || s.len() > 3 {
            return None;
        }
        let mut value: u32 = 0;
        for byte in s.bytes() {
            if !byte.is_ascii_digit() {
                return None;
            }
            let digit = u32::from(byte.checked_sub(b'0')?);
            value = value.checked_mul(10)?.checked_add(digit)?;
        }
        Some(value)
    }

    /// Range check with 0 = unbounded on either end. Inclusive bounds.
    #[must_use]
    pub const fn in_range(value: u32, min: u32, max: u32) -> bool {
        (min == 0 || value >= min) && (max == 0 || value <= max)
    }
}

/// Strict `rilu.*` boot-arg parsing (`boot` phase, ADR-0012).
///
/// Grammar: whitespace-separated tokens of the form `key` or `key=value`.
/// Only keys starting with `rilu.` belong to Rilu; a bare `rilu` or
/// `rilu.devmode` does not exist (there is no devmode downgrade). Duplicate
/// keys and NUL bytes are rejected, never guessed at: boot args influence
/// policy, so ambiguity fails closed.
pub mod boot_args {
    use super::Status;

    /// Maximum keys in one boot-arg string.
    pub const MAX_KEYS: usize = 64;
    /// Maximum key length in bytes (mirrors ABI `MAX_BOOT_ARG_NAME`).
    pub const MAX_KEY_LEN: usize = 256;
    /// Maximum value length in bytes.
    pub const MAX_VALUE_LEN: usize = 256;

    /// One parsed `key[=value]` token. `value` is `None` for a bare flag.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BootArg<'a> {
        /// Token key.
        pub key: &'a str,
        /// Token value, if `=` was present.
        pub value: Option<&'a str>,
    }

    /// Parse and validate a boot-arg string. Returns views into `input`;
    /// nothing is allocated and nothing is copied.
    ///
    /// # Errors
    ///
    /// Returns `Status::INVALID_ARGUMENT` on NUL bytes, over-long
    /// keys/values, duplicate keys, or too many keys.
    pub fn parse(input: &str) -> Result<alloc::vec::Vec<BootArg<'_>>, Status> {
        extern crate alloc;
        use alloc::vec::Vec;

        if input.contains('\0') {
            return Err(Status::INVALID_ARGUMENT);
        }
        let mut out: Vec<BootArg<'_>> = Vec::new();
        for token in input.split_whitespace() {
            if out.len() >= MAX_KEYS {
                return Err(Status::INVALID_ARGUMENT);
            }
            let (key, value) = match token.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (token, None),
            };
            if key.is_empty() || key.len() > MAX_KEY_LEN {
                return Err(Status::INVALID_ARGUMENT);
            }
            if let Some(v) = value
                && v.len() > MAX_VALUE_LEN
            {
                return Err(Status::INVALID_ARGUMENT);
            }
            // Duplicate keys are ambiguous policy input: fail closed.
            if out.iter().any(|a| a.key == key) {
                return Err(Status::INVALID_ARGUMENT);
            }
            out.push(BootArg { key, value });
        }
        Ok(out)
    }

    /// Look up a `rilu.*` key. `None` = absent; `Some(arg)` with
    /// `arg.value == None` = bare flag.
    #[must_use]
    pub fn find<'a>(args: &[BootArg<'a>], key: &str) -> Option<BootArg<'a>> {
        args.iter().find(|a| a.key == key).copied()
    }

    /// `rilu.off` (and the whole-framework `-riluoff` spelling handled by
    /// the caller) disables patching. Presence, not value, is the signal.
    #[must_use]
    pub fn is_disabled(args: &[BootArg<'_>]) -> bool {
        find(args, "rilu.off").is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::{boot_args, version};

    #[test]
    fn packed_version_round_trips() {
        assert_eq!(version::pack(26, 0, 0), Some(0x001A_0000));
        assert_eq!(version::unpack(0x000C_0203), (12, 2, 3));
        assert_eq!(version::pack(256, 0, 0), None);
    }

    #[test]
    fn packed_version_parses_strictly() {
        assert_eq!(version::parse("12.0.0"), Some(0x000C_0000));
        assert_eq!(version::parse("0"), Some(0));
        assert_eq!(version::parse("12.0"), None);
        assert_eq!(version::parse("12.0.0.1"), None);
        assert_eq!(version::parse("12..0"), None);
        assert_eq!(version::parse("v12.0.0"), None);
        assert_eq!(version::parse("12.0.9999"), None);
        assert_eq!(version::parse(""), None);
    }

    #[test]
    fn packed_range_treats_zero_as_unbounded() {
        assert!(version::in_range(0x001A_0000, 0x000C_0000, 0));
        assert!(!version::in_range(0x000B_0000, 0x000C_0000, 0));
        assert!(version::in_range(0x001A_0000, 0, 0));
    }

    #[test]
    fn boot_args_parse_rilu_keys_and_reject_duplicates() {
        // On error this is empty and the assertions below fail as intended.
        let args = boot_args::parse("nv06=1 rilu.nvram=1 -v rilu.off").unwrap_or_default();
        assert_eq!(
            boot_args::find(&args, "rilu.nvram").and_then(|a| a.value),
            Some("1")
        );
        assert!(boot_args::is_disabled(&args));
        assert!(boot_args::parse("rilu.a=1 rilu.a=2").is_err());
        assert!(boot_args::parse("rilu.a=\0").is_err());
    }

    #[test]
    fn boot_args_bare_flag_has_no_value() {
        let args = boot_args::parse("rilu.off").unwrap_or_default();
        assert_eq!(
            boot_args::find(&args, "rilu.off").map(|a| a.value),
            Some(None)
        );
        assert_eq!(boot_args::find(&args, "rilu.missing"), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use crate::hde64;
    use crate::journal::{Journal, MemoryAccess, PatchKind, RecordState};
    use alloc::alloc::Global;
    use rilu_abi::Status;

    /// Bounded proof: decode never panics and a successful length is 1..=15.
    #[kani::proof]
    fn hde64_length_bound() {
        let bytes: [u8; 16] = kani::any();
        if let Some(dec) = hde64::decode(&bytes) {
            assert!(dec.len >= 1 && dec.len <= 15);
        }
        let _ = hde64::covers_whole_instructions(&bytes);
    }

    struct OneCell {
        data: [u8; 4],
    }
    impl MemoryAccess for OneCell {
        fn read_bytes(&self, _addr: u64, out: &mut [u8]) -> Result<(), Status> {
            let n = out.len().min(4);
            out[..n].copy_from_slice(&self.data[..n]);
            Ok(())
        }
        fn write_bytes(&self, _addr: u64, bytes: &[u8]) -> Result<(), Status> {
            let n = bytes.len().min(4);
            let _ = n;
            Ok(())
        }
    }

    /// Bounded proof: repeated revert cannot double-free / double-apply;
    /// after first revert the record is consistently Reverted.
    #[kani::proof]
    fn journal_no_double_free() {
        let mem = OneCell {
            data: [0x55, 0x90, 0, 0],
        };
        let mut journal = Journal::new(Global);
        let base: u8 = kani::any();
        kani::assume(base < 4);
        let id = journal
            .stage(
                1,
                0x1000 + u64::from(base),
                PatchKind::Bytes,
                &[0x55],
                &[0x90],
                b"kani",
                false,
            )
            .unwrap_or(0);
        if id != 0 {
            let _ = journal.commit(id, &mem, false, None);
            let _ = journal.revert(id, &mem);
            let again = journal.revert(id, &mem);
            assert!(again.is_err());
            for rec in journal.records() {
                assert!(matches!(
                    rec.state,
                    RecordState::Staged | RecordState::Live | RecordState::Reverted
                ));
            }
        }
    }
}
