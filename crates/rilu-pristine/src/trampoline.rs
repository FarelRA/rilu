//! Trampoline prologue planning (ADR-0014 precondition 3).
//!
//! A hook detour overwrites the target entry with a jump, so the
//! original entry instructions must be copied to a trampoline and
//! executed there. Verbatim copying is only sound for
//! position-independent instructions: this planner walks whole
//! instructions with HDE64 and rejects the prologue when any copied
//! instruction is RIP-relative (ModRM mod=0 r/m=5), a relative
//! branch/call, or undecodable. Lilu relocates with fixups; v1
//! curated hooks fail closed (`UNSUPPORTED`) instead — the curated
//! targets are chosen so their prologues qualify on supported
//! macOS releases, and the guest proof asserts that per release.

use alloc::vec::Vec;
use core::alloc::Allocator;

use rilu_abi::Status;

use crate::hde64;

/// Maximum prologue bytes the planner considers before giving up.
pub const MAX_PROLOGUE_COPY: usize = 32;

/// Planned relocation-free prologue copy for a trampoline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProloguePlan {
    /// Bytes of whole instructions to copy verbatim.
    pub copy_len: usize,
}

/// Plan a verbatim prologue copy of at least `min_copy` bytes from
/// `entry` (the target function's first bytes).
///
/// # Errors
/// `INVALID_ARGUMENT` for an empty entry slice; `UNSUPPORTED` when
/// no whole-instruction boundary at or after `min_copy` exists
/// within [`MAX_PROLOGUE_COPY`], or any copied instruction is
/// RIP-relative, relatively-branched, or undecodable.
pub fn plan_trampoline_prologue(entry: &[u8], min_copy: usize) -> Result<ProloguePlan, Status> {
    if entry.is_empty() || min_copy == 0 {
        return Err(Status::INVALID_ARGUMENT);
    }
    let mut total = 0usize;
    while total < entry.len() && total <= MAX_PROLOGUE_COPY {
        let Some(rest) = entry.get(total..) else {
            return Err(Status::UNSUPPORTED);
        };
        let Some(dec) = hde64::decode(rest) else {
            return Err(Status::UNSUPPORTED);
        };
        if dec.is_error() || dec.len == 0 || dec.is_relative() || is_rip_relative(dec) {
            return Err(Status::UNSUPPORTED);
        }
        total = total.saturating_add(usize::from(dec.len));
        if total >= min_copy {
            if total > MAX_PROLOGUE_COPY {
                return Err(Status::UNSUPPORTED);
            }
            return Ok(ProloguePlan { copy_len: total });
        }
    }
    Err(Status::UNSUPPORTED)
}

/// Byte layout of one trampoline page image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrampolineLayout {
    /// Offset of the original-trampoline (copied prologue + jump back).
    pub orig_offset: usize,
    /// Offset of the detour stub.
    pub detour_offset: usize,
    /// Total image length to write.
    pub total_len: usize,
}

/// Build the exec-page image for one hook:
///
/// ```text
/// [0]    original trampoline: verbatim prologue copy, then
///        `movabs rax, target+copy_len; jmp rax` (no rel32 range limit)
/// [16-aligned] detour stub (SysV -> callback convention):
///        sub rsp,8; push [rsp+24]; push [rsp+24]; push r9; push r8
///        ; stack args a5,a6,a7,a8 (a7/a8 forwarded from the
///        ; caller's stack slots; unread for <=6-arg targets)
///        mov r10, orig_trampoline_addr
///        mov r11, user_arg
///        mov r9, rcx; mov r8, rdx            ; a4,a3 -> callback a6,a5 regs
///        mov rcx, rsi; mov rdx, rdi          ; a2,a1 -> callback a4,a3
///        mov rsi, r11; mov rdi, r10          ; user, orig -> callback a2,a1
///        mov rax, callback_addr; call rax
///        add rsp,40; ret
/// ```
///
/// Callback convention: `fn(orig: usize, arg: usize, a1..a8: usize) -> usize`
/// (`SysV`; arg registers rdi..r9 plus four stack slots). Targets
/// with fewer than eight arguments simply have the extra slots
/// ignored by their shim. The 40-byte frame (sub + 4 pushes) keeps
/// the shim-entry stack 16-byte aligned exactly like the previous
/// 24-byte form. The original target's return value passes
/// through in `rax`.
///
/// # Errors
/// `INVALID_ARGUMENT` for an empty or over-long prologue copy.
pub fn build_trampoline_image<A: Allocator>(
    prologue_copy: &[u8],
    trampoline_addr: u64,
    target_addr: u64,
    callback: u64,
    arg: u64,
    alloc: A,
) -> Result<(Vec<u8, A>, TrampolineLayout), Status> {
    if prologue_copy.is_empty() || prologue_copy.len() > MAX_PROLOGUE_COPY {
        return Err(Status::INVALID_ARGUMENT);
    }
    let back_target = target_addr
        .checked_add(u64::try_from(prologue_copy.len()).unwrap_or(u64::MAX))
        .ok_or(Status::INVALID_ARGUMENT)?;
    let orig_len = prologue_copy.len().saturating_add(12);
    let detour_offset = orig_len
        .checked_add(15)
        .map(|v| v & !15usize)
        .ok_or(Status::INVALID_ARGUMENT)?;
    let mut img: Vec<u8, A> = Vec::new_in(alloc);
    img.try_reserve_exact(detour_offset.saturating_add(DETOUR_LEN))
        .map_err(|_| Status::NO_MEMORY)?;
    img.extend_from_slice(prologue_copy);
    // movabs rax, back_target ; jmp rax
    img.extend_from_slice(&[0x48, 0xB8]);
    img.extend_from_slice(&back_target.to_le_bytes());
    img.extend_from_slice(&[0xFF, 0xE0]);
    while img.len() < detour_offset {
        img.push(0x90);
    }
    // sub rsp, 8 (alignment pad) ; push [rsp+24] twice (a8 then a7,
    // offsets re-based after each push) ; push r9 ; push r8
    img.extend_from_slice(&[0x48, 0x83, 0xEC, 0x08]);
    img.extend_from_slice(&[0xFF, 0x74, 0x24, 0x18]);
    img.extend_from_slice(&[0xFF, 0x74, 0x24, 0x18]);
    img.extend_from_slice(&[0x41, 0x51, 0x41, 0x50]);
    // mov r10, orig trampoline addr ; mov r11, user arg
    img.extend_from_slice(&[0x49, 0xBA]);
    img.extend_from_slice(&trampoline_addr.to_le_bytes());
    img.extend_from_slice(&[0x49, 0xBB]);
    img.extend_from_slice(&arg.to_le_bytes());
    // mov r9, rcx ; mov r8, rdx ; mov rcx, rsi ; mov rdx, rdi
    img.extend_from_slice(&[
        0x49, 0x89, 0xC9, 0x49, 0x89, 0xD0, 0x48, 0x89, 0xF1, 0x48, 0x89, 0xFA,
    ]);
    // mov rsi, r11 ; mov rdi, r10
    img.extend_from_slice(&[0x4C, 0x89, 0xDE, 0x4C, 0x89, 0xD7]);
    // mov rax, callback ; call rax ; add rsp, 40 ; ret
    img.extend_from_slice(&[0x48, 0xB8]);
    img.extend_from_slice(&callback.to_le_bytes());
    img.extend_from_slice(&[0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let total_len = img.len();
    Ok((
        img,
        TrampolineLayout {
            orig_offset: 0,
            detour_offset,
            total_len,
        },
    ))
}

/// Detour stub byte length (see `build_trampoline_image` layout).
pub const DETOUR_LEN: usize = 4 + 4 + 4 + 4 + 10 + 10 + 12 + 6 + 10 + 7;

/// Encode the entry detour jump overwriting `copy_len` bytes at
/// `target`: `jmp rel32` to `detour`, NOP-padded to `copy_len`.
/// Returns `(bytes, copy_len)`.
///
/// # Errors
/// `INVALID_ARGUMENT` when `copy_len < 5` or the displacement does
/// not fit `rel32` (exec pages are kernel-map allocations; far
/// targets fail closed), or `copy_len` exceeds 32.
pub fn encode_entry_jump(
    target: u64,
    detour: u64,
    copy_len: usize,
) -> Result<([u8; 32], usize), Status> {
    if !(5..=32).contains(&copy_len) {
        return Err(Status::INVALID_ARGUMENT);
    }
    let disp = i64::try_from(detour)
        .ok()
        .and_then(|d| {
            i64::try_from(target)
                .ok()
                .and_then(|t| d.checked_sub(t)?.checked_sub(5))
        })
        .and_then(|v| i32::try_from(v).ok())
        .ok_or(Status::INVALID_ARGUMENT)?;
    let mut out = [0x90u8; 32];
    if let Some(slot) = out.first_mut() {
        *slot = 0xE9;
    }
    if let Some(dst) = out.get_mut(1..5) {
        dst.copy_from_slice(&disp.to_le_bytes());
    }
    Ok((out, copy_len))
}

/// Encode an absolute entry detour (`movabs rax, detour; jmp rax`,
/// NOP-padded to `copy_len`) for targets whose exec page is outside
/// `rel32` range (Lilu `routeFunctionInternal` absolute-jump path).
/// Returns `(bytes, copy_len)`.
///
/// # Errors
/// `INVALID_ARGUMENT` when `copy_len < 12` or `> 32`.
pub fn encode_entry_jump_abs(detour: u64, copy_len: usize) -> Result<([u8; 32], usize), Status> {
    if !(12..=32).contains(&copy_len) {
        return Err(Status::INVALID_ARGUMENT);
    }
    let mut out = [0x90u8; 32];
    if let Some(dst) = out.get_mut(..2) {
        dst.copy_from_slice(&[0x48, 0xB8]);
    }
    if let Some(dst) = out.get_mut(2..10) {
        dst.copy_from_slice(&detour.to_le_bytes());
    }
    if let Some(dst) = out.get_mut(10..12) {
        dst.copy_from_slice(&[0xFF, 0xE0]);
    }
    Ok((out, copy_len))
}

/// `true` when the decoded `ModRM` is RIP-relative (`mod=0`, `r/m=5`,
/// no SIB) in 64-bit mode.
fn is_rip_relative(dec: hde64::Decoded) -> bool {
    dec.flags & hde64::F_SIB == 0 && dec.modrm.is_some_and(|m| (m >> 6) == 0 && (m & 0x7) == 0x5)
}

#[cfg(test)]
mod tests {
    // Test-only assertions may index/panic on checked fixtures.
    #![allow(clippy::indexing_slicing)]
    #![allow(clippy::arithmetic_side_effects)]
    #![allow(clippy::as_conversions)]
    #![allow(clippy::panic)]
    use super::*;

    #[test]
    fn standard_prologue_plans_at_boundary() {
        // push rbp; mov rbp,rsp; sub rsp,0x20 -> boundaries 1,4,8.
        let entry = [0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20];
        assert_eq!(
            plan_trampoline_prologue(&entry, 5),
            Ok(ProloguePlan { copy_len: 8 })
        );
        assert_eq!(
            plan_trampoline_prologue(&entry, 1),
            Ok(ProloguePlan { copy_len: 1 })
        );
        assert_eq!(
            plan_trampoline_prologue(&entry, 4),
            Ok(ProloguePlan { copy_len: 4 })
        );
    }

    #[test]
    fn endbr64_prologue() {
        // endbr64 (4) + push rbp (1) -> min 5 lands at 5.
        let entry = [0xF3, 0x0F, 0x1E, 0xFA, 0x55];
        assert_eq!(
            plan_trampoline_prologue(&entry, 5),
            Ok(ProloguePlan { copy_len: 5 })
        );
    }

    #[test]
    fn rip_relative_is_rejected() {
        // lea rax, [rip+0] ; nop
        let entry = [0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00, 0x90];
        assert_eq!(
            plan_trampoline_prologue(&entry, 5),
            Err(Status::UNSUPPORTED)
        );
    }

    #[test]
    fn relative_call_is_rejected() {
        // call rel32 ; nop...
        let entry = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x90];
        assert_eq!(
            plan_trampoline_prologue(&entry, 5),
            Err(Status::UNSUPPORTED)
        );
    }

    #[test]
    fn trampoline_image_layout_and_bytes() {
        use alloc::alloc::Global;
        // prologue: endbr64 (4 bytes); trampoline page at 0x10000,
        // target at 0x20000 (back-jump lands at 0x20004).
        let prologue = [0xF3, 0x0F, 0x1E, 0xFA];
        let (img, layout) = build_trampoline_image::<Global>(
            &prologue, 0x1_0000, 0x2_0000, 0x3_0000, 0xABCD, Global,
        )
        .unwrap_or_else(|_| panic!("build"));
        assert_eq!(layout.orig_offset, 0);
        assert_eq!(layout.detour_offset, 16);
        assert_eq!(layout.total_len, img.len());
        assert_eq!(&img[0..4], &prologue);
        // movabs rax, 0x20004 ; jmp rax
        assert_eq!(&img[4..6], &[0x48, 0xB8]);
        assert_eq!(&img[6..14], &0x2_0004u64.to_le_bytes());
        assert_eq!(&img[14..16], &[0xFF, 0xE0]);
        // detour stub spot checks (71-byte a8-forwarding stub)
        let d = &img[layout.detour_offset..];
        assert_eq!(&d[0..4], &[0x48, 0x83, 0xEC, 0x08]);
        assert_eq!(&d[4..8], &[0xFF, 0x74, 0x24, 0x18]);
        assert_eq!(&d[8..12], &[0xFF, 0x74, 0x24, 0x18]);
        assert_eq!(&d[12..16], &[0x41, 0x51, 0x41, 0x50]);
        assert_eq!(&d[16..18], &[0x49, 0xBA]);
        assert_eq!(&d[18..26], &0x1_0000u64.to_le_bytes());
        assert_eq!(&d[26..28], &[0x49, 0xBB]);
        assert_eq!(&d[28..36], &0xABCDu64.to_le_bytes());
        assert_eq!(
            &d[36..48],
            &[
                0x49, 0x89, 0xC9, 0x49, 0x89, 0xD0, 0x48, 0x89, 0xF1, 0x48, 0x89, 0xFA
            ]
        );
        assert_eq!(&d[48..54], &[0x4C, 0x89, 0xDE, 0x4C, 0x89, 0xD7]);
        assert_eq!(&d[54..56], &[0x48, 0xB8]);
        assert_eq!(&d[56..64], &0x3_0000u64.to_le_bytes());
        assert_eq!(&d[64..71], &[0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        assert_eq!(d.len(), DETOUR_LEN);
    }

    #[test]
    fn entry_jump_encoding_and_range() {
        let (bytes, len) =
            encode_entry_jump(0x2_0000, 0x1_0010, 5).unwrap_or_else(|_| panic!("jump"));
        assert_eq!(len, 5);
        assert_eq!(bytes[0], 0xE9);
        // disp = 0x10010 - (0x20000 + 5) = -0xFFF5
        assert_eq!(&bytes[1..5], &(-0xFFF5i32).to_le_bytes());
        // copy_len below rel32 minimum
        assert_eq!(
            encode_entry_jump(0x2_0000, 0x1_0010, 4),
            Err(Status::INVALID_ARGUMENT)
        );
        // far detour (rel32 overflow) fails closed
        assert_eq!(
            encode_entry_jump(0x2_0000, 0x1_0000_0000, 5),
            Err(Status::INVALID_ARGUMENT)
        );
    }

    #[test]
    fn absolute_entry_jump_encoding() {
        let (bytes, len) =
            encode_entry_jump_abs(0x1_0000_0000, 12).unwrap_or_else(|_| panic!("abs"));
        assert_eq!(len, 12);
        assert_eq!(&bytes[0..2], &[0x48, 0xB8]);
        assert_eq!(&bytes[2..10], &0x1_0000_0000u64.to_le_bytes());
        assert_eq!(&bytes[10..12], &[0xFF, 0xE0]);
        assert_eq!(
            encode_entry_jump_abs(0x1000, 11),
            Err(Status::INVALID_ARGUMENT)
        );
    }

    #[test]
    fn empty_and_truncated_are_rejected() {
        assert_eq!(
            plan_trampoline_prologue(&[], 5),
            Err(Status::INVALID_ARGUMENT)
        );
        assert_eq!(
            plan_trampoline_prologue(&[0x55], 5),
            Err(Status::UNSUPPORTED)
        );
    }
}
