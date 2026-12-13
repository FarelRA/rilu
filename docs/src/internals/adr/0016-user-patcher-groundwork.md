# ADR-0016 — ABI 1.1 user-patcher groundwork: slide capture hook

**Status:** Accepted (groundwork slice proven; full user patcher remains future work)

## Context

ABI 1.1 reserves the user-patcher surface (capability bits 4/5,
`UserApiV1`, `on_process_exec`). Lilu's `UserPatcher` works in two
modes: a fast path that patches the dyld shared cache inside each
process right after `vm_shared_region_slide` maps it, and a slow
path that patches validated pages through the `cs_validate_*` hooks
(the same machinery RestrictEvents uses for its shared-cache
branches).

## Decision (this slice)

Ship only the groundwork that is guest-provable today:

1. The detour stub forwards an eighth argument (40-byte frame:
   `sub rsp,8` + two `[rsp+24]` pushes + `push r9/r8`), Unicorn-
   verified register/stack layout and 16-byte alignment at shim
   entry, because Tahoe's `vm_shared_region_slide` takes 8 args.
2. A kernel-scope curated hook for `_vm_shared_region_slide`
   (registry id 3) whose shim records the slide and logs
   `RILU-SLIDE-CAPTURED` once; the example plugin arms it in
   Phase A (`PLUGIN-SLIDE-ARMED`, harness-required).

## Evidence and limits

- Arming is deterministic; **capture is opportunistic**:
  `vm_shared_region_slide` runs once per shared-region creation
  (first cache mapping, very early boot), often before Rilu arms.
  Guest evidence: missed in run 49038595521, captured in run
  49061048664. This matches Lilu's documented fallback ("no
  dyld_shared_cache discovered, fallback to slow!").
- Deterministic alternative for a later slice: read
  `primary_system_shared_region->sr_slide` directly (global in
  `vm_shared_region.c`); the field offset must be measured from
  the running kernel (guest dump) before any use — not guessed
  from headers.
- The slow path (page patching through `cs_validate_page`) already
  exists via RestrictEvents machinery and is the reliable carrier
  for shared-cache text edits today.

## Deferred (not in this slice)

- Cache file parsing (module ranges, segment offsets) and
  per-process `vm_map` read/write patching (`patchBinary`),
  `on_process_exec` delivery, and any userspace injection.
  These need the ABI 1.1 capability design (bits 4/5) and a
  fault-context discipline review before implementation.
