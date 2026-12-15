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
- Deterministic read (landed, ABI 1.8): `UserApiV1` gains
  `shared_cache_slide` (24→32 B), walking `vm_shared_region_queue`
  to the 64-bit region and reading `sr_slide` at offset 4
  (measured from guest queue dumps; `sr_q` next at +8,
  `sr_base_address` at 0x40). Two guest-proven subtleties:
  `primary_system_shared_region` is NULL at Phase B (idle-timer
  teardown clears it), so the queue — not the pointer — is the
  reliable source; and XNU creates the 64-bit region with
  `cputype == CPU_TYPE_I386` (7) plus `is_64bit`, so the region
  is selected by `sr_base_address == 0x7FF800000000`
  (`SHARED_REGION_BASE_X86_64`, dump- and header-confirmed),
  not by `cpu_type`. The read is `NOT_FOUND` until the first
  cache mapping queues the region; the example plugin retries
  from `on_kext_loaded` until success
  (`PLUGIN-SLIDE-READ-OK`, run 49078719855). Gated on
  `DEVICE_INFO` as a groundwork read; capability bits 4/5 stay
  reserved for the patch operations.
- The slow path (page patching through `cs_validate_page`) already
  exists via RestrictEvents machinery and is the reliable carrier
  for shared-cache text edits today.

## Addendum — cache header/module parsing (ABI 1.9, landed)

`UserApiV1` gains `shared_cache_info` returning
`SharedCacheInfoV1` (48 B). The host reads the cache file
(cryptex path first, guest-proven on Tahoe) via the vnode KPI,
parses header + mappings with the pure `rilu-pristine::cache`
parser, then scans image-text entries in 64-entry chunks and
resolves libsystem's `__TEXT` range by install path.

Layout evidence (guest dump, run 49085499492): magic
`dyld_v1  x86_64`, `mappingOffset=0x228`, `mappingCount=4`,
32-byte mapping entries (`__TEXT` r-x 0x206FC000 at
`0x7FF800000000` … `__LINKEDIT` r--), `imagesTextOffset=0x5DC8`,
`imagesTextCount=719`, `dyldInCacheMH=0x7FF800385000`,
codeSignature at `0x2CFEC000`+`0x5A0000`. Field offsets
cross-checked against dyld's `dyld_cache_format.h`; the legacy
unused pair at 0x18/0x1C is ignored. The chunked scan avoids a
zero-filled allocation (the kext audit rejects the resulting
`bzero` import — extend `undefined.host.allow` only with a
source reference and review).

Guest proof: `PLUGIN-CACHE-OK` after an initial `NOT_FOUND`
(cache file available only once the cryptex mounts; the example
retries from `on_kext_loaded`), runs 49087830937 (pikera) and
the plain-branch confirmation. On pre-Tahoe legs the harness
accepts the attempt marker (`PLUGIN-CACHE-READFAIL-*`) because
the legacy cache mapping entry (40 B, `maxGoodAddr`) differs;
the `imagesTextOffset` fields themselves are dyld3-era.

## Addendum — address translation (ABI 1.10, landed)

`SharedCacheInfoV1` appends `libsystem_file_offset` and
`header_magic_ok` (48→64 B). The pristine
`cache::to_file_offset` translates an unslid load address
through the covering mapping; the host service then verifies
`MH_MAGIC_64` at the translated file offset — a targeted read
that proves the translation against file content, not just
arithmetic. Guest proof: `PLUGIN-CACHE-XLATE-OK`, run
49094595066 (pikera) plus plain-branch confirmation. The SDK
mirror struct received the same scoped semver allowance as
`rilu-abi` (`constructible_struct_adds_field = "allow"`,
ADR-0010 append evolution); the semver CI job caught its
absence on the first attempt.

Read-side primitives now complete: slide (1.8), header/module
ranges (1.9), address→file-offset translation with content
verification (1.10). Write-side (per-process `vm_map` patching,
`on_process_exec` delivery, capability bits 4/5) remains
deferred pending a fault-context design review.

## Addendum — fault-context write spike (measured)

Question: what does a `cs_validate_page`-context write to the
validated page tolerate? Probe lives in the RestrictEvents
plugin behind the `pagespike=1|2` boot arg (default off; costs
one atomic load in the callback): on the first gated call only,
an out-of-line perform writes at offset 64 of the page data —
mode 1 rewrites the same byte, mode 2 flips it, verifies
readback, and restores. Outcome is reported later from
`on_user_ready` (normal context); nothing is logged from the
fault path.

Results (Tahoe VM):

- Mode 1 (same-value write): `REV-SPIKE1-OK`, full harness
  green, run 49103833762. The validated page is writable from
  the callback; a tiny out-of-line perform fits the
  fault-context budget that killed the earlier Rev perform
  variants (per-call serial, `vn_getpath`, inlined ~184 B
  frames).
- Mode 2 (flip + readback + restore): `REV-SPIKE2-OK` in three
  independent runs (49105770640, 49107870669, 49110091735) with
  the guest booting to completion each time (102-line serial,
  tail markers present). All three runs failed the harness on
  unrelated serial-garble losses (interleaved multi-writer
  splices, e.g. `PLUGIGN-DEVE-OK`; different markers lost per
  run) — the spike markers and end-of-boot markers were intact
  in every run, so the failures are the known garble flake
  class, not spike effects.
- Boot-arg parsing note: numeric args arrive as raw u64 LE
  (`PE_parse_boot_argn` getval), not ASCII; the probe accepts
  both forms.

Design consequence: a *bounded, out-of-line* mutation inside
the page callback is tolerated — the write-side carrier can be
the existing shim (memoized path, no logging, journal-style
expected-bytes + restore discipline), provided the perform
stays small and path-gated. Still deferred: per-process
`vm_map` patching, `on_process_exec` delivery, and capability
bits 4/5, which additionally need a design for *which* pages
to mutate (path/module gating) rather than first-page probes.

## Addendum — bounded gated perform (measured, `revgated=1`)

First path/module-gated execution of the real
`perform_replacements` on the live carrier, behind the
`revgated=1` boot arg (default off): at most 4 target pages
(shared-cache paths, plus a single-occurrence `DISK_FIND` edit
attempt on the DiskArbitrationAgent path), out-of-line, no
fault-context logging, outcome (`REV-GATED-OK`/`NOOP`)
reported from normal context. `needs_mem` is forced on while
armed so the cache mem branch is live.

Results (Tahoe VM):

- `REV-GATED-NOOP` with full harness green in runs 49122254725
  (16-try bound) and 49129766013 (4-try bound + DISKARB
  branch): the real perform ran on live cache-path pages
  within the fault-context budget and the guest survived the
  full boot chain. No `MEM_FIND` match occurred in the tried
  pages, and the DISKARB edit did not fire (agent pages either
  validated before arming or lacked the needle in the tried
  window) — so an `edits > 0` live mutation via
  `perform_replacements` remains unobserved; the verified
  in-place mutation on this carrier is the spike's
  flip+readback+restore (mode 2, three runs).
- Reporting must land early: with a 16-try bound the outcome
  was set after the last normal-context report point in one
  run (49124629712, no marker); the 4-try bound fixed that.
- Two pikera runs lost the `initFB` race (armed after the
  console framebuffer initialized; no `HOOKFBINIT-FIRED`) —
  timing variance also seen without the probe; reruns green.

What this unlocks: raising the try bound or targeting a
guaranteed-match page turns the same carrier into a mutating
user-patcher path. Still deferred: per-process `vm_map`
patching, `on_process_exec` delivery, capability bits 4/5.

## Addendum — DISKARB discrimination (negative result)

Attempts to land an `edits > 0` mutation via the
DiskArbitrationAgent path all failed to *observe* the agent
while armed, across exact legacy path, exact cryptex path,
and a bounded suffix window (512 calls): `REV-GATED-DISKSEEN`
never appeared in any completed run (49140733580,
49153896907, 49157219154, 49159990946). Candidate causes, in
order of likelihood: the agent validates before Rilu arms;
it validates under the shared-cache vnode path (memoized path
= cache file, not the install path); or its pages lose the
shim memo race and arrive with an empty path. The unbounded
suffix form also wedged three boots at the same serial point
(88 lines, `HOOKPAGE-FIRED` ×2) versus budget-first exact
forms completing — per-call compares in the memo-lock window
are not free under emulation, hence the bounded window.

Status of the edits>0 goal at that point: **unobserved** via
`perform_replacements` path gating. The gated perform
execution itself was guest-proven repeatedly
(`REV-GATED-NOOP` full-green in 49122254725, 49129766013,
49140733580, 49153896907).

## Addendum — offset-aware hook + first live mutation (landed)

The page shim now has an offset-aware variant (kernel hook id
4, `cs_validate_page_at`): same target and fault discipline,
but the author callback also receives the pager page offset.
A bounded diag ring recorded the first offset-0 validation
paths seen while armed — exactly one distinct post-arm
validation: `/usr/lib/dyld` (run 49175848665). Gating the
expected-bytes site mutation (flip + readback-verify +
restore at the `MH_MAGIC_64` header byte, after `orig`
validated) on `offset == 0 && path == "/usr/lib/dyld"` gave
the first verified live mutation on this carrier:
`REV-GATED-OK` plus the shim's `HOOKPAGE-PATCHED` marker,
full harness green, run **49178790336**.

Design notes: the libsystem file-offset range gate (ABI 1.10
info, retry-fetched) is in place as the secondary path but
never fired — libsystem's first page validates pre-arm, and
the range fetch never succeeded from this plugin (no declared
dependencies, so few `on_kext_loaded` retries). The dyld gate
needs no range fetch. Still deferred: using the offset gate
for real `perform_replacements` semantics (model-string
edits) on a chosen image, per-process `vm_map` patching,
`on_process_exec` delivery, capability bits 4/5.

## Addendum — needle location (negative)

Offline location of the `MEM_FIND`/CPU needles by guest scan:
the main cache contains **zero** images whose path contains
"Profil" (runs 49188392271, 49192573267, 49196691012 — the
filter bug `windows(16)` vs the 15-byte needle was fixed and
re-verified). The header's subcache array (offset 0xB7A8,
count 1, suffix `.01`, guest-dumped run 49200281951) exists,
but subcache `.01` likewise contains zero Profil images and
no needle hits (run 49203625450). So on Tahoe the
SystemProfiler frameworks carrying the model needles are in
neither cache file reachable here (or not shipped in the
recovery cryptex), and a persistent `perform_replacements`
edit on those needles is unobserved and most likely
impossible in the recovery window. The verified persistent-
class mutation remains the dyld header flip+restore
(one-call, restored); a non-restored edit needs a
post-arm-validated target with a known needle, e.g. a future
needle located inside dyld/libsystem ranges that do validate
post-arm.

## Addendum — validated-page intersection (negative)

Two guest censuses intersected: every `/usr/lib/dyld` needle
occurrence in dyld's cache range (file offsets 0x3857A4,
0x41CEC7, 0x41EE30; run 49344261033 + census run 49364043659)
versus the cache-file offsets actually validated post-arm
(author ring, deterministic across runs: file offsets
0x0000–0x3000 twice, plus LINKEDIT 0x243BC000–0x243C3000).
Intersection: **empty** — dyld's TEXT pages (including the
needle page at 0x385000) validate pre-arm only and never
revalidate post-arm. The validated LINKEDIT window (first
256 KiB) contains none of `/usr/lib/dyld`,
`dyld_get_image_header`, or `libsystem_c` (run 49367949595).
So a persistent flip at a needle site remains unobserved;
the verified mutation on this carrier is still the dyld
header flip+restore (metered, restored in-call). A future
persistent edit needs a needle inside the validated LINKEDIT
window or the file-offset-0 page set, located by a census of
those exact ranges (strings there are symbol/path tables —
mutation safety must be argued per site).

## Addendum — validated-offset census + fault-path budget lesson

Author-side census of cache-path validation offsets while
armed (deterministic across runs): file offsets
`0x0000`–`0x3000` (twice) and LINKEDIT
`0x243BC000`–`0x243C3000`. Dyld's TEXT pages (needle pages
`0x385000`/`0x41C000`/`0x41E000`) are absent — pre-arm only.
The validated LINKEDIT window's first 32 KiB contains no
printable strings ≥10 chars (binary symtab); a 2 MiB census
scan stalled Phase B (512 fresh vnode reads) and was removed.

Fault-path budget lesson: recording the census inside the
offset callback (per-call `is_shared_cache_path` compares
under the shim memo lock) wedged two boots immediately after
`REV-GATED-OK` (runs 49395094133, 49399977648, 79–80-line
serials). Removing the ring restored full-green
(49406304953). Per-call work in the page callback must stay
at offset-first integer compares; string/path work belongs
to the memoized shim path used sparingly, exactly as the
spike discipline established.

## Addendum — offset-0 census: only the magic (negative)

Strings census of the post-arm validated offset-0 page set
(first 16 KiB of main cache and subcache `.01`, guest run
49462173716): the **only** printable string ≥8 chars in
either file is the cache magic `dyld_v1  x86_64` at offset
0. (Census had to move into the kext poll loop gated on
readability: the cryptex paths never resolve in the recovery
VM — 346 `NOT_FOUND` probes — while the legacy paths do;
Phase-B-direct reads raced the mount.) A persistent flip of
the magic byte is rejected on safety grounds: dyld cache
validity checks read that magic when a cache mapping is
established, so a persistent mutation risks rejecting the
cache for later mappings. With the LINKEDIT window also
string-free in its validated extent, no provably inert
persistent-edit site exists on this carrier in the recovery
window. The mutation ceiling here is flip+readback+restore
(proven, `REV-GATED-OK`); persistent edits need a target
validated post-arm with a safety-argued site, which the
recovery guest does not offer.

## Addendum — CES modernise semantics (ABI 1.11, landed)

`IOService::copyExistingServices` hook (id 2) now implements
WhateverGreen's `wrapCopyExistingServices` semantics behind
`igfxsnb=1`: DeviceApi `ces_modernise` rewrites a
`Gen6Accelerator` `IONameMatch` value to `IntelAccelerator`
in the matching dictionary under the matched-state gate
(`inState == kIOServiceMatchedState (4)`, `options == 0`).
Slots measured from binaries: `getObject(const char*)` disp
`0x208` (Lilu), `getObject(const OSString*)` disp `0x1f8`
and `setObject` disp `0x1c0` (WhateverGreen 1.7.1), all
cross-checked against Tahoe IOKit headers. Trap found by
guest self-test: matching-dict keys are interned symbols, so
the `const char*` overload misses — the service resolves
`_gIONameMatchKey` and uses the `OSString*` overloads.
`IOService::serviceMatching` stores `IOProviderClass`, not
`IONameMatch` (XNU source), which the fixture must set
explicitly. Guest proof: synthetic-dict self-test
(`RILU-CES-REWRITE-OK` + negative-gate `RILU-CES-NEG-OK`,
run 49508294376 full-chain green); a real Gen6Accelerator
matching request does not occur in the recovery VM (no
Intel iGPU), so the shim-side rewrite remains unobserved
live, like other VM-limited semantics.

## Deferred (not in this slice)

- Cache file parsing (module ranges, segment offsets) and
  per-process `vm_map` read/write patching (`patchBinary`),
  `on_process_exec` delivery, and any userspace injection.
  These need the ABI 1.1 capability design (bits 4/5) and a
  fault-context discipline review before implementation.
