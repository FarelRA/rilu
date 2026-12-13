# Rilu roadmap

Status: planning baseline, revised 2026-12-10 after the five-agent audit. Estimates assume
one focused engineer with access to an Intel Mac (or a QEMU/OpenCore VM) and the
`macos-26-intel` CI runner. They are ranges, not commitments. User-space patching is
**not** in v1 (ABI 1.1 reserved; Lilu disables it on Big Sur+), so it carries no v1
schedule weight.

---

## 0. Guiding sequence

The order is chosen to falsify the riskiest assumptions first:

1. Can we produce a real `MH_KEXT_BUNDLE` with Apple `ld64`? (M0)
2. Does the Rust kext keep its personality/start path on Tahoe? (M1; pure kmod is E2,
   the generated `IOService` personality is the v1 default)
3. Can a safe plugin register, patch, and roll back? (M2)
4. Can we call IOKit/EFI/NVRAM from Rust without C++? (M3)
5. Can we prove the artifact and the VM behaviour on every release? (M4)
6. Can real plugins migrate? (M5)

If a gate fails, stop and revise the plan. Do not build M3 on an unproven M1.

---

## M0 — Foundations (2–3 weeks)

### Goal

A repository that builds, links, audits, and reproduces a minimal kext on the real CI
runner, with the ABI skeleton frozen.

### Work

- [x] Workspace, toolchain pin, profiles, lints, `deny.toml`, `rustfmt`, `clippy`.
- [x] `targets/x86_64-apple-kext.json` finalized and checked in.
- [x] `rilu-abi` with `KmodInfo`, `HostApiV1`, `PluginDescriptorV1`, `Status`, `StrRef`,
      `SliceRef`, const asserts, C oracle.
- [x] `rilu-host macho audit` parser and CLI (thin/fat, load commands, sections, symbols,
      dysymtab, filetype, CFG-aware instruction scan).
- [x] `xtask build-kext`, `audit-kext`, `package`, `abi-check`, `new-plugin`, `fuzz-smoke`.
- [x] `macos-26-intel` GitHub workflow that builds the spike, links with `ld64`, audits,
      and uploads.
- [x] Linker spike: settle the exact `ld64 -kext` flags, `LC_UUID`, and `strip`.
- [x] Golden fixtures: real Lilu 1.7.2 x86_64 slice (pass), LLD preview (fail).
- [x] Feasibility-spike checks converted into reproducible CI checks.

### Exit criteria

- `macos-26-intel` produces a file whose parser says: `MH_KEXT_BUNDLE`, x86_64, no
  `__PAGEZERO`, `_kmod_info` defined, `nextrel > 0`, imports allowlisted.
- The C oracle and Rust const asserts agree.
- The audit rejects the LLD preview with the expected errors.
- The unsigned build is reproducible twice (bit-compared — see
  `docs/src/guide/testing-and-ci.md` §10).

### Risks retired

R1 (linker flags), R10 (size), R15 (runner), part of R13 (audit correctness).

---

## M1 — Kernel core (5–7 weeks)

### Goal

A minimal Rust kext that boots on Tahoe, finds the kernel, resolves symbols, patches and
reverts a byte, listens for a kext load, and refuses unload with a live patch.

### Work

- [x] `rilu-murky`: `KernelAlloc`, `KernelMemory`, `WriteProtect`, `CpuRendezvous`,
      `Lock`, `log`, `cpu`, `time`, `sync`, FFI declarations.
- [x] `rilu-hack`: `image` (kernel base, KASLR, Mach-O, symtab), `symbols`, `patch`
      (bytes/pointer/jump-nop), `kext` (`_kmod`, `OSKext` listener), `boot` (args, phase A).
- [x] `rilu` entry, `kmod_info`, panic handler, allocator self-test, export list.
- [x] Phase B trigger (`hack::boot`): one-shot `thread_call` guarded by `PHASE_A_DONE` /
      `PHASE_B_STARTED` atomics (no console hook in v1); late-registered plugins still
      receive `on_user_ready` exactly once. Owner: `rilu-hack::boot`.
- [x] HDE64 port in `pristine` + differential tests vs iced-x86.
- [x] VM rig: LongQT pinned OpenCore ISO injected via mtools (`tests/vm/inject.sh`),
      Tahoe recovery ISO built by macrecovery (`tests/vm/build-recovery-iso.sh`), QEMU/KVM
      boot with COM1 serial markers + framebuffer OCR assertions (`tests/vm/manual-test.sh`,
      `.github/workflows/vm-manual.yml`). No SSH/snapshot harness (serial markers are the
      evidence channel).
- [x] Integration test kext that applies and reverts a known-safe patch: the example plugin
      patches `_version[0]` in `on_patcher_ready` and reverts in `on_user_ready`
      (`PLUGIN-PATCHED` / `PLUGIN-REVERTED` guest markers). Load/unload of a *test kext*
      with UUID delivery remains unproven in the guest (see exit criteria).

### Exit criteria

Status 2026-12-10: host/CI evidence complete (MockKernel pipeline tests, HDE64
differential vs iced-x86, unsafe-isolation proof, `macos-26-intel` link+audit with
`nextrel=30`). VM evidence (Tahoe recovery, QEMU/KVM on GitHub Actions,
`vm-manual.yml`): Phase A finds the kernel-collection header by scan, reparses the
inner kernel at `__TEXT_EXEC` (outer `LC_SYMTAB` is booter-stripped), loads 23,790
defined symbols, and resolves+reads `_panic`/`_version`/`_IOLog`
(`RILU-SYMBOL-OK`). The example plugin registers against `_RILU_HOST_API_V1`,
patches `_version[0]` (`PLUGIN-PATCHED`), and reverts on user-ready
(`PLUGIN-REVERTED`); the guest survives. Two criteria remain host-tested only.

- [x] Boots on macOS 26 Intel without panic. (VM-proven, Tahoe recovery.)
- [x] Resolves a known symbol and verifies its bytes. (VM-proven: `RILU-SYMBOL-OK`.)
- [x] Applies and reverts a byte patch; the kernel survives. (VM-proven:
      `PLUGIN-PATCHED` → `PLUGIN-REVERTED` on `_version[0]`.)
- [x] Receives a kext load event with the correct UUID. (VM-proven 2026-12-10:
      example plugin's declared deps `AppleACPIPlatform` / `IOPCIFamily` / `apfs`
      delivered at registration with parsed nonzero `LC_UUID`s; a 2 s `_kmod`
      polling listener then runs post-Phase-B with no duplicate deliveries.
      Live post-registration delivery also guest-proven: `AppleGraphicsControl`
      loads after registration and is delivered by the poller (identifier
      line after `PLUGIN-REGISTERED`, harness-asserted).)
- [x] `kmod_stop` returns failure while a patch is live; success after revert.
      (Guest-proven via the shared `patch::unload_refused` predicate:
      Phase-B self-test applies a live patch (`RILU-KSTOP-REFUSED`),
      reverts, observes clean (`RILU-KSTOP-REVERTED`); harness-required.
      Literal OSKext unload invocation has no channel in the recovery
      VM and remains unexercised.)
- [x] No `unsafe` outside `murky` (CI proof).

### Risks retired

R3 (pure kmod lifetime), R6 (boot timing), R7 (text patch fallback), part of R2.

---

## M2 — Plugin ABI and SDK (4–5 weeks)

### Goal

A safe plugin can be written, built, registered, patched, tested on the host, audited, and
unloaded.

### Work

- [x] Final `HostApiV1`, sub-tables, `PluginDescriptorV1`, callbacks, `Status` matrix.
- [x] `rilu-plugin` safe SDK, `rilu-plugin-sys` entry/allocator/panic, `rilu-plugin-macros`.
- [x] `PluginCell`, callback shims, capability policy, dependency resolution.
- [x] `rilu-host::sim` host simulator with mock memory, fault injection, ABI matrix.
- [x] C layout-oracle fixture (host-only; C plugin source is dropped for v1).
- [x] Example plugin and the `new-plugin` template.
- [x] ABI snapshot (`abi.json`), semver-checks, docs.
- [x] Plugin audit: import allowlist, `#![forbid(unsafe_code)]`, dependency check.

### Exit criteria

Status 2026-12-10: host-proven (simulator tests incl. macro-generated manifest,
rollback-on-error, UUID gating, disable args, reserved capabilities; example
plugin links/audits on `macos-26-intel`). VM criterion below remains pending
a configured Intel DUT (see M1 status).

- Example plugin registers, applies 3 patches, rolls back on error, unloads cleanly.
- ABI 1.0 plugin runs on a 1.0 host; a descriptor claiming a future minor is rejected
  cleanly (forward-compat is tested when ABI 1.1 lands in M5, not here).
- The C layout fixture (host-side oracle only, never linked into a kext) agrees with the
  Rust descriptor in the simulator.
- VM test: plugin loads, patches, logs, unloads; a fault-injected run does not panic.
- Plugin handbook is complete enough for an external contributor.

### Risks retired

R8 (ergonomics), R12 (plugin panic policy), R13 (decoder edge cases).

---

## M3 — Platform services (6–9 weeks)

### Goal

The Lilu platform surface Rilu needs in v1: device/IOKit, EFI/NVRAM/RTC, FileIO.
User-space patching is M3b (post-v1, ABI 1.1) — Lilu disables it on Big Sur+, so there
is nothing to be compatible with on macOS 26.

### Work

- [x] `hosts/rilu-rilu-cpp-abi-gen`: libclang manifest for the curated IOKit classes (OSObject,
      OSString, OSArray, OSDictionary, OSData, OSNumber, IORegistryEntry, IOService).
- [x] `murky::cpp`: mangled symbol and vtable calls, RAII reference counting.
- [x] `hack::device`: IORegistry path/property reads, cached device info.
- [x] `hack::efi`: runtime trampoline, verified state save, read-only variables (time
      only if a VM test proves the call safe).
- [x] `hack::nvram`: IODTNVRAM/EFI, read/write allowlist, capability gating.
- [x] `hack::rtc`: CMOS reads, BCD, update-in-progress.
- [x] `hack::file`: vnode read, config root, 1 MiB cap, no writes.
- [x] (**M3b, post-v1**) `hack::user`: dyld shared cache, UUID-keyed image patches, exec
      listener, rollback — only with ABI 1.1 and VM evidence (E9).
- [x] `hack::policy`: MAC/kauth listener for the kernel-patcher fast path (not user patching).
- [x] SHA-256 and LZVN in `pristine` with oracles.
- [ ] Capability tests for each service in the simulator and the VM.

### Exit criteria

Status 2026-12-10 (host-side): C++ manifest generator + murky wrappers (virtual
dispatch E6/VM-gated), service policy logic (capability/allowlist/path/buffer
semantics) over backend traits, SHA-256 and LZVN in pristine. Murky backends
guest-proven via the example plugin in `on_user_ready` (positive + negative
serial markers each, harness-gated):
- `FILE_READ`: vnode KPI (`/dev/null` EOF + exact-size `TooSmall` on
  `bin/ls` etc.; missing path `NOT_FOUND`).
- `DEVICE_INFO`: IORegistry `fromPath` + measured vtable slots
  (`getProperty` disp `0x2b8`, OSData `getLength`/`getBytesNoCopy`,
  `release` `0x28`; `/efi` `firmware-vendor` hit, missing key `NOT_FOUND`).
  Kinds by probe-vptr verification: OSData bytes, OSString
  (`getLength`/`getCStringNoCopy` derived from the measured
  `isEqualTo` anchor; `/options` `boot-args` hit), OSNumber/OSBoolean
  as 8-byte LE (`unsigned64BitValue` disp `0x150` measured;
  `/efi` `firmware-revision` hit). OSBoolean guest-proven: value read
  by singleton identity (`kOSBooleanTrue`/`False` pointer compare —
  the inherited slot call and singleton-probe release both crashed
  the guest, localized by stage markers); `IOPCIConfigured` on
  `IOService:/AppleACPIPlatformExpert/PCI0` resolves via both the
  SDK Phase-B probe (`PLUGIN-OSBOOL-OK`) and the host poll loop
  (`RILU-OSBOOL-OK`), harness-required.
- `NVRAM_READ`: IODTNVRAM `/options` with `/chosen` fallback (guest
  evidence: `/options` unpopulated/string-typed at Phase B in the
  OpenCore VM; `boot-args` hit via `/chosen`, non-allowlisted name
  policy-`NOT_FOUND`).
- `EFI_RUNTIME`: firmware `GetVariable` (offset 72 in
  `gPEEFIRuntimeServices`) via an audited MS-x64 trampoline ported
  from Lilu (no CR3/GDT switch needed on `x86_64`; XNU keeps the
  runtime mapped), global-variable GUID namespace, spinlock
  serialized. Guest: `ConOut` exact-size `TooSmall` hit, missing
  name `NOT_FOUND`. (Fresh OVMF store evidence: `BootOrder` absent,
  `ConOut`/`Timeout` present.)
- `NVRAM_WRITE`: `setProperty(const char*, OSObject*)` slot
  measured in golden Lilu (`NVStorage::write`: disp `0x268`);
  `/options` then `/chosen` fallback (guest: `/options` refused,
  `/chosen` accepted). Positive = idempotent `boot-args` rewrite
  with `rilu.nvram=1`; negative = policy `DISABLED` without it and
  non-allowlisted `NOT_FOUND`. (Harness transport note: inject
  writes boot-args into the GUID dict the stock config already
  carries — the textbook Apple GUID dict is ignored by this
  OpenCore build, checked against the pinned ISO.)
Note guest evidence: collection callbacks run before mountroot
(`rootvnode` unset), so Phase B now waits for the root mount before
delivering `on_user_ready`.

- [x] Each capability has a positive and negative VM test.
      (`FILE_READ`/`DEVICE_INFO`/`NVRAM_READ`/`NVRAM_WRITE`/
      `EFI_RUNTIME` done; DEVICE_INFO covers OSData/OSString/OSNumber.)
- A plugin can read a device property, an EFI variable, an NVRAM variable, and a config
  file through the SDK.
- (M3b) A user patch applies to a target image by UUID, survives sleep/wake, and rolls
  back on exit; a wrong UUID is rejected with `MISMATCH` and no write. In v1, user-patch
  calls return `UNSUPPORTED` and a simulator test asserts exactly that.
- No C/C++ source is linked into the kext.

### Risks retired

R4 (C++ ABI), R14 (IOKit). R5 (user patcher) is retired by scope removal for v1 and
reopens only for ABI 1.1.

---

## M4 — Hardening and release (4–6 weeks)

### Goal

A release candidate that is reproducible, audited, documented, and green on the VM matrix.

### Work

- [x] Fuzz targets, corpus, 30-min nightly runs.
- [x] Miri, Kani, loom, mutants.
- [x] Fault injection coverage: alloc/symbol/patch/kext (+ user-patch `UNSUPPORTED` paths).
- [x] Performance budgets and benchmarks.
- [x] Reproducibility double-build, SBOM, attestations.
- [x] Signing waived by design (2026-12-13, maintainer decision;
      no signing code anywhere): the golden Lilu 1.7.2 release
      binary carries no `LC_CODE_SIGNATURE` in either architecture —
      acidanthera ships unsigned because the OpenCore + SIP-disabled
      Hackintosh loading path needs no signature. Rilu matches that
      model; drafts are explicitly labeled `(unsigned)`. Revisit
      only if stock-macOS (SIP-enabled) distribution becomes a goal.
- [x] Release workflow, changelog, migration guide, docs book.
- [x] Security review of every capability and the unload policy.
- [x] VM matrix 12/13/14/15/26. (Guest-proven per leg: full serial-marker
      chain on Tahoe 26 and Sequoia/Sonoma/Ventura/Monterey recoveries via
      `vm-manual.yml` `macos` input; board per OS from macrecovery's
      `boards.json`, MinKernel per Darwin.)

### Exit criteria

Status 2026-12-10 (host-side): fuzz targets (macho_parse, boot_args,
abi_descriptor, hde64_decode, lzvn_decode) in CI smoke; nightly workflow with
long fuzz, Miri, Kani harnesses (3 proofs), loom gate model-check, MSRV;
release workflow with double-build, attestations, `needs: vm` draft gate
(the vm job now calls the proven GitHub-hosted KVM pipeline via
`workflow_call`); daily audit workflow. Signed release remains
credentials-gated.

- Release candidate passes the checklist in `docs/src/guide/testing-and-ci.md` §11.
- Two builds from the same tag are byte-identical.
- Every failure path returns a `Status`; no injected fault panics.
- The docs book builds and the ABI reference is generated.
      (2026-12-13 audit: `SUMMARY.md` was missing and no CI job built
      the book; both fixed — `mdbook build docs` green locally and in
      the `docs` CI job; ABI reference is the committed `abi.md` plus
      the generated snapshot/oracle checked by `abi-check`.)
- A second engineer can build and audit a plugin from the handbook.

### Risks retired

R9 (Tahoe), R11 (signing), R12 (support burden), R16 (plugin panics).

---

## M5 — Ecosystem (ongoing)

### Goal

Real plugins, typed hooks, and a stable ABI line.

### Work

- [ ] Migrate two real Lilu plugins (one graphics/audio, one simpler) to the SDK.
      First migration done: CryptexFixup kernel-space half
      (`examples/rilu-plugin-cryptexfixup`, APFS `_authenticate_root_hash`
      return-0 patch, guest-proven `CRYPT-PATCHED` via the text-patch
      path). Userspace half deferred to the ABI 1.1 user patcher (M3b);
      AVX2 early-out has no SDK v1 CPU-feature API (documented deltas).
      Second migration (kernel half): RestrictEvents
      (`examples/rilu-plugin-restrictevents`, typed `cs_validate_page`
      hook with path-gated find/replace; ABI 1.3 `vnode_path` helper;
      guest markers `REV-ARMED`/`HOOKPAGE-FIRED`/`REV-SELFTEST-OK`).
      The kauth exec policy, NVRAM fallbacks, CPUID brand derivation,
      and asset/sbvmm/f16c routing remain unported (documented deltas).
      Graphics subset (2026-12-12): WhateverGreen `agdpmod` lookup
      patches (`examples/rilu-plugin-whatevergreen`, ABI 1.4 lookup
      primitive; guest `WEG-AGDP-PATCHED` under `agdpmod=pikera`,
      `WEG-AGDP-SKIP` otherwise), device-write injection (ABI 1.5;
      guest `WEG-FB-VERIFIED` round-trip), `-gfxrst` COPY
      capture+copy-back (ABI 1.7 host capture + measured
      `fVramMap` shim copy-back; guest `WEG-GFXRST-COPIED`), and
      route hooks (ABI 1.6
      kext-scoped registry: `IOFramebuffer::initFB` +
      `copyExistingServices` count-and-call-original subsets,
      guest-fired). Device-write mechanism
      (2026-12-13): ABI 1.5 `set_property` (Data/Str/Number/Bool)
      guest-proven by framebuffer injection round-trip
      (`WEG-FB-VERIFIED` on the PCI0 entry); AppleALC `layout-id`
      attempt reaches entry-resolution but the VM's HDEF entry
      refuses writes (`ALC-LAYOUT-FAIL`, documented in crate). Audio subset (2026-12-13):
      AppleALC `eraseRedundantLogs` lookup patches
      (`examples/rilu-plugin-applealc`, count-parameterized lookup;
      multi-occurrence scan host-tested, live erasure not provable
      in the recovery VM — `AppleHDAController` never enumerates
      there even with an `intel-hda` device, guest-proven limitation
      documented in the crate header). The rest of
      WhateverGreen/AppleALC needs device-property writes,
      kext-function hooks, and EDID/codec subsystems (documented
      deltas in the crate headers).
- [x] Typed hook API for a curated set of kernel functions (ADR-0014):
      exec-memory spike, curated registry, and ABI 1.2 `HookApiV1` all
      guest-proven (see ADR-0014 statuses). ABI 1.1 user-patcher
      groundwork remains.
- [ ] Plugin registry/listing (static, not a service).
- [x] Migration tooling: a `rilu-host migrate-lilu` report that maps symbols/kexts.
- [ ] ABI 1.2 additions: device properties, user patch rollback, observability.
- [ ] Performance tuning on the VM.
- [ ] Community docs, examples, office hours.

### Exit criteria

Status 2026-12-10 (groundwork): ADR-0014 proposes typed hooks (spike-gated);
ABI compatibility rejection tests cover future-minor/major descriptors;
`rilu-host migrate-lilu` diffs Lilu vs Rilu import surfaces; reusable
`plugin-ci.yml` template added. First migration (CryptexFixup kernel
half) is guest-proven; second (graphics/audio) plugin remains. VM matrix
is green on 12/13/14/15/26 (see M4).

- At least two real plugins are maintained against Rilu and pass the VM tests.
- ABI 1.1 is backward compatible with 1.0.
- The plugin registry lists compatible plugins with versions and capabilities.

---

## Work breakdown and dependencies

```
M0 ──► M1 ──► M2 ──► M3 ──► M4 ──► M5
        │       │       │
        │       └── ABI freeze before M3
        └── VM rig before M2
```

- M2 can start in parallel with late M1 once the ABI types are stable, but no plugin
  ships before M1's kernel core passes.
- M3a is device/EFI/NVRAM/file/policy. M3b (user patcher) is explicitly **post-v1**
  (ABI 1.1, M5 groundwork or a dedicated M3b milestone after v1 ships); it does not block
  M4 hardening or the v1 release.
- M4 starts only when M1–M3 VM tests are green.

---

## Staffing and effort

| Milestone | Engineer-weeks (range) |
|---|---:|
| M0 | 2–3 |
| M1 | 5–7 |
| M2 | 4–5 |
| M3 (M3a) | 5–7 |
| M4 | 4–6 |
| **M0–M4 (v1)** | **20–28** |
| M5 | ongoing |

A second reviewer with kernel/IOKit experience is strongly recommended for M1 and M3, even
part-time. The cost of a wrong vtable slot or a bad boot-timing assumption is high. M3b
(user patcher, post-v1) is estimated separately at 4–6 weeks when ABI 1.1 is scheduled;
it is excluded from the v1 total above.

---

## Open experiments (resolve early)

| ID | Experiment | Milestone | Decision |
|---|---|---|---|
| E1 | `ld64 -kext` minimal link; inspect filetype/relocs/symbols | M0 | settled: `-kext -all_load -dead_strip -undefined dynamic_lookup -u _kmod_info -u _RILU_HOST_API_V1`, objects extracted from the Rust archive first; no `-uuid` flag (ld64 derives `LC_UUID`, double-build gate proves reproducibility); result `MH_KEXT_BUNDLE`, `NOUNDEFS|DYLDLINK|TWOLEVEL`, `nextrel=17` (M0 skeleton) |
| E2 | pure kmod without IOKit personality stays loaded on Tahoe? | M1 (non-blocking) | may simplify later minor; v1 ships personality regardless |
| E3 | `mp_cpus_call` resolvable from a kext on 12–26? | M1 | rendezvous or fallback |
| E4 | one-shot `thread_call` Phase B timing on Tahoe (no console hook in v1) | M1 | Phase B trigger (`PHASE_A_DONE`/`PHASE_B_STARTED`) |
| E5 | `sysctl_register_oid` from a kext on Tahoe | M1 | sysctl or log dump |
| E6 | IOKit vtable slots stable across 12–26? | M3 | class/method allowlist |
| E7 | `kern_os_malloc` alignment guarantee | M1 | direct or over-aligned allocator |
| E8 | `OSBundleLibraries` versions for Tahoe + older | M0 | plist baseline |
| E9 | user patch ordering vs exec on Tahoe | M3b/ABI 1.1 (post-v1) | MAC/kauth hook choice — only if scheduled |
| E10 | `ld -kext` + `strip -S -x` preserves `nextrel`/symbols | M0 | proven: CI strips then re-audits `nextrel>0`, symbols and imports survive |

Each experiment closes with a decision recorded in the ADR log (and, where it changes an
accepted decision, a superseding ADR).
E1/E10 (linker/strip) and E8 (plist baseline) gate M0 exit; E2/E4/E5/E7 gate M1 exit;
E3/E6 gate their milestones. No experiment marked post-v1 may block a v1 milestone.

---

## Risk register (summary)

The top five risks:

1. **R4 C++ ABI drift** — mitigations: generated manifest, narrow class set, VM matrix.
2. **R5 user patcher** — mitigations: removed from v1 (ABI 1.1 reserved, Lilu disables
   it ≥ Big Sur); revisit post-v1 with VM evidence.
3. **R3 pure kmod lifetime** — mitigations: M1 test, personality fallback.
4. **R1 linker flags** — mitigations: M0 experiment, audit against real Lilu.
5. **R2 nightly breakage** — mitigations: exact pin, cache, upgrade cadence.

---

## Definition of done (v1)

The v1 checklist is in `docs/src/guide/testing-and-ci.md` §11. The roadmap is complete when every box is checked and
the release candidate has passed the VM matrix, the reproducibility gate, and an external
plugin migration.
