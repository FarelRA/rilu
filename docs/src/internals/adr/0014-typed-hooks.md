# ADR-0014: Typed hooks as a curated, append-only ABI extension

**Status:** Proposed (design only; requires the executable-memory spike below and VM evidence before Accepted)

## Context

ABI v1 hooks are one-way: `Patch::jump` emits a 5-byte relative jump to an
existing symbol, NOP-padded (ADR-0005). A plugin cannot call the original
function, intercept arguments/returns, or chain with another plugin's hook
on the same target. Real Lilu plugins rely on exactly that capability
(`routeMultiple` trampolines), so migrations that need call-original
semantics cannot be expressed in v1 (plugin handbook §11).

## Decision (proposed)

Add typed hooks in ABI 1.x as an **append-only** extension, gated by three
preconditions, in this order:

1. **Executable-memory spike (murky, VM-gated).** Prove a safe way to
   allocate+protect a trampoline page from a kext on macOS 12–26
   (`vm_allocate` + `vm_protect(PMAP_EXEC)`-class APIs vs `kern_os_malloc`,
   which is not executable). No spike, no hooks.
   **Status: proven (2026-12-11).** `murky::exec_mem_spike` allocates a
   page in `kernel_map` at `kmod_start`, writes a stub, protects R+X,
   executes it, deallocates (Lilu `Page` pattern); guest marker
   `RILU-EXECMEM-OK`, harness-gated. macOS 12–15 legs inherit the same
   call at load (matrix runs prove load there; the marker is asserted
   on every leg).
2. **Curated hook registry.** Hooks exist only for an allowlisted set of
   kernel functions, generated from the C++ manifest machinery expanded
   to C functions (name, signature, calling convention) — same evidence
   standard as ADR-0011 (names verified against golden imports, slots
   VM-proven). No arbitrary-address hooks, ever.
3. **ABI 1.2 append-only table.** A new `HookApiV1` sub-table appended to
   `HostApiV1` (minor bump + snapshot + C oracle per ADR-0010) with
   operations: `create(hook_id)`, `enable`, `disable`, `remove`,
   `call_original` through a generated, register-state-verified wrapper.
   Plugin authors still see only safe typed Rust (`Hook<Signature>` in the
   SDK); trampoline emission and relocation (HDE64-planned blocks,
   differential-tested against iced-x86's block encoder) stay in
   `rilu-murky`/`rilu-pristine`.
   **Status: proven (2026-12-12).** `HookApiV1` appended (minor 2,
   snapshot + C oracle agree); murky exec-page trampoline builder +
   pristine HDE64 planner (verbatim copy only — RIP-relative/relative
   prologues fail closed instead of Lilu-style fixup relocation);
   journal-integrated enable/disable/remove; SDK `CsValidateRangeCallback`
   with safe call-original closure (shim in plugin-sys). Guest:
   `cs_validate_range` count-and-call-original hook armed and fired
   (`PLUGIN-HOOK-ARMED`/`HOOK-FIRED`, full run green). Text quiesce is
   the Lilu-pattern local interrupt disable, not `mp_cpus_call`
   (guest-hung at registration; see murky section header).
   **Kext-scope extension (2026-12-12, ABI 1.6):** the manifest gains
   a `kext-hook` kind ((kext identifier, mangled symbol) pairs,
   runtime-resolved from the delivered kext's own symtab with
   identifier binding); `HookApiV1::create_in_kext` creates hooks
   inside delivered kexts. Guest-proven targets:
   `IOFramebuffer::initFB` in IOGraphicsFamily (WhateverGreen
   `wrapFramebufferInit` route subset, `HOOKFBINIT-FIRED`) and kernel
   `IOService::copyExistingServices` (WhateverGreen wrap subset,
   `HOOKCES-FIRED`).

Safety envelope: hooks are journaled like patches (owner, generation,
description), removable only via the same revert paths, refuse-unload
applies while any hook is enabled, and a hook whose target image unloads
is auto-disabled before the image goes away.

## Consequences

- Migrating graphics/audio plugins that read/modify arguments become
  expressible; pure byte-patch plugins keep the simpler v1 path.
- The executable-memory question is the long pole and may kill the
  feature (fallback: stay jump-only, document the limitation).
- ABI discipline is exercised end-to-end (1.1 reserved bits land first
  per roadmap M5 ordering: user-patch tables, then hooks on 1.2).

## Alternatives considered

- **Status quo (jump-only).** Rejected as the ceiling for migrations,
  retained as the v1 baseline.
- **Plugin-visible decoder/trampoline API.** Rejected: it exposes raw
  addresses and arbitrary code emission to plugin authors, breaking
  ADR-0005's safety model.
- **Kernel-function overwrite with saved bytes (no trampoline).**
  Insufficient for call-original; same memory-safety questions with
  strictly less capability.

## Open questions (spike checklist)

- Executable allocation API available to kexts on Tahoe (E11, new).
- Relocated-block correctness for the curated set (differential vs
  iced-x86 `BlockEncoder` on host, then VM).
- Interaction with `mp_cpus_call` rendezvous: hook enable/disable must
  rendezvous like text patches; proven in VM scenarios.
