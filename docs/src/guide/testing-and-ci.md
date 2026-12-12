# Testing, CI, and release engineering

This document is the executable part of the plan: what runs, where, with which versions,
and what evidence a release must produce. If a test is not listed here, it is not a gate.

---

## 1. Test layers

| Layer | Runs on | Speed | What it proves |
|---|---|---|---|
| Const/type assertions | compile | instant | ABI layout, pointer width, endianness |
| Unit tests | Linux/macOS host | seconds | pure logic, validation, error paths |
| Property tests | host | seconds–minutes | invariants over generated inputs |
| Fuzz | host | minutes–hours | parsers never panic/overread/unbounded-allocate |
| Differential | host | seconds | our decoder/parser/crypto matches a trusted oracle |
| Miri | host | minutes | safe crates have no UB |
| Kani | host | minutes | bounded proofs of critical pure functions |
| Loom | host | seconds | concurrency state machines |
| Mach-O audit | macOS | seconds | the artifact is a real kext, not an LLD lookalike |
| Symbol audit | macOS | seconds | imports/definitions are allowlisted |
| Instruction audit | macOS | seconds | no AVX/SSE3+/x87/`syscall`; stack protector present |
| VM integration | self-hosted Intel | minutes | it boots, patches, unloads, survives |
| Reproducibility | macOS CI | minutes | two builds produce the same bytes |

---

## 2. Host tests

### 2.1 Commands

```bash
cargo +1.100.1 fmt --all --check
cargo +1.100.1 clippy --workspace --all-targets --all-features -- -D warnings
cargo +1.100.1 nextest run --workspace --exclude rilu --exclude 'rilu-plugin-*'
cargo +1.100.1 test --workspace --doc
cargo +1.100.1 deny check
cargo +1.100.1 machete
typos
taplo fmt --check
shellcheck .github/scripts/*.sh
actionlint
zizmor .github
```

### 2.2 Unit-test layout

- `rilu-abi`: layout, validation, version matrices.
- `rilu-pristine`: patch journal, HDE64, version parsing, boot args, SHA-256, LZVN,
  `FallibleVec`, policy.
- `rilu-murky`: host-mock tests for allocator, locks, C++ ABI, memory. Real FFI is only
  linked in the kext; the mock feature replaces it with an in-process model.
- `rilu-hack`: tests against a `MockKernel` that implements the `murky` traits; no FFI.
- `rilu-plugin`: descriptor generation, context validation, plugin cell state machine.
- `rilu-host`: Mach-O parser/audit, ABI snapshot, simulator, log decoder.

`no_std` crates use `#[cfg(test)] extern crate std;` and a test-only allocator; they do not
enable `std` in production.

### 2.3 Test naming

- `test_<unit>_<behavior>`; one behavior per test.
- Failure tests are named `rejects_...`/`fails_...`.
- Every bug fix adds a regression test named after the issue.

---

## 3. Property tests

`proptest` 1.12.0. Strategies:

- `arb_descriptor()`: sizes from 0 to 4096, random pointers (null/non-null), lengths near
  `usize::MAX`, invalid UTF-8, unknown caps/run modes.
- `arb_patch_sequence()`: 1–256 operations (stage/commit/revert/revert_owner/revert_all),
  random targets and expected bytes.
- `arb_boot_args()`: random `key=value` strings with NULs, quotes, very long values.
- `arb_version()`: SemVer and packed `0xMM_mm_pp` round trips.
- `arb_instruction()`: random bytes for HDE64; compare with iced-x86.

Invariants:

- The journal never has two live records for the same target with different expected bytes.
- A revert restores exactly the bytes that were present at commit.
- A failed apply leaves the target unchanged.
- No sequence of operations causes a double-free or a stale owner.
- Descriptor validation never panics and never accepts an out-of-bounds slice.
- Version comparison is Total Order and agrees with SemVer rules.

Shrinking is enabled; every failure becomes a regression test.

---

## 4. Fuzzing

`cargo-fuzz` 0.13.2, nightly. Targets:

| Target | Input | Invariant |
|---|---|---|
| `abi_descriptor` | arbitrary bytes as `PluginDescriptorV1` | no panic, no OOB, unknown values rejected |
| `abi_patch` | arbitrary `PatchRequestV1` | no write outside the mock region, no panic |
| `macho_parse` | arbitrary Mach-O/fat bytes | no panic, bounded memory, clean error |
| `hde64_decode` | arbitrary bytes | length ≤ 15, no OOB, matches iced-x86 on valid decodes |
| `boot_args` | arbitrary strings | no panic, bounded copy |
| `lzvn` | arbitrary compressed bytes | output ≤ cap, no OOB |

Run:

```bash
cargo +nightly-2026-12-06 fuzz run abi_descriptor -- -max_total_time=60
cargo +nightly-2026-12-06 fuzz run macho_parse -- -max_total_time=60
cargo +nightly-2026-12-06 fuzz run hde64_decode -- -max_total_time=60
```

CI runs 60 seconds per target on PRs and 30 minutes nightly. The corpus is committed under
`tests/fixtures/corpus/` (small, curated). A crash is a release blocker.

---

## 5. Differential oracles

| Rilu component | Oracle | Method |
|---|---|---|
| HDE64 | iced-x86 1.22 | decode length/opcode on random and real code; compare |
| Trampoline planner | iced-x86 `BlockEncoder` | encode a relocated block; compare bytes/targets |
| Mach-O parser | `object` 0.41 | parse the same file; compare segments/sections/symbols |
| SHA-256 | NIST vectors + `sha2` crate | compare digests |
| LZVN | reference vectors + round trip | compare output/limits |
| Symbol resolver | `llvm-nm`/`object` | compare names/values on fixtures |
| ABI layout | C compiler | compare sizes/offsets |
| Instruction audit | `llvm-objdump` | compare mnemonic classes |

The oracle crates are host-only `dev-dependencies`. They are never linked into the kext.

---

## 6. Miri, Kani, and loom

### 6.1 Miri

```bash
MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly-2026-12-06 miri test -p rilu-pristine -p rilu-abi
```

Miri covers `pristine` and `abi` (safe code) and the host-mock parts of `murky` only.
Real XNU FFI cannot run under Miri; those tests are gated behind `cfg(not(miri))` and
their proof obligation moves to VM tests. Any UB report in the covered layers is a blocker.

### 6.2 Kani

```bash
cargo +nightly-2026-12-06 kani -p rilu-pristine --harness journal_no_double_free
cargo +nightly-2026-12-06 kani -p rilu-pristine --harness hde64_length_bound
cargo +nightly-2026-12-06 kani -p rilu-abi --harness descriptor_validation_no_panic
```

Kani proofs are bounded (input size ≤ 64 bytes, journal ≤ 8 records) and run nightly. The
goal is to prove the core invariants, not the whole kernel.

### 6.3 Loom

The plugin registry and lock abstractions are generic over a `RawLock` trait. Under
`--features loom`, the host test uses `loom::sync` primitives:

```bash
cargo +1.100.1 test -p rilu-pristine --features loom --test loom_registry
```

It checks: no lost wakeups, no double `on_stop`, no token reuse, no deadlock in
register/unregister races.

---

## 7. Mach-O and instruction audit

### 7.1 What the audit checks

Input: a `.kext/Contents/MacOS/<name>` file or a raw Mach-O.

1. Magic/cputype: `MH_MAGIC_64`, `CPU_TYPE_X86_64`.
2. Filetype: `MH_KEXT_BUNDLE` (0xB).
3. No `__PAGEZERO`.
4. Load commands: only the set `kxld` accepts (segment/symtab/dysymtab/uuid/build
   version/version min/source version/split info/note/code signature/dyld info/function
   starts/data in code/dylib code sign drs). Reject chained fixups, exports trie, dylibs,
   `LC_MAIN`/`LC_UNIXTHREAD` in a kext.
5. `_kmod_info` is a defined global in a section; `_RILU_HOST_API_V1` is defined.
6. Undefined symbols are a subset of the allowlist.
7. If undefined symbols exist, `LC_DYSYMTAB.nextrel > 0` and `extreloff` is valid.
8. Sections: `__TEXT,__text`, `__DATA,__data`/`__const`, `__LINKEDIT`; no unexpected
   executable section.
9. Instruction scan (**CFG-aware**): decode every executable section (`__text` in
   `__TEXT`/`__TEXT_EXEC`, plus any section with pure/some-instructions attributes) with
   iced-x86. A linear sweep alone is insufficient — jump tables and literal pools can sit
   inside `__text` and decode as garbage `out`/`in` bytes (false positives). The audit
   therefore walks reachable instructions from function symbols (CFG traversal), rejects
   AVX/AVX2/AVX-512, SSE3, SSSE3, SSE4.1/4.2, FMA, x87 (every `F*` mnemonic),
   `syscall`/`sysenter`/`swapgs`/`iretq`/`hlt`, and privileged instructions
   (`wrmsr`/`rdmsr`/`cli`/`sti`/`lgdt`/`lidt`/`in`/`out` family) outside the approved
   `murky` helpers. The spike's simpler linear scan is the floor, not the ceiling
   (the spike's host tests demonstrated this). Allow SSE2 and general-purpose
   code. The scan also requires the stack-protector imports to be present (check 10).
10. Stack protector: require `___stack_chk_guard`/`___stack_chk_fail` imports and verify a
    sample of functions with stack frames use the canary. (LLVM's `strong` strategy does
    not protect every function; the audit checks the mechanism, not a 100% ratio.)
11. Strip test: `strip -S -x` a copy, re-run checks 5–7.
12. Sign test: `codesign --verify --strict` (if signed).

### 7.2 Golden fixtures

- **Positive:** real Lilu 1.7.2 x86_64 slice (downloaded in CI, SHA-256 pinned). It must
  pass the structural checks. This calibrates the parser against a known-good kext.
- **Negative:** LLD `-bundle`/`-kext` output. It must fail with `filetype` and
  `no external relocations` errors. This proves the audit is not just checking our own
  assumptions.
- **Malformed:** truncated headers, oversized `ncmds`, section offsets beyond EOF, symbol
  string indices beyond the table, negative `nreloc`, duplicate sections, fat slices that
  overlap. These are regression fixtures for the fuzzer.

### 7.3 Symbol allowlists (split by artifact)

Two committed files, never one shared list:

- `tests/fixtures/undefined.host.allow` — Rilu host kext imports (calibrated against real
  Lilu's 392 imports; shrinks as Rilu avoids C++ surface).
- `tests/fixtures/undefined.plugin.allow` — plugin imports. A plugin may import only the
  SDK's own symbols plus the mem/stack-protector family; any direct KPI import fails.
  Calibrated in M2 against the example plugin.

`undefined.allow` (the spike's single file) is retired once both exist. Each file lists
every kernel symbol with a comment:

```
# XNU exports: libkern/stack_protector.c, osfmk/x86_64/bcopy.s, IOKit
_IOLog
_panic
_memcpy
_memset
_memmove
_memcmp
_bzero
___stack_chk_guard
___stack_chk_fail
_kern_os_malloc
_kern_os_free
_kern_os_realloc
...
```

Any new import fails CI. Adding one requires a source reference, a reason, and a test.

---

## 8. VM integration

GitHub-hosted macOS runners cannot load a third-party kext. The integration rig is a
self-hosted Intel Mac (or a QEMU/OpenCore VM) with:

- SIP disabled, AMFI permissive, FileVault off, auto-login off;
- SSH key restricted to the test user;
- a snapshot/rollback mechanism (APFS snapshot or VM disk overlay);
- OpenCore configured to inject `Rilu.kext` and `RiluTest.kext`;
- a harness that reboots into the snapshot, runs a scenario, collects logs, and rolls back.

### 8.1 Scenarios

| Scenario | Asserts |
|---|---|
| Cold boot, no plugins | Rilu loads, Phase A summary, no panic |
| Example plugin | registers, applies patches, logs, `kern.rilu` shows 1 plugin |
| Patch mismatch | `MISMATCH`, no write, plugin quarantined, kernel alive |
| Missing symbol | `NOT_FOUND`, plugin inert, kernel alive |
| OOM injection | `NO_MEMORY`, rollback, no panic |
| Kext load/unload | `on_kext_loaded` fires with the right UUID; unload notifies |
| Unload with live patch | `kmod_stop` returns failure; kext stays loaded |
| Clean unload | patches reverted, kext unloads |
| Sleep/wake | no panic; Phase A state intact; patches still applied after wake |
| Safe mode | plugin requiring normal mode is inert |
| `-riluoff` | no patching, no crash |
| Fault injection | each injected failure produces the expected status |
| User patch (v1) | `UNSUPPORTED` returned; no write attempted (ABI 1.1 reserved) |

### 8.2 Harness

The rig is split into **controller** (outside the VM: drives snapshots, boots, SSH,
collects logs) and **DUT** (device under test: the VM itself, running only `Rilu.kext` +
test scenarios). The controller never runs inside the DUT, and the DUT never holds
credentials beyond a restricted-SSH test user. The harness is a Rust host tool
(`rilu-host vm`) plus a shell wrapper:

1. Snapshot the VM.
2. Copy the kexts into the OpenCore ESP / test root.
3. Reboot.
4. Wait for SSH.
5. Run `sysctl kern.rilu`, `kmutil showloaded`, `log show --last 2m --predicate ...`.
6. Run the test scenario.
7. Parse for `panic`, `Rilu: [err]`, unexpected `BUSY`.
8. Roll back the snapshot.

The harness is not part of the release artifact; it lives in `hosts/rilu-host/` (`vm` subcommand).

**Manual KVM dispatch (fast path).** `.github/workflows/vm-manual.yml`
(`workflow_dispatch` only, never a PR gate) replicates the proven
LongQT pipeline end-to-end: builds `Rilu.kext` on `macos-26-intel`,
builds a Tahoe recovery ISO from Apple's CDN (`macrecovery` +
`hdiutil makehybrid`, cached weekly), injects the kext into the
pinned LongQT OpenCore `BOOT.img` (mtools; stock `Lilu.kext` disabled
for a clean proof), and boots recovery under QEMU/KVM on Ubuntu
(Skylake-Client-v4 per LongQT guidance). Assertions: serial log +
screendump OCR for Rilu activity, panic detection, timeout dump.
See `tests/vm/README.md`.
### 8.3 Matrix

| macOS | Darwin | Status |
|---|---:|---|
| 12 Monterey | 21 | supported, VM |
| 13 Ventura | 22 | supported, VM |
| 14 Sonoma | 23 | supported, VM |
| 15 Sequoia | 24 | supported, VM |
| 26 Tahoe | 25 | primary, real Intel runner/VM |

The release candidate must be green on 26 and at least two older versions. A failure on an
older version is a release blocker unless the plugin/framework explicitly gates it.

---

## 9. CI/CD

### 9.1 `ci.yml`

```yaml
name: ci
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true

jobs:
  host:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
        with: { persist-credentials: false }
      - uses: dtolnay/rust-toolchain@<sha>
        with:
          toolchain: 1.100.1
          components: rustfmt, clippy
      - uses: Swatinem/rust-cache@<sha>
      - run: cargo fmt --all --check
      - run: cargo clippy --workspace --all-targets --all-features -- -D warnings
      - run: cargo nextest run --workspace --exclude rilu --exclude 'rilu-plugin-*'
      - run: cargo test --workspace --doc
      - run: cargo deny check
      - run: cargo machete
      - run: typos
      - run: taplo fmt --check
      - run: actionlint
      - run: zizmor .github

  miri:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
      - uses: dtolnay/rust-toolchain@<sha>
        with: { toolchain: nightly-2026-12-06, components: miri }
      - run: MIRIFLAGS="-Zmiri-disable-isolation" cargo miri test -p rilu-pristine -p rilu-abi

  kext:
    runs-on: macos-26-intel
    steps:
      - uses: actions/checkout@<sha>
      - uses: dtolnay/rust-toolchain@<sha>
        with:
          toolchain: nightly-2026-12-06
          components: rust-src, llvm-tools
      - uses: Swatinem/rust-cache@<sha>
      - run: cargo xtask build-kext --release
      - run: cargo xtask audit-kext --release
      - run: cargo xtask abi-check
      - run: cargo xtask package --unsigned
      - uses: actions/upload-artifact@<sha>
        with:
          name: Rilu-${{ github.sha }}
          path: dist/

  fuzz:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
      - uses: dtolnay/rust-toolchain@<sha>
        with: { toolchain: nightly-2026-12-06 }
      - run: cargo install cargo-fuzz --version 0.13.2 --locked
      - run: cargo xtask fuzz-smoke --seconds 60
```

Every action is pinned to a full SHA. `zizmor` checks for dangerous permissions,
unpinned actions, and script injection. `persist-credentials: false` prevents token leaks.

Tool installs are pinned like toolchains, never `@latest`: `cargo-nextest`, `cargo-deny`,
`cargo-machete`, `cargo-fuzz 0.13.2`, `typos`, `taplo`, `shellcheck`, `actionlint`,
`zizmor` — each with an exact version in the workflow (or `taiki-e/install-action` with a
pinned version). The kext runner is a variable
(`runs-on: ${{ vars.KEXT_RUNNER || 'macos-26-intel' }}`) so a GitHub label retirement is a
one-line config change to a self-hosted Intel Mac, never a silent move to Apple Silicon.
`DEVELOPER_DIR` is set explicitly from the pinned Xcode (`/Applications/Xcode_26.x.app/...`)
so `xcrun ld` is deterministic.

### 9.2 `nightly.yml`

- Long fuzz (30 min/target).
- Kani proofs.
- `cargo mutants` on `pristine`.
- VM integration matrix.
- MSRV job (`cargo +1.100.1 check --workspace`).
- Perf regressions (`perf.yml` criterion run; §16.3 budgets).
- Loom registry races (`--features loom`) and Miri on `pristine`/`abi` (also in `ci.yml`
  miri job); Kani proofs stay nightly-only (slow).
- Dependency freshness (`cargo outdated`) as an informational issue.
- ABI snapshot check.
- Reproducibility double-build.

### 9.3 `release.yml`

Triggers on `v*` tags. Requires the `release` environment with reviewers.

Steps (the `package`/`publish` jobs declare `needs: vm` — a release cannot publish
without a green VM job on the same tag):

1. Checkout the tag; verify the tag is signed and on `main`.
2. Install pinned `nightly-2026-12-06` + pinned Xcode 26.x (`DEVELOPER_DIR` set; the exact
   `.app` suffix is recorded in the workflow, not `xcode-select` default).
3. `xtask build-kext --release` twice into `dist/a` and `dist/b`.
4. Compare SHA-256; fail if different.
5. `xtask audit-kext` (full).
6. `xtask abi-check` (snapshot clean).
7. `xtask package` (RELEASE + DEBUG + SHA256 + SBOM + ABI + changelog).
8. Sign if `APPLE_CERT_P12` is present in the environment; verify.
9. `actions/attest-build-provenance` for the zip.
10. Create a draft GitHub Release; a human publishes it.
11. Publish `rilu-plugin`/`rilu-abi` crates only after the VM gate passes (`needs: vm`).
12. A human promotes the draft release; CI never auto-publishes.

### 9.4 `audit.yml`

Daily:

```bash
cargo audit
cargo deny check advisories licenses bans sources
zizmor .github
actionlint
```

An advisory opens a tracking issue with severity and a link to the affected crate. The kext
runtime graph is first-party only, so advisories in host tools do not block kext releases,
but they do block tool releases.

### 9.5 Caching

- `Swatinem/rust-cache` on the target dir, with keys for toolchain, target, and features.
- Cache `~/.cargo/registry` for host tools.
- Cache `~/.rustup` toolchains by date.
- Do not cache `target/` across unrelated branches with different `RUSTFLAGS`.

---

## 10. Reproducibility

- `SOURCE_DATE_EPOCH` = commit timestamp.
- `--remap-path-prefix` maps the workspace to `/build/rilu`.
- No wall-clock, no random UUID, no hostname, no username in the binary.
- `LC_UUID` = first 16 bytes of `SHA-256("rilu" || version || git_commit || target)`.
  This is deterministic and unique enough for kext identity.
- `strip -S -x` is deterministic for the same input and toolchain.
- CI builds twice and compares the **unsigned, pre-sign** stripped kext and the zip
  contents. `codesign` embeds timestamps/identities and is not byte-reproducible across
  machines, so the double-build gate runs before signing; the signed artifact is verified
  with `codesign --verify` and attested, not bit-compared.
- The SBOM is generated from `Cargo.lock` and the build metadata.

---

## 11. Release checklist

- [ ] Tag is signed and on `main`.
- [ ] `ci.yml` green on the tag.
- [ ] VM matrix green (26 + at least two older).
- [ ] ABI snapshot clean; version bumped if needed.
- [ ] No new undefined symbols outside the allowlist.
- [ ] Instruction audit clean.
- [ ] Double build identical.
- [ ] SBOM, SHA-256, ABI JSON, changelog attached.
- [ ] Signed or explicitly labeled unsigned.
- [ ] Release notes list breaking changes, known issues, and supported macOS versions.
- [ ] Plugin SDK compatibility tested against the previous minor.
- [ ] Security review for any new capability or patch path.

---

## 12. What CI cannot prove

- That the kext is free of logic bugs. Only VM scenarios and review can.
- That a plugin's patch is semantically correct for every macOS build. UUID/version gates
  and user reports help; they do not prove it.
- That signing/notarization will succeed without the right Apple account. The
  release workflow implements the signing job gated on five repository secrets
  (`MACOS_CERT_P12` base64 Developer ID .p12, `MACOS_CERT_PASSWORD`,
  `APP_STORE_CONNECT_API_KEY_ID`, `APP_STORE_CONNECT_ISSUER_ID`,
  `APP_STORE_CONNECT_API_KEY` base64 .p8): import cert → codesign (hardened
  runtime + timestamp) → notarytool submit → stapler staple/validate, all
  after the unsigned double-build reproducibility assert. Without the secrets
  the job skips cleanly and the release stays explicitly unsigned.
  Maintainer decision (2026-12-13): signing is waived for now — the
  golden Lilu 1.7.2 binary carries no `LC_CODE_SIGNATURE` (verified
  on the release artifact), and the OpenCore + SIP-disabled loading
  path Rilu targets needs no signature. Drafts are labeled
  `(unsigned)`; revisit only for stock-macOS distribution.
- That the self-hosted rig is available. It is a single point of failure; the plan includes
  a local QEMU fallback and a `macos-15-intel` runner for structural builds.

Being explicit about these limits is part of the engineering hygiene. A green CI badge is
not a proof of kernel safety.
