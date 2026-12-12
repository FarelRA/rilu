# Rilu plugin handbook

This is the guide a plugin author reads. It assumes you know Rust basics and nothing about
kernel extensions. By the end you will have a kext that registers with Rilu, waits for its
dependencies, applies a patch, tests itself on the host, and ships through CI.

If you are migrating a Lilu plugin, start at §11.

---

## 1. The model

A Rilu plugin is a separate `.kext` built from a Rust `staticlib`. It links against Rilu's
`RILU_HOST_API_V1` table and exports:

- `_kmod_info` — makes it a kext;
- `_RILU_PLUGIN_V1` — the same descriptor for static tooling;
- `_kmod_start` / `_kmod_stop` — the kext lifecycle.

A plugin package has **two crates**:

- the author crate (`examples/rilu-plugin-example`), which you write and which is
  `#![forbid(unsafe_code)]`;
- the generated glue crate (`examples/rilu-plugin-example-kext`), which contains one
  `rilu_plugin_sys::export_kext!` invocation and the exported ABI statics.

This split is not cosmetic. `#[unsafe(no_mangle)]`, `link_section`, the panic handler, the
global allocator, and the `Sync` wrappers are all unsafe attributes or impls, and a
`#![forbid(unsafe_code)]` crate cannot contain them. The generated glue crate is owned by
the SDK; you never edit it. CI checks that your author crate still has the forbid and that
the glue contains only the macro.

The plugin does **not** get:

- raw kernel addresses;
- a `KernelPatcher` reference;
- permission to call arbitrary kernel symbols;
- permission to write memory directly.

It gets a `Context` with safe methods. It describes patches; Rilu validates and applies
them. If a callback fails, Rilu reverts that callback's patches.

The author crate is `#![forbid(unsafe_code)]`. If you find yourself wanting `unsafe`, you
are probably trying to do something the SDK should do; open an issue or use a lifecycle
callback instead. Capabilities are an API-surface and review tool, not a sandbox: a
malicious kext can ignore the SDK. Kexts are trusted code.

---

## 2. Create a plugin

Use the template:

```bash
cargo xtask new-plugin --id dev.rilu.plugin.example --name Example
cd examples/rilu-plugin-example
```

The generated layout:

```
examples/rilu-plugin-example/                 # author crate — you edit this
├── Cargo.toml
├── build.rs                     # generates Info.plist via rilu-build
├── Info.plist.in
├── README.md
├── CHANGELOG.md
├── LICENSE-MIT
├── LICENSE-APACHE
├── SECURITY.md
└── src/lib.rs

examples/rilu-plugin-example-kext/            # generated glue — never edit
├── Cargo.toml
└── src/lib.rs                   # export_kext! { ... }
```

`examples/rilu-plugin-example/Cargo.toml`:

```toml
[package]
name = "rilu-plugin-example"
version = "0.1.0"
edition = "2024"
rust-version = "1.100"
license = "MIT OR Apache-2.0"
description = "Example Rilu plugin"

[lib]
crate-type = ["rlib"]           # the glue crate is the staticlib

[dependencies]
rilu-plugin = "1.0"

[build-dependencies]
rilu-build = "1.0"

[lints]
workspace = true
```

The release profile belongs in the **workspace root** (or the generated glue crate), not in
a workspace member: Cargo ignores `[profile.*]` in a member. `examples/rilu-plugin-example-kext/Cargo.toml`
is generated with `crate-type = ["staticlib"]` and depends on both `example` and
`rilu-plugin-sys`. Do not add an `entry` feature to the author crate; entry code lives in
the glue.

---

## 3. The attribute

```rust
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rilu_plugin::prelude::*;

#[rilu_plugin(
    id = "dev.rilu.plugin.example",
    name = "Example",
    capabilities = "kernel_patch, kext_patch, kext_watch, symbol_read",
    deps = [
        ("com.apple.driver.AppleIntelKBLGraphics", "20.0.0", ""),
    ],
    min_host = "1.0.0",
    max_host = "1.99.99",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
)]
impl Plugin for Example { /* ... */ }
```

Rules:

- `id` is reverse-DNS, ASCII, unique. It is also the kext bundle identifier.
- `name` is human-readable, max 64 bytes.
- `capabilities` is a comma-separated list from §5. Ask for the minimum.
- `deps` lists `(identifier, minimum SemVer, expected UUID)` triples. Use `""` for the UUID
  to accept any; a non-empty value must be 32 hex digits. The host checks the UUID before
  `on_kext_loaded`.
- `min_macos`/`max_macos` use marketing versions (`"12.0.0"`). `max_macos = "0"` means
  unbounded (the example above); never hard-code a future ceiling like `"26.99.99"`.
- `run_modes` is `normal`, `recovery`, `safe`, or a combination.
- The macro reads `CARGO_PKG_VERSION` for the plugin version; you do not pass it.

The author-side macro generates a **safe** `PluginMeta` only: strings, versions,
capabilities, dependency descriptors, and disable args. It does not generate exported
symbols, a panic handler, an allocator, or callback shims; those live in the generated glue
crate. `build.rs` reads the same `[package.metadata.rilu]` table (or the generated
`plugin-meta.json`) so the descriptor and `Info.plist` cannot drift.

---

## 4. Lifecycle

```
kmod_start
  └─ register(descriptor)
       ├─ validate manifest
       ├─ apply capability policy
       ├─ if Phase A ready: on_patcher_ready
       └─ return token
  ...
Phase B
  └─ on_user_ready
  ...
kext load
  └─ on_kext_loaded
  ...
kmod_stop
  └─ unregister(token)
       ├─ on_stop (exactly once)
       ├─ revert all patches
       └─ release token
```

`on_kext_unloaded` and `on_process_exec` complete the six callbacks. `on_process_exec` is
reserved for ABI 1.1 in v1; the SDK exposes the trait method but the host never calls it.

### 4.1 `init`

```rust
fn init(_ctx: &Context<'_>) -> Result<Self> {
    Ok(Self::default())
}
```

Runs once, on the first callback, not at static initialization. You can allocate and fail.
Keep it small; it runs in the kext start path.

### 4.2 `on_patcher_ready`

Phase A is ready: kernel image, symbols, patch engine, kext listener. This is where most
plugins apply their kernel patches.

```rust
fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
    let sym = ctx.symbol(&["_someKernelFunction", "_fallbackName"])?;
    let mut expected = [0u8; 3];
    ctx.read(sym, 0, &mut expected)?;
    ctx.patch(
        Patch::nop(sym, 0, &expected)
            .description("nop a known 3-byte test"),
    )?;
    Ok(())
}
```

`expected` and the replacement must have the same length. `Patch::nop` takes the expected
bytes and fills exactly that range with `0x90`; the host decodes the instruction boundaries
and rejects a range that is not a whole instruction sequence. Do not patch a security check
as a demo; use a benign test symbol and document the behavior.

If this returns `Err`, Rilu reverts the patches you staged in this callback and quarantines
the plugin. The kernel stays up.

### 4.3 `on_kext_loaded`

Called for each declared dependency, including ones already loaded. The `KextInfo` gives
the identifier, version, load tag, size, and UUID. There is no raw address.

```rust
fn on_kext_loaded(&mut self, ctx: &mut Context<'_>, kext: &KextInfo<'_>) -> Result<()> {
    if kext.identifier() != "com.apple.driver.AppleIntelKBLGraphics" {
        return Ok(());
    }
    let sym = ctx.symbol_in_kext(kext.id(), &["_someDriverFunction"])?;
    let current = ctx.read_u32(sym, 0)?;
    ctx.patch(
        Patch::bytes(sym, 0, &current.to_le_bytes(), &[0x90; 4])
            .description("nop a known 4-byte driver test"),
    )?;
    Ok(())
}
```

`kext.id()` is the opaque `KextId`; `symbol_in_kext` is the only kext-scoped resolver. The
host verifies the declared UUID before calling you. If it does not match, you get
`MISMATCH` and no callback. The example needs `kext_patch` as well as `symbol_read`.

### 4.4 `on_user_ready`

Phase B is ready: device info, EFI/NVRAM, FileIO. v1 has no user patcher, so there is
nothing to patch here; use the capability methods and check `ctx.has(...)`.

### 4.5 `on_kext_unloaded`

Called with the same `KextId` delivered in `KextInfoV1`. Do not resolve symbols from the
unloading kext; Rilu has already marked dependent patches stale. Use this to drop cached
state, not to apply new patches.

### 4.6 `on_stop`

Called exactly once before unregister. It must not apply new patches. Call
`ctx.revert_all()`; if it returns an error, return it so `kmod_stop` can refuse the unload.
The SDK drops your state after this.

If `unregister` returns `BUSY` (a patch could not be reverted), the kext's `kmod_stop`
returns `KERN_FAILURE` and stays loaded. A retry does not call `on_stop` again.

---

## 5. Capabilities

Ask for the minimum:

| Capability | Use when |
|---|---|
| `kernel_patch` | patching kernel text/data |
| `kext_patch` | patching a kext |
| `kext_watch` | receiving declared kext load/unload |
| `symbol_read` | resolving and reading symbols |
| `device_info` | reading IORegistry properties |
| `efi_runtime` | reading EFI variables |
| `nvram_read` / `nvram_write` | reading/updating allowlisted NVRAM |
| `file_read` | reading the config root |
| `boot_args` | reading boot arguments |

The host grants the intersection of requested, compiled-in, and policy-allowed. A denied
capability makes `register` return `UNSUPPORTED`; there is no debug downgrade. Check
`ctx.has(Capability::DEVICE_INFO)` before using an optional path. `user_patch` and
`process_events` are reserved for ABI 1.1 and return `UNSUPPORTED` in v1.

Capabilities are not a sandbox. They are a review and API-surface tool. A kext is trusted
code.

---

## 6. Patch patterns

### 6.1 NOP a check

```rust
let mut expected = [0u8; 3];
ctx.read(sym, 0, &mut expected)?;
ctx.patch(Patch::nop(sym, 0, &expected).description("nop a known test"))?;
```

`ctx.read` fills the buffer and returns `Result<()>`, not the bytes. The expected and
replacement lengths must match, and the range must be a whole instruction sequence. The
host decodes the target; there is no plugin-visible instruction decoder. `Patch::nop`
fills the expected range with `0x90`.

### 6.2 Replace a pointer

```rust
let mut expected = [0u8; 8];
ctx.read(sym, 0x18, &mut expected)?;
ctx.patch(
    Patch::pointer(sym, 0x18, &expected, replacement_sym)
        .description("use the newer implementation"),
)?;
```

The target must be 8-byte aligned data. The host compares the eight expected bytes and
writes the resolved `replacement_sym` as a pointer. There is no raw pointer value in the
plugin.

### 6.3 Route a function to an existing kernel function

```rust
let mut expected = [0u8; 5];
ctx.read(sym, 0, &mut expected)?;
ctx.patch(
    Patch::jump(sym, 0, &expected, replacement_sym).description("route to the fix"),
)?;
```

Only symbols, not arbitrary addresses. The host decodes the whole overwritten sequence,
writes a 5-byte relative jump if the target is within ±2 GiB, NOP-pads the remainder, and
returns `UNSUPPORTED` otherwise. This is a one-way redirect; it cannot call the original.

### 6.4 What not to do

- Do not patch by raw address. There is no API for it.
- Do not patch a function that could be executing on another CPU. Rilu owns the rendezvous
  and refuses text patches if it cannot prove all CPUs are quiesced; the plugin does not
  decide this.
- Do not patch a range that spans instructions; the host rejects it.
- Do not rely on a specific kernel build without a UUID/version gate.
- Do not patch security checks casually. Document why in the README and expect review.

---

## 7. Testing your plugin

### 7.1 Host tests

The SDK is `no_std` but testable on the host:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_rolls_back() -> Result<()> {
        let mut sim = Sim::new();
        sim.map_symbol("_check", &[0x55, 0x48, 0x89, 0xE5]);
        let mut plugin = Example::init(&sim.context())?;
        sim.register(&mut plugin)?;
        plugin.on_patcher_ready(&mut sim.context())?;
        assert!(sim.has_live_patch("nop a known test"));
        plugin.on_stop(&mut sim.context())?;
        assert!(!sim.has_live_patch("nop a known test"));
        Ok(())
    }
}
```

Add `rilu-host` as a dev-dependency. The simulator implements the host API against mock
kernel memory, calls `init`/`register`, validates your descriptor, grants capabilities,
records patch IDs and bytes, and can inject failures. It does not run kernel code, but it
catches ABI, logic, and rollback bugs early.

### 7.2 Failure tests

Use the simulator to test:

- symbol missing → `NOT_FOUND`, no leak;
- patch mismatch → `MISMATCH`, no write;
- allocation failure → `NO_MEMORY`, no panic;
- kext UUID mismatch → no callback;
- `on_stop` returns `Err` with a live patch → `unregister` returns `BUSY`;
- callback returns `Err` → patches reverted.

### 7.3 Kext build

```bash
cargo xtask plugin build --release
cargo xtask plugin audit --release
```

`build` produces `Example.kext`; `audit` checks filetype, load commands, symbols,
instructions, and the import allowlist (the plugin allowlist, split from the host
allowlist — see `docs/src/guide/testing-and-ci.md` §7.3). On Linux, `build` produces the staticlib
and a "shape preview" that audit **rejects by design**; the real kext link runs on macOS
with Apple `ld64`. A preview artifact must never be uploaded as a release.

### 7.4 VM test

The reusable plugin CI can trigger the self-hosted Intel Mac rig. It injects
`Rilu.kext` + your plugin, boots a snapshot, runs a scripted scenario, and returns
`kern.rilu`/`IOLog` output. This is the only test that proves kernel behavior. It runs on
release candidates, not every commit.

---

## 8. Packaging

The build produces:

```
Example.kext/
└── Contents/
    ├── Info.plist
    ├── MacOS/
    │   └── Example
    └── _CodeSignature/
```

`Info.plist` is generated from `Info.plist.in` (via `rilu-build` in `build.rs`, from the
same `[package.metadata.rilu]` table as the descriptor) with:

- `CFBundleIdentifier` = your `id`;
- `CFBundleExecutable` = the Mach-O name in `Contents/MacOS/` (required: without it
  `OSKext::declaresExecutable()` is false and the binary is never linked);
- `CFBundleVersion` / `CFBundleShortVersionString` = your Cargo version;
- `OSBundleCompatibleVersion` = your ABI major/minor;
- `OSBundleLibraries` including `dev.rilu.Rilu` and the KPI families
  (`com.apple.kpi.bsd/iokit/libkern/mach/dsep/unsupported`);
- `OSBundleRequired = Root`;
- an `IOKitPersonalities` entry: `IOProviderClass = IOResources`,
  `IOResourceMatch = IOBSD`, `IOClass` = the host's generated `RiluService` subclass name.

**Never set `OSKernelResource = true`.** XNU treats such a kext as already started
(`flags.started = 1`), so `OSKext::start` returns early and `kmod_start` is **never**
called. Real Lilu's plist has `CFBundleExecutable` + an `IOResources` personality and no
`OSKernelResource` at all; Rilu follows the same shape.

The plugin's `build.rs` calls `rilu-build`; do not hand-edit the generated file.

Rilu ships unsigned by design (maintainer waiver, 2026-12-13): the
OpenCore loading path needs no signature, matching Lilu, whose golden
release binary carries no code signature. Local `kmutil load` smoke tests
on a SIP-enabled machine are out of scope for this handbook.

---

## 9. CI for plugins

The template includes a reusable workflow:

```yaml
name: plugin
on: [push, pull_request]
jobs:
  host:
    uses: <org>/rilu/.github/workflows/plugin-ci.yml@v1
    with:
      plugin: .
      rilu-version: "1.0"
```

The workflow:

1. `cargo fmt`, `clippy`, `nextest` on the plugin and its host simulator;
2. builds the kext on `macos-26-intel`;
3. runs `rilu-host macho audit --plugin` with the plugin import allowlist;
4. checks `#![forbid(unsafe_code)]` and the dependency tree;
5. uploads the signed/unsigned artifact;
6. optionally requests the VM rig.

A plugin that adds a direct kernel symbol import outside the allowlist fails the audit. A
plugin that adds `unsafe` fails the lint. A plugin that depends on `rilu-hack` or
`rilu-murky` fails the dependency check.

The kext job installs the exact pinned toolchain (`nightly-2026-12-06`, `rust-src`,
`llvm-tools`) and runs on the `macos-26-intel` runner variable (`${{ vars.KEXT_RUNNER || 'macos-26-intel' }}`);
see `docs/src/guide/testing-and-ci.md` §9. If that runner label disappears, the fallback is a
self-hosted Intel Mac — the job must never silently move to Apple Silicon.

---

## 10. Style guide

- One plugin per repository. A repository can contain helper crates, but the kext is one
  artifact.
- Name the crate `rilu-plugin-<slug>`, the bundle `dev.rilu.plugin.<slug>`.
- Keep `src/lib.rs` small: the `Plugin` impl and the patch descriptions. Put parsing/state
  in modules.
- Every patch has a `description` that a user can understand in a log.
- Every patch is gated by an OS/kext version or UUID where possible.
- No `unwrap`, `expect`, `panic`, `todo!`, `unimplemented!`, indexing, or `as` casts
  (`clippy` denies them).
- No direct `extern "C"` blocks. Use the SDK.
- Document the “why” in the README: what macOS bug/feature, which builds, what the patch
  changes, how to disable it.
- Add a `SAFETY.md` note for security-relevant patches.
- Keep the dependency graph to `rilu-plugin` only. If you need a type, `rilu-abi` is
  allowed; nothing else.
- Use `tracing`? No. Kernel paths use `ctx.log_*` with fixed arguments.
- Prefer data patches over text patches, and existing symbols over new code.

---

## 11. Migrating from Lilu

| Lilu plugin pattern | Rilu equivalent |
|---|---|
| `LiluAPI::requestAccess()` | automatic; `register` returns a token |
| `shouldLoad(product, version, ...)` | manifest `min_macos`/`max_macos`/`run_modes`/`disable_args` |
| `onPatcherLoad(cb)` | `on_patcher_ready` |
| `onKextLoad(KextInfo[], cb)` | `deps = [...]`, `on_kext_loaded` |
| `KernelPatcher::solveSymbol` | `ctx.symbol(&[...])` |
| `patcher.routeMultiple(...)` | `Patch::jump(...)` to an existing symbol; typed hooks later |
| `KernelPatcher::applyPatch` | `Patch::bytes(...)` / `Patch::pointer(...)` |
| `UserPatcher::ProcInfo`/`BinaryModInfo` | **not in v1** — reserved for ABI 1.1 (Lilu disables user patching on Big Sur+; there is no macOS 26 parity behavior to match) |
| `SYSLOG`/`DBGLOG` | `ctx.log_error`/`log_info`/`log_debug` |
| `PANIC` | return `Err`; the host quarantines the plugin |
| `checkKernelArgument` | `ctx.boot_arg(...)` |
| `DeviceInfo::getGPUInfo` | `ctx.device_property(...)` |
| `EfiRuntimeServices` | `ctx.efi_variable(...)` |
| `FileIO` | `ctx.file_read(...)` |
| C++ `OSObject` pointers | opaque `KextInfo`/property handles |
| `FunctionCast` hooks | not in v1; use declarative patches or wait for typed hooks |

A migration usually shrinks the plugin: the framework handles symbol solving, UUID checks,
locking, rollback, and logging. If a plugin needs a new capability, propose it in Rilu's
issue tracker rather than bypassing the SDK.

---

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Plugin loads, never runs | `register` returned `UNSUPPORTED`/`INCOMPATIBLE` | Check `IOLog` for `[sdk]`; check `min_macos`, caps, deps |
| `NOT_FOUND` for a symbol | wrong image/kext, stripped symbol, or wrong version | Use alternatives; verify with `nm`/`kextlibs`; gate by version |
| `MISMATCH` | expected bytes differ (wrong build or prior patch) | Read the bytes; add a version/UUID gate |
| `BUSY` on unload | live patch or callback reentrancy | Revert patches in `on_stop`; do not call `unregister` from a callback |
| Panic on load | malformed descriptor or `unsafe` in a dependency | Run `cargo xtask plugin audit`; check the ABI snapshot |
| Kext not loaded | missing `dev.rilu.Rilu` dependency or wrong arch | Check `kmutil showloaded`, `file` |
| Works on one Mac, not another | different kext UUID/kernel build | Use UUID/version gates; never patch by path alone |

---

## 13. Checklist before release

- [ ] Author crate has `#![forbid(unsafe_code)]`, glue crate contains only the
      `export_kext!` invocation, and there are no direct kernel imports.
- [ ] Minimum capabilities declared and checked.
- [ ] Every patch has a description and an expected-bytes check.
- [ ] Every kext dependency has a minimum version; a UUID is pinned where the target
      kext's build matters (or `""` with a comment explaining why any build is safe).
- [ ] Host simulator tests pass, including failure injection.
- [ ] Mach-O audit passes on `macos-26-intel`.
- [ ] VM test passes on the supported macOS matrix.
- [ ] README explains the bug, the patch, the supported versions, and how to disable it.
- [ ] `SAFETY.md` exists for security-relevant patches.
- [ ] Release is signed, checksummed, and has a changelog.
