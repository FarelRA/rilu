//! Host simulator for plugin development (M2).
//!
//! `Sim` implements the plugin `HostBackend` over mock memory using the
//! real pristine journal, so SDK logic, rollback, and failure paths are
//! testable on the host without a kernel. It mirrors host semantics:
//! capability grants fail closed, callback errors revert that callback's
//! patches and quarantine, dependency UUIDs are checked before
//! `on_kext_loaded` delivery, and `on_stop` runs exactly once.

use std::cell::RefCell;
use std::collections::HashMap;

use rilu_abi::{PluginDescriptorV1, Status};
use rilu_plugin::{
    Context, DeviceValue, HostBackend, KextId, KextInfo, Patch, PatchId, Plugin, PluginMeta,
    SymbolId,
};
use rilu_pristine::journal::{Journal, MemoryAccess, PatchKind, RendezvousGuard, TextRendezvous};

struct SimState {
    base: u64,
    memory: Vec<u8>,
    symbols: HashMap<String, (u64, u64, bool)>, // name -> (addr, region_end, is_text)
    kext_symbols: HashMap<(u64, String), (u64, u64, bool)>,
    handles: Vec<(u32, u64, u64, u64, u64, bool)>, // (owner, handle, addr, region_end, kext_id, is_text)
    journal: Journal<std::alloc::Global>,
    boot_args: HashMap<String, String>,
    device_props: HashMap<(String, String), Vec<u8>>,
    efi_vars: HashMap<String, Vec<u8>>,
    nvram_vars: HashMap<String, Vec<u8>>,
    files: HashMap<String, Vec<u8>>,
    kexts: Vec<SimKext>,
    next_kext_id: u64,
    fail_patch: bool,
}

#[derive(Clone)]
struct SimKext {
    id: u64,
    identifier: String,
    version: String,
    uuid: [u8; 16],
}

struct SimMemory<'a>(&'a RefCell<SimState>);
impl MemoryAccess for SimMemory<'_> {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), Status> {
        let st = self.0.borrow();
        let off = usize::try_from(addr.checked_sub(st.base).ok_or(Status::NOT_FOUND)?)
            .map_err(|_| Status::NOT_FOUND)?;
        let slice = st
            .memory
            .get(off..off.checked_add(out.len()).ok_or(Status::NOT_FOUND)?)
            .ok_or(Status::NOT_FOUND)?;
        out.copy_from_slice(slice);
        Ok(())
    }
    fn write_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), Status> {
        let mut st = self.0.borrow_mut();
        if st.fail_patch {
            return Err(Status::IO);
        }
        let off = usize::try_from(addr.checked_sub(st.base).ok_or(Status::NOT_FOUND)?)
            .map_err(|_| Status::NOT_FOUND)?;
        let slice = st
            .memory
            .get_mut(off..off.checked_add(bytes.len()).ok_or(Status::NOT_FOUND)?)
            .ok_or(Status::NOT_FOUND)?;
        slice.copy_from_slice(bytes);
        Ok(())
    }
}

struct OkGuard;
impl RendezvousGuard for OkGuard {
    fn release(&mut self) {}
}
struct OkRendezvous;
impl TextRendezvous for OkRendezvous {
    fn quiesce(&self) -> Result<Box<dyn RendezvousGuard + '_>, Status> {
        Ok(Box::new(OkGuard))
    }
}

/// Simulator instance (one plugin registration per `Sim`).
pub struct Sim {
    state: RefCell<SimState>,
    token: u32,
    granted: u64,
    meta: Option<PluginMeta>,
    logs: RefCell<Vec<String>>,
    /// Set when a callback error quarantined the plugin.
    pub quarantined: RefCell<bool>,
    stop_called: RefCell<bool>,
}

impl core::fmt::Debug for Sim {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sim")
            .field("token", &self.token)
            .field("granted", &self.granted)
            .finish_non_exhaustive()
    }
}

impl Sim {
    /// New simulator over a flat memory image at `base`.
    #[must_use]
    pub fn new(base: u64, memory: Vec<u8>) -> Self {
        Self {
            state: RefCell::new(SimState {
                base,
                memory,
                symbols: HashMap::new(),
                kext_symbols: HashMap::new(),
                handles: Vec::new(),
                journal: Journal::new(std::alloc::Global),
                boot_args: HashMap::new(),
                device_props: HashMap::new(),
                efi_vars: HashMap::new(),
                nvram_vars: HashMap::new(),
                files: HashMap::new(),
                kexts: Vec::new(),
                next_kext_id: 1,
                fail_patch: false,
            }),
            token: 0,
            granted: 0,
            meta: None,
            logs: RefCell::new(Vec::new()),
            quarantined: RefCell::new(false),
            stop_called: RefCell::new(false),
        }
    }

    /// Map a kernel symbol name to `(addr, region_end, is_text)`.
    pub fn map_symbol(&self, name: &str, addr: u64, region_end: u64, is_text: bool) {
        self.state
            .borrow_mut()
            .symbols
            .insert(name.to_string(), (addr, region_end, is_text));
    }

    /// Map a symbol inside a simulated kext id.
    pub fn map_kext_symbol(
        &self,
        kext_id: u64,
        name: &str,
        addr: u64,
        region_end: u64,
        is_text: bool,
    ) {
        self.state
            .borrow_mut()
            .kext_symbols
            .insert((kext_id, name.to_string()), (addr, region_end, is_text));
    }

    /// Set a boot arg visible to the plugin.
    pub fn set_boot_arg(&self, name: &str, value: &str) {
        self.state
            .borrow_mut()
            .boot_args
            .insert(name.to_string(), value.to_string());
    }

    /// Prime a device property.
    pub fn set_device_property(&self, path: &str, key: &str, value: Vec<u8>) {
        self.state
            .borrow_mut()
            .device_props
            .insert((path.to_string(), key.to_string()), value);
    }

    /// Prime an EFI variable.
    pub fn set_efi_variable(&self, name: &str, value: Vec<u8>) {
        self.state
            .borrow_mut()
            .efi_vars
            .insert(name.to_string(), value);
    }

    /// Prime a config-root file.
    pub fn set_file(&self, path: &str, content: Vec<u8>) {
        self.state
            .borrow_mut()
            .files
            .insert(path.to_string(), content);
    }

    /// Inject patch-write failures.
    pub fn set_fail_patch(&self, fail: bool) {
        self.state.borrow_mut().fail_patch = fail;
    }

    /// Register a plugin by manifest (validates scalars, capabilities,
    /// disable args — mirroring the real host policy).
    pub fn register(&mut self, meta: PluginMeta) -> Result<u32, Status> {
        let desc = wire_descriptor(&meta);
        let st = desc.validate_scalars();
        if st.is_error() {
            return Err(st);
        }
        if desc.unsupported_capabilities() != 0 {
            return Err(Status::UNSUPPORTED);
        }
        for arg in meta.disable_args {
            let name = str_ref_str(*arg);
            if self.state.borrow().boot_args.contains_key(name) {
                return Err(Status::DISABLED);
            }
        }
        self.granted = meta.capabilities & rilu_abi::CAP_V1_IMPLEMENTED_MASK;
        self.token = 1;
        self.meta = Some(meta);
        Ok(1)
    }

    /// Granted capabilities after registration.
    #[must_use]
    pub const fn granted(&self) -> u64 {
        self.granted
    }

    /// Captured log lines.
    #[must_use]
    pub fn logs(&self) -> Vec<String> {
        self.logs.borrow().clone()
    }

    /// Byte at `addr` in mock memory.
    #[must_use]
    pub fn byte_at(&self, addr: u64) -> u8 {
        let st = self.state.borrow();
        let off = usize::try_from(addr - st.base).unwrap_or(usize::MAX);
        st.memory.get(off).copied().unwrap_or(0)
    }

    /// Full mock memory slice copy.
    #[must_use]
    pub fn memory(&self) -> Vec<u8> {
        self.state.borrow().memory.clone()
    }

    /// `true` when a live patch with this description exists.
    #[must_use]
    pub fn has_live_patch(&self, description: &str) -> bool {
        let st = self.state.borrow();
        st.journal
            .records()
            .iter()
            .any(|r| r.is_live() && String::from_utf8_lossy(&r.description) == description)
    }

    /// Live patch count for the registered plugin.
    #[must_use]
    pub fn live_patch_count(&self) -> usize {
        self.state.borrow().journal.live_count_for(self.token)
    }

    fn context(&self) -> Context<'_> {
        Context::new(self, self.token, self.granted)
    }

    fn after_callback(&self, result: Result<(), Status>) -> Result<(), Status> {
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = self.revert_all_inner();
                *self.quarantined.borrow_mut() = true;
                Err(e)
            }
        }
    }

    fn revert_all_inner(&self) -> Result<(), Status> {
        let mut st = self.state.borrow_mut();
        let base = st.base;
        let local = VecMemory {
            base,
            storage: RefCell::new(st.memory.clone()),
        };
        let result = st.journal.revert_all(self.token, &local);
        st.memory = local.storage.borrow().clone();
        result
    }

    /// Call `on_patcher_ready` with quarantine-on-error semantics.
    pub fn call_on_patcher_ready<P: Plugin>(&self, plugin: &mut P) -> Result<(), Status> {
        let mut ctx = self.context();
        let result = plugin.on_patcher_ready(&mut ctx);
        self.after_callback(result)
    }

    /// Call `on_user_ready` with quarantine-on-error semantics.
    pub fn call_on_user_ready<P: Plugin>(&self, plugin: &mut P) -> Result<(), Status> {
        let mut ctx = self.context();
        let result = plugin.on_user_ready(&mut ctx);
        self.after_callback(result)
    }

    /// Call `on_stop` (exactly once), reverting regardless of its result.
    pub fn call_on_stop<P: Plugin>(&self, plugin: &mut P) -> Result<(), Status> {
        if self.stop_called.replace(true) {
            return Ok(());
        }
        let mut ctx = self.context();
        let result = plugin.on_stop(&mut ctx);
        let revert = self.revert_all_inner();
        match (result, revert) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(e), _) => Err(e),
            (Ok(()), Err(e)) => Err(e),
        }
    }

    /// Register a simulated loaded kext; returns its opaque id.
    pub fn load_kext(&self, identifier: &str, version: &str, uuid: [u8; 16]) -> u64 {
        let mut st = self.state.borrow_mut();
        let id = st.next_kext_id;
        st.next_kext_id += 1;
        st.kexts.push(SimKext {
            id,
            identifier: identifier.to_string(),
            version: version.to_string(),
            uuid,
        });
        id
    }

    /// Deliver `on_kext_loaded` if the plugin declared this kext and the
    /// version/UUID check passes (checked before the callback).
    pub fn deliver_kext_loaded<P: Plugin>(
        &self,
        plugin: &mut P,
        kext_id: u64,
    ) -> Result<(), Status> {
        let (identifier, ver, uuid) = {
            let st = self.state.borrow();
            let info = st
                .kexts
                .iter()
                .find(|k| k.id == kext_id)
                .ok_or(Status::NOT_FOUND)?;
            (info.identifier.clone(), info.version.clone(), info.uuid)
        };
        let meta = self.meta.ok_or(Status::WRONG_CONTEXT)?;
        let mut matched = false;
        for dep in meta.dependencies {
            if str_ref_str(dep.identifier) != identifier {
                continue;
            }
            // Version check.
            let min_s = str_ref_str(dep.min_version);
            if !min_s.is_empty() {
                let want = rilu_pristine::version::parse(min_s).ok_or(Status::INVALID_ARGUMENT)?;
                let have = rilu_pristine::version::parse(&ver).ok_or(Status::INCOMPATIBLE)?;
                if have < want {
                    return Err(Status::INCOMPATIBLE);
                }
            }
            if dep.flags & rilu_abi::DEP_REQUIRE_UUID != 0 && dep.uuid != uuid {
                return Err(Status::MISMATCH);
            }
            matched = true;
        }
        if !matched {
            return Err(Status::NOT_FOUND);
        }
        if *self.quarantined.borrow() {
            return Err(Status::WRONG_CONTEXT);
        }
        let info = KextInfo::from_parts(KextId(kext_id), &identifier, &ver, 0, 0, uuid);
        let mut ctx = self.context();
        let result = plugin.on_kext_loaded(&mut ctx, &info);
        self.after_callback(result)
    }
}

struct VecMemory {
    base: u64,
    storage: RefCell<Vec<u8>>,
}

impl MemoryAccess for VecMemory {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), Status> {
        let st = self.storage.borrow();
        let off = usize::try_from(addr.checked_sub(self.base).ok_or(Status::NOT_FOUND)?)
            .map_err(|_| Status::NOT_FOUND)?;
        let slice = st
            .get(off..off.checked_add(out.len()).ok_or(Status::NOT_FOUND)?)
            .ok_or(Status::NOT_FOUND)?;
        out.copy_from_slice(slice);
        Ok(())
    }
    fn write_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), Status> {
        let mut st = self.storage.borrow_mut();
        let off = usize::try_from(addr.checked_sub(self.base).ok_or(Status::NOT_FOUND)?)
            .map_err(|_| Status::NOT_FOUND)?;
        let slice = st
            .get_mut(off..off.checked_add(bytes.len()).ok_or(Status::NOT_FOUND)?)
            .ok_or(Status::NOT_FOUND)?;
        slice.copy_from_slice(bytes);
        Ok(())
    }
}

fn str_ref_str(s: rilu_abi::StrRef) -> &'static str {
    // SAFETY: meta strings are 'static literals in PluginMeta.
    let slice = unsafe { std::slice::from_raw_parts(s.ptr, s.len as usize) };
    core::str::from_utf8(slice).unwrap_or("")
}

fn wire_descriptor(meta: &PluginMeta) -> PluginDescriptorV1 {
    PluginDescriptorV1 {
        size: 184,
        abi: rilu_abi::AbiVersion { major: 1, minor: 0 },
        flags: 0,
        capabilities: meta.capabilities,
        min_host: meta.min_host,
        max_host: meta.max_host,
        min_macos: meta.min_macos,
        max_macos: meta.max_macos,
        run_modes: meta.run_modes,
        identifier: rilu_abi::StrRef {
            ptr: meta.identifier.as_ptr(),
            len: meta.identifier.len() as u64,
        },
        name: rilu_abi::StrRef {
            ptr: meta.name.as_ptr(),
            len: meta.name.len() as u64,
        },
        version: rilu_abi::StrRef {
            ptr: meta.version.as_ptr(),
            len: meta.version.len() as u64,
        },
        dependencies: rilu_abi::SliceRef {
            ptr: if meta.dependencies.is_empty() {
                core::ptr::null()
            } else {
                meta.dependencies.as_ptr()
            },
            len: meta.dependencies.len() as u64,
        },
        disable_args: rilu_abi::SliceRef {
            ptr: if meta.disable_args.is_empty() {
                core::ptr::null()
            } else {
                meta.disable_args.as_ptr()
            },
            len: meta.disable_args.len() as u64,
        },
        callbacks: rilu_abi::PluginCallbacksV1 {
            size: 56,
            abi: rilu_abi::AbiVersion { major: 1, minor: 0 },
            on_patcher_ready: None,
            on_kext_loaded: None,
            on_kext_unloaded: None,
            on_user_ready: None,
            on_process_exec: None,
            on_stop: None,
        },
    }
}

impl HostBackend for Sim {
    fn log(&self, _level: u32, msg: &str) {
        self.logs.borrow_mut().push(msg.to_string());
    }

    fn symbol(&self, token: u32, names: &[&str]) -> Result<SymbolId, Status> {
        self.require(token, rilu_abi::CAP_SYMBOL_READ)?;
        let mut st = self.state.borrow_mut();
        for name in names {
            if let Some((addr, region_end, is_text)) = st.symbols.get(*name).copied() {
                return Ok(SymbolId(
                    self.alloc_handle(&mut st, token, addr, region_end, 0, is_text)?,
                ));
            }
        }
        Err(Status::NOT_FOUND)
    }

    fn symbol_in_kext(&self, token: u32, kext: KextId, names: &[&str]) -> Result<SymbolId, Status> {
        self.require(token, rilu_abi::CAP_SYMBOL_READ)?;
        let mut st = self.state.borrow_mut();
        for name in names {
            if let Some((addr, region_end, is_text)) =
                st.kext_symbols.get(&(kext.0, (*name).to_string())).copied()
            {
                return Ok(SymbolId(self.alloc_handle(
                    &mut st, token, addr, region_end, kext.0, is_text,
                )?));
            }
        }
        Err(Status::NOT_FOUND)
    }

    fn read(&self, token: u32, sym: SymbolId, offset: u64, out: &mut [u8]) -> Result<(), Status> {
        self.require(token, rilu_abi::CAP_SYMBOL_READ)?;
        let (addr, region_end) = {
            let st = self.state.borrow();
            let h = st
                .handles
                .iter()
                .find(|h| h.0 == token && h.1 == sym.0)
                .ok_or(Status::NOT_FOUND)?;
            (h.2, h.3)
        };
        let at = addr.checked_add(offset).ok_or(Status::NOT_FOUND)?;
        let end = at
            .checked_add(u64::try_from(out.len()).unwrap_or(u64::MAX))
            .ok_or(Status::NOT_FOUND)?;
        if end > region_end {
            return Err(Status::NOT_FOUND);
        }
        SimMemory(&self.state).read_bytes(at, out)
    }

    fn patch(&self, token: u32, patch: &Patch<'_>) -> Result<PatchId, Status> {
        // Resolve target/replacement addresses from handles.
        let (addr, is_text, kext_id) = {
            let st = self.state.borrow();
            let h = st
                .handles
                .iter()
                .find(|h| h.0 == token && h.1 == patch.symbol.0)
                .ok_or(Status::NOT_FOUND)?;
            (h.2, h.5, h.4)
        };
        let cap = if kext_id != 0 {
            rilu_abi::CAP_KEXT_PATCH
        } else {
            rilu_abi::CAP_KERNEL_PATCH
        };
        self.require(token, cap)?;
        let target = addr.checked_add(patch.offset).ok_or(Status::NOT_FOUND)?;
        let (kind, replacement_owned): (PatchKind, Vec<u8>) = match patch.kind {
            rilu_abi::PATCH_KIND_BYTES => (PatchKind::Bytes, patch.replacement.to_vec()),
            rilu_abi::PATCH_KIND_NOP => (PatchKind::Nop, Vec::new()),
            rilu_abi::PATCH_KIND_FILL => (PatchKind::Fill, patch.replacement.to_vec()),
            rilu_abi::PATCH_KIND_POINTER => {
                let repl_addr = {
                    let st = self.state.borrow();
                    st.handles
                        .iter()
                        .find(|h| h.0 == token && h.1 == patch.replacement_symbol.0)
                        .map(|h| h.2)
                        .ok_or(Status::NOT_FOUND)?
                };
                if target % 8 != 0 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                (PatchKind::Pointer, repl_addr.to_le_bytes().to_vec())
            }
            rilu_abi::PATCH_KIND_JUMP => {
                let repl_addr = {
                    let st = self.state.borrow();
                    st.handles
                        .iter()
                        .find(|h| h.0 == token && h.1 == patch.replacement_symbol.0)
                        .map(|h| h.2)
                        .ok_or(Status::NOT_FOUND)?
                };
                let rel_base = i64::try_from(target)
                    .ok()
                    .and_then(|a| a.checked_add(5))
                    .ok_or(Status::UNSUPPORTED)?;
                let rel = i64::try_from(repl_addr)
                    .map_err(|_| Status::UNSUPPORTED)?
                    .checked_sub(rel_base)
                    .ok_or(Status::UNSUPPORTED)?;
                let rel32 = i32::try_from(rel).map_err(|_| Status::UNSUPPORTED)?;
                let mut v = vec![0x90u8; patch.expected.len()];
                if v.len() < 5 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                v[0] = 0xe9;
                v[1..5].copy_from_slice(&rel32.to_le_bytes());
                (PatchKind::Bytes, v)
            }
            _ => return Err(Status::INVALID_ARGUMENT),
        };
        // Journal ops need memory access without holding the state borrow:
        // run against a cloned VecMemory then copy back.
        let mut st = self.state.borrow_mut();
        let base = st.base;
        let snapshot = st.memory.clone();
        let local = VecMemory {
            base,
            storage: RefCell::new(snapshot),
        };
        let fail = st.fail_patch;
        let id = st.journal.stage(
            token,
            target,
            kind,
            patch.expected,
            &replacement_owned,
            patch.description_text().as_bytes(),
            is_text,
        )?;
        let result = if fail {
            Err(Status::IO)
        } else {
            st.journal.commit(id, &local, is_text, Some(&OkRendezvous))
        };
        match result {
            Ok(()) => {
                st.memory = local.storage.borrow().clone();
                Ok(PatchId(id))
            }
            Err(e) => {
                // Roll back the staged record by reverting semantics:
                // a failed commit leaves it Staged; sim drops visibility
                // by reverting if it somehow went live.
                let _ = st.journal.revert_all(token, &local);
                Err(e)
            }
        }
    }

    fn revert_all(&self, token: u32) -> Result<(), Status> {
        let _ = token;
        self.revert_all_inner()
    }

    fn boot_arg(&self, token: u32, name: &str, out: &mut [u8]) -> Result<usize, Status> {
        self.require(token, rilu_abi::CAP_BOOT_ARGS)?;
        let st = self.state.borrow();
        let value = st.boot_args.get(name).ok_or(Status::NOT_FOUND)?;
        copy_out(value.as_bytes(), out)
    }

    fn device_property(
        &self,
        token: u32,
        device_path: &str,
        key: &str,
        out: &mut [u8],
    ) -> Result<usize, Status> {
        self.require(token, rilu_abi::CAP_DEVICE_INFO)?;
        let st = self.state.borrow();
        let value = st
            .device_props
            .get(&(device_path.to_string(), key.to_string()))
            .ok_or(Status::NOT_FOUND)?;
        copy_out(value, out)
    }

    fn device_set_property(
        &self,
        token: u32,
        device_path: &str,
        key: &str,
        value: &DeviceValue<'_>,
    ) -> Result<(), Status> {
        self.require(token, rilu_abi::CAP_DEVICE_INFO)?;
        // Encodings mirror the real backend's read-back shapes:
        // Data/Str raw bytes, Number/Bool as 8-byte little-endian.
        let encoded: Vec<u8> = match value {
            DeviceValue::Data(b) => b.to_vec(),
            DeviceValue::Str(s) => s.as_bytes().to_vec(),
            DeviceValue::Number(n) => n.to_le_bytes().to_vec(),
            DeviceValue::Bool(b) => u64::from(*b).to_le_bytes().to_vec(),
        };
        self.state
            .borrow_mut()
            .device_props
            .insert((device_path.to_string(), key.to_string()), encoded);
        Ok(())
    }

    fn fb_capture(&self, token: u32) -> Result<u64, Status> {
        self.require(token, rilu_abi::CAP_DEVICE_INFO)?;
        Err(Status::NOT_FOUND)
    }

    fn shared_cache_slide(&self, token: u32) -> Result<u32, Status> {
        self.require(token, rilu_abi::CAP_DEVICE_INFO)?;
        Ok(0)
    }

    fn shared_cache_info(&self, token: u32) -> Result<rilu_plugin::SharedCacheInfo, Status> {
        self.require(token, rilu_abi::CAP_DEVICE_INFO)?;
        Ok(rilu_plugin::SharedCacheInfo {
            mapping_count: 4,
            images_count: 719,
            dyld_in_cache_mh: 0x7FF8_0038_5000,
            code_signature_offset: 0x2CFE_C000,
            libsystem_load_address: 0x7FF8_0010_0000,
            libsystem_text_size: 0x12345,
            libsystem_file_offset: 0x10_0000,
            header_magic_ok: true,
        })
    }

    fn efi_variable(&self, token: u32, name: &str, out: &mut [u8]) -> Result<usize, Status> {
        self.require(token, rilu_abi::CAP_EFI_RUNTIME)?;
        let st = self.state.borrow();
        let value = st.efi_vars.get(name).ok_or(Status::NOT_FOUND)?;
        copy_out(value, out)
    }

    fn nvram_get(&self, token: u32, name: &str, out: &mut [u8]) -> Result<usize, Status> {
        self.require(token, rilu_abi::CAP_NVRAM_READ)?;
        let st = self.state.borrow();
        let value = st.nvram_vars.get(name).ok_or(Status::NOT_FOUND)?;
        copy_out(value, out)
    }

    fn nvram_set(&self, token: u32, name: &str, value: &[u8]) -> Result<(), Status> {
        self.require(token, rilu_abi::CAP_NVRAM_WRITE)?;
        self.state
            .borrow_mut()
            .nvram_vars
            .insert(name.to_string(), value.to_vec());
        Ok(())
    }

    fn lookup_patch(
        &self,
        _token: u32,
        _kext: KextId,
        _find: &[u8],
        _repl: &[u8],
        _count: u32,
    ) -> Result<(), Status> {
        // No loaded kext images in the simulator.
        Err(Status::UNSUPPORTED)
    }

    fn hook_create_in_kext(
        &self,
        _token: u32,
        _kext: KextId,
        _kext_hook_id: u32,
        _callback: usize,
        _arg: usize,
    ) -> Result<u32, Status> {
        // No kext images/trampolines in the simulator.
        Err(Status::UNSUPPORTED)
    }

    fn hook_create(
        &self,
        _token: u32,
        _hook_id: u32,
        _callback: usize,
        _arg: usize,
    ) -> Result<u32, Status> {
        // No kernel text/trampolines in the simulator.
        Err(Status::UNSUPPORTED)
    }

    fn hook_enable(&self, _token: u32, _handle: u32) -> Result<(), Status> {
        Err(Status::UNSUPPORTED)
    }

    fn hook_disable(&self, _token: u32, _handle: u32) -> Result<(), Status> {
        Err(Status::UNSUPPORTED)
    }

    fn hook_remove(&self, _token: u32, _handle: u32) -> Result<(), Status> {
        Err(Status::UNSUPPORTED)
    }

    fn file_read(&self, token: u32, path: &str, out: &mut [u8]) -> Result<usize, Status> {
        self.require(token, rilu_abi::CAP_FILE_READ)?;
        let st = self.state.borrow();
        let value = st.files.get(path).ok_or(Status::NOT_FOUND)?;
        copy_out(value, out)
    }
}

fn copy_out(src: &[u8], out: &mut [u8]) -> Result<usize, Status> {
    if src.len() > out.len() {
        return Err(Status::INVALID_ARGUMENT);
    }
    out[..src.len()].copy_from_slice(src);
    Ok(src.len())
}

impl Sim {
    fn require(&self, token: u32, cap: u64) -> Result<(), Status> {
        if token == 0 || token != self.token {
            return Err(Status::NOT_FOUND);
        }
        if self.granted & cap != cap {
            return Err(Status::UNSUPPORTED);
        }
        Ok(())
    }

    fn alloc_handle(
        &self,
        st: &mut SimState,
        owner: u32,
        addr: u64,
        region_end: u64,
        kext_id: u64,
        is_text: bool,
    ) -> Result<u64, Status> {
        let handle = st.handles.len() as u64 + 1;
        st.handles
            .push((owner, handle, addr, region_end, kext_id, is_text));
        Ok(handle)
    }
}
