//! ABI layout snapshot + text print (ADR-0010, abi.md §9).
//!
//! `snapshot` renders the committed `tests/fixtures/abi.json`; `print`
//! renders the human-readable lines the independent C oracle
//! (`tests/abi-c/layout.c`) prints, so `cargo xtask abi-check` can diff
//! Rust `core::mem` facts against the C compiler's.

use rilu_abi::*;

/// One type row in the snapshot.
struct Ty {
    name: &'static str,
    size: usize,
    align: usize,
    fields: &'static [(&'static str, usize)],
}

fn types() -> Vec<Ty> {
    use core::mem::{align_of, offset_of, size_of};
    vec![
        Ty {
            name: "KmodInfo",
            size: size_of::<KmodInfo>(),
            align: align_of::<KmodInfo>(),
            fields: &[
                ("next", offset_of!(KmodInfo, next)),
                ("info_version", offset_of!(KmodInfo, info_version)),
                ("id", offset_of!(KmodInfo, id)),
                ("name", offset_of!(KmodInfo, name)),
                ("version", offset_of!(KmodInfo, version)),
                ("reference_count", offset_of!(KmodInfo, reference_count)),
                ("reference_list", offset_of!(KmodInfo, reference_list)),
                ("address", offset_of!(KmodInfo, address)),
                ("size", offset_of!(KmodInfo, size)),
                ("hdr_size", offset_of!(KmodInfo, hdr_size)),
                ("start", offset_of!(KmodInfo, start)),
                ("stop", offset_of!(KmodInfo, stop)),
            ],
        },
        Ty {
            name: "AbiVersion",
            size: size_of::<AbiVersion>(),
            align: align_of::<AbiVersion>(),
            fields: &[
                ("major", offset_of!(AbiVersion, major)),
                ("minor", offset_of!(AbiVersion, minor)),
            ],
        },
        Ty {
            name: "TableHeader",
            size: size_of::<TableHeader>(),
            align: align_of::<TableHeader>(),
            fields: &[
                ("size", offset_of!(TableHeader, size)),
                ("abi", offset_of!(TableHeader, abi)),
            ],
        },
        Ty {
            name: "StrRef",
            size: size_of::<StrRef>(),
            align: align_of::<StrRef>(),
            fields: &[
                ("ptr", offset_of!(StrRef, ptr)),
                ("len", offset_of!(StrRef, len)),
            ],
        },
        Ty {
            name: "SliceRef",
            size: size_of::<SliceRef<u8>>(),
            align: align_of::<SliceRef<u8>>(),
            fields: &[
                ("ptr", offset_of!(SliceRef<u8>, ptr)),
                ("len", offset_of!(SliceRef<u8>, len)),
            ],
        },
        Ty {
            name: "Status",
            size: size_of::<Status>(),
            align: align_of::<Status>(),
            fields: &[],
        },
        Ty {
            name: "SymbolId",
            size: size_of::<SymbolId>(),
            align: align_of::<SymbolId>(),
            fields: &[],
        },
        Ty {
            name: "KextId",
            size: size_of::<KextId>(),
            align: align_of::<KextId>(),
            fields: &[],
        },
        Ty {
            name: "PatchId",
            size: size_of::<PatchId>(),
            align: align_of::<PatchId>(),
            fields: &[],
        },
        Ty {
            name: "PluginToken",
            size: size_of::<PluginToken>(),
            align: align_of::<PluginToken>(),
            fields: &[],
        },
        Ty {
            name: "OsVersion",
            size: size_of::<OsVersion>(),
            align: align_of::<OsVersion>(),
            fields: &[
                ("major", offset_of!(OsVersion, major)),
                ("minor", offset_of!(OsVersion, minor)),
                ("patch", offset_of!(OsVersion, patch)),
                ("darwin_major", offset_of!(OsVersion, darwin_major)),
            ],
        },
        Ty {
            name: "KextVersion",
            size: size_of::<KextVersion>(),
            align: align_of::<KextVersion>(),
            fields: &[
                ("major", offset_of!(KextVersion, major)),
                ("minor", offset_of!(KextVersion, minor)),
                ("patch", offset_of!(KextVersion, patch)),
                ("build", offset_of!(KextVersion, build)),
            ],
        },
        Ty {
            name: "KextInfoV1",
            size: size_of::<KextInfoV1>(),
            align: align_of::<KextInfoV1>(),
            fields: &[
                ("size", offset_of!(KextInfoV1, size)),
                ("abi", offset_of!(KextInfoV1, abi)),
                ("load_tag", offset_of!(KextInfoV1, load_tag)),
                ("size_bytes", offset_of!(KextInfoV1, size_bytes)),
                ("kext_id", offset_of!(KextInfoV1, kext_id)),
                ("identifier", offset_of!(KextInfoV1, identifier)),
                ("version", offset_of!(KextInfoV1, version)),
                ("uuid", offset_of!(KextInfoV1, uuid)),
            ],
        },
        Ty {
            name: "KextDependencyV1",
            size: size_of::<KextDependencyV1>(),
            align: align_of::<KextDependencyV1>(),
            fields: &[
                ("size", offset_of!(KextDependencyV1, size)),
                ("abi", offset_of!(KextDependencyV1, abi)),
                ("flags", offset_of!(KextDependencyV1, flags)),
                ("reserved", offset_of!(KextDependencyV1, reserved)),
                ("identifier", offset_of!(KextDependencyV1, identifier)),
                ("min_version", offset_of!(KextDependencyV1, min_version)),
                ("uuid", offset_of!(KextDependencyV1, uuid)),
            ],
        },
        Ty {
            name: "ProcessEventV1",
            size: size_of::<ProcessEventV1>(),
            align: align_of::<ProcessEventV1>(),
            fields: &[
                ("size", offset_of!(ProcessEventV1, size)),
                ("abi", offset_of!(ProcessEventV1, abi)),
                ("pid", offset_of!(ProcessEventV1, pid)),
                ("flags", offset_of!(ProcessEventV1, flags)),
                ("image_uuid", offset_of!(ProcessEventV1, image_uuid)),
                ("path", offset_of!(ProcessEventV1, path)),
            ],
        },
        Ty {
            name: "PluginCallbacksV1",
            size: size_of::<PluginCallbacksV1>(),
            align: align_of::<PluginCallbacksV1>(),
            fields: &[
                ("size", offset_of!(PluginCallbacksV1, size)),
                ("abi", offset_of!(PluginCallbacksV1, abi)),
                (
                    "on_patcher_ready",
                    offset_of!(PluginCallbacksV1, on_patcher_ready),
                ),
                (
                    "on_kext_loaded",
                    offset_of!(PluginCallbacksV1, on_kext_loaded),
                ),
                (
                    "on_kext_unloaded",
                    offset_of!(PluginCallbacksV1, on_kext_unloaded),
                ),
                (
                    "on_user_ready",
                    offset_of!(PluginCallbacksV1, on_user_ready),
                ),
                (
                    "on_process_exec",
                    offset_of!(PluginCallbacksV1, on_process_exec),
                ),
                ("on_stop", offset_of!(PluginCallbacksV1, on_stop)),
            ],
        },
        Ty {
            name: "PluginDescriptorV1",
            size: size_of::<PluginDescriptorV1>(),
            align: align_of::<PluginDescriptorV1>(),
            fields: &[
                ("size", offset_of!(PluginDescriptorV1, size)),
                ("abi", offset_of!(PluginDescriptorV1, abi)),
                ("flags", offset_of!(PluginDescriptorV1, flags)),
                ("capabilities", offset_of!(PluginDescriptorV1, capabilities)),
                ("min_host", offset_of!(PluginDescriptorV1, min_host)),
                ("max_host", offset_of!(PluginDescriptorV1, max_host)),
                ("min_macos", offset_of!(PluginDescriptorV1, min_macos)),
                ("max_macos", offset_of!(PluginDescriptorV1, max_macos)),
                ("run_modes", offset_of!(PluginDescriptorV1, run_modes)),
                ("identifier", offset_of!(PluginDescriptorV1, identifier)),
                ("name", offset_of!(PluginDescriptorV1, name)),
                ("version", offset_of!(PluginDescriptorV1, version)),
                ("dependencies", offset_of!(PluginDescriptorV1, dependencies)),
                ("disable_args", offset_of!(PluginDescriptorV1, disable_args)),
                ("callbacks", offset_of!(PluginDescriptorV1, callbacks)),
            ],
        },
        Ty {
            name: "RegisterResultV1",
            size: size_of::<RegisterResultV1>(),
            align: align_of::<RegisterResultV1>(),
            fields: &[
                ("status", offset_of!(RegisterResultV1, status)),
                ("token", offset_of!(RegisterResultV1, token)),
                (
                    "granted_capabilities",
                    offset_of!(RegisterResultV1, granted_capabilities),
                ),
                ("host_version", offset_of!(RegisterResultV1, host_version)),
                ("host_abi", offset_of!(RegisterResultV1, host_abi)),
            ],
        },
        Ty {
            name: "CapabilityApiV1",
            size: size_of::<CapabilityApiV1>(),
            align: align_of::<CapabilityApiV1>(),
            fields: &[
                ("size", offset_of!(CapabilityApiV1, size)),
                ("abi", offset_of!(CapabilityApiV1, abi)),
                ("has", offset_of!(CapabilityApiV1, has)),
            ],
        },
        Ty {
            name: "KernelApiV1",
            size: size_of::<KernelApiV1>(),
            align: align_of::<KernelApiV1>(),
            fields: &[
                ("size", offset_of!(KernelApiV1, size)),
                ("abi", offset_of!(KernelApiV1, abi)),
                ("os_version", offset_of!(KernelApiV1, os_version)),
                ("run_mode", offset_of!(KernelApiV1, run_mode)),
                (
                    "kernel_collection",
                    offset_of!(KernelApiV1, kernel_collection),
                ),
            ],
        },
        Ty {
            name: "SymbolApiV1",
            size: size_of::<SymbolApiV1>(),
            align: align_of::<SymbolApiV1>(),
            fields: &[
                ("size", offset_of!(SymbolApiV1, size)),
                ("abi", offset_of!(SymbolApiV1, abi)),
                ("resolve", offset_of!(SymbolApiV1, resolve)),
                ("resolve_in_kext", offset_of!(SymbolApiV1, resolve_in_kext)),
                ("read", offset_of!(SymbolApiV1, read)),
                ("symbol_size", offset_of!(SymbolApiV1, symbol_size)),
                ("write_byte", offset_of!(SymbolApiV1, write_byte)),
            ],
        },
        Ty {
            name: "PatchRequestV1",
            size: size_of::<PatchRequestV1>(),
            align: align_of::<PatchRequestV1>(),
            fields: &[
                ("size", offset_of!(PatchRequestV1, size)),
                ("abi", offset_of!(PatchRequestV1, abi)),
                ("kind", offset_of!(PatchRequestV1, kind)),
                ("flags", offset_of!(PatchRequestV1, flags)),
                ("target_kind", offset_of!(PatchRequestV1, target_kind)),
                ("reserved0", offset_of!(PatchRequestV1, reserved0)),
                ("symbol", offset_of!(PatchRequestV1, symbol)),
                ("kext", offset_of!(PatchRequestV1, kext)),
                ("offset", offset_of!(PatchRequestV1, offset)),
                ("expected", offset_of!(PatchRequestV1, expected)),
                ("replacement", offset_of!(PatchRequestV1, replacement)),
                (
                    "replacement_symbol",
                    offset_of!(PatchRequestV1, replacement_symbol),
                ),
                ("description", offset_of!(PatchRequestV1, description)),
            ],
        },
        Ty {
            name: "PatchApiV1",
            size: size_of::<PatchApiV1>(),
            align: align_of::<PatchApiV1>(),
            fields: &[
                ("size", offset_of!(PatchApiV1, size)),
                ("abi", offset_of!(PatchApiV1, abi)),
                ("apply", offset_of!(PatchApiV1, apply)),
                ("revert", offset_of!(PatchApiV1, revert)),
                ("revert_all", offset_of!(PatchApiV1, revert_all)),
            ],
        },
        Ty {
            name: "KextApiV1",
            size: size_of::<KextApiV1>(),
            align: align_of::<KextApiV1>(),
            fields: &[
                ("size", offset_of!(KextApiV1, size)),
                ("abi", offset_of!(KextApiV1, abi)),
                ("version", offset_of!(KextApiV1, version)),
                ("is_loaded", offset_of!(KextApiV1, is_loaded)),
                ("uuid", offset_of!(KextApiV1, uuid)),
            ],
        },
        Ty {
            name: "UserPatchRequestV1",
            size: size_of::<UserPatchRequestV1>(),
            align: align_of::<UserPatchRequestV1>(),
            fields: &[
                ("size", offset_of!(UserPatchRequestV1, size)),
                ("abi", offset_of!(UserPatchRequestV1, abi)),
                ("image_uuid", offset_of!(UserPatchRequestV1, image_uuid)),
                ("flags", offset_of!(UserPatchRequestV1, flags)),
                ("image_name", offset_of!(UserPatchRequestV1, image_name)),
                ("segment", offset_of!(UserPatchRequestV1, segment)),
                ("offset", offset_of!(UserPatchRequestV1, offset)),
                ("expected", offset_of!(UserPatchRequestV1, expected)),
                ("replacement", offset_of!(UserPatchRequestV1, replacement)),
            ],
        },
        Ty {
            name: "UserApiV1",
            size: size_of::<UserApiV1>(),
            align: align_of::<UserApiV1>(),
            fields: &[
                ("size", offset_of!(UserApiV1, size)),
                ("abi", offset_of!(UserApiV1, abi)),
                ("patch", offset_of!(UserApiV1, patch)),
                ("revert", offset_of!(UserApiV1, revert)),
                (
                    "shared_cache_slide",
                    offset_of!(UserApiV1, shared_cache_slide),
                ),
                (
                    "shared_cache_info",
                    offset_of!(UserApiV1, shared_cache_info),
                ),
            ],
        },
        Ty {
            name: "SharedCacheInfoV1",
            size: size_of::<SharedCacheInfoV1>(),
            align: align_of::<SharedCacheInfoV1>(),
            fields: &[
                ("size", offset_of!(SharedCacheInfoV1, size)),
                ("abi", offset_of!(SharedCacheInfoV1, abi)),
                (
                    "mapping_count",
                    offset_of!(SharedCacheInfoV1, mapping_count),
                ),
                ("images_count", offset_of!(SharedCacheInfoV1, images_count)),
                (
                    "dyld_in_cache_mh",
                    offset_of!(SharedCacheInfoV1, dyld_in_cache_mh),
                ),
                (
                    "code_signature_offset",
                    offset_of!(SharedCacheInfoV1, code_signature_offset),
                ),
                (
                    "libsystem_load_address",
                    offset_of!(SharedCacheInfoV1, libsystem_load_address),
                ),
                (
                    "libsystem_text_size",
                    offset_of!(SharedCacheInfoV1, libsystem_text_size),
                ),
                ("reserved", offset_of!(SharedCacheInfoV1, reserved)),
                (
                    "libsystem_file_offset",
                    offset_of!(SharedCacheInfoV1, libsystem_file_offset),
                ),
                (
                    "header_magic_ok",
                    offset_of!(SharedCacheInfoV1, header_magic_ok),
                ),
                ("reserved2", offset_of!(SharedCacheInfoV1, reserved2)),
            ],
        },
        Ty {
            name: "DeviceApiV1",
            size: size_of::<DeviceApiV1>(),
            align: align_of::<DeviceApiV1>(),
            fields: &[
                ("size", offset_of!(DeviceApiV1, size)),
                ("abi", offset_of!(DeviceApiV1, abi)),
                ("get_property", offset_of!(DeviceApiV1, get_property)),
                ("ces_modernise", offset_of!(DeviceApiV1, ces_modernise)),
            ],
        },
        Ty {
            name: "EfiApiV1",
            size: size_of::<EfiApiV1>(),
            align: align_of::<EfiApiV1>(),
            fields: &[
                ("size", offset_of!(EfiApiV1, size)),
                ("abi", offset_of!(EfiApiV1, abi)),
                ("get_variable", offset_of!(EfiApiV1, get_variable)),
            ],
        },
        Ty {
            name: "NvramApiV1",
            size: size_of::<NvramApiV1>(),
            align: align_of::<NvramApiV1>(),
            fields: &[
                ("size", offset_of!(NvramApiV1, size)),
                ("abi", offset_of!(NvramApiV1, abi)),
                ("get", offset_of!(NvramApiV1, get)),
                ("set", offset_of!(NvramApiV1, set)),
            ],
        },
        Ty {
            name: "FileApiV1",
            size: size_of::<FileApiV1>(),
            align: align_of::<FileApiV1>(),
            fields: &[
                ("size", offset_of!(FileApiV1, size)),
                ("abi", offset_of!(FileApiV1, abi)),
                ("read", offset_of!(FileApiV1, read)),
            ],
        },
        Ty {
            name: "BootApiV1",
            size: size_of::<BootApiV1>(),
            align: align_of::<BootApiV1>(),
            fields: &[
                ("size", offset_of!(BootApiV1, size)),
                ("abi", offset_of!(BootApiV1, abi)),
                ("get", offset_of!(BootApiV1, get)),
            ],
        },
        Ty {
            name: "HostApiV1",
            size: size_of::<HostApiV1>(),
            align: align_of::<HostApiV1>(),
            fields: &[
                ("size", offset_of!(HostApiV1, size)),
                ("abi", offset_of!(HostApiV1, abi)),
                ("host_version", offset_of!(HostApiV1, host_version)),
                ("build_id", offset_of!(HostApiV1, build_id)),
                ("log", offset_of!(HostApiV1, log)),
                ("register", offset_of!(HostApiV1, register)),
                ("unregister", offset_of!(HostApiV1, unregister)),
                ("capabilities", offset_of!(HostApiV1, capabilities)),
                ("kernel", offset_of!(HostApiV1, kernel)),
                ("symbols", offset_of!(HostApiV1, symbols)),
                ("patches", offset_of!(HostApiV1, patches)),
                ("kexts", offset_of!(HostApiV1, kexts)),
                ("user", offset_of!(HostApiV1, user)),
                ("device", offset_of!(HostApiV1, device)),
                ("efi", offset_of!(HostApiV1, efi)),
                ("nvram", offset_of!(HostApiV1, nvram)),
                ("files", offset_of!(HostApiV1, files)),
                ("boot", offset_of!(HostApiV1, boot)),
                ("hooks", offset_of!(HostApiV1, hooks)),
            ],
        },
        Ty {
            name: "HookApiV1",
            size: size_of::<HookApiV1>(),
            align: align_of::<HookApiV1>(),
            fields: &[
                ("size", offset_of!(HookApiV1, size)),
                ("abi", offset_of!(HookApiV1, abi)),
                ("create", offset_of!(HookApiV1, create)),
                ("enable", offset_of!(HookApiV1, enable)),
                ("disable", offset_of!(HookApiV1, disable)),
                ("remove", offset_of!(HookApiV1, remove)),
            ],
        },
    ]
}

/// Render the committed snapshot JSON (deterministic key order).
#[must_use]
pub fn snapshot_json() -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"abi\": {{\"major\": {}, \"minor\": {}}},\n",
        RILU_ABI_MAJOR, RILU_ABI_MINOR
    ));
    out.push_str("  \"types\": [\n");
    let list = types();
    for (i, ty) in list.iter().enumerate() {
        out.push_str(&format!(
            "    {{\"name\": \"{}\", \"size\": {}, \"align\": {}, \"fields\": [",
            ty.name, ty.size, ty.align
        ));
        for (j, (fname, foff)) in ty.fields.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("{{\"name\": \"{fname}\", \"offset\": {foff}}}"));
        }
        out.push_str("]}");
        if i + 1 < list.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

/// Render the text lines identical to `tests/abi-c/layout.c` output.
#[must_use]
pub fn print_lines() -> String {
    use core::mem::{offset_of, size_of};
    let mut out = String::new();
    let sizes: &[(&str, usize)] = &[
        ("kext_info_v1_size", size_of::<KextInfoV1>()),
        ("kext_dependency_v1_size", size_of::<KextDependencyV1>()),
        ("process_event_v1_size", size_of::<ProcessEventV1>()),
        ("plugin_callbacks_v1_size", size_of::<PluginCallbacksV1>()),
        ("plugin_descriptor_v1_size", size_of::<PluginDescriptorV1>()),
        ("register_result_v1_size", size_of::<RegisterResultV1>()),
        ("host_api_v1_size", size_of::<HostApiV1>()),
        ("patch_request_v1_size", size_of::<PatchRequestV1>()),
        (
            "user_patch_request_v1_size",
            size_of::<UserPatchRequestV1>(),
        ),
        ("capability_api_v1_size", size_of::<CapabilityApiV1>()),
        ("kernel_api_v1_size", size_of::<KernelApiV1>()),
        ("symbol_api_v1_size", size_of::<SymbolApiV1>()),
        ("patch_api_v1_size", size_of::<PatchApiV1>()),
        ("kext_api_v1_size", size_of::<KextApiV1>()),
        ("user_api_v1_size", size_of::<UserApiV1>()),
        ("shared_cache_info_v1_size", size_of::<SharedCacheInfoV1>()),
        ("device_api_v1_size", size_of::<DeviceApiV1>()),
        ("efi_api_v1_size", size_of::<EfiApiV1>()),
        ("nvram_api_v1_size", size_of::<NvramApiV1>()),
        ("file_api_v1_size", size_of::<FileApiV1>()),
        ("boot_api_v1_size", size_of::<BootApiV1>()),
        ("hook_api_v1_size", size_of::<HookApiV1>()),
    ];
    for (name, size) in sizes {
        out.push_str(&format!("{name}_size={size}\n"));
    }
    // Match the C oracle exactly: its P() macro prints "<name>_size=..." where
    // name already ends in _v1_size components above; fix double suffix.
    let out = out.replace("_size_size=", "_size=");
    let mut out = out;
    out.push_str(&format!(
        "host_offsets build_id={} log={} reg={} unreg={} capabilities={} kernel={} symbols={} patches={} kexts={} user={} device={} efi={} nvram={} files={} boot={} hooks={}\n",
        offset_of!(HostApiV1, build_id),
        offset_of!(HostApiV1, log),
        offset_of!(HostApiV1, register),
        offset_of!(HostApiV1, unregister),
        offset_of!(HostApiV1, capabilities),
        offset_of!(HostApiV1, kernel),
        offset_of!(HostApiV1, symbols),
        offset_of!(HostApiV1, patches),
        offset_of!(HostApiV1, kexts),
        offset_of!(HostApiV1, user),
        offset_of!(HostApiV1, device),
        offset_of!(HostApiV1, efi),
        offset_of!(HostApiV1, nvram),
        offset_of!(HostApiV1, files),
        offset_of!(HostApiV1, boot),
        offset_of!(HostApiV1, hooks),
    ));
    out.push_str(&format!(
        "descriptor_offsets capabilities={} min_host={} min_macos={} run_modes={} identifier={} dependencies={} disable_args={} callbacks={}\n",
        offset_of!(PluginDescriptorV1, capabilities),
        offset_of!(PluginDescriptorV1, min_host),
        offset_of!(PluginDescriptorV1, min_macos),
        offset_of!(PluginDescriptorV1, run_modes),
        offset_of!(PluginDescriptorV1, identifier),
        offset_of!(PluginDescriptorV1, dependencies),
        offset_of!(PluginDescriptorV1, disable_args),
        offset_of!(PluginDescriptorV1, callbacks),
    ));
    out.push_str(&format!(
        "kext_offsets info_id={} info_identifier={} info_uuid={} dep_identifier={} dep_uuid={} symbol_resolve_in_kext={}\n",
        offset_of!(KextInfoV1, kext_id),
        offset_of!(KextInfoV1, identifier),
        offset_of!(KextInfoV1, uuid),
        offset_of!(KextDependencyV1, identifier),
        offset_of!(KextDependencyV1, uuid),
        offset_of!(SymbolApiV1, resolve_in_kext),
    ));
    out.push_str(&format!(
        "patch_offsets kind={} symbol={} expected={} replacement={} replacement_symbol={} description={}\n",
        offset_of!(PatchRequestV1, kind),
        offset_of!(PatchRequestV1, symbol),
        offset_of!(PatchRequestV1, expected),
        offset_of!(PatchRequestV1, replacement),
        offset_of!(PatchRequestV1, replacement_symbol),
        offset_of!(PatchRequestV1, description),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_contains_normative_sizes() {
        let snap = snapshot_json();
        assert!(snap.contains("\"name\": \"HostApiV1\", \"size\": 152"));
        assert!(snap.contains("\"name\": \"PluginDescriptorV1\", \"size\": 184"));
        assert!(snap.contains("\"name\": \"KextInfoV1\", \"size\": 80"));
        assert!(snap.contains("\"name\": \"SymbolApiV1\", \"size\": 48"));
    }

    #[test]
    fn print_lines_match_c_oracle_shape() {
        let text = print_lines();
        assert!(text.contains("host_api_v1_size=152\n"));
        assert!(text.contains("kext_dependency_v1_size=64\n"));
        assert!(text.contains("boot=136\n") || text.contains("boot=136"));
        assert!(!text.contains("_size_size="));
    }
}
