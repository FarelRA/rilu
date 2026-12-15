#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct { uint16_t major, minor; } abi_version;
typedef struct { const uint8_t *ptr; uint64_t len; } str_ref;
typedef struct { const void *ptr; uint64_t len; } slice_ref;
typedef uint32_t status_t;
typedef struct { uint16_t major, minor, patch, darwin_major; } os_version;
typedef struct { uint32_t major, minor, patch, build; } kext_version;

typedef struct kext_info_v1 {
    uint32_t size;
    abi_version abi;
    uint32_t load_tag;
    uint64_t size_bytes;
    uint64_t kext_id;
    str_ref identifier;
    str_ref version;
    uint8_t uuid[16];
} kext_info_v1;

typedef struct process_event_v1 {
    uint32_t size;
    abi_version abi;
    uint32_t pid;
    uint32_t flags;
    uint8_t image_uuid[16];
    str_ref path;
} process_event_v1;

typedef struct kext_dependency_v1 {
    uint32_t size;
    abi_version abi;
    uint32_t flags;
    uint32_t reserved;
    str_ref identifier;
    str_ref min_version;
    uint8_t uuid[16];
} kext_dependency_v1;

typedef struct plugin_callbacks_v1 {
    uint32_t size;
    abi_version abi;
    void *on_patcher_ready;
    void *on_kext_loaded;
    void *on_kext_unloaded;
    void *on_user_ready;
    void *on_process_exec;
    void *on_stop;
} plugin_callbacks_v1;

typedef struct plugin_descriptor_v1 {
    uint32_t size;
    abi_version abi;
    uint32_t flags;
    uint64_t capabilities;
    uint32_t min_host, max_host, min_macos, max_macos, run_modes;
    str_ref identifier, name, version;
    slice_ref dependencies;
    slice_ref disable_args;
    plugin_callbacks_v1 callbacks;
} plugin_descriptor_v1;

typedef struct register_result_v1 {
    status_t status;
    uint32_t token;
    uint64_t granted_capabilities;
    uint32_t host_version;
    abi_version host_abi;
} register_result_v1;

typedef struct patch_request_v1 {
    uint32_t size;
    abi_version abi;
    uint32_t kind, flags, target_kind, reserved0;
    uint64_t symbol, kext, offset;
    slice_ref expected, replacement;
    uint64_t replacement_symbol;
    str_ref description;
} patch_request_v1;

typedef struct user_patch_request_v1 {
    uint32_t size;
    abi_version abi;
    uint8_t image_uuid[16];
    uint32_t flags;
    str_ref image_name, segment;
    uint64_t offset;
    slice_ref expected, replacement;
} user_patch_request_v1;

typedef struct capability_api_v1 { uint32_t size; abi_version abi; void *has; } capability_api_v1;
typedef struct kernel_api_v1 { uint32_t size; abi_version abi; void *os_version; void *run_mode; void *kernel_collection; } kernel_api_v1;
typedef struct symbol_api_v1 { uint32_t size; abi_version abi; void *resolve; void *resolve_in_kext; void *read; void *symbol_size; void *write_byte; } symbol_api_v1;
typedef struct patch_api_v1 { uint32_t size; abi_version abi; void *apply; void *revert; void *revert_all; void *lookup; } patch_api_v1;
typedef struct kext_api_v1 { uint32_t size; abi_version abi; void *version; void *is_loaded; void *uuid; } kext_api_v1;
typedef struct user_api_v1 { uint32_t size; abi_version abi; void *patch; void *revert; void *shared_cache_slide; void *shared_cache_info; } user_api_v1;
typedef struct shared_cache_info_v1 { uint32_t size; abi_version abi; uint32_t mapping_count; uint32_t images_count; uint64_t dyld_in_cache_mh; uint64_t code_signature_offset; uint64_t libsystem_load_address; uint32_t libsystem_text_size; uint32_t reserved; uint64_t libsystem_file_offset; uint32_t header_magic_ok; uint32_t reserved2; } shared_cache_info_v1;
typedef struct device_api_v1 { uint32_t size; abi_version abi; void *get_property; void *set_property; void *fb_capture; void *ces_modernise; } device_api_v1;
typedef struct efi_api_v1 { uint32_t size; abi_version abi; void *get_variable; } efi_api_v1;
typedef struct nvram_api_v1 { uint32_t size; abi_version abi; void *get; void *set; } nvram_api_v1;
typedef struct file_api_v1 { uint32_t size; abi_version abi; void *read; } file_api_v1;
typedef struct boot_api_v1 { uint32_t size; abi_version abi; void *get; } boot_api_v1;
typedef struct hook_api_v1 { uint32_t size; abi_version abi; void *create; void *enable; void *disable; void *remove; void *vnode_path; void *create_in_kext; } hook_api_v1;

typedef struct host_api_v1 {
    uint32_t size;
    abi_version abi;
    uint32_t host_version;
    str_ref build_id;
    void *log;
    void *reg;
    void *unreg;
    const capability_api_v1 *capabilities;
    const kernel_api_v1 *kernel;
    const symbol_api_v1 *symbols;
    const patch_api_v1 *patches;
    const kext_api_v1 *kexts;
    const user_api_v1 *user;
    const device_api_v1 *device;
    const efi_api_v1 *efi;
    const nvram_api_v1 *nvram;
    const file_api_v1 *files;
    const boot_api_v1 *boot;
    const hook_api_v1 *hooks;
} host_api_v1;

#define P(T) printf(#T "_size=%zu\n", sizeof(T))
_Static_assert(sizeof(host_api_v1) == 152, "host_api_v1 size");
_Static_assert(sizeof(hook_api_v1) == 56, "hook_api_v1 size");
_Static_assert(sizeof(patch_api_v1) == 40, "patch_api_v1 size");
_Static_assert(sizeof(device_api_v1) == 40, "device_api_v1 size");
_Static_assert(sizeof(user_api_v1) == 40, "user_api_v1 size");
_Static_assert(sizeof(shared_cache_info_v1) == 64, "shared_cache_info_v1 size");
_Static_assert(offsetof(host_api_v1, hooks) == 144, "host_api_v1 hooks offset");
_Static_assert(offsetof(host_api_v1, boot) == 136, "host_api_v1 boot offset");
_Static_assert(sizeof(plugin_descriptor_v1) == 184, "descriptor size");
_Static_assert(sizeof(kext_info_v1) == 80, "kext_info_v1 size");
_Static_assert(sizeof(kext_dependency_v1) == 64, "kext_dependency_v1 size");
_Static_assert(sizeof(symbol_api_v1) == 48, "symbol_api_v1 size");
_Static_assert(offsetof(user_patch_request_v1, flags) == 24, "user patch flags offset");
_Static_assert(offsetof(user_patch_request_v1, image_name) == 32, "user patch image_name offset");
_Static_assert(offsetof(kext_info_v1, kext_id) == 24, "kext info id offset");
_Static_assert(offsetof(kext_dependency_v1, identifier) == 16, "dependency identifier offset");
_Static_assert(offsetof(kext_dependency_v1, uuid) == 48, "dependency uuid offset");
int main(void) {
    P(kext_info_v1); P(kext_dependency_v1); P(process_event_v1); P(plugin_callbacks_v1);
    P(plugin_descriptor_v1); P(register_result_v1); P(host_api_v1);
    P(patch_request_v1); P(user_patch_request_v1);
    P(capability_api_v1); P(kernel_api_v1); P(symbol_api_v1); P(patch_api_v1);
    P(kext_api_v1); P(user_api_v1); P(shared_cache_info_v1); P(device_api_v1); P(efi_api_v1);
    P(nvram_api_v1); P(file_api_v1); P(boot_api_v1); P(hook_api_v1);
    printf("host_offsets build_id=%zu log=%zu reg=%zu unreg=%zu capabilities=%zu kernel=%zu symbols=%zu patches=%zu kexts=%zu user=%zu device=%zu efi=%zu nvram=%zu files=%zu boot=%zu hooks=%zu\n",
        offsetof(host_api_v1, build_id), offsetof(host_api_v1, log), offsetof(host_api_v1, reg),
        offsetof(host_api_v1, unreg), offsetof(host_api_v1, capabilities), offsetof(host_api_v1, kernel),
        offsetof(host_api_v1, symbols), offsetof(host_api_v1, patches), offsetof(host_api_v1, kexts),
        offsetof(host_api_v1, user), offsetof(host_api_v1, device), offsetof(host_api_v1, efi),
        offsetof(host_api_v1, nvram), offsetof(host_api_v1, files), offsetof(host_api_v1, boot),
        offsetof(host_api_v1, hooks));
    printf("descriptor_offsets capabilities=%zu min_host=%zu min_macos=%zu run_modes=%zu identifier=%zu dependencies=%zu disable_args=%zu callbacks=%zu\n",
        offsetof(plugin_descriptor_v1, capabilities), offsetof(plugin_descriptor_v1, min_host),
        offsetof(plugin_descriptor_v1, min_macos), offsetof(plugin_descriptor_v1, run_modes),
        offsetof(plugin_descriptor_v1, identifier), offsetof(plugin_descriptor_v1, dependencies),
        offsetof(plugin_descriptor_v1, disable_args), offsetof(plugin_descriptor_v1, callbacks));
    printf("kext_offsets info_id=%zu info_identifier=%zu info_uuid=%zu dep_identifier=%zu dep_uuid=%zu symbol_resolve_in_kext=%zu\n",
        offsetof(kext_info_v1, kext_id), offsetof(kext_info_v1, identifier), offsetof(kext_info_v1, uuid),
        offsetof(kext_dependency_v1, identifier), offsetof(kext_dependency_v1, uuid),
        offsetof(symbol_api_v1, resolve_in_kext));
    printf("patch_offsets kind=%zu symbol=%zu expected=%zu replacement=%zu replacement_symbol=%zu description=%zu\n",
        offsetof(patch_request_v1, kind), offsetof(patch_request_v1, symbol),
        offsetof(patch_request_v1, expected), offsetof(patch_request_v1, replacement),
        offsetof(patch_request_v1, replacement_symbol), offsetof(patch_request_v1, description));
    return 0;
}
