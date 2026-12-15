#!/usr/bin/env bash
# Boot Tahoe recovery under QEMU/KVM with Rilu.kext injected via OpenCore
# (LongQT BOOT.img), then assert Rilu loaded without a kernel panic.
#
# Inputs (env):
#   BOOT_IMG      injected OpenCore ESP image (inject.sh output)
#   RECOVERY_ISO  Tahoe recovery ISO (build-recovery-iso.sh output)
# Outputs: serial log + final screendump/OCR under $WORKDIR.
set -euo pipefail

BOOT_IMG="${BOOT_IMG:?set BOOT_IMG (output of tests/vm/inject.sh)}"
RECOVERY_ISO="${RECOVERY_ISO:?set RECOVERY_ISO (output of tests/vm/build-recovery-iso.sh)}"
WORKDIR="${WORKDIR:-/tmp/rilu-vm}"
TIMEOUT="${VM_TIMEOUT:-300}"
MEMORY_MB="${VM_MEMORY_MB:-8192}"
CPUS="${VM_CPUS:-4}"
APPLESMC_OSK="${APPLESMC_OSK:-ourhardworkbythesewordsguardedlytelegram}"

[[ -e /dev/kvm ]] || { echo "error: /dev/kvm missing (need a KVM-capable host/runner)" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 not found" >&2; exit 1; }

mkdir -p "$WORKDIR"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS_SRC="${OVMF_CODE/CODE/VARS}"
[[ -f "$OVMF_CODE" && -f "$OVMF_VARS_SRC" ]] || { echo "error: OVMF firmware not found (apt install qemu-efi-x86)" >&2; exit 1; }
cp "$OVMF_VARS_SRC" "$WORKDIR/OVMF_VARS.fd"
qemu-img create -f qcow2 -q "$WORKDIR/scratch.qcow2" 32G
rm -f "$WORKDIR/serial.log" "$WORKDIR/frame.ppm"

# LongQT QEMU profile: q35, Skylake-Client-v4 (never host passthrough),
# virtio disk/net, AppleSMC, headless with serial-to-file + monitor socket.
set -- qemu-system-x86_64 \
    -machine q35 \
    -enable-kvm \
    -cpu "Skylake-Client-v4,vendor=GenuineIntel" \
    -smp "$CPUS" -m "$MEMORY_MB" \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$WORKDIR/OVMF_VARS.fd" \
    -drive "file=$BOOT_IMG,format=raw,if=virtio" \
    -drive "file=$WORKDIR/scratch.qcow2,format=qcow2,if=virtio" \
    -cdrom "$RECOVERY_ISO" \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
    -device virtio-rng-pci \
    -audiodev none,id=snd0 -device intel-hda,id=hda0 -device hda-duplex,bus=hda0.0,audiodev=snd0 \
    -device isa-applesmc,osk="$APPLESMC_OSK" \
    -display none \
    -no-reboot \
    -serial "file:$WORKDIR/serial.log" \
    -monitor "unix:$WORKDIR/monitor.sock,server,nowait" \
    -boot order=dc

echo "boot: $BOOT_IMG + $RECOVERY_ISO (timeout ${TIMEOUT}s)"
timeout "$TIMEOUT" "$@" &
QEMU_PID=$!

# Poll until panic, QEMU exit, or the deadline. Screendumps/OCR are
# kept for artifacts and panic detection only — never as an early-exit
# PASS signal: Phase B legitimately completes minutes after first
# "rilu" evidence (it waits for mountroot), and killing QEMU on the
# first framebuffer hit would truncate the proof chain. Serial proof
# is evaluated after exit (QEMU file-chardev buffers until then).
deadline=$((SECONDS + TIMEOUT))
result=""
while (( SECONDS < deadline )); do
    if grep -qi "panic" "$WORKDIR/serial.log" 2>/dev/null; then
        result="panic"; break
    fi
    FRAME="$WORKDIR/frame$((SECONDS % 3)).ppm"
    if python3 - "$WORKDIR/monitor.sock" "$FRAME" <<'PY' 2>/dev/null
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sys.argv[1])
time.sleep(0.2); s.recv(4096)
s.sendall(f"screendump {sys.argv[2]}\n".encode())
time.sleep(0.5)
PY
    then
        if command -v tesseract >/dev/null && tesseract "$FRAME" "$WORKDIR/frame" >/dev/null 2>&1; then
            cp "$WORKDIR/frame.txt" "$WORKDIR/last-frame.txt" 2>/dev/null || true
            if grep -qi "panic" "$WORKDIR/frame.txt" 2>/dev/null; then
                result="panic"; break
            fi
        fi
    fi
    kill -0 "$QEMU_PID" 2>/dev/null || break
    sleep 5
done

kill "$QEMU_PID" 2>/dev/null || true
wait "$QEMU_PID" 2>/dev/null || true

# QEMU file-chardev buffers serial output until exit: re-check markers now.
# PASS requires the full proof chain regardless of how the poll loop
# exited (a framebuffer OCR hit alone is NOT a pass: the harness must
# not green-light an incomplete proof).
proof=1
for marker in RILU-PHASEA-OK RILU-EXECMEM-OK RILU-HOOKSYM-OK PLUGIN-REVERTED PLUGIN-FILEREAD-OK; do
    grep -q "$marker" "$WORKDIR/serial.log" 2>/dev/null || proof=0
done
grep -qx "PLUGIN-FILEREAD-MISSING" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Kext-load delivery: a declared dependency's bundle identifier line
# (logged verbatim by the plugin from on_kext_loaded) + nonzero-UUID marker.
grep -qE "^(com\.apple\.(driver\.AppleACPIPlatform|iokit\.IOPCIFamily|filesystems\.apfs))$" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "PLUGIN-KEVT-UUIDNZ" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Device backend: /efi firmware-vendor hit (OK or TooSmall-as-BIG) and
# missing-key NOT_FOUND (exact line; WRONGSTATUS variants must not pass).
grep -qE "PLUGIN-DEV-(OK|BIG)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "PLUGIN-DEV-MISSING" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Device kinds: OSString (options/boot-args) + OSNumber (efi/firmware-revision).
grep -qE "PLUGIN-DEVSTR-(OK|BIG)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qE "PLUGIN-DEVNUM-(OK|BIG)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# NVRAM read: allowlisted variable hit (OK/BIG) + policy NOT_FOUND (exact).
grep -qE "PLUGIN-NVRAM-(OK|BIG)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "PLUGIN-NVRAM-MISSING" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# EFI runtime: BootOrder hit (OK/BIG) + missing-var NOT_FOUND (exact).
grep -qE "PLUGIN-EFI-(OK|BIG)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "PLUGIN-EFI-MISSING" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# M5 migration: CryptexFixup APFS text patch applied (rendezvous path).
grep -qx "CRYPT-PATCHED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Typed hook (ADR-0014): armed + fired with call-original in guest.
grep -qx "PLUGIN-HOOK-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Substring (not -x): concurrent serial writers from two kexts
# occasionally interleave bytes into this line (guest-proven garble).
# Either trampoline-fire marker suffices: range and
# copyExistingServices hooks share the same detour/trampoline
# machinery, and the range marker alone is proven-lossy.
grep -q "HOOK-FIRED" "$WORKDIR/serial.log" 2>/dev/null || \
    grep -q "HOOKCES-FIRED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# RestrictEvents migration (M5): vn_getpath resolved at Phase A, page
# hook armed + fired in guest, pure replacement logic self-test OK.
grep -qx "RILU-VNPATH-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "REV-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Fault-context write spike (pagespike boot arg): mode 1 same-value
# write, mode 2 flip+restore, each proven in normal context.
if [[ "${RILU_BOOTARGS_EXTRA:-}" == *"pagespike=1"* ]]; then
    grep -qx "REV-SPIKE-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qx "REV-SPIKE1-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
elif [[ "${RILU_BOOTARGS_EXTRA:-}" == *"pagespike=2"* ]]; then
    grep -qx "REV-SPIKE-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qx "REV-SPIKE2-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
# Bounded gated mutation (revgated): live-path perform must run
# without killing the guest; OK = mutated, NOOP = ran, no match.
if [[ "${RILU_BOOTARGS_EXTRA:-}" == *"revgated=1"* ]]; then
    grep -qx "REV-GATED-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qE "REV-GATED-(OK|NOOP)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
grep -q "HOOKPAGE-FIRED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "REV-SELFTEST-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# kmod_stop refusal predicate (Phase-B self-test): refused while
# the self-test patch was live, clean after revert.
grep -qx "RILU-KSTOP-REFUSED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "RILU-KSTOP-REVERTED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# OSBoolean delivery: host poll-loop probe (late availability) +
# example-plugin SDK probe at Phase B.
grep -qx "RILU-OSBOOL-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "PLUGIN-OSBOOL-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# ABI 1.1 groundwork: shared-cache slide hook armed in guest.
# Capture itself is opportunistic (vm_shared_region_slide runs
# once at first cache mapping, often before Rilu arms — same race
# Lilu documents with its slow-path fallback), so ARMED is the
# deterministic requirement; CAPTURED is evidence when won.
grep -qx "PLUGIN-SLIDE-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "PLUGIN-SLIDE-READ-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Dyld cache header/module summary (ABI 1.9): measured format is
# Tahoe's (Darwin 25); older legs prove the attempt executed.
if [[ "${RILU_MIN_KERNEL:-}" == 25* ]]; then
    grep -qx "PLUGIN-CACHE-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qx "PLUGIN-CACHE-XLATE-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
else
    grep -qE "PLUGIN-CACHE-(OK|READFAIL-(NF|IO|EMPTY))" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
# Device-write kind coverage (String/Number/Bool round-trips).
grep -qx "PLUGIN-DEVSET-KINDS-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# WhateverGreen agdpmod lookup patch (M5): pikera-gated like the
# NVRAM-write policy — patched only with agdpmod=pikera, the
# AGDPolicy delivery itself is always required when loaded.
if [[ "${RILU_BOOTARGS_EXTRA:-}" == *"agdpmod=pikera"* ]]; then
    grep -qx "WEG-AGDP-PATCHED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
else
    grep -qx "WEG-AGDP-SKIP" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
# Device-property write round-trip (WhateverGreen framebuffer
# injection mechanism) + AppleALC layout-id attempt outcome.
grep -qx "WEG-FB-VERIFIED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# igfxonln parsing parity (boot-arg presence markers).
if [[ "${RILU_BOOTARGS_EXTRA:-}" == *"igfxonln="* ]]; then
    grep -qx "WEG-ONLN-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
if [[ "${RILU_BOOTARGS_EXTRA:-}" == *"igfxonlnfbs="* ]]; then
    grep -qx "WEG-ONLN-CUSTOMISED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
# CES modernise service self-test (ABI 1.11, synthetic dict).
grep -qx "RILU-CES-REWRITE-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "RILU-CES-NEG-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# -gfxrst COPY capture (shim-side console snapshot at initFB):
# required only under gfxrst=2, skip marker otherwise.
if [[ "${RILU_BOOTARGS_EXTRA:-}" == *"gfxrst=2"* ]]; then
    grep -qx "WEG-GFXRST-CAPTURED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qE "WEG-GFXRST-COPIED|WEG-VERBOSE-NONZERO" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qx "WEG-VERBOSE-SEEN" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qE "WEG-VERBOSE-(ZERO|NONZERO)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
elif [[ "${RILU_BOOTARGS_EXTRA:-}" == *"gfxrst=3"* ]]; then
    grep -qx "WEG-GFXRST-ZEROFILLED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qx "WEG-VERBOSE-SEEN" "$WORKDIR/serial.log" 2>/dev/null || proof=0
    grep -qE "WEG-VERBOSE-(ZERO|NONZERO)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
else
    grep -qx "WEG-GFXRST-SKIP" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
# Any ALC-LAYOUT outcome proves the attempt executed; INJECTED
# additionally proves the write (env-dependent, see crate header).
grep -qE "ALC-LAYOUT-(INJECTED|NOTFOUND|FAIL)" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# Kext-scoped + kernel typed hooks (WhateverGreen routes):
# both armed; at least the initFB fire is required (CES fire is
# environment-dependent driver-matching traffic).
grep -qx "WEG-FBINIT-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
grep -qx "WEG-CES-ARMED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# initFB is one-shot early-boot: arming (above) is deterministic,
# firing races framebuffer attach (guest-proven: fired in
# 49036607156, missed in 49038595521 with ARMED present both times).
# Accept any trampoline-fire marker as machinery proof.
grep -q "HOOKFBINIT-FIRED" "$WORKDIR/serial.log" 2>/dev/null || \
    grep -q "HOOKCES-FIRED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
# AppleALC eraseRedundantLogs: NOT harness-required in this VM.
# The recovery environment never enumerates AppleHDAController
# (guest-proven: no HDA kext in enumeration and no registry-visible
# HDEF device even with intel-hda present; macOS 26 also dropped
# AppleHDA.kext). The multi-occurrence lookup logic is covered by
# pristine host tests + the WhateverGreen single-occurrence guest
# proof; see the applealc crate header.
# Live post-registration delivery: AppleGraphicsControl loads late
# (after both registrations); its identifier line must appear after
# the first PLUGIN-REGISTERED line (polling listener, not snapshot).
reg_line=$(grep -n "PLUGIN-REGISTERED" "$WORKDIR/serial.log" 2>/dev/null | head -n1 | cut -d: -f1)
gfx_line=$(grep -n "^com\.apple\.driver\.AppleGraphicsControl$" "$WORKDIR/serial.log" 2>/dev/null | head -n1 | cut -d: -f1)
if [[ -z "$reg_line" || -z "$gfx_line" || "$gfx_line" -le "$reg_line" ]]; then
    proof=0
fi
# NVRAM write: non-allowlisted set must fail NOT_FOUND (exact) always;
# the idempotent rewrite needs rilu.nvram=1 (else DISABLED is the proof).
grep -qx "PLUGIN-NVWRITE-MISSING" "$WORKDIR/serial.log" 2>/dev/null || proof=0
if [[ "${RILU_BOOTARGS_EXTRA:-}" == *"rilu.nvram=1"* ]]; then
    grep -qx "PLUGIN-NVWRITE-OK" "$WORKDIR/serial.log" 2>/dev/null || proof=0
else
    grep -qx "PLUGIN-NVWRITE-DISABLED" "$WORKDIR/serial.log" 2>/dev/null || proof=0
fi
if [[ -z "$result" && "$proof" == "1" ]]; then
    result="serial"
elif [[ -z "$result" ]] && grep -q "RILU-START" "$WORKDIR/serial.log" 2>/dev/null; then
    result="started-only"
fi

case "$result" in
    serial|framebuffer)
        if [[ "$proof" == "1" ]]; then
            echo "PASS: serial proof chain complete (Phase A, patch/revert, file read)"
        else
            echo "FAIL: boot evidence seen but proof chain incomplete (see serial markers)" >&2
            grep -a "RILU-\|PLUGIN-" "$WORKDIR/serial.log" >&2 || true
            exit 1
        fi
        ;;
    started-only) echo "FAIL: kmod_start ran but Phase A/plugin proof incomplete (see serial markers)" >&2; grep -a "RILU-\|PLUGIN-" "$WORKDIR/serial.log" >&2 || true; exit 1 ;;
    panic) echo "FAIL: kernel panic detected" >&2; tail -n 50 "$WORKDIR/serial.log" >&2 || true; exit 1 ;;
    *) echo "FAIL: no Rilu evidence within ${TIMEOUT}s" >&2
       echo "--- serial tail ---" >&2; tail -n 50 "$WORKDIR/serial.log" >&2 || true
       echo "--- last frame OCR ---" >&2; cat "$WORKDIR/frame.txt" 2>/dev/null >&2 || true
       exit 1 ;;
esac
