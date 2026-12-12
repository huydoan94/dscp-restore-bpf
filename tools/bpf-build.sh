#!/bin/sh
# Builds src/dscp-restore.o with an OpenWrt SDK's (or source tree's) BPF
# toolchain and uapi headers, the same way the package does.
#   OPENWRT_SDK=/path/to/sdk sh tools/bpf-build.sh
# Full output in build/bpf-build.log; VERBOSE=1 prints it all.
set -eu
cd "$(dirname "$0")/.."
: "${OPENWRT_SDK:?set OPENWRT_SDK to an OpenWrt SDK or built source tree}"
st=$OPENWRT_SDK/staging_dir
llvm=$st/host/llvm-bpf/bin
inc=$(ls -d "$st"/toolchain-*/include 2>/dev/null | head -n 1)
[ -x "$llvm/clang" ] || { echo "CANNOT BUILD: no $llvm/clang (BPF toolchain not built)"; exit 1; }
[ -n "$inc" ] || { echo "CANNOT BUILD: no toolchain include dir in $st"; exit 1; }
target=bpfel
grep -q '^CONFIG_BIG_ENDIAN=y' "$OPENWRT_SDK/.config" 2>/dev/null && target=bpfeb
mkdir -p build
log=build/bpf-build.log
if make -C src -B CLANG="$llvm/clang" LLVM_STRIP="$llvm/llvm-strip" \
	BPF_TARGET=$target UAPI_INCLUDE="$inc" > $log 2>&1; then
	[ "${VERBOSE:-0}" = 1 ] && cat $log
	"$llvm/llvm-objdump" -h src/dscp-restore.o >> $log
	echo "built src/dscp-restore.o ($target, $(wc -c < src/dscp-restore.o) bytes)"
else
	grep -E 'error|warning' $log || true
	tail -n 30 $log
	echo "CANNOT BUILD: see $log"
	exit 1
fi
