#!/bin/sh
# Builds src/dscp-restore.o and the src/dscp-restore loader with an OpenWrt
# SDK's or built source tree's toolchain, BPF toolchain and staged libbpf.
#   OPENWRT_SDK=/path/to/sdk ARCH=x86_64 sh tools/build.sh
# ARCH picks the toolchain-<ARCH>* and target-<ARCH>* staging directories.
# Full output in build/build.log; VERBOSE=1 prints it all.
set -eu
cd "$(dirname "$0")/.."
: "${OPENWRT_SDK:?set OPENWRT_SDK to an OpenWrt SDK or built source tree}"
: "${ARCH:?set ARCH to the target architecture, e.g. x86_64 or aarch64_cortex-a53}"
st=$OPENWRT_SDK/staging_dir
llvm=$st/host/llvm-bpf/bin
tc=$(ls -d "$st"/toolchain-"$ARCH"_* 2>/dev/null | head -n 1)
tgt=$(ls -d "$st"/target-"$ARCH"_* 2>/dev/null | head -n 1)
cannot() { echo "CANNOT BUILD: $*"; exit 1; }
[ -x "$llvm/clang" ] || cannot "no $llvm/clang (BPF toolchain not built)"
[ -n "$tc" ] || cannot "no toolchain-${ARCH}_* in $st"
[ -n "$tgt" ] || cannot "no target-${ARCH}_* in $st"
[ -f "$tgt/usr/include/bpf/libbpf.h" ] || cannot "libbpf not staged in $tgt"
cc=$(ls "$tc"/bin/*-openwrt-linux-*gcc 2>/dev/null | head -n 1)
[ -n "$cc" ] || cannot "no gcc in $tc/bin"
export STAGING_DIR="$tgt"
target=bpfel
echo | "$cc" -dM -E - | grep -q '__BYTE_ORDER__ __ORDER_BIG_ENDIAN__' && target=bpfeb
mkdir -p build
log=build/build.log
if make -C src -B \
	CLANG="$llvm/clang" LLVM_STRIP="$llvm/llvm-strip" BPF_TARGET=$target \
	UAPI_INCLUDE="$tc/include" CC="$cc" CFLAGS="-Os" \
	CPPFLAGS="-I$tgt/usr/include" LDFLAGS="-L$tgt/usr/lib -Wl,-rpath-link=$tgt/usr/lib" \
	> $log 2>&1; then
	[ "${VERBOSE:-0}" = 1 ] && cat $log
	echo "built src/dscp-restore.o ($target, $(wc -c < src/dscp-restore.o) bytes)" \
		"and src/dscp-restore ($ARCH, $(wc -c < src/dscp-restore) bytes)"
else
	grep -E 'error|warning' $log || true
	tail -n 30 $log
	echo "CANNOT BUILD: see $log"
	exit 1
fi
