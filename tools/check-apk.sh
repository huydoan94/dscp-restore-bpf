#!/bin/sh
# Checks a built apk: the loader is an executable for the apk's architecture
# and the BPF object is BPF of the right byte order.
#   OPENWRT_SDK=/path/to/sdk-or-tree sh tools/check-apk.sh PACKAGE.apk
set -eu
: "${OPENWRT_SDK:?set OPENWRT_SDK to the SDK or tree that has staging_dir/host/bin/apk}"
apk_tool=$OPENWRT_SDK/staging_dir/host/bin/apk
pkg=$1
[ -x "$apk_tool" ] || { echo "CANNOT CHECK: no $apk_tool"; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$apk_tool" extract --allow-untrusted --destination "$tmp" "$pkg" > /dev/null
arch=$("$apk_tool" adbdump "$pkg" | sed -n 's/^  arch: //p')
case $arch in
x86_64) want='x86-64' order=LSB ;;
aarch64*) want='ARM aarch64' order=LSB ;;
arm_*) want='ARM,' order=LSB ;;
armeb_*) want='ARM,' order=MSB ;;
i386*) want='Intel 80386' order=LSB ;;
mipsel* | mips64el*) want='MIPS' order=LSB ;;
loongarch64*) want='LoongArch' order=LSB ;;
riscv64*) want='RISC-V' order=LSB ;;
powerpc*) want='PowerPC' order=MSB ;;
mips*) want='MIPS' order=MSB ;;
*) echo "CANNOT CHECK: unknown arch $arch"; exit 1 ;;
esac
loader=$(file -b "$tmp/usr/sbin/dscp-restore")
object=$(file -b "$tmp/lib/bpf/dscp-restore.o")
fail=0
case $loader in
*"$want"*) echo "PASS loader is $want ($arch)" ;;
*) echo "FAIL loader for $arch is: $loader"; fail=1 ;;
esac
case $object in
*"$order"*eBPF*) echo "PASS object is $order eBPF" ;;
*) echo "FAIL object is: $object"; fail=1 ;;
esac
exit $fail
