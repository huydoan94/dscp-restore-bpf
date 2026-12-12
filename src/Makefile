# Builds the BPF object. Used as-is by the OpenWrt package (which passes
# CLANG, LLVM_STRIP, BPF_TARGET and UAPI_INCLUDE) and for development
# (tools/bpf-build.sh passes the SDK's values).
#
# UAPI_INCLUDE: a directory holding the kernel uapi headers (linux/bpf.h, ...),
# such as the OpenWrt toolchain's include directory. No kernel source tree,
# libbpf headers or vmlinux.h are needed.

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPF_TARGET ?= bpfel
UAPI_INCLUDE ?= /usr/include

OBJ := dscp-restore.o

BPF_CFLAGS := -target $(BPF_TARGET) -mcpu=v3 -O2 -g \
	-nostdinc -isystem $(UAPI_INCLUDE) \
	-Wall -Wextra -Werror

all: $(OBJ)

# -g emits the BTF that describes the map; strip only DWARF.
$(OBJ): dscp-restore.bpf.c bpf_defs.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@.tmp
	$(LLVM_STRIP) --strip-debug -o $@ $@.tmp
	rm -f $@.tmp

clean:
	rm -f $(OBJ) $(OBJ).tmp

.PHONY: all clean
