# Builds the BPF object and the loader. Used as-is by the OpenWrt package and
# for development (tools/build.sh), which pass the toolchain's values.
#
# UAPI_INCLUDE: a directory holding the kernel uapi headers (linux/bpf.h, ...),
# such as the OpenWrt toolchain's include directory. The BPF object needs no
# kernel source tree, libbpf headers or vmlinux.h. The loader links libbpf.

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPF_TARGET ?= bpfel
UAPI_INCLUDE ?= /usr/include

CC ?= cc
CFLAGS ?= -O2
LDLIBS := -lbpf

OBJ := dscp-restore.o
LOADER := dscp-restore

BPF_CFLAGS := -target $(BPF_TARGET) -mcpu=v3 -O2 -g \
	-nostdinc -Ibpf-include -isystem $(UAPI_INCLUDE) \
	-Wall -Wextra -Werror
LOADER_CFLAGS := -std=gnu11 -Wall -Wextra -Werror

all: $(OBJ) $(LOADER)

# -g emits the BTF that describes the map; strip only DWARF.
$(OBJ): dscp-restore.bpf.c bpf_defs.h dscp_config.h bpf-include/asm/byteorder.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@.tmp
	$(LLVM_STRIP) --strip-debug -o $@ $@.tmp
	rm -f $@.tmp

$(LOADER): loader.c dscp_config.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LOADER_CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f $(OBJ) $(OBJ).tmp $(LOADER)

.PHONY: all clean
