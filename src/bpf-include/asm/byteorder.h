/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Replaces the target architecture's asm/byteorder.h for the BPF program only.
 * Some architectures choose their byte order from compiler macros that the BPF
 * target does not define (MIPS needs __MIPSEB__ or __MIPSEL__ and stops with
 * an error without them; big-endian ARM falls back to little-endian, which
 * swaps struct iphdr's ihl and version bitfields). -target bpfeb or bpfel
 * already matches the router, so take the byte order from the compiler.
 */
#ifndef DSCP_RESTORE_ASM_BYTEORDER_H
#define DSCP_RESTORE_ASM_BYTEORDER_H

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#include <linux/byteorder/big_endian.h>
#else
#include <linux/byteorder/little_endian.h>
#endif

#endif
