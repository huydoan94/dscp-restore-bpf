/* SPDX-License-Identifier: GPL-2.0-only */
/* Load-time settings, shared by the BPF program and the loader. */
#ifndef DSCP_RESTORE_CONFIG_H
#define DSCP_RESTORE_CONFIG_H

#define DSCP_FLOWS_MAP "dscp_flows"
#define DSCP_DEFAULT_MAX_FLOWS 4096

/* The program's only read-only data (.rodata); the loader sets it before
 * loading, and the verifier then drops the branch not taken. */
struct dscp_config {
	/* 1: download packets of flows with no stored DSCP get DSCP 0.
	 * 0: they keep the DSCP they arrived with. */
	unsigned char wash_unmatched;
};

#endif
