// SPDX-License-Identifier: GPL-2.0-only
/*
 * dscp-restore loader: loads the BPF object, attaches dscp_learn (tcx egress)
 * and dscp_restore (tcx ingress) to each device given, and holds the links
 * until SIGTERM or SIGINT. The kernel removes the links when this process
 * exits, so a stop or a crash leaves nothing attached.
 *
 * With -c it only checks: the same option checks, load (the verifier) and a
 * test attach, then it detaches and exits 0 if at least one device attached.
 * The init script runs this first, so a permanent failure is logged once
 * instead of procd restarting the loader in a loop.
 *
 *   dscp-restore [-c] [-o OBJECT] [-n MAX_FLOWS] [-w 0|1] DEVICE...
 */
#include <bpf/libbpf.h>
#include <errno.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dscp_config.h"

#define DEFAULT_OBJECT "/lib/bpf/dscp-restore.o"
#define MIN_MAX_FLOWS 64
#define MAX_MAX_FLOWS 65536
#define MAX_DEVICES 8

struct attachment {
	const char *device;
	struct bpf_link *learn;
	struct bpf_link *restore;
};

static void usage(void)
{
	fprintf(stderr,
		"usage: dscp-restore [-c] [-o OBJECT] [-n MAX_FLOWS] [-w 0|1] DEVICE...\n"
		"  -c  check only: load, attach, detach, exit\n"
		"  -o  BPF object (default " DEFAULT_OBJECT ")\n"
		"  -n  flow map size, %d-%d (default %d)\n"
		"  -w  1: unmatched download packets get DSCP 0 (default); 0: kept\n"
		"  up to %d devices\n",
		MIN_MAX_FLOWS, MAX_MAX_FLOWS, DSCP_DEFAULT_MAX_FLOWS, MAX_DEVICES);
}

/* libbpf reports some errors with its own numbers, beyond strerror's. */
static const char *error_text(int error)
{
	static char text[128];

	if (libbpf_strerror(error, text, sizeof(text)) != 0)
		snprintf(text, sizeof(text), "error %d", error);
	return text;
}

static int parse_number(const char *text, long min, long max, long *value)
{
	char *end;

	errno = 0;
	*value = strtol(text, &end, 10);
	return errno == 0 && end != text && *end == '\0' && *value >= min && *value <= max ? 0 : -1;
}

/* ARPHRD_* of the device, or -1. */
static int device_type(const char *device)
{
	char path[64 + IF_NAMESIZE];
	FILE *file;
	int type;

	snprintf(path, sizeof(path), "/sys/class/net/%s/type", device);
	file = fopen(path, "r");
	if (!file)
		return -1;
	if (fscanf(file, "%d", &type) != 1)
		type = -1;
	fclose(file);
	return type;
}

static int set_config(struct bpf_object *object, unsigned char wash_unmatched)
{
	struct bpf_map *rodata = bpf_object__find_map_by_name(object, ".rodata");
	struct dscp_config *config;
	size_t size;

	if (!rodata)
		return -1;
	config = bpf_map__initial_value(rodata, &size);
	/* The config is the object's only read-only data. */
	if (!config || size != sizeof(*config))
		return -1;
	config->wash_unmatched = wash_unmatched;
	return 0;
}

static int attach(struct bpf_object *object, struct attachment *attachment)
{
	const char *device = attachment->device;
	unsigned int ifindex = if_nametoindex(device);
	int type = device_type(device);
	int ethernet = type == ARPHRD_ETHER;
	struct bpf_program *learn, *restore;

	if (!ifindex || type < 0) {
		fprintf(stderr, "dscp-restore: no device %s\n", device);
		return -1;
	}
	learn = bpf_object__find_program_by_name(object, ethernet ? "dscp_learn" : "dscp_learn_l3");
	restore = bpf_object__find_program_by_name(object, ethernet ? "dscp_restore" : "dscp_restore_l3");
	if (!learn || !restore) {
		fprintf(stderr, "dscp-restore: programs missing from the object\n");
		return -1;
	}
	/* The direction comes from each program's section: tcx/egress, tcx/ingress. */
	attachment->learn = bpf_program__attach_tcx(learn, (int)ifindex, NULL);
	if (!attachment->learn) {
		fprintf(stderr, "dscp-restore: attach to %s egress: %s\n", device, error_text(errno));
		return -1;
	}
	attachment->restore = bpf_program__attach_tcx(restore, (int)ifindex, NULL);
	if (!attachment->restore) {
		fprintf(stderr, "dscp-restore: attach to %s ingress: %s\n", device, error_text(errno));
		bpf_link__destroy(attachment->learn);
		attachment->learn = NULL;
		return -1;
	}
	printf("attached to %s (%s)\n", device,
		ethernet ? "ethernet" : "no link-layer header");
	return 0;
}

/* Blocks until SIGTERM or SIGINT; SIGHUP is ignored. */
static void wait_for_stop(void)
{
	sigset_t stop_signals;
	int signal_number;

	signal(SIGHUP, SIG_IGN);
	sigemptyset(&stop_signals);
	sigaddset(&stop_signals, SIGTERM);
	sigaddset(&stop_signals, SIGINT);
	sigprocmask(SIG_BLOCK, &stop_signals, NULL);
	while (sigwait(&stop_signals, &signal_number) != 0)
		;
}

int main(int argc, char **argv)
{
	const char *object_path = DEFAULT_OBJECT;
	long max_flows = DSCP_DEFAULT_MAX_FLOWS;
	long wash_unmatched = 1;
	struct attachment attachments[MAX_DEVICES] = { 0 };
	struct bpf_object *object;
	struct bpf_map *flows;
	int check_only = 0;
	int count, attached = 0;
	int option, i;

	/* Line-buffered, so procd logs each message as it is printed. */
	setvbuf(stdout, NULL, _IOLBF, 0);

	while ((option = getopt(argc, argv, "co:n:w:")) != -1) {
		switch (option) {
		case 'c':
			check_only = 1;
			break;
		case 'o':
			object_path = optarg;
			break;
		case 'n':
			if (parse_number(optarg, MIN_MAX_FLOWS, MAX_MAX_FLOWS, &max_flows) != 0) {
				fprintf(stderr, "dscp-restore: max_flows '%s' is not %d-%d\n", optarg,
					MIN_MAX_FLOWS, MAX_MAX_FLOWS);
				return 2;
			}
			break;
		case 'w':
			if (parse_number(optarg, 0, 1, &wash_unmatched) != 0) {
				fprintf(stderr, "dscp-restore: wash_unmatched '%s' is not 0 or 1\n", optarg);
				return 2;
			}
			break;
		default:
			usage();
			return 2;
		}
	}
	count = argc - optind;
	if (count < 1 || count > MAX_DEVICES) {
		usage();
		return 2;
	}

	object = bpf_object__open_file(object_path, NULL);
	if (!object) {
		fprintf(stderr, "dscp-restore: open %s: %s\n", object_path, error_text(errno));
		return 1;
	}
	flows = bpf_object__find_map_by_name(object, DSCP_FLOWS_MAP);
	if (!flows || bpf_map__set_max_entries(flows, (unsigned int)max_flows) != 0 ||
	    set_config(object, (unsigned char)wash_unmatched) != 0) {
		fprintf(stderr, "dscp-restore: %s does not match this loader\n", object_path);
		bpf_object__close(object);
		return 1;
	}
	if (bpf_object__load(object) != 0) {
		fprintf(stderr, "dscp-restore: load %s: %s\n", object_path, error_text(errno));
		bpf_object__close(object);
		return 1;
	}

	for (i = 0; i < count; i++) {
		attachments[i].device = argv[optind + i];
		if (attach(object, &attachments[i]) == 0)
			attached++;
	}
	if (attached == 0) {
		bpf_object__close(object);
		return 1;
	}

	if (!check_only) {
		printf("running (max_flows %ld, wash_unmatched %ld)\n", max_flows, wash_unmatched);
		wait_for_stop();
	}

	for (i = 0; i < count; i++) {
		bpf_link__destroy(attachments[i].restore);
		bpf_link__destroy(attachments[i].learn);
	}
	bpf_object__close(object);
	return 0;
}
