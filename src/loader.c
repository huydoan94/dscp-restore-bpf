// SPDX-License-Identifier: GPL-2.0-only
/*
 * dscp-restore loader: loads the BPF object, attaches dscp_learn (tcx egress)
 * and dscp_restore (tcx ingress) to each device given, and holds the links
 * until SIGTERM or SIGINT. The kernel removes the links when this process
 * exits, so a stop or a crash leaves nothing attached.
 *
 * It follows the kernel's link changes (rtnetlink): a device that is missing,
 * removed or recreated under the same name (a PPPoE reconnect) is attached
 * again when it appears, keeping the flow map.
 *
 * With -c it only checks: the same option checks, load (the verifier) and a
 * test attach, then it detaches and exits 0 if at least one device attached.
 * The init script runs this first, so a permanent failure is logged once
 * instead of procd restarting the loader in a loop. The check runs with
 * wash_unmatched off: its restore program, briefly attached next to a
 * running one, then rewrites nothing.
 *
 * With -g 1 it turns off fraglist GRO (rx-gro-list) where each attached
 * device's packets are joined, and turns it back on at exit where it was the
 * one to turn it off. Fraglist GRO joins forwarded packets into a list behind
 * the first; the programs see only the first packet's header, and splitting
 * the list again gives the others back their own, so they keep the DSCP they
 * arrived with. OpenWrt turns fraglist GRO on for every device.
 *
 * GRO runs on the device that receives the frames, and the kernel decides
 * fraglist by that device's features: for a VLAN its parent device, for
 * PPPoE the Ethernet below (OpenWrt's PPPoE GRO), given as DEVICE/LOWER since
 * the kernel does not tell which Ethernet a PPP device runs on.
 *
 *   dscp-restore [-c] [-o OBJECT] [-n MAX_FLOWS] [-w 0|1] [-g 0|1] DEVICE[/LOWER]...
 */
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dscp_config.h"

#define DEFAULT_OBJECT "/lib/bpf/dscp-restore.o"
#define MIN_MAX_FLOWS 64
#define MAX_MAX_FLOWS 65536
#define MAX_DEVICES 8

struct attachment {
	const char *device;
	unsigned int ifindex; /* attached ifindex; 0 when not attached */
	int reported_missing;
	struct bpf_link *learn;
	struct bpf_link *restore;
	/* The device DEVICE's packets arrive on (the Ethernet below PPPoE), or
	 * NULL when they arrive on DEVICE itself. */
	const char *lower;
};

/* -g: turn off rx-gro-list where the attached devices' packets are joined */
static int disable_gro_list;

/* Devices whose rx-gro-list this loader turned off: name and ifindex. Each
 * attachment has one such device at a time. */
static struct {
	char name[IF_NAMESIZE];
	unsigned int ifindex;
} turned_off[MAX_DEVICES];

static void usage(void)
{
	fprintf(stderr,
		"usage: dscp-restore [-c] [-o OBJECT] [-n MAX_FLOWS] [-w 0|1] [-g 0|1] DEVICE[/LOWER]...\n"
		"  -c  check only: load, attach, detach, exit\n"
		"  -o  BPF object (default " DEFAULT_OBJECT ")\n"
		"  -n  flow map size, %d-%d (default %d)\n"
		"  -w  1: unmatched download packets get DSCP 0 (default); 0: kept\n"
		"  -g  1: turn off rx-gro-list where the devices' packets are joined; 0: leave it\n"
		"      (default)\n"
		"  LOWER: the device DEVICE's packets arrive on (the Ethernet below PPPoE)\n"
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

/* A number from the device's sysfs file (type, iflink), or -1. */
static int sysfs_number(const char *device, const char *name)
{
	char path[64 + IF_NAMESIZE];
	FILE *file;
	int number;

	snprintf(path, sizeof(path), "/sys/class/net/%s/%s", device, name);
	file = fopen(path, "r");
	if (!file)
		return -1;
	if (fscanf(file, "%d", &number) != 1)
		number = -1;
	fclose(file);
	return number;
}

/* 1 when the device is a VLAN (802.1Q or 802.1ad). */
static int is_vlan(const char *device)
{
	char path[64 + IF_NAMESIZE], line[64];
	FILE *file;
	int vlan = 0;

	snprintf(path, sizeof(path), "/sys/class/net/%s/uevent", device);
	file = fopen(path, "r");
	if (!file)
		return 0;
	while (fgets(line, sizeof(line), file))
		if (strcmp(line, "DEVTYPE=vlan\n") == 0)
			vlan = 1;
	fclose(file);
	return vlan;
}

/* One SIOCETHTOOL request for the device. */
static int ethtool(int fd, const char *device, void *request)
{
	struct ifreq ifr = { 0 };

	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", device);
	ifr.ifr_data = request;
	return ioctl(fd, SIOCETHTOOL, &ifr);
}

/* Bit of the named feature in the kernel's feature words, or -1. */
static int feature_bit(int fd, const char *device, const char *name)
{
	union {
		struct ethtool_sset_info info;
		char space[sizeof(struct ethtool_sset_info) + sizeof(__u32)];
	} sset = { .info = { .cmd = ETHTOOL_GSSET_INFO, .sset_mask = 1ULL << ETH_SS_FEATURES } };
	struct ethtool_gstrings *strings;
	__u32 i, count;
	int bit = -1;

	if (ethtool(fd, device, &sset) != 0 || !(sset.info.sset_mask & (1ULL << ETH_SS_FEATURES)))
		return -1;
	count = sset.info.data[0];
	strings = calloc(1, sizeof(*strings) + (size_t)count * ETH_GSTRING_LEN);
	if (!strings)
		return -1;
	strings->cmd = ETHTOOL_GSTRINGS;
	strings->string_set = ETH_SS_FEATURES;
	strings->len = count;
	if (ethtool(fd, device, strings) == 0)
		for (i = 0; i < strings->len && bit < 0; i++)
			if (strncmp((char *)strings->data + i * ETH_GSTRING_LEN, name,
				    ETH_GSTRING_LEN) == 0)
				bit = (int)i;
	free(strings);
	return bit;
}

/*
 * Sets rx-gro-list of the device to want (0 or 1). Returns the state it had:
 * 1 on, 0 off; -1 when it cannot be read or set.
 */
static int set_gro_list(const char *device, int want)
{
	struct ethtool_gfeatures probe = { .cmd = ETHTOOL_GFEATURES, .size = 0 };
	struct ethtool_gfeatures *get = NULL;
	struct ethtool_sfeatures *set = NULL;
	int fd, bit, before = -1;
	__u32 words, word, mask;

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	bit = feature_bit(fd, device, "rx-gro-list");
	/* The kernel answers with its number of feature words; SFEATURES
	 * needs exactly that many. */
	if (bit < 0 || ethtool(fd, device, &probe) != 0 || (__u32)bit / 32 >= probe.size)
		goto out;
	words = probe.size;
	word = (__u32)bit / 32;
	mask = 1U << (bit % 32);
	get = calloc(1, sizeof(*get) + words * sizeof(get->features[0]));
	if (!get)
		goto out;
	get->cmd = ETHTOOL_GFEATURES;
	get->size = words;
	if (ethtool(fd, device, get) != 0 || !(get->features[word].available & mask))
		goto out;
	before = !!(get->features[word].active & mask);
	if (before == want)
		goto out;
	set = calloc(1, sizeof(*set) + words * sizeof(set->features[0]));
	if (!set) {
		before = -1;
		goto out;
	}
	set->cmd = ETHTOOL_SFEATURES;
	set->size = words;
	set->features[word].valid = mask;
	set->features[word].requested = want ? mask : 0;
	/* Read back: the kernel may keep a feature as it was. */
	if (ethtool(fd, device, set) < 0 || ethtool(fd, device, get) != 0 ||
	    !!(get->features[word].active & mask) != want)
		before = -1;
out:
	free(set);
	free(get);
	close(fd);
	return before;
}

/*
 * The device whose GRO joins the attachment's packets, into name: LOWER if
 * given, else the device; then from a VLAN down to its parent, since a VLAN's
 * frames are joined on the parent before the VLAN device sees them. Returns
 * its ifindex, or 0 when a device is gone.
 */
static unsigned int gro_device(const struct attachment *attachment, char name[IF_NAMESIZE])
{
	int depth, iflink;

	snprintf(name, IF_NAMESIZE, "%s", attachment->lower ? attachment->lower : attachment->device);
	for (depth = 0; depth < 4 && is_vlan(name); depth++) {
		iflink = sysfs_number(name, "iflink");
		if (iflink <= 0 || !if_indextoname((unsigned int)iflink, name))
			return 0;
	}
	return if_nametoindex(name);
}

/* With -g: rx-gro-list off for a newly attached device. A device below it
 * that this loader turned off already stays recorded, so a PPPoE reconnect
 * does not lose it. */
static void turn_off_gro_list(const struct attachment *attachment)
{
	const char *device = attachment->device;
	char name[IF_NAMESIZE], via[IF_NAMESIZE + 8] = "";
	unsigned int ifindex = gro_device(attachment, name);
	int i, slot = -1, before;

	if (!ifindex) {
		printf("%s: the device below is gone; rx-gro-list not changed\n", device);
		return;
	}
	if (strcmp(name, device) != 0)
		snprintf(via, sizeof(via), " for %s", device);
	for (i = 0; i < MAX_DEVICES && slot < 0; i++)
		if (strcmp(turned_off[i].name, name) == 0)
			slot = i;
	for (i = 0; i < MAX_DEVICES && slot < 0; i++)
		if (!turned_off[i].name[0])
			slot = i;
	before = slot < 0 ? -1 : set_gro_list(name, 0);
	if (before == 0)
		return; /* off already: by this loader, or by the user (left off at exit) */
	if (before < 0) {
		printf("%s: rx-gro-list cannot be turned off%s; DSCP is restored only on the "
		       "first packet of each fraglist GRO batch\n", name, via);
		return;
	}
	snprintf(turned_off[slot].name, sizeof(turned_off[slot].name), "%s", name);
	turned_off[slot].ifindex = ifindex;
	printf("%s: rx-gro-list turned off%s\n", name, via);
}

/* At exit: back on where this loader turned it off, if the device is the same. */
static void restore_gro_list(void)
{
	int i;

	for (i = 0; i < MAX_DEVICES; i++) {
		const char *name = turned_off[i].name;

		if (name[0] && if_nametoindex(name) == turned_off[i].ifindex &&
		    set_gro_list(name, 1) == 0)
			printf("%s: rx-gro-list turned back on\n", name);
	}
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

static void detach(struct attachment *attachment)
{
	bpf_link__destroy(attachment->restore);
	bpf_link__destroy(attachment->learn);
	attachment->restore = attachment->learn = NULL;
	attachment->ifindex = 0;
}

static int attach(struct bpf_object *object, struct attachment *attachment, unsigned int ifindex)
{
	const char *device = attachment->device;
	int type = sysfs_number(device, "type"); /* ARPHRD_* */
	int ethernet = type == ARPHRD_ETHER;
	struct bpf_program *learn, *restore;

	if (type < 0)
		return -1; /* removed again meanwhile; the next link change retries */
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
	attachment->ifindex = ifindex;
	printf("attached to %s (%s)\n", device,
		ethernet ? "ethernet" : "no link-layer header");
	if (disable_gro_list)
		turn_off_gro_list(attachment);
	return 0;
}

/* Brings each device's attachment in line with the kernel: attach a device
 * that appeared or was recreated (new ifindex), drop the links of one that
 * is gone. Returns the number of devices attached. */
static int synchronize(struct bpf_object *object, struct attachment *attachments, int count)
{
	int i, attached = 0;

	for (i = 0; i < count; i++) {
		struct attachment *attachment = &attachments[i];
		unsigned int ifindex = if_nametoindex(attachment->device);

		if (!ifindex) {
			if (attachment->ifindex || !attachment->reported_missing)
				printf("%s: no such device; attached when it appears\n",
				       attachment->device);
			attachment->reported_missing = 1;
			detach(attachment);
			continue;
		}
		attachment->reported_missing = 0;
		if (ifindex != attachment->ifindex) {
			detach(attachment);
			attach(object, attachment, ifindex);
		}
		if (attachment->ifindex)
			attached++;
	}
	return attached;
}

/* Link notifications only; any of them triggers a synchronize. */
static int open_rtnetlink(void)
{
	struct sockaddr_nl address = { .nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK };
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);

	if (fd < 0)
		return -1;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Reads every pending notification. Returns 0 when drained; an overrun
 * (ENOBUFS) also counts as drained, since a synchronize follows anyway. */
static int drain(int fd)
{
	char buffer[8192];

	for (;;) {
		ssize_t length = recv(fd, buffer, sizeof(buffer), 0);

		if (length >= 0)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)
			return 0;
		if (errno != EINTR)
			return -1;
	}
}

/* Follows link changes until SIGTERM or SIGINT; SIGHUP is ignored. */
static int follow_links(struct bpf_object *object, struct attachment *attachments, int count,
			int netlink)
{
	sigset_t stop_signals;
	struct pollfd fds[2];
	int signals;

	signal(SIGHUP, SIG_IGN);
	sigemptyset(&stop_signals);
	sigaddset(&stop_signals, SIGTERM);
	sigaddset(&stop_signals, SIGINT);
	sigprocmask(SIG_BLOCK, &stop_signals, NULL);
	signals = signalfd(-1, &stop_signals, SFD_CLOEXEC);
	if (signals < 0) {
		fprintf(stderr, "dscp-restore: signalfd: %s\n", strerror(errno));
		return -1;
	}
	fds[0] = (struct pollfd){ .fd = netlink, .events = POLLIN };
	fds[1] = (struct pollfd){ .fd = signals, .events = POLLIN };
	for (;;) {
		if (poll(fds, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "dscp-restore: poll: %s\n", strerror(errno));
			break;
		}
		if (fds[1].revents)
			break;
		if (fds[0].revents) {
			if (drain(netlink) != 0) {
				fprintf(stderr, "dscp-restore: rtnetlink: %s\n", strerror(errno));
				break;
			}
			synchronize(object, attachments, count);
		}
	}
	close(signals);
	return 0;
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
	long value;
	int count, attached, netlink = -1;
	int option, i;

	/* Line-buffered, so procd logs each message as it is printed. */
	setvbuf(stdout, NULL, _IOLBF, 0);

	while ((option = getopt(argc, argv, "co:n:w:g:")) != -1) {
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
		case 'g':
			if (parse_number(optarg, 0, 1, &value) != 0) {
				fprintf(stderr, "dscp-restore: disable_gro_list '%s' is not 0 or 1\n",
					optarg);
				return 2;
			}
			disable_gro_list = (int)value;
			break;
		default:
			usage();
			return 2;
		}
	}
	/* The check attaches only for a moment: it leaves devices alone. */
	if (check_only)
		disable_gro_list = 0;
	count = argc - optind;
	if (count < 1 || count > MAX_DEVICES) {
		usage();
		return 2;
	}
	for (i = 0; i < count; i++) {
		const char *arg = argv[optind + i], *slash = strchr(arg, '/');

		/* A device name cannot hold '/'. A copy, so ps still shows the
		 * argument as given. */
		if (slash == arg || (slash && !slash[1]) || !arg[0]) {
			usage();
			return 2;
		}
		attachments[i].device = slash ? strndup(arg, (size_t)(slash - arg)) : arg;
		attachments[i].lower = slash ? slash + 1 : NULL;
		if (!attachments[i].device) {
			fprintf(stderr, "dscp-restore: out of memory\n");
			return 1;
		}
	}

	object = bpf_object__open_file(object_path, NULL);
	if (!object) {
		fprintf(stderr, "dscp-restore: open %s: %s\n", object_path, error_text(errno));
		return 1;
	}
	flows = bpf_object__find_map_by_name(object, DSCP_FLOWS_MAP);
	if (!flows || bpf_map__set_max_entries(flows, (unsigned int)max_flows) != 0 ||
	    set_config(object, check_only ? 0 : (unsigned char)wash_unmatched) != 0) {
		fprintf(stderr, "dscp-restore: %s does not match this loader\n", object_path);
		bpf_object__close(object);
		return 1;
	}
	if (bpf_object__load(object) != 0) {
		fprintf(stderr, "dscp-restore: load %s: %s\n", object_path, error_text(errno));
		bpf_object__close(object);
		return 1;
	}

	/* Subscribed before the first scan, so no change in between is missed. */
	if (!check_only) {
		netlink = open_rtnetlink();
		if (netlink < 0) {
			fprintf(stderr, "dscp-restore: rtnetlink: %s\n", strerror(errno));
			bpf_object__close(object);
			return 1;
		}
	}
	attached = synchronize(object, attachments, count);
	if (check_only && attached == 0) {
		bpf_object__close(object);
		return 1;
	}

	if (!check_only) {
		printf("running (max_flows %ld, wash_unmatched %ld, disable_gro_list %d)\n",
		       max_flows, wash_unmatched, disable_gro_list);
		follow_links(object, attachments, count, netlink);
		close(netlink);
	}

	for (i = 0; i < count; i++)
		detach(&attachments[i]);
	restore_gro_list();
	bpf_object__close(object);
	return 0;
}
