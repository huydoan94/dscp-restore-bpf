# dscp-restore: design

An OpenWrt package that gives download packets the DSCP of their connection's upload packets, using two tcx eBPF programs and one shared map on the WAN device. It works with or without SQM.

## Problem

Many upstream networks overwrite DSCP on download traffic, often with one value for everything. The usual OpenWrt fix carries the upload DSCP to the download side through the conntrack mark:

| Direction | Usual mechanism | Per-packet cost |
| --- | --- | --- |
| Upload | nftables postrouting chain storing DSCP in ct mark bits 0–5 | rule walk per packet |
| Download | SQM `ingress` qdisc + `ctinfo dscp` action before the IFB redirect | conntrack lookup per packet; only works while SQM runs |

dscp-restore replaces both with a BPF map keyed by the 5-tuple:

```text
upload   LAN → (SNAT) → wan egress  ── dscp_learn ──▶ map[flow] = DSCP
download wan ingress ── dscp_restore ── map[reversed flow] ▶ DSCP (miss = 0)
                     → tc ingress filters (SQM mirred → IFB) → conntrack/de-NAT → LAN
```

On the WAN device, upload packets are already source-NATed and download packets are not yet de-NATed, so both directions see the same tuple.

## Behaviour

1. A download packet gets the DSCP of its connection's last upload packet.
2. No stored value → DSCP 0 (clears whatever the upstream network set); `wash_unmatched '0'` keeps it instead.
3. ECN bits are never changed.
4. Works with SQM stopped: LAN and Wi-Fi see the restored DSCP, not the upstream network's (Wi-Fi maps DSCP to its WMM access categories).
5. Configured per netifd interface in UCI; no device names.

## Programs

| Program | Attach | Action |
| --- | --- | --- |
| `dscp_learn` | tcx egress, Ethernet WAN | read DSCP; insert when non-zero and absent, update when an entry exists and differs (including back to 0) |
| `dscp_restore` | tcx ingress, Ethernet WAN | look up the reversed tuple; set DSCP to the stored value, 0 on a miss |
| `dscp_learn_l3`, `dscp_restore_l3` | same, devices without an Ethernet header (PPPoE `pppoe-wan`, WireGuard, tun) | same; L3 protocol from `skb->protocol` |

The loader picks the variant per device from `/sys/class/net/<dev>/type` (1 = Ethernet, anything else = no link-layer header). tcx (kernel 6.6+) runs before classic `ingress`/`clsact` filters on the same hook, so SQM's redirect sees the restored DSCP and SQM can start or stop at any time. Both programs always return `TCX_NEXT`: a bug can leave DSCP wrong but cannot drop or redirect traffic.

## Map

`BPF_MAP_TYPE_LRU_HASH` named `dscp_flows`, `max_flows` entries (default 4096, set by the loader before load), not pinned: it lives as long as the loader. One map serves every attached device. Value: one `__u8` DSCP. Key (40 bytes, no holes), as the upload packet sees the flow:

```c
struct flow_key {
    __u8  family;      /* AF_INET or AF_INET6 */
    __u8  proto;       /* IPPROTO_TCP / IPPROTO_UDP */
    __u16 pad;
    __be32 saddr[4];   /* IPv4 in saddr[0], rest zero */
    __be32 daddr[4];
    __be16 sport;
    __be16 dport;
};
```

## Packet handling

| Case | Upload (learn) | Download (restore) |
| --- | --- | --- |
| IPv4/IPv6 TCP, UDP | learn | restore |
| first fragment (IPv4 offset 0; IPv6 fragment header with offset 0 right after the fixed header) | learn | restore |
| one 802.1Q/802.1ad tag inline | skipped | skipped |
| two tags inline | not matched | DSCP 0 (kept with `wash_unmatched 0`) |
| ICMP, other protocols, later fragments, other IPv6 extension headers | no learn | DSCP 0 (kept with `wash_unmatched 0`) |
| non-IP | untouched | untouched |

- IPv4: IHL-aware; rewrite the top 6 bits of TOS, fix the header checksum with `bpf_l3_csum_replace` on the 16-bit word holding TOS.
- IPv6: fixed header, plus one fragment header directly after it; rewrite DSCP bits 6–11 of the first 16-bit word; no header checksum, but the write passes `BPF_F_RECOMPUTE_CSUM` so `skb->csum` stays right for `CHECKSUM_COMPLETE` packets (otherwise the stack reports a hardware checksum fault).
- Fragments: tcx sees them one by one, before conntrack's defragmentation in prerouting. The packet joined there takes the first fragment's DSCP, so a fragmented download packet reaches the LAN with the restored DSCP. SQM's IFB also sees the fragments separately: later fragments go to the tin of DSCP 0 (or of the DSCP they arrived with).
- Fraglist GRO: OpenWrt's `hack-6.12/600-net-enable-fraglist-GRO-by-default.patch` turns `NETIF_F_GRO_FRAGLIST` on for every device. Forwarded TCP (no local socket, `tcp4_check_fraglist_gro`) and UDP then reach tcx as one skb with the other packets on its `frag_list`. The programs rewrite the first packet's header only; `skb_segment_list` later copies just the MAC header from the first packet and fixes addresses and ports for NAT, so every other packet keeps the DSCP it arrived with. No BPF helper reaches `frag_list` packets. GRO runs on the device that receives the frames, and the fraglist check reads that device's features (`skb->dev`, `tcp_offload.c`): a DSA port's frames are joined on the port (`gro_cells` in `net/dsa/tag.c`), a VLAN's on its parent before `vlan_do_receive` switches the device, and PPPoE's on the Ethernet below (OpenWrt's `pending-6.12/650-net-pppoe-implement-GRO-support.patch`). With `disable_gro_list '1'` (`-g 1`) the loader turns `rx-gro-list` off (`ETHTOOL_SFEATURES`) on that device for each attached one: LOWER when given (`DEVICE/LOWER`; the init script passes netifd's `device` for proto `pppoe`, since the kernel does not link a PPP device to its Ethernet), then from a VLAN (`DEVTYPE=vlan`) down `iflink` to its parent. It does so again when the attached device is recreated, keeps a list of the devices (name and ifindex) it turned off, so the Ethernet below a reconnecting PPPoE stays on that list, and at exit turns those back on that still have the same ifindex; one it found off stays off. A bridge is not followed to its ports. Ordinary GRO stays on: its segments copy the first packet's IP header, restored DSCP included. The check run (`-c`) leaves devices alone.
- No write when the packet already carries the target DSCP.
- Writes go through `bpf_skb_store_bytes` (and `bpf_l3_csum_replace`), not direct packet stores: a direct store makes the verifier prefix the program with an un-clone of every packet (a copy when, for example, a capture is running) that returns `TC_ACT_SHOT` if it fails. The helpers un-clone only when writing and fail without dropping.

## Build

- Package Makefile includes `$(INCLUDE_DIR)/bpf.mk` for the LLVM BPF toolchain (`CONFIG_BPF_TOOLCHAIN_*`), and builds `src/` with the toolchain's own uapi headers. Unlike qosify it needs no `bpf-headers` (kernel source): no BTF relocation, CO-RE or `vmlinux.h`; direct packet access only. The few libbpf definitions used are in `src/bpf_defs.h`. The toolchain's uapi headers belong to the target CPU, and its `asm/byteorder.h` picks the byte order from CPU macros that clang does not define for BPF (MIPS stops with `#error`, big-endian ARM gets the little-endian bitfield order). `src/bpf-include/asm/byteorder.h` replaces it for the BPF object only and takes the byte order from the compiler: `BPF_TARGET` from `bpf.mk` is `bpfeb` on big-endian targets.
- Object ships at `/lib/bpf/dscp-restore.o` (read-only image, as qosify does); the loader at `/usr/sbin/dscp-restore`, linked against libbpf.
- Kernel: `CONFIG_BPF_SYSCALL`, `CONFIG_NET_XGRESS` (both `=y` in OpenWrt's generic 6.12 config). No `cls_bpf` / `kmod-sched-bpf`.
- bpffs: mounted at `/sys/fs/bpf` by base-files `/etc/init.d/boot`.

## Configuration and service

```text
/etc/config/dscp-restore
  config globals 'globals'
    option max_flows '4096'       # 64-65536
    option wash_unmatched '1'     # 1: unmatched downloads get DSCP 0; 0: keep theirs
    option disable_gro_list '0'   # 1: rx-gro-list off where attached devices' packets are joined
  config interface 'wan'          # one section per WAN
    option enabled '0'            # shipped disabled
    option interface 'wan'        # netifd interface name
```

```text
init script: each enabled section's netifd interface → device (network_get_device:
             wan, eth0, pppoe-wan …), for proto pppoe also its Ethernet
             (network_get_physdev) as DEVICE/LOWER; an interface not up yet is waited for
  → one procd instance: /usr/sbin/dscp-restore -n MAX_FLOWS -w 0|1 -g 0|1 DEVICE[/LOWER]...
loader: open /lib/bpf/dscp-restore.o → set max_flows, wash_unmatched (.rodata) → load
  → per device: bpf_program__attach_tcx learn (egress) + restore (ingress) → hold links
  → rtnetlink link changes: a device gone, back or recreated under the same name
    (e.g. PPPoE reconnect) is attached again; the flow map is kept
  → SIGTERM: destroy links and exit; a crash also drops them (procd respawns)
/etc/hotplug.d/iface/50-dscp-restore: ifup of a configured interface → reload
  (procd restarts the loader only when its device list changed: an interface
  that was not up before, or a new device name)
```

- Waiting for interfaces: an interface without a device is left out and logged as `daemon.info` with the reason: `not known to netifd yet` (boot, or a wrong name), `coming up` (netifd still setting it up, such as PPPoE dialling or DHCP), `down`, or `device <dev> not present yet`. With none up the service starts no instance (`not started yet: no configured interface is up`). Each `ifup` of a configured interface restarts the service, which then attaches to every interface that is up. A device removed between the lookup and the attach is waited for too; the others are started. Once running, the loader itself re-attaches a device that disappears and comes back under the same name.
- Config changes apply with `reload` or `reload_config` (procd restarts the instance when its arguments change). OpenWrt's `reload_config` only signals configs already in its RAM baseline (`/var/run/config.md5`), so the first change after a fresh `apk add` needs `/etc/init.d/dscp-restore restart` (or a second `reload_config`, or a reboot); true of any package installed at runtime. A restart empties the map; flows are learnt again from their next upload packet.
- The init script logs a warning when a `ctinfo` filter is on a device: it would overwrite the restored DSCP.
- Before starting the instance, the init script runs `dscp-restore -c` (option checks, load, test attach and detach). A failure is logged once as `daemon.err` and no instance is created, so a permanent error (bad option, program rejected by the kernel, no device attachable) does not make procd restart the loader in a loop. A running loader that crashes is respawned. The check runs with `wash_unmatched` off, so its restore program, attached for a moment next to a running one, rewrites nothing.
- Runtime dependency: `libbpf` (pulls `libelf`). No bpftool; it is useful for debugging (`bpftool map dump name dscp_flows`, `bpftool net show dev wan`).
- BusyBox ash only; no runtime writes to flash.

## Migrating from a ctinfo setup

Switch SQM to the stock `layer_cake.qos` (or `piece_of_cake.qos`) in the same change, and remove the nftables chain that stores DSCP in the ct mark. With `ctinfo` still active, it overwrites the restored DSCP with the old mark.

## Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| Small CPU gain | CAKE's own work is unchanged | measure before/after at the same shaped rate |
| LRU pressure | evicted flows' replies get DSCP 0 | only marked flows stored; 4096 entries |
| Stale entries | a reused tuple inherits an old DSCP | low impact; optional timestamp later |
| GRO/GSO super-packets | ordinary GRO: one header rewrite for many segments; fraglist GRO (OpenWrt default): only the first packet restored | ordinary GRO segments share the header; `disable_gro_list '1'` turns fraglist GRO off where the WAN's packets are joined (WAN device, VLAN parent, Ethernet below PPPoE) |
| flow offloading | software (`flow_offloading`), PPPoE WAN: fw4 hooks the flowtable on the Ethernet below the PPPoE device, offloaded connections bypass it (measured 3 of 42930 restored); Ethernet and VLAN WANs: tcx runs before the flowtable on the same device, 100 %; hardware (`flow_offloading_hw`): offloaded packets never reach the CPU | documented: turn offloading off, or software offloading only on a non-PPPoE WAN |
| Something else using ct mark bits 0–5 | nothing writes them any more | check before migrating |

## Tasks

| # | Task | Done when |
| --- | --- | --- |
| 1 | BPF toolchain | object builds with an SDK's `llvm-bpf` and lists its sections ✔ (x86_64 snapshot and filogic 25.12 SDKs) |
| 2 | `src/dscp-restore.bpf.c` | compiles with `-O2 -g -target bpf -Wall -Wextra -Werror` ✔ |
| 3 | `BPF_PROG_TEST_RUN` cases on the test VM (`tools/vm-prog-test.sh`) | all cases pass; programs load without verifier complaints ✔ (28/28, x86_64 snapshot VM, kernel 6.18; 6.12 not yet checked) |
| 4 | Load by hand on the test VM, live NATed traffic (`tests/vm-live.sh`) | LAN side sees restored DSCP with and without SQM ✔ (v4/v6 TCP, v4 UDP; SQM tins; start order) |
| 5 | Package: Makefile, loader, init, UCI config, hotplug | ✔ builds with `NO_DEPS=1` for x86_64 (snapshot) and filogic aarch64_cortex-a53 (25.12 tree, libbpf 1.6.2) (11.6 KB apk, 35 KB installed, depends `libbpf1`, `libc`); `apk add` on the VM, configure by UCI, traffic restored, `apk del` leaves nothing running |
| 6 | Service lifecycle on the VM | ✔ UCI `wash_unmatched` and `max_flows`; crash → detached, then respawned; ifup and device recreation re-attach; SQM restart and service restart in any order; two WANs; stop leaves no program, map or link; start with WAN down, attach on ifup |
| 7 | L3 variants live (PPPoE WAN on the VM: netifd `proto pppoe`, `pppoe-server` in the peer namespace; `tests/vm-live.sh pppoe-on`) | ✔ init resolves the interface to `pppoe-drwan` (type 512), L3 programs attached; EF/0 for IPv4 TCP/UDP and IPv6 TCP; PPPoE reconnect re-attaches; SQM on the PPP device puts EF in Voice. WireGuard and tun (type 65534): see task 10 |
| 8 | Waiting for interfaces (VM, `build/wait-test/`) | ✔ interface down at start: waits, attaches on ifup, traffic restored; unknown interface name: waits; second WAN without its device: first WAN attached, second on device creation; PPPoE dialling: waits (`coming up`), attaches when the server answers, traffic restored; no errors logged; kernel log clean |
| 9 | Re-attach without restart (rtnetlink in the loader; hotplug `reload`) | ✔ on the VM (`build/relink-test/`): ifup with nothing changed keeps the loader; WAN veth recreated and PPPoE reconnect (new ifindex) re-attached by the same loader, flow map kept, traffic restored; second WAN coming up restarts it with both devices; 15 checks during a download: no packet rewritten to 0; kernel log clean |
| 10 | tun, WireGuard and fraglist GRO (VM on OpenWrt 25.12.6, kernel 6.12.112; `build/tun-wg-test/`, `build/gro-list-test/`) | ✔ 28/28 program cases on 6.12; tun (socat): 100 % restored, re-attach after recreation; WireGuard and an Ethernet WAN doing GRO on MTU-size frames: with fraglist GRO on only the first packet of each batch restored (about 1/3 and 6 %); `disable_gro_list '1'`: 100 %, re-applied after device recreation, restored at stop, left alone when already off and by the check run; on the VM rx-gro-list off cost no extra CPU at 300 Mbit/s |
| 11 | `disable_gro_list` on the device where GRO runs: PPPoE, VLAN, PPPoE over VLAN; start before the WAN settles (VM on OpenWrt 25.12.6; `build/boot-test/`, `build/pppoe-fix-test/`) | ✔ reboot, WAN down at start, PPPoE dialling at start: applied once the WAN is up, kept through ifdown/ifup, link flap and PPPoE reconnects, restored at stop; 0.1.4 turned off only pppoe-X or the VLAN device, where it has no effect (about 6 % restored, measured); now the Ethernet below PPPoE and a VLAN's parent: 100 %; plain Ethernet and WireGuard unchanged |
| 12 | fw4 software flow offloading (VM on OpenWrt 25.12.6; `build/offload-test/`) | ✔ Ethernet and VLAN WANs: 100 % restored with offloading on; PPPoE: 3/42930 (IPv4), 4/48111 (IPv6), since the flowtable sits on the Ethernet below; documented |
