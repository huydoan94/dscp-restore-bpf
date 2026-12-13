# dscp-restore-bpf

An OpenWrt package that gives download packets the DSCP mark their connection uses on upload. Two small eBPF programs on the WAN device do the work, and you configure it in UCI. The package, service and UCI config are named `dscp-restore`.

Many upstream networks overwrite or clear DSCP on traffic coming in from the internet. Your LAN, Wi-Fi (WMM) and SQM/CAKE then lose the priorities your own devices or firewall rules set on the way out. dscp-restore remembers the DSCP of each outgoing connection and writes it back on the replies.

## How it works

```text
upload    LAN → NAT → WAN egress ── dscp_learn ──▶ flow map[5-tuple] = DSCP
download  WAN ingress ── dscp_restore ── flow map[reply tuple] ──▶ DSCP restored
          → SQM ingress (IFB), if any → conntrack / de-NAT → LAN
```

- Both programs are attached with **tcx**, which runs before classic tc filters. SQM's ingress redirect therefore already sees the restored DSCP. It works with SQM running, stopped or not installed.
- Flows live in an LRU hash map keyed by protocol, addresses and ports. Only connections with a non-zero upload DSCP are stored. When the map is full, the least recently used flows are evicted first.
- Download packets with no stored flow get DSCP 0 by default, which clears whatever the upstream network set. Set `wash_unmatched` to `0` to keep their DSCP as it arrived.
- ECN bits are never touched. The programs never drop or redirect a packet. The worst a bug can do is leave a DSCP value wrong.
- Covered: IPv4 and IPv6, TCP and UDP, first fragments. It runs on Ethernet WANs and on devices with no link-layer header, such as PPPoE (`pppoe-wan`), WireGuard and tun.
- A small libbpf loader runs as a procd service. It holds the program links and pins nothing. It also follows link changes over rtnetlink, so a WAN device that is recreated, such as on a PPPoE reconnect, is attached again without restarting and without losing the flow map.

It replaces the common `ctinfo` setup: an nftables chain that stores DSCP in the conntrack mark, plus SQM's `layer_cake_ct.qos`. In one measurement on an x86_64 test VM, dscp-restore used about 2.6 times less CPU per second of traffic than that setup. The full design is in [docs/design.md](docs/design.md).

## Requirements

- OpenWrt with Linux 6.6 or newer, for tcx. Kernel 6.12 is used from OpenWrt 25.12. It needs `CONFIG_BPF_SYSCALL` and `CONFIG_NET_XGRESS`, which are on in OpenWrt's generic config. No kernel BTF and no `kmod-sched-bpf` are needed.
- `libbpf` (installed as a dependency).
- To build it: an OpenWrt SDK or source tree with the BPF toolchain (`llvm-bpf`).

Tested on an x86_64 OpenWrt snapshot VM. Packages have been built for x86_64 (snapshot) and for `aarch64_cortex-a53` (25.12, filogic).

## Build

Each release has prebuilt packages for every OpenWrt 25.12 architecture, built by GitHub Actions from the 25.12 SDK ([.github/workflows/build.yml](.github/workflows/build.yml)). A change of `PKG_VERSION` or `PKG_RELEASE` on `main`, or a `v*` tag, builds them and publishes the release.

To build it yourself, clone this repository into `package/dscp-restore-bpf` of an OpenWrt SDK or source tree. The SDK ships the BPF toolchain, and libbpf comes from the base feed:

```sh
git clone <repository URL> package/dscp-restore-bpf
make defconfig
make package/dscp-restore/compile V=s
```

The package appears under `bin/packages/<arch>/`. It is an `.apk` on 25.12 and later, and an `.ipk` on older releases.

## Install and enable

Download the package for your router's architecture from the latest release (`opkg print-architecture` or `apk --print-arch` shows it), or build it, and copy it to the router. Then run:

```sh
apk add --allow-untrusted /tmp/dscp-restore-*.apk   # 25.12 and later
# opkg install /tmp/dscp-restore_*.ipk              # older releases

uci set dscp-restore.wan.enabled='1'
uci set dscp-restore.wan.interface='wan'    # your netifd WAN interface name
uci commit dscp-restore
/etc/init.d/dscp-restore enable
/etc/init.d/dscp-restore restart
```

Check that it is running:

```sh
logread -e dscp-restore
# attached to wan (ethernet)
# running (max_flows 4096, wash_unmatched 1, disable_gro_list 0)
```

If the interface is not up yet, the service logs why it is waiting, for example `waiting for wan: down` or `waiting for wan: coming up`. It attaches when the interface comes up.

## Configuration

`/etc/config/dscp-restore`:

```text
config globals 'globals'
	option max_flows '4096'       # flow map size, 64-65536
	option wash_unmatched '1'     # 1: download packets of unknown flows get DSCP 0
	                              # 0: they keep the DSCP they arrived with
	option disable_gro_list '0'   # 1: turn off fraglist GRO where the WAN's packets are joined

config interface 'wan'            # one section per WAN
	option enabled '0'            # shipped disabled
	option interface 'wan'        # netifd interface name, not a device name
```

- Add one `interface` section for each WAN. All of them share one flow map.
- Apply changes with `/etc/init.d/dscp-restore reload`. A restart empties the flow map, and flows are learnt again from their next upload packet.
- **Fraglist GRO:** OpenWrt turns fraglist GRO (`rx-gro-list`) on for every device. With it on, the kernel joins forwarded download packets into a list behind the first one, the programs see only the first packet's header, and splitting the list again gives the others back their own header. Only the first packet of each batch then gets the restored DSCP: about 6 % of a TCP download in a test with GRO on the WAN. GRO runs on the device that receives the frames: the WAN device itself (Ethernet port, DSA port, WireGuard), the parent of a VLAN (`wan.35` → `wan`), or for PPPoE the Ethernet below it (OpenWrt merges PPPoE packets there), down through its VLAN too. Check that device with `ethtool -k <device> | grep rx-gro-list`. `option disable_gro_list '1'` turns it off on that device while dscp-restore is attached (ordinary GRO stays on), again after the WAN device is recreated, and turns it back on at stop where dscp-restore was the one to turn it off. The log names it: `eth1: rx-gro-list turned off for pppoe-wan`. It is off by default because it changes a device setting; measure the forwarding cost on your router.
- dscp-restore only puts back what was set on upload. Set the upload DSCP yourself, with firewall rules, qosify or your applications.

### Migrating from a ctinfo setup

Make these changes together:

1. Switch SQM from `layer_cake_ct.qos` to `layer_cake.qos` (or `piece_of_cake.qos`).
2. Remove the nftables chain that copies DSCP into the conntrack mark.
3. Enable dscp-restore.

While a `ctinfo` filter is still on the device, it overwrites the restored DSCP. The service logs a warning when it finds one.

## Limits

- Later fragments of a packet carry no ports, so they are not matched. The packet joined by conntrack still gets the first fragment's DSCP. SQM sees the fragments one by one, so later fragments are queued by their own DSCP.
- IPv6 packets with extension headers, other than a single fragment header, are not matched.
- Connections opened from the internet have nothing learnt until your side sends a packet with a non-zero DSCP. Until then they get DSCP 0, or keep their own with `wash_unmatched 0`.
- When the map is full, the replies of evicted flows get DSCP 0 until their next upload packet.
- With fraglist GRO on (OpenWrt's default) only the first packet of each GRO batch is restored; see `disable_gro_list` above. If the loader crashes while it has turned `rx-gro-list` off, the setting stays off until the next stop of a loader that turned it off, or a reboot. A WAN on a bridge (for example `br-wan`) is not followed to its ports, where GRO runs, so the option does not help there.

## Debugging

`bpftool` is not a dependency, but it helps:

```sh
bpftool net show dev wan              # attached programs
bpftool map dump name dscp_flows      # stored flows
```

## Development

| Path | Contents |
| --- | --- |
| `src/` | BPF programs, loader and shared header |
| `files/` | init script, default UCI config, hotplug script |
| `tests/` | `BPF_PROG_TEST_RUN` case generator and runner, live test bed |
| `tools/` | development build, VM test run, built package check |

```sh
OPENWRT_SDK=/path/to/sdk ARCH=x86_64 sh tools/build.sh   # object and loader
DSCP_VM=root@<test-vm> sh tools/vm-prog-test.sh          # program test cases on a VM
OPENWRT_SDK=/path/to/sdk sh tools/check-apk.sh <package.apk>
```

The VM test needs `bpftool` on the VM. It refuses to run while the service is running there. `tests/vm-live.sh` changes the network, firewall and SQM setup of the machine it runs on, so use it only on a disposable test VM.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
