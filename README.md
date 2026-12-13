# dscp-restore-bpf

dscp-restore keeps the priority marks of your traffic intact on the way back in.

Your devices and firewall rules can mark outgoing traffic with a priority (called DSCP): for example video calls as "urgent" and downloads as "background". Most internet providers wipe or change these marks on the traffic coming back to you. Your Wi-Fi, LAN and SQM (CAKE) then can't tell the replies of a video call from a big download.

dscp-restore remembers the mark of each outgoing connection and puts it back on the replies, before SQM and your Wi-Fi see them. It's an OpenWrt package; the package, service and settings are named `dscp-restore`.

## Install

You need OpenWrt 25.12 or newer and SSH access to your router.

**1. Find your router's architecture.** On the router:

```sh
apk --print-arch
```

It prints something like `aarch64_cortex-a53` or `mipsel_24kc`.

**2. Download the package.** On this repository's **Releases** page, download the file that starts with that name, for example `aarch64_cortex-a53_dscp-restore-0.1.6-r1.apk`.

**3. Copy it to the router.** From your computer (replace the file name and the router address):

```sh
scp -O aarch64_cortex-a53_dscp-restore-0.1.6-r1.apk root@192.168.1.1:/tmp/
```

**4. Install it.** On the router:

```sh
apk add --allow-untrusted /tmp/*dscp-restore-*.apk
```

This also installs `libbpf1`, which it needs.

**5. Turn it on.** It is installed switched off. `wan` is the name of your internet interface, as shown in LuCI under Network → Interfaces (it's `wan` on most routers, also with PPPoE):

```sh
uci set dscp-restore.wan.enabled='1'
uci set dscp-restore.wan.interface='wan'
uci set dscp-restore.globals.disable_gro_list='1'
uci commit dscp-restore
/etc/init.d/dscp-restore enable
/etc/init.d/dscp-restore restart
```

`disable_gro_list` is needed on most OpenWrt 25.12 routers; see [Fraglist GRO](#fraglist-gro) below.

**6. Check that it runs:**

```sh
logread -e dscp-restore
```

You should see lines like these:

```text
attached to wan (ethernet)
wan: rx-gro-list turned off
running (max_flows 4096, wash_unmatched 1, disable_gro_list 1)
```

If your internet isn't up yet, it says why it is waiting (for example `waiting for wan: coming up`) and starts by itself once it is up.

### Upgrade and uninstall

- **Upgrade:** install the new file the same way (steps 2–4). Your settings are kept.
- **Uninstall:** `apk del dscp-restore`

### Before you start: something has to set the marks

dscp-restore only puts back marks that were set on the way out. If nothing on your network marks traffic, there is nothing to restore. Marks can come from your apps (many video call apps set them), from firewall rules, or from a package like qosify.

## Do you need it?

Probably yes, if you use SQM with a priority mode (CAKE `diffserv4` or similar), or Wi-Fi priorities (WMM), and your provider clears the marks on incoming traffic. Most do.

It also replaces the older `ctinfo` setup (an nftables rule that stores the mark in the connection tracker, plus SQM's `layer_cake_ct.qos`). In one measurement on a test VM, dscp-restore used about 2.6 times less CPU than that setup. To switch, make these changes together:

1. Switch SQM from `layer_cake_ct.qos` to `layer_cake.qos` (or `piece_of_cake.qos`).
2. Remove the nftables rule that copies DSCP into the connection mark.
3. Turn on dscp-restore.

While the old `ctinfo` filter is still active, it overwrites the restored marks. dscp-restore logs a warning when it finds one.

## Settings

All settings are in `/etc/config/dscp-restore`. After a change, run `/etc/init.d/dscp-restore reload`.

```text
config globals 'globals'
	option max_flows '4096'        # how many connections to remember (64-65536)
	option wash_unmatched '1'      # 1: unknown incoming traffic gets mark 0
	                               # 0: it keeps whatever mark it arrived with
	option disable_gro_list '0'    # 1: turn off fraglist GRO (recommended, see below)

config interface 'wan'             # one section per internet connection
	option enabled '0'
	option interface 'wan'         # interface name from LuCI, not a device name
```

- With more than one internet connection, add an `interface` section for each. They share one memory of connections.
- A restart (not a reload) empties that memory. Connections are learnt again from their next outgoing packet.

### Fraglist GRO

OpenWrt turns on a kernel feature called fraglist GRO for every network port. It groups incoming packets into batches, and dscp-restore can then only fix the first packet of each batch: in tests, only about 6 % of a download got its mark back.

To check, run this for the network port your internet comes in on (for PPPoE or a VLAN, the Ethernet port under it, for example `eth1` or `wan`):

```sh
ethtool -k wan | grep rx-gro-list
```

`rx-gro-list: on` means you need `disable_gro_list '1'`. With it, dscp-restore turns that feature off on the right port while it runs, and back on when it stops. The log names the port, for example `eth1: rx-gro-list turned off for pppoe-wan`. The normal kind of GRO stays on. It's off by default because it changes a port setting; on a test VM the CPU use was about the same.

## Known limits

- **Flow offloading:** with *software* flow offloading (Network → Firewall → "Software flow offloading") and a **PPPoE** connection, offloaded connections skip dscp-restore, so almost nothing gets restored (measured: 3 of 42930 packets). Ethernet and VLAN connections keep working with it. With *hardware* flow offloading, offloaded traffic never reaches the router's CPU, so nothing is restored on any connection. Turn offloading off, or use software offloading only without PPPoE.
- **Bridged internet port:** if your internet port is a bridge (for example `br-wan`), `disable_gro_list` can't reach the ports under it.
- **Connections started from the internet** (port forwards) get mark 0 until your side sends something with a mark.
- **Memory full:** when more marked connections are active than `max_flows`, the oldest are forgotten and their replies get mark 0 until they send again.
- **Fragments:** only the first piece of a split packet is matched. After reassembly the whole packet has the right mark, but SQM sees the later pieces unmarked.
- IPv6 packets with extension headers (other than one fragment header), and ports that carry two VLAN tags inside the packet data, are not matched.
- If the service crashes while it has `rx-gro-list` turned off, it stays off until the service stops again or the router reboots.

## How it works

```text
upload    LAN → NAT → WAN out ── dscp_learn ──▶ memory[connection] = mark
download  WAN in ── dscp_restore ── memory[connection] ──▶ mark put back
          → SQM (if any) → firewall / NAT → LAN and Wi-Fi
```

- Two small eBPF programs sit on the internet port (attached with tcx). They run before SQM sees incoming traffic, so SQM, the LAN and Wi-Fi all get the restored mark. It works with or without SQM.
- Only connections with a mark are remembered (an LRU hash map keyed by protocol, addresses and ports). The least recently used are forgotten first.
- ECN bits are never touched, and no packet is ever dropped or redirected. The worst a bug can do is leave a mark wrong.
- Covered: IPv4 and IPv6, TCP and UDP, on Ethernet, VLAN, PPPoE, WireGuard and tun connections.
- A small loader runs as a service. It follows the internet port when it is recreated (for example on a PPPoE reconnect) without restarting and without losing its memory.

The full design is in [docs/design.md](docs/design.md).

## Troubleshooting

```sh
logread -e dscp-restore               # what the service is doing
bpftool net show dev wan              # attached programs (bpftool is a separate package)
bpftool map dump name dscp_flows      # remembered connections
```

## Requirements

- OpenWrt 25.12 or newer for the prebuilt packages. Older OpenWrt with Linux 6.6 or newer can work if you build it yourself.
- Kernel options `CONFIG_BPF_SYSCALL` and `CONFIG_NET_XGRESS` (on in OpenWrt's standard kernels). No kernel BTF and no `kmod-sched-bpf` needed.
- `libbpf1` (installed with the package).

Tested on an x86_64 OpenWrt 25.12.6 VM. Release packages are built for every OpenWrt 25.12 architecture.

## Build from source

Releases are built by GitHub Actions with the OpenWrt 25.12 SDK ([.github/workflows/build.yml](.github/workflows/build.yml)): a change of `PKG_VERSION` or `PKG_RELEASE` on `main`, or a `v*` tag, builds every architecture and publishes the release.

To build it yourself, clone this repository into `package/dscp-restore-bpf` of an OpenWrt SDK or source tree (the SDK includes the BPF toolchain; libbpf comes from the base feed):

```sh
git clone <repository URL> package/dscp-restore-bpf
make defconfig
make package/dscp-restore/compile V=s
```

The package appears under `bin/packages/<arch>/`: an `.apk` on 25.12 and later, an `.ipk` on older releases (install with `opkg install`).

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

The VM test needs `bpftool` on the VM and refuses to run while the service is running there. `tests/vm-live.sh` changes the network, firewall and SQM setup of the machine it runs on, so use it only on a disposable test VM.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
