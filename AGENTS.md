# dscp-restore: agent guide

Extends `~/ai-working-definitions/` (read its README and session-start files).
The user's explicit instruction wins, then this file, then those definitions.

## What this is

An OpenWrt package for any router: two tcx eBPF programs on the WAN device put
back on download packets the DSCP their connection used on upload. Design,
behaviour and task list: [docs/design.md](docs/design.md).

## Layout

| Path | Contents |
| --- | --- |
| `Makefile` | OpenWrt package definition |
| `src/` | BPF program, `loader.c`, shared `dscp_config.h`, `Makefile` (package and dev builds) |
| `files/` | init script, default UCI config, iface hotplug script |
| `tests/` | `prog_cases.py` (case generator/checker), `vm-prog-run.sh` (runs on the VM), `vm-live.sh` (live test bed on the VM: namespaces, firewall and SQM changes; test VMs only) |
| `tools/` | `build.sh` (object and loader with an SDK or built tree), `vm-prog-test.sh` (VM test run), `check-apk.sh` (loader CPU and BPF byte order of a built apk; run after every package build) |
| `.github/workflows/build.yml` | release build: every OpenWrt 25.12 architecture with the SDK, on a version change or `v*` tag |
| `build/` | generated output and logs (ignored) |

## Rules that always hold

- Generic package: no device, ISP or user-specific values in the code or docs
  (no example DSCP values from one network). Interfaces are named in UCI.
- Repository is publishable: no addresses, hosts, names or personal paths in
  tracked files or commit messages. VM addresses and SDK paths come from
  `DSCP_VM` and `OPENWRT_SDK`.
- Both programs always return `TCX_NEXT`; never drop or redirect.
- Configuration is UCI (`/etc/config/dscp-restore`); netifd interface names,
  not devices. The loader holds the tcx links; nothing is pinned.
- No BTF/CO-RE/`vmlinux.h`; builds against the toolchain uapi headers only.
- Scripts that run on the router are BusyBox ash; nothing written to flash at
  runtime.
- Confirm the build target with the user before each new build request.
- Commit only when asked; no AI attribution trailers; never commit `HANDOFF.md`.

## Build and test

```sh
OPENWRT_SDK=<sdk or tree> ARCH=<arch> sh tools/build.sh   # object + loader
DSCP_VM=root@<vm> sh tools/vm-prog-test.sh   # BPF_PROG_TEST_RUN cases on the VM
```

`build.sh` needs libbpf staged for ARCH. The VM test needs `bpftool` there and
refuses to run while a `dscp_flows` map exists (a running service).
`tests/vm-live.sh` is the live test bed (network namespaces, netifd, firewall,
SQM, installed service); run it only on a test VM.

## Test VM

The x86_64 OpenWrt snapshot test VM (address in `HANDOFF.md`) may be changed
freely (packages, UCI, qdiscs, files); record every change in the run's
evidence. Never touch the Windows host or production routers.
