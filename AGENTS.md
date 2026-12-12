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
| `src/` | BPF program, `bpf_defs.h`, `Makefile` (shared by package and dev builds) |
| `tests/` | `prog_cases.py` (case generator/checker), `vm-prog-run.sh` (runs on the VM), `vm-live.sh` (live test bed on the VM: namespaces, firewall and SQM changes; test VMs only) |
| `tools/` | `bpf-build.sh` (SDK build), `vm-prog-test.sh` (VM test run) |
| `build/` | generated output and logs (ignored) |

## Rules that always hold

- Generic package: no device, ISP or user-specific values in the code or docs.
  The WAN device name is the only parameter.
- Repository is publishable: no addresses, hosts, names or personal paths in
  tracked files or commit messages. VM addresses and SDK paths come from
  `DSCP_VM` and `OPENWRT_SDK`.
- Both programs always return `TCX_NEXT`; never drop or redirect.
- No BTF/CO-RE/`vmlinux.h`; builds against the toolchain uapi headers only.
- Scripts that run on the router are BusyBox ash; nothing written to flash at
  runtime.
- Confirm the build target with the user before each new build request.
- Commit only when asked; no AI attribution trailers; never commit `HANDOFF.md`.

## Build and test

```sh
OPENWRT_SDK=<sdk> sh tools/bpf-build.sh      # src/dscp-restore.o
DSCP_VM=root@<vm> sh tools/vm-prog-test.sh   # BPF_PROG_TEST_RUN cases on the VM
```

The VM needs `bpftool`. The test refuses to run while `/sys/fs/bpf/dscp_flows`
exists (a running service) and removes everything it pinned.

## Test VM

The x86_64 OpenWrt snapshot test VM (address in `HANDOFF.md`) may be changed
freely (packages, UCI, qdiscs, files); record every change in the run's
evidence. Never touch the Windows host or production routers.
