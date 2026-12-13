#!/bin/sh
# Runs on the test VM (BusyBox ash, root): loads dscp-restore.o, runs the
# steps in steps.txt with BPF_PROG_TEST_RUN through bpftool, writes results.
#   vm-prog-run.sh OBJ CASEDIR RESULTDIR
# Map state carries over between steps. The programs are pinned (which keeps
# the map alive) and unpinned on exit.
set -u

obj=$1 cases=$2 res=$3
pins=/sys/fs/bpf/dscp-restore-test

cleanup() {
	rm -rf "$pins"
}

# The map is found by name, so only one may exist.
if bpftool map show name dscp_flows > /dev/null 2>&1 || [ -e "$pins" ]; then
	echo "refusing: a dscp_flows map or $pins exists (service running?)" >&2
	exit 2
fi
trap cleanup EXIT INT TERM

mkdir -p "$res"
if ! bpftool prog loadall "$obj" "$pins" > "$res/load.log" 2>&1; then
	echo "load failed:" >&2
	cat "$res/load.log" >&2
	exit 1
fi

while read -r op n prog file; do
	case $op in
	run)
		bpftool prog run pinned "$pins/$prog" \
			data_in "$cases/$file" data_out "$res/$n.out" \
			> "$res/$n.log" 2>&1
		sed -n 's/^Return value: \([0-9]*\).*/\1/p' "$res/$n.log" \
			> "$res/$n.ret"
		;;
	dump)
		bpftool -j map dump name dscp_flows > "$res/$n.json" 2>&1
		;;
	esac
done < "$cases/steps.txt"
echo done
