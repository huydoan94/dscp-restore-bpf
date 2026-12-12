#!/bin/sh
# Runs on the test VM (BusyBox ash, root): loads dscp-restore.o, runs the
# steps in steps.txt with BPF_PROG_TEST_RUN through bpftool, writes results.
#   vm-prog-run.sh OBJ CASEDIR RESULTDIR
# Map state carries over between steps. Everything it pins is removed on exit.
set -u

obj=$1 cases=$2 res=$3
pins=/sys/fs/bpf/dscp-restore-test
map=/sys/fs/bpf/dscp_flows

cleanup() {
	rm -rf "$pins"
	rm -f "$map"
}

if [ -e "$map" ] || [ -e "$pins" ]; then
	echo "refusing: $map or $pins exists (service running?)" >&2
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
		bpftool -j map dump pinned "$map" > "$res/$n.json" 2>&1
		;;
	esac
done < "$cases/steps.txt"
echo done
