#!/bin/sh
# BPF_PROG_TEST_RUN of the built object on a test VM (root, bpftool installed).
#   DSCP_VM=root@<vm> sh tools/vm-prog-test.sh
# Generates the cases, copies them with the object (tar over ssh), runs
# tests/vm-prog-run.sh there, fetches the results and checks them.
set -eu
cd "$(dirname "$0")/.."
: "${DSCP_VM:?set DSCP_VM to user@host of the test VM}"
d=build/prog-test
remote=/tmp/dscp-restore-test
ssh="ssh -o BatchMode=yes -o ConnectTimeout=10"
[ -f src/dscp-restore.o ] || { echo "CANNOT TEST: build src/dscp-restore.o first"; exit 1; }
rm -rf $d && mkdir -p $d/cases $d/results
python3 tests/prog_cases.py gen $d/cases
cp src/dscp-restore.o tests/vm-prog-run.sh $d/
tar -C $d -cf - cases dscp-restore.o vm-prog-run.sh |
	timeout 60 $ssh "$DSCP_VM" "rm -rf $remote && mkdir -p $remote && tar -C $remote -xf -"
if ! timeout 120 $ssh "$DSCP_VM" \
	"sh $remote/vm-prog-run.sh $remote/dscp-restore.o $remote/cases $remote/results" \
	> $d/run.log 2>&1; then
	cat $d/run.log
	echo "CANNOT TEST: remote run failed; see $d/run.log"
	exit 1
fi
timeout 60 $ssh "$DSCP_VM" "tar -C $remote/results -cf - ." | tar -C $d/results -xf -
timeout 30 $ssh "$DSCP_VM" "rm -rf $remote"
python3 tests/prog_cases.py check $d/cases $d/results
