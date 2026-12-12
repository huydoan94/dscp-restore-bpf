#!/bin/sh
# Live test bed on a disposable OpenWrt test VM (BusyBox ash, root). Never run
# it on a real router: it changes the firewall and SQM configuration.
#
#   ns dr-client --veth-- dlan0 [lan zone]  router  dwan0 [wan zone, masq] --veth-- ns dr-peer
#
# The client marks its port-5201 traffic EF and counts the DSCP it receives;
# the peer runs iperf3 servers and sets every packet it sends to CS1, as an
# ISP that overwrites DSCP would.
#
#   vm-live.sh setup | teardown
#   vm-live.sh attach OBJ | detach | show
#   vm-live.sh flow 4|6 tcp|udp PORT     (download for 3 s, print counters)
#   vm-live.sh sqm-on | sqm-off | sqm-restart | tins
set -u

C=dr-client P=dr-peer LAN=dlan0 WAN=dwan0
C4=198.18.1.2 R4L=198.18.1.1 P4=198.18.2.2 R4W=198.18.2.1
C6=2001:db8:1::2 R6L=2001:db8:1::1 P6=2001:db8:2::2 R6W=2001:db8:2::1
PINS=/sys/fs/bpf/dscp-restore MAP=/sys/fs/bpf/dscp_flows
CX="ip netns exec $C" PX="ip netns exec $P"

fail() { echo "FAIL: $*"; exit 1; }

client_table() {
	$CX nft delete table inet dr 2> /dev/null
	$CX nft -f - << EOF
table inet dr {
	chain out {
		type filter hook output priority 0;
		meta l4proto { tcp, udp } th dport 5201 ip dscp set ef
		meta l4proto { tcp, udp } th dport 5201 ip6 dscp set ef
	}
	chain in {
		type filter hook input priority 0;
		ip saddr $P4 ip dscp ef counter comment "v4 ef"
		ip saddr $P4 ip dscp cs1 counter comment "v4 cs1"
		ip saddr $P4 ip dscp 0 counter comment "v4 zero"
		ip saddr $P4 counter comment "v4 all"
		ip6 saddr $P6 ip6 dscp ef counter comment "v6 ef"
		ip6 saddr $P6 ip6 dscp cs1 counter comment "v6 cs1"
		ip6 saddr $P6 ip6 dscp 0 counter comment "v6 zero"
		ip6 saddr $P6 counter comment "v6 all"
	}
}
EOF
}

setup() {
	ip netns add $C && ip netns add $P || fail "netns"
	ip link add $LAN type veth peer name eth0 netns $C
	ip link add $WAN type veth peer name eth0 netns $P
	ip addr add $R4L/24 dev $LAN
	ip addr add $R6L/64 dev $LAN nodad
	ip addr add $R4W/24 dev $WAN
	ip addr add $R6W/64 dev $WAN nodad
	ip link set $LAN up
	ip link set $WAN up
	for ns in $C $P; do
		ip -n $ns link set lo up
		ip -n $ns link set eth0 up
	done
	ip -n $C addr add $C4/24 dev eth0
	ip -n $C addr add $C6/64 dev eth0 nodad
	ip -n $C route add default via $R4L
	ip -n $C -6 route add default via $R6L
	ip -n $P addr add $P4/24 dev eth0
	ip -n $P addr add $P6/64 dev eth0 nodad
	ip -n $P route add default via $R4W
	ip -n $P -6 route add default via $R6W

	uci add_list firewall.@zone[0].device=$LAN
	uci add_list firewall.@zone[1].device=$WAN
	uci commit firewall
	fw4 reload > /dev/null 2>&1 || fail "fw4 reload"

	$PX nft -f - << EOF
table inet dr {
	chain out {
		type filter hook output priority 0;
		ip dscp set cs1
		ip6 dscp set cs1
	}
}
EOF
	for port in 5201 5202; do
		$PX iperf3 -s -D -p $port -I /tmp/dr-iperf-$port.pid || fail "iperf3"
	done
	sleep 1
	$CX ping -c 1 -W 2 $P4 > /dev/null || fail "no IPv4 path client -> peer"
	$CX ping6 -c 1 -W 2 $P6 > /dev/null || fail "no IPv6 path client -> peer"
	echo "setup ok"
}

teardown() {
	detach 2> /dev/null
	/usr/lib/sqm/run.sh stop $WAN > /dev/null 2>&1
	uci -q delete sqm.$WAN && uci commit sqm
	for port in 5201 5202; do
		[ -f /tmp/dr-iperf-$port.pid ] && kill "$(cat /tmp/dr-iperf-$port.pid)" 2> /dev/null
		rm -f /tmp/dr-iperf-$port.pid
	done
	uci -q del_list firewall.@zone[0].device=$LAN
	uci -q del_list firewall.@zone[1].device=$WAN
	uci commit firewall
	ip netns del $C 2> /dev/null
	ip netns del $P 2> /dev/null
	fw4 reload > /dev/null 2>&1
	echo "teardown ok"
}

attach() {
	bpftool prog loadall "$1" $PINS || fail "load"
	bpftool net attach tcx_egress pinned $PINS/dscp_learn dev $WAN || fail "attach egress"
	bpftool net attach tcx_ingress pinned $PINS/dscp_restore dev $WAN || fail "attach ingress"
	echo "attached"
}

detach() {
	bpftool net detach tcx_egress dev $WAN
	bpftool net detach tcx_ingress dev $WAN
	rm -rf $PINS
	rm -f $MAP
	echo "detached"
}

show() {
	echo "--- bpftool net show dev $WAN"
	bpftool net show dev $WAN
	echo "--- tc filter show dev $WAN parent ffff:"
	tc filter show dev $WAN parent ffff: 2> /dev/null
	echo "--- map"
	if [ -e $MAP ]; then bpftool map dump pinned $MAP; else echo "(no map pinned)"; fi
}

flow() {
	fam=$1 proto=$2 port=$3
	client_table
	set -- -c $P4
	[ "$fam" = 6 ] && set -- -6 -c $P6
	[ "$proto" = udp ] && set -- "$@" -u -b 20M
	$CX timeout 20 iperf3 "$@" -p "$port" -R -t 3 > /tmp/dr-iperf-client.log 2>&1 ||
		{ cat /tmp/dr-iperf-client.log; fail "iperf3 client"; }
	printf 'flow v%s %s port %s:' "$fam" "$proto" "$port"
	$CX nft list chain inet dr in |
		sed -n "s/.*counter packets \([0-9]*\) bytes [0-9]* comment \"v$fam \([a-z0-9]*\)\".*/ \2=\1/p" |
		tr -d '\n'
	echo
}

sqm_on() {
	uci -q delete sqm.$WAN
	uci batch << EOF
set sqm.$WAN=queue
set sqm.$WAN.enabled=1
set sqm.$WAN.interface=$WAN
set sqm.$WAN.download=50000
set sqm.$WAN.upload=50000
set sqm.$WAN.qdisc=cake
set sqm.$WAN.script=layer_cake.qos
set sqm.$WAN.qdisc_advanced=1
set sqm.$WAN.squash_dscp=0
set sqm.$WAN.squash_ingress=0
set sqm.$WAN.ingress_ecn=ECN
set sqm.$WAN.egress_ecn=ECN
set sqm.$WAN.qdisc_really_really_advanced=1
set sqm.$WAN.iqdisc_opts='diffserv4 nat dual-dsthost ingress'
set sqm.$WAN.eqdisc_opts='diffserv4 nat dual-srchost'
set sqm.$WAN.linklayer=none
EOF
	uci commit sqm
	/usr/lib/sqm/run.sh start $WAN > /dev/null 2>&1
	tc qdisc show dev ifb4$WAN | grep -q cake || fail "sqm did not start"
	echo "sqm on: $(tc qdisc show dev ifb4$WAN)"
}

tins() {
	# CAKE's per-tin packet counters on the download IFB (diffserv4 order).
	tc -s qdisc show dev ifb4$WAN |
		awk '$1 == "pkts" { print "tins pkts: bulk=" $2, "best_effort=" $3, "video=" $4, "voice=" $5 }'
}

case ${1:-} in
setup) setup ;;
teardown) teardown ;;
attach) attach "$2" ;;
detach) detach ;;
show) show ;;
flow) flow "$2" "$3" "$4" ;;
sqm-on) sqm_on ;;
sqm-off) /usr/lib/sqm/run.sh stop $WAN > /dev/null 2>&1; echo "sqm off" ;;
sqm-restart) /usr/lib/sqm/run.sh stop $WAN > /dev/null 2>&1; /usr/lib/sqm/run.sh start $WAN > /dev/null 2>&1; echo "sqm restarted" ;;
tins) tins ;;
*) sed -n '2,15p' "$0"; exit 2 ;;
esac
