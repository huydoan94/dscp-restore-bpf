#!/bin/sh
# Live test bed on a disposable OpenWrt test VM (BusyBox ash, root). Never run
# it on a real router: it changes the network, firewall and SQM configuration.
#
#   ns dr-client --veth-- dlan0 [lan zone]  router  dwan0 [netifd drwan, wan zone] --veth-- ns dr-peer
#
# The client marks its port-5201 traffic EF and counts the DSCP it receives;
# the peer runs iperf3 servers and sets every packet it sends to CS1, as an
# ISP that overwrites DSCP would.
#
#   vm-live.sh setup | teardown
#   vm-live.sh attach OBJ | detach | show          (by hand, with bpftool)
#   vm-live.sh install DIR | uninstall | svc ACTION | cfg KEY VALUE | state
#   vm-live.sh recreate-wan | wan2-add | wan2-del
#   vm-live.sh pppoe-on | pppoe-off     (WAN becomes pppoe-drwan, and back)
#   vm-live.sh vlan-on | vlan-off       (drwan on VLAN 10 of dwan0: dwan0.10;
#                                        before pppoe-on for PPPoE over a VLAN)
#   vm-live.sh wg-on | wg-off | wg-recreate      (WAN becomes WireGuard drwg)
#   vm-live.sh tun-on | tun-off | tun-recreate   (WAN becomes tun drtun, socat)
#   vm-live.sh flow 4|6 tcp|udp PORT     (download for 3 s, print counters)
#   vm-live.sh gro-on | gro-off | gro-show   (dwan0 does GRO on MTU-size frames)
#   [SQMDEV=dev] vm-live.sh sqm-on | sqm-off | sqm-restart | tins
#
# wg-on and tun-on move dwan0 to an underlay subnet and put the peer's test
# addresses on a tunnel over it: WireGuard (netifd proto wireguard), or a tun
# device that socat carries over UDP. Both devices have no link-layer header.
#
# vlan-on moves the peer's addresses (or its pppoe-server) to its eth0.10 and
# drwan to dwan0.10, a VLAN netifd creates.
#
# install DIR copies a package's files (dscp-restore, dscp-restore.o and
# dscp-restore.{init,config,hotplug}) to the paths the package uses.
set -u

C=dr-client P=dr-peer LAN=dlan0 WAN=dwan0 WAN2=dwan1
C4=198.18.1.2 R4L=198.18.1.1 P4=198.18.2.2 R4W=198.18.2.1
C6=2001:db8:1::2 R6L=2001:db8:1::1 P6=2001:db8:2::2 R6W=2001:db8:2::1
PINS=/sys/fs/bpf/dscp-restore
PPP=pppoe-drwan
WG=drwg TUN=drtun U4R=198.18.4.1 U4P=198.18.4.2
# SQM device: dwan0, or pppoe-drwan in PPPoE mode.
SQMDEV=${SQMDEV:-$WAN}
CX="ip netns exec $C" PX="ip netns exec $P"
VID=10
# The peer's side of drwan: eth0, or eth0.10 in VLAN mode.
PIF=eth0
ip -n $P link show eth0.$VID > /dev/null 2>&1 && PIF=eth0.$VID

fail() { echo "FAIL: $*"; exit 1; }

# Up to 15 s for a netifd interface to be up.
wait_up() {
	i=0
	while [ $i -lt 15 ]; do
		ubus call network.interface."$1" status 2> /dev/null | grep -q '"up": true' && return 0
		sleep 1
		i=$((i + 1))
	done
	return 1
}

# Up to 15 s for IPv4 and IPv6 paths client -> peer (IPv6 waits for DAD).
paths() {
	i=0
	while [ $i -lt 15 ]; do
		$CX ping -c 1 -W 1 $P4 > /dev/null 2>&1 &&
			$CX ping6 -c 1 -W 1 $P6 > /dev/null 2>&1 && return 0
		sleep 1
		i=$((i + 1))
	done
	return 1
}

peer_side() {
	ip -n $P link set lo up
	ip -n $P link set eth0 up
	ip -n $P link set $PIF up
	ip -n $P addr add $P4/24 dev $PIF
	ip -n $P addr add $P6/64 dev $PIF nodad
	ip -n $P route add default via $R4W
	ip -n $P -6 route add default via $R6W
}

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
	ip link set $LAN up
	ip link set $WAN up
	ip -n $C link set lo up
	ip -n $C link set eth0 up
	ip -n $C addr add $C4/24 dev eth0
	ip -n $C addr add $C6/64 dev eth0 nodad
	ip -n $C route add default via $R4L
	ip -n $C -6 route add default via $R6L
	peer_side

	uci batch << EOF
set network.drwan=interface
set network.drwan.proto=static
set network.drwan.device=$WAN
set network.drwan.ipaddr=$R4W/24
add_list network.drwan.ip6addr=$R6W/64
EOF
	uci commit network
	ubus call network reload
	ifup drwan
	wait_up drwan || fail "drwan did not come up"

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
	paths || fail "no path client -> peer"
	echo "setup ok"
}

teardown() {
	detach > /dev/null 2>&1
	uninstall > /dev/null 2>&1
	# Subshells: a failed check in these calls fail(), which exits, and teardown
	# must still finish.
	(wan2_del) > /dev/null 2>&1
	(pppoe_off) > /dev/null 2>&1
	(vlan_off) > /dev/null 2>&1
	(wg_off) > /dev/null 2>&1
	(tun_off) > /dev/null 2>&1
	/usr/lib/sqm/run.sh stop $WAN > /dev/null 2>&1
	/usr/lib/sqm/run.sh stop $PPP > /dev/null 2>&1
	uci -q delete sqm.$WAN && uci commit sqm
	for port in 5201 5202; do
		[ -f /tmp/dr-iperf-$port.pid ] && kill "$(cat /tmp/dr-iperf-$port.pid)" 2> /dev/null
		rm -f /tmp/dr-iperf-$port.pid
	done
	ifdown drwan 2> /dev/null
	uci -q delete network.drwan && uci commit network
	uci -q del_list firewall.@zone[0].device=$LAN
	uci -q del_list firewall.@zone[1].device=$WAN
	uci commit firewall
	# Deleting a namespace frees its veth peers asynchronously; delete them now.
	ip link del $LAN 2> /dev/null
	ip link del $WAN 2> /dev/null
	ip netns del $C 2> /dev/null
	ip netns del $P 2> /dev/null
	ubus call network reload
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
	echo "detached"
}

show() {
	echo "--- bpftool net show dev $WAN"
	bpftool net show dev $WAN
	echo "--- tc filter show dev $WAN parent ffff:"
	tc filter show dev $WAN parent ffff: 2> /dev/null
	echo "--- map"
	bpftool map dump name dscp_flows 2> /dev/null || echo "(no map)"
}

install() {
	d=$1
	mkdir -p /lib/bpf
	cp "$d/dscp-restore" /usr/sbin/dscp-restore
	cp "$d/dscp-restore.o" /lib/bpf/dscp-restore.o
	cp "$d/dscp-restore.init" /etc/init.d/dscp-restore
	cp "$d/dscp-restore.config" /etc/config/dscp-restore
	cp "$d/dscp-restore.hotplug" /etc/hotplug.d/iface/50-dscp-restore
	chmod 755 /usr/sbin/dscp-restore /etc/init.d/dscp-restore
	/etc/init.d/dscp-restore enable
	echo "installed"
}

uninstall() {
	/etc/init.d/dscp-restore stop 2> /dev/null
	/etc/init.d/dscp-restore disable 2> /dev/null
	rm -f /usr/sbin/dscp-restore /lib/bpf/dscp-restore.o /etc/init.d/dscp-restore \
		/etc/config/dscp-restore /etc/hotplug.d/iface/50-dscp-restore
	rmdir /lib/bpf 2> /dev/null
	echo "uninstalled"
}

state() {
	for dev in $WAN $WAN2 $PPP $WG $TUN; do
		[ -e /sys/class/net/$dev ] || continue
		printf 'tcx %s:' $dev
		bpftool net show dev $dev |
			sed -n 's/.*tcx\/\([a-z]*\) \([a-z_0-9]*\) .*/ \1=\2/p' | tr -d '\n'
		echo
	done
	echo "loader pid: $(pidof dscp-restore || echo none)"
	echo "dscp progs loaded: $(bpftool prog show | grep -c ' name dscp_')"
	echo "map: $(bpftool map show name dscp_flows 2> /dev/null | grep -o 'max_entries [0-9]*' || echo none)"
	echo "map entries: $(bpftool map dump name dscp_flows 2> /dev/null | grep -c '"value"')"
}

recreate_wan() {
	# The device disappears and comes back, as on a PPPoE reconnect.
	ip link del $WAN
	ip link add $WAN type veth peer name eth0 netns $P
	peer_side
	ip link set $WAN up
	ifup drwan
	wait_up drwan || fail "drwan did not come up"
	paths || fail "no path client -> peer"
	echo "wan recreated"
}

wan2_add() {
	ip link add $WAN2 type veth peer name ${WAN2}p
	ip link set ${WAN2}p up
	ip link set $WAN2 up
	uci batch << EOF
set network.drwan2=interface
set network.drwan2.proto=static
set network.drwan2.device=$WAN2
set network.drwan2.ipaddr=198.18.3.1/24
EOF
	uci commit network
	ubus call network reload
	ifup drwan2
	wait_up drwan2 || fail "drwan2 did not come up"
	echo "wan2 added"
}

wan2_del() {
	ifdown drwan2 2> /dev/null
	uci -q delete network.drwan2 && uci commit network
	ip link del $WAN2 2> /dev/null
	ubus call network reload
	echo "wan2 deleted"
}

# PPP gives no global IPv6 here: put static addresses on both ends.
ppp_ip6() {
	pdev=$(ip -n $P -br link | awk '/^ppp/ { print $1; exit }')
	ip -6 addr add $R6W/64 dev $PPP nodad
	ip -n $P -6 addr add $P6/64 dev "$pdev" nodad
	ip -n $P -6 route add default dev "$pdev"
}

# Switch drwan from static to PPPoE: pppoe-server in the peer namespace, netifd
# proto pppoe on dwan0, so the WAN device becomes pppoe-drwan (no Ethernet
# header).
pppoe_on() {
	ip -n $P addr flush dev $PIF
	ip -n $P -6 route flush dev $PIF 2> /dev/null
	printf 'noauth\nnodefaultroute\nlcp-echo-interval 0\n' > /tmp/dr-pppoe-options
	$PX pppoe-server -I $PIF -k -N 1 -L $P4 -R $R4W -O /tmp/dr-pppoe-options ||
		fail "pppoe-server"
	uci batch << EOF
delete network.drwan.ipaddr
delete network.drwan.ip6addr
set network.drwan.proto=pppoe
set network.drwan.username=test
set network.drwan.password=test
set network.drwan.ipv6=0
set network.drwan.defaultroute=0
set network.drwan.peerdns=0
EOF
	uci commit network
	uci add_list firewall.@zone[1].device=$PPP
	uci commit firewall
	ubus call network reload
	ifup drwan
	wait_up drwan || fail "PPPoE drwan did not come up"
	fw4 reload > /dev/null 2>&1
	ppp_ip6
	paths || fail "no path client -> peer over PPPoE"
	echo "pppoe on: $PPP type $(cat /sys/class/net/$PPP/type)"
}

pppoe_off() {
	[ "$(uci -q get network.drwan.proto)" = pppoe ] || return 0
	ifdown drwan
	sleep 1
	# shellcheck disable=SC2046 # one argument per pid
	kill $(pidof pppoe-server) 2> /dev/null
	# shellcheck disable=SC2046 # the peer's pppd (netifd's ended with ifdown)
	kill $(pidof pppd) 2> /dev/null
	uci batch << EOF
delete network.drwan.username
delete network.drwan.password
delete network.drwan.ipv6
delete network.drwan.defaultroute
delete network.drwan.peerdns
set network.drwan.proto=static
set network.drwan.ipaddr=$R4W/24
add_list network.drwan.ip6addr=$R6W/64
EOF
	uci commit network
	uci -q del_list firewall.@zone[1].device=$PPP
	uci commit firewall
	rm -f /tmp/dr-pppoe-options
	peer_side 2> /dev/null
	ubus call network reload
	ifup drwan
	wait_up drwan || fail "drwan did not come up"
	fw4 reload > /dev/null 2>&1
	paths || fail "no path client -> peer"
	echo "pppoe off"
}

# drwan moves to VLAN $VID of dwan0, the peer's addresses to its eth0.$VID.
vlan_on() {
	[ "$(uci -q get network.drwan.proto)" = static ] || fail "vlan-on needs drwan static (pppoe-off first)"
	ip -n $P addr flush dev eth0
	# The IPv6 default route via the link-local stays without addresses.
	ip -n $P -6 route flush dev eth0 2> /dev/null
	ip -n $P link add link eth0 name eth0.$VID type vlan id $VID || fail "peer vlan"
	PIF=eth0.$VID
	peer_side 2> /dev/null
	uci set network.drwan.device=$WAN.$VID
	uci commit network
	uci add_list firewall.@zone[1].device=$WAN.$VID
	uci commit firewall
	ubus call network reload
	ifup drwan
	wait_up drwan || fail "drwan did not come up on $WAN.$VID"
	fw4 reload > /dev/null 2>&1
	paths || fail "no path client -> peer over VLAN $VID"
	echo "vlan on: drwan on $(ubus call network.interface.drwan status | jsonfilter -e '@.l3_device')"
}

vlan_off() {
	[ "$(uci -q get network.drwan.device)" = $WAN.$VID ] || return 0
	[ "$(uci -q get network.drwan.proto)" = static ] || fail "vlan-off needs drwan static (pppoe-off first)"
	ifdown drwan
	ip -n $P link del eth0.$VID 2> /dev/null
	PIF=eth0
	peer_side 2> /dev/null
	uci set network.drwan.device=$WAN
	uci commit network
	uci -q del_list firewall.@zone[1].device=$WAN.$VID
	uci commit firewall
	ubus call network reload
	ifup drwan
	wait_up drwan || fail "drwan did not come up"
	fw4 reload > /dev/null 2>&1
	paths || fail "no path client -> peer"
	echo "vlan off"
}

# dwan0 carries a tunnel: drwan and the peer's eth0 move to 198.18.4.0/24, so
# the test addresses can live on the tunnel.
underlay_on() {
	ip -n $P addr flush dev eth0
	ip -n $P addr add $U4P/24 dev eth0
	uci -q delete network.drwan.ip6addr
	uci batch << EOF
set network.drwan.ipaddr=$U4R/24
EOF
	uci commit network
	ubus call network reload
	ifup drwan
	wait_up drwan || fail "underlay drwan did not come up"
}

underlay_off() {
	ip -n $P addr flush dev eth0
	peer_side 2> /dev/null
	uci -q delete network.drwan.ip6addr
	uci batch << EOF
set network.drwan.ipaddr=$R4W/24
add_list network.drwan.ip6addr=$R6W/64
EOF
	uci commit network
	ubus call network reload
	ifup drwan
	wait_up drwan || fail "drwan did not come up"
	fw4 reload > /dev/null 2>&1
	paths || fail "no path client -> peer"
}

# Peer end of a tunnel device: test addresses and default routes on it.
peer_tunnel() {
	ip -n $P addr add $P4/24 dev "$1"
	ip -n $P addr add $P6/64 dev "$1" nodad
	ip -n $P link set "$1" up
	ip -n $P route replace default dev "$1"
	ip -n $P -6 route replace default dev "$1"
}

# Router end: the device joins the wan zone and comes up as netifd interface $1.
router_tunnel_up() {
	uci add_list firewall.@zone[1].device="$1"
	uci commit firewall
	ubus call network reload
	ifup "$1"
	wait_up "$1" || fail "$1 did not come up"
	fw4 reload > /dev/null 2>&1
	paths || fail "no path client -> peer over $1"
}

router_tunnel_down() {
	ifdown "$1" 2> /dev/null
	uci -q delete network."$1"
	uci -q delete network."$1"peer
	uci commit network
	uci -q del_list firewall.@zone[1].device="$1"
	uci commit firewall
}

wg_on() {
	underlay_on
	rkey=$(wg genkey) pkey=$(wg genkey)
	echo "$pkey" > /tmp/dr-wg-peer.key
	ip -n $P link add wg0 type wireguard || fail "wireguard device"
	$PX wg set wg0 private-key /tmp/dr-wg-peer.key listen-port 51820 \
		peer "$(echo "$rkey" | wg pubkey)" allowed-ips 0.0.0.0/0,::/0 endpoint $U4R:51820 ||
		fail "wg set"
	peer_tunnel wg0
	uci batch << EOF
set network.$WG=interface
set network.$WG.proto=wireguard
set network.$WG.private_key=$rkey
set network.$WG.listen_port=51820
add_list network.$WG.addresses=$R4W/24
add_list network.$WG.addresses=$R6W/64
set network.${WG}peer=wireguard_$WG
set network.${WG}peer.public_key=$(echo "$pkey" | wg pubkey)
set network.${WG}peer.endpoint_host=$U4P
set network.${WG}peer.endpoint_port=51820
add_list network.${WG}peer.allowed_ips=0.0.0.0/0
add_list network.${WG}peer.allowed_ips=::/0
set network.${WG}peer.route_allowed_ips=0
set network.${WG}peer.persistent_keepalive=1
EOF
	uci commit network
	router_tunnel_up $WG
	echo "wg on: $WG type $(cat /sys/class/net/$WG/type)"
}

wg_off() {
	uci -q get network.$WG > /dev/null || return 0
	router_tunnel_down $WG
	ip -n $P link del wg0 2> /dev/null
	rm -f /tmp/dr-wg-peer.key
	underlay_off
	echo "wg off"
}

# netifd deletes the WireGuard device on ifdown and creates a new one on ifup.
wg_recreate() {
	before=$(cat /sys/class/net/$WG/ifindex)
	ifdown $WG
	ifup $WG
	wait_up $WG || fail "$WG did not come up"
	paths || fail "no path client -> peer over $WG"
	echo "wg recreated: ifindex $before -> $(cat /sys/class/net/$WG/ifindex)"
}

# socat moves packets between the router's tun device and UDP over dwan0.
tun_start() {
	socat -b 2048 UDP-DATAGRAM:$U4P:5300,bind=$U4R:5300 \
		TUN,tun-name=$TUN,iff-no-pi,iff-up < /dev/null > /tmp/dr-socat.log 2>&1 &
	echo $! > /tmp/dr-socat.pid
	i=0
	while [ ! -e /sys/class/net/$TUN ] && [ $i -lt 10 ]; do
		sleep 1
		i=$((i + 1))
	done
	[ -e /sys/class/net/$TUN ] || { cat /tmp/dr-socat.log; fail "socat made no $TUN"; }
	ip link set $TUN mtu 1400
}

tun_stop() {
	[ -f /tmp/dr-socat.pid ] && kill "$(cat /tmp/dr-socat.pid)" 2> /dev/null
	rm -f /tmp/dr-socat.pid
	i=0
	while [ -e /sys/class/net/$TUN ] && [ $i -lt 10 ]; do
		sleep 1
		i=$((i + 1))
	done
}

tun_on() {
	underlay_on
	$PX socat -b 2048 UDP-DATAGRAM:$U4R:5300,bind=$U4P:5300 \
		TUN,tun-name=prtun,iff-no-pi,iff-up < /dev/null > /tmp/dr-socat-peer.log 2>&1 &
	echo $! > /tmp/dr-socat-peer.pid
	i=0
	while ! ip -n $P link show prtun > /dev/null 2>&1 && [ $i -lt 10 ]; do
		sleep 1
		i=$((i + 1))
	done
	ip -n $P link set prtun mtu 1400 || { cat /tmp/dr-socat-peer.log; fail "socat made no prtun"; }
	peer_tunnel prtun
	tun_start
	uci batch << EOF
set network.$TUN=interface
set network.$TUN.proto=static
set network.$TUN.device=$TUN
set network.$TUN.ipaddr=$R4W/24
add_list network.$TUN.ip6addr=$R6W/64
EOF
	uci commit network
	router_tunnel_up $TUN
	echo "tun on: $TUN type $(cat /sys/class/net/$TUN/type)"
}

tun_off() {
	uci -q get network.$TUN > /dev/null || return 0
	router_tunnel_down $TUN
	tun_stop
	[ -f /tmp/dr-socat-peer.pid ] && kill "$(cat /tmp/dr-socat-peer.pid)" 2> /dev/null
	rm -f /tmp/dr-socat-peer.pid /tmp/dr-socat.log /tmp/dr-socat-peer.log
	underlay_off
	echo "tun off"
}

# The tun device disappears with socat and comes back with a new ifindex.
tun_recreate() {
	before=$(cat /sys/class/net/$TUN/ifindex)
	tun_stop
	tun_start
	wait_up $TUN || fail "$TUN did not come up"
	paths || fail "no path client -> peer over $TUN"
	echo "tun recreated: ifindex $before -> $(cat /sys/class/net/$TUN/ifindex)"
}

# As on a real NIC: the peer sends frames of MTU size (no TSO/GSO across the
# veth) and dwan0 joins them with GRO, so OpenWrt's default fraglist GRO
# applies to forwarded TCP.
gro_on() {
	ip netns exec $P ethtool -K eth0 tso off gso off > /dev/null 2>&1
	ip netns exec $P ethtool -K $PIF tso off gso off > /dev/null 2>&1
	ethtool -K $WAN gro on
	gro_show
}

gro_off() {
	ip netns exec $P ethtool -K eth0 tso on gso on > /dev/null 2>&1
	ip netns exec $P ethtool -K $PIF tso on gso on > /dev/null 2>&1
	ethtool -K $WAN gro off rx-gro-list on
	gro_show
}

gro_show() {
	printf 'gro %s:' "${1:-$WAN}"
	ethtool -k "${1:-$WAN}" | sed -n 's/^\(generic-receive-offload\|rx-gro-list\): \([a-z]*\).*/ \1=\2/p' |
		tr -d '\n'
	echo
}

flow() {
	fam=$1 proto=$2 port=$3
	client_table
	set -- -c $P4
	[ "$fam" = 6 ] && set -- -6 -c $P6
	[ "$proto" = udp ] && set -- "$@" -u -b 20M
	$CX iperf3 --connect-timeout 5000 "$@" -p "$port" -R -t 3 > /tmp/dr-iperf-client.log 2>&1 ||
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
set sqm.$WAN.interface=$SQMDEV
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
	/usr/lib/sqm/run.sh start $SQMDEV > /dev/null 2>&1
	tc qdisc show dev ifb4$SQMDEV | grep -q cake || fail "sqm did not start"
	echo "sqm on: $(tc qdisc show dev ifb4$SQMDEV)"
}

tins() {
	# CAKE's per-tin packet counters on the download IFB (diffserv4 order).
	tc -s qdisc show dev ifb4$SQMDEV |
		awk '$1 == "pkts" { print "tins pkts: bulk=" $2, "best_effort=" $3, "video=" $4, "voice=" $5 }'
}

case ${1:-} in
setup) setup ;;
teardown) teardown ;;
attach) attach "$2" ;;
detach) detach ;;
show) show ;;
install) install "$2" ;;
uninstall) uninstall ;;
svc) /etc/init.d/dscp-restore "$2"; echo "svc $2: $?" ;;
cfg) uci set dscp-restore."$2"="$3" && uci commit dscp-restore && echo "cfg $2=$3" ;;
state) state ;;
recreate-wan) recreate_wan ;;
wan2-add) wan2_add ;;
wan2-del) wan2_del ;;
pppoe-on) pppoe_on ;;
pppoe-off) pppoe_off ;;
vlan-on) vlan_on ;;
vlan-off) vlan_off ;;
wg-on) wg_on ;;
wg-off) wg_off ;;
wg-recreate) wg_recreate ;;
tun-on) tun_on ;;
tun-off) tun_off ;;
tun-recreate) tun_recreate ;;
flow) flow "$2" "$3" "$4" ;;
gro-on) gro_on ;;
gro-off) gro_off ;;
gro-show) gro_show "${2:-}" ;;
sqm-on) sqm_on ;;
sqm-off) /usr/lib/sqm/run.sh stop $SQMDEV > /dev/null 2>&1; echo "sqm off" ;;
sqm-restart) /usr/lib/sqm/run.sh stop $SQMDEV > /dev/null 2>&1; /usr/lib/sqm/run.sh start $SQMDEV > /dev/null 2>&1; echo "sqm restarted" ;;
tins) tins ;;
*) sed -n '2,32p' "$0"; exit 2 ;;
esac
