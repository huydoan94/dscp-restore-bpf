#!/usr/bin/env python3
"""Packet cases for BPF_PROG_TEST_RUN of dscp-restore.o.

  prog_cases.py gen DIR            write DIR/steps.txt and DIR/<n>.in
  prog_cases.py check DIR RESULTS  compare RESULTS/<n>.{out,ret,json}

The steps run in order against one loaded object, so the map carries state
from one step to the next. Each step is either "run <n> <prog> <file>" or
"dump <n>" (map contents as bpftool JSON).
"""
import json
import os
import struct
import sys

TCX_NEXT = 0xFFFFFFFF  # -1 as bpftool prints it

AF_INET, AF_INET6 = 2, 10
TCP, UDP, ICMP = 6, 17, 1

WAN4, PEER4 = "203.0.113.10", "198.51.100.20"
WAN6, PEER6 = "2001:db8::10", "2001:db8:1::20"

MAC = bytes.fromhex("020000000001") + bytes.fromhex("020000000002")


def ip4(a):
    return bytes(int(x) for x in a.split("."))


def ip6(a):
    import ipaddress

    return ipaddress.IPv6Address(a).packed


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def l4(proto, sport, dport):
    if proto == TCP:
        return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x10, 1024, 0, 0)
    if proto == UDP:
        return struct.pack("!HHHH", sport, dport, 8 + 4, 0) + b"data"
    return struct.pack("!BBHHH", 8, 0, 0, 1, 1)  # ICMP echo


def v4(tos, src, dst, proto=TCP, sport=0, dport=0, frag_off=0, opts=b""):
    payload = l4(proto, sport, dport)
    ihl = 5 + len(opts) // 4
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, tos, ihl * 4 + len(payload),
                      1, frag_off, 64, proto, 0, ip4(src), ip4(dst)) + opts
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def v6(tclass, src, dst, proto=TCP, sport=0, dport=0, flow=0x12345):
    payload = l4(proto, sport, dport)
    word = (6 << 28) | (tclass << 20) | flow
    return struct.pack("!IHBB16s16s", word, len(payload), proto, 64,
                       ip6(src), ip6(dst)) + payload


def v6frag(tclass, src, dst, proto, sport, dport, offset, more=1):
    """IPv6 with a fragment header; only offset 0 carries the L4 header."""
    data = l4(proto, sport, dport) if offset == 0 else bytes(8)
    frag = struct.pack("!BBHI", proto, 0, offset << 3 | more, 0x1234)
    word = (6 << 28) | (tclass << 20) | 0x12345
    return struct.pack("!IHBB16s16s", word, len(frag) + len(data), 44, 64,
                       ip6(src), ip6(dst)) + frag + data


def eth(l3, ethertype, vlan=None):
    if vlan is not None:
        return MAC + struct.pack("!HHH", 0x8100, vlan, ethertype) + l3
    return MAC + struct.pack("!H", ethertype) + l3


def e4(*a, vlan=None, **k):
    return eth(v4(*a, **k), 0x0800, vlan)


def e6(*a, **k):
    return eth(v6(*a, **k), 0x86DD)


def set_tos4(pkt, tos, l3=14):
    """The expected result: TOS replaced, checksum recomputed in full."""
    b = bytearray(pkt)
    b[l3 + 1] = tos
    ihl = (b[l3] & 0xF) * 4
    b[l3 + 10:l3 + 12] = b"\0\0"
    b[l3 + 10:l3 + 12] = struct.pack("!H", csum(bytes(b[l3:l3 + ihl])))
    return bytes(b)


def set_tc6(pkt, tclass, l3=14):
    b = bytearray(pkt)
    (word,) = struct.unpack("!I", b[l3:l3 + 4])
    word = (word & ~(0xFF << 20)) | (tclass << 20)
    b[l3:l3 + 4] = struct.pack("!I", word)
    return bytes(b)


def key(family, proto, src, dst, sport, dport):
    if family == AF_INET:
        s, d = ip4(src) + bytes(12), ip4(dst) + bytes(12)
    else:
        s, d = ip6(src), ip6(dst)
    return (struct.pack("=BBH", family, proto, 0) + s + d
            + struct.pack("!HH", sport, dport))


# Flows, as the upload side sees them (WAN address is the source).
EF4 = (AF_INET, TCP, WAN4, PEER4, 40000, 4200)
UDP4 = (AF_INET, UDP, WAN4, PEER4, 40001, 443)
CS6_6 = (AF_INET6, TCP, WAN6, PEER6, 40002, 22)
UDP6 = (AF_INET6, UDP, WAN6, PEER6, 40004, 443)
EF, CS6, CS4, CS1 = 46, 48, 32, 8


def up4(dscp, ecn, f, **k):
    return e4(dscp << 2 | ecn, f[2], f[3], f[1], f[4], f[5], **k)


def down4(dscp, ecn, f, **k):
    return e4(dscp << 2 | ecn, f[3], f[2], f[1], f[5], f[4], **k)


def cases():
    """(name, prog, input, expected output) and ("dump", expected map)."""
    c = []
    run = lambda name, prog, pkt, out=None: c.append(
        ("run", name, prog, pkt, pkt if out is None else out))
    dump = lambda name, entries: c.append(("dump", name, entries))

    # Learning: only non-zero DSCP is inserted.
    run("learn EF tcp4", "dscp_learn", up4(EF, 0, EF4))
    run("learn DSCP0 udp4", "dscp_learn", up4(0, 0, UDP4))
    run("learn EF fragment", "dscp_learn",
        e4(EF << 2, WAN4, PEER4, UDP, 50000, 50001, frag_off=0x10))
    run("learn EF icmp", "dscp_learn", e4(EF << 2, WAN4, PEER4, ICMP))
    t6 = v6(CS6 << 2 | 1, CS6_6[2], CS6_6[3], TCP, CS6_6[4], CS6_6[5])
    run("learn CS6 tcp6 ecn1", "dscp_learn", eth(t6, 0x86DD))
    dump("map after learning", {key(*EF4): EF, key(*CS6_6): CS6})

    # Restore on the reversed tuple; ECN kept; checksum fixed.
    p = down4(CS1, 1, EF4)
    run("restore EF tcp4 ecn1", "dscp_restore", p, set_tos4(p, EF << 2 | 1))
    p = down4(CS1, 3, EF4, vlan=35)
    run("restore EF vlan", "dscp_restore", p, set_tos4(p, EF << 2 | 3, l3=18))
    p = e4(CS1 << 2 | 2, PEER4, WAN4, TCP, 4200, 40000,
           opts=bytes([1, 1, 1, 1]))  # IHL 6
    run("restore EF ihl6", "dscp_restore", p, set_tos4(p, EF << 2 | 2))
    p = down4(EF, 0, EF4)
    run("restore EF already set", "dscp_restore", p)
    p = down4(CS1, 2, UDP4)
    run("restore miss udp4 -> 0", "dscp_restore", p, set_tos4(p, 2))
    p = e4(CS1 << 2, PEER4, WAN4, ICMP)
    run("restore icmp -> 0", "dscp_restore", p, set_tos4(p, 0))
    p = e4(CS1 << 2 | 1, PEER4, WAN4, UDP, 50001, 50000, frag_off=0x10)
    run("restore fragment -> 0", "dscp_restore", p, set_tos4(p, 1))
    p = e4(CS1 << 2 | 1, PEER4, WAN4, TCP, 4201, 40000)
    run("restore other port -> 0", "dscp_restore", p, set_tos4(p, 1))
    p = e6(CS1 << 2 | 2, CS6_6[3], CS6_6[2], TCP, CS6_6[5], CS6_6[4])
    run("restore CS6 tcp6 ecn2", "dscp_restore", p, set_tc6(p, CS6 << 2 | 2))
    p = e6(CS1 << 2 | 3, PEER6, WAN6, UDP, 53, 40003)
    run("restore miss udp6 -> 0", "dscp_restore", p, set_tc6(p, 3))
    p = e6(CS1 << 2, PEER6, WAN6, 0, 0, 0)  # hop-by-hop header: no match
    run("restore ext hdr6 -> 0", "dscp_restore", p, set_tc6(p, 0))
    arp = MAC + struct.pack("!H", 0x0806) + bytes(28)
    run("non-IP untouched", "dscp_restore", arp)

    # A flow going back to 0 is updated, and its replies follow.
    run("learn EF flow now 0", "dscp_learn", up4(0, 0, EF4))
    dump("map after change", {key(*EF4): 0, key(*CS6_6): CS6})
    p = down4(CS1, 0, EF4)
    run("restore after change -> 0", "dscp_restore", p, set_tos4(p, 0))

    # IPv6 fragments: the first (offset 0) has the ports, later ones not.
    up = lambda dscp, f, off: eth(v6frag(dscp << 2, f[2], f[3], f[1], f[4], f[5], off), 0x86DD)
    down = lambda dscp, ecn, f, off: eth(
        v6frag(dscp << 2 | ecn, f[3], f[2], f[1], f[5], f[4], off), 0x86DD)
    run("learn EF udp6 first fragment", "dscp_learn", up(EF, UDP6, 0))
    run("learn CS4 udp6 later fragment", "dscp_learn",
        up(CS4, (AF_INET6, UDP, WAN6, PEER6, 40005, 443), 185))
    dump("map after ipv6 fragments", {key(*EF4): 0, key(*CS6_6): CS6, key(*UDP6): EF})
    p = down(CS1, 1, UDP6, 0)
    run("restore EF udp6 first fragment", "dscp_restore", p, set_tc6(p, EF << 2 | 1))
    p = down(CS1, 2, CS6_6, 0)
    run("restore CS6 tcp6 first fragment", "dscp_restore", p, set_tc6(p, CS6 << 2 | 2))
    p = down(CS1, 3, UDP6, 185)
    run("restore udp6 later fragment -> 0", "dscp_restore", p, set_tc6(p, 3))
    p = down(EF, 0, UDP6, 0)
    run("restore udp6 first fragment already set", "dscp_restore", p)
    return c


def gen(d):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "steps.txt"), "w") as f:
        for n, c in enumerate(cases()):
            if c[0] == "run":
                open(os.path.join(d, "%d.in" % n), "wb").write(c[3])
                f.write("run %d %s %d.in\n" % (n, c[2], n))
            else:
                f.write("dump %d\n" % n)


def map_entries(path):
    out = {}
    for e in json.load(open(path)):
        k = bytes(int(x, 16) for x in e["key"])
        v = int(e["value"][0], 16)
        out[k] = v
    return out


def check(d, r):
    fails = 0
    for n, c in enumerate(cases()):
        name = c[1]
        try:
            if c[0] == "run":
                ret = int(open(os.path.join(r, "%d.ret" % n)).read().split()[0])
                got = open(os.path.join(r, "%d.out" % n), "rb").read()
                ok = ret == TCX_NEXT and got == c[4]
                why = "" if ok else "ret=%#x out=%s want=%s" % (
                    ret, got.hex(), c[4].hex())
            else:
                got = map_entries(os.path.join(r, "%d.json" % n))
                ok = got == c[2]
                why = "" if ok else "map=%s want=%s" % (
                    {k.hex(): v for k, v in got.items()},
                    {k.hex(): v for k, v in c[2].items()})
        except (OSError, ValueError, KeyError, IndexError) as e:
            ok, why = False, "no result: %s" % e
        print("%s %s%s" % ("PASS" if ok else "FAIL", name, "" if ok else ": " + why))
        fails += not ok
    print("ALL PASSED" if not fails else "%d FAILED" % fails)
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "gen":
        gen(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "check":
        sys.exit(check(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
