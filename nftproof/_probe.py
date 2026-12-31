"""Runs inside the throwaway network namespace. Sends one crafted packet.

Called by nftproof.nftgate.probe. Prints one JSON object on stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import time


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--policy", required=True)
    p.add_argument("--nft", required=True)
    p.add_argument("--loader", default="")
    p.add_argument("--libpath", default="")
    p.add_argument("--busybox", default="")
    p.add_argument("--iface", default="")
    p.add_argument("--packet", required=True, help="src,dst,sport,dport,proto")
    return p.parse_args()


def nft_argv(args):
    return ([args.loader] if args.loader else []) + [args.nft]


def run(args, *extra, timeout=30):
    env = dict(os.environ)
    if args.libpath:
        env["LD_LIBRARY_PATH"] = args.libpath
    proc = subprocess.run(nft_argv(args) + list(extra), capture_output=True, text=True, env=env)
    return proc.returncode, proc.stdout, proc.stderr


def rename_iface(args, iface):
    """Present the loopback interface under the name the policy expects."""
    if not iface or iface == "lo":
        return "not needed"
    if not args.busybox:
        return "skipped: no busybox available to rename the interface"
    env = dict(os.environ)
    if args.libpath:
        env["LD_LIBRARY_PATH"] = args.libpath
    prefix = ([args.loader] if args.loader else []) + [args.busybox, "ip", "link", "set", "lo", "name", iface]
    proc = subprocess.run(prefix, capture_output=True, text=True, env=env)
    if proc.returncode != 0:
        return f"failed: {proc.stderr.strip()}"
    up = ([args.loader] if args.loader else []) + [args.busybox, "ip", "link", "set", iface, "up"]
    subprocess.run(up, capture_output=True, text=True, env=env)
    return "ok"


def add_address(args, iface, address):
    """Make the destination address local so the packet is delivered to us."""
    if not args.busybox:
        return "skipped: no busybox available to add an address"
    env = dict(os.environ)
    if args.libpath:
        env["LD_LIBRARY_PATH"] = args.libpath
    argv = ([args.loader] if args.loader else []) + [
        args.busybox, "ip", "addr", "add", f"{address}/32", "dev", iface,
    ]
    proc = subprocess.run(argv, capture_output=True, text=True, env=env)
    return "ok" if proc.returncode == 0 else f"failed: {proc.stderr.strip()}"


def counters(args):
    rc, out, err = run(args, "-j", "list", "ruleset")
    if rc != 0:
        return {}, {}
    data = json.loads(out)
    counts = {}
    verdicts = {}
    policies = {}
    for item in data.get("nftables", []):
        if "chain" in item:
            chain = item["chain"]
            policies[chain.get("name")] = chain.get("policy", "accept")
        if "rule" in item:
            rule = item["rule"]
            key = f"{rule.get('chain')}:{rule.get('handle', len(counts))}"
            for expr in rule.get("expr", []):
                if "counter" in expr:
                    counts[key] = expr["counter"].get("packets", 0)
                for verdict in ("accept", "drop", "reject"):
                    if verdict in expr:
                        verdicts[key] = verdict
    return counts, {"verdicts": verdicts, "policies": policies}


def send_packet(packet):
    src, dst, sport, dport, proto = packet.split(",")
    sport, dport = int(sport), int(dport)
    proto_num = {"tcp": 6, "udp": 17, "icmp": 1}.get(proto.lower())
    if proto_num is None:
        raise SystemExit(f"unknown protocol {proto!r}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    if proto_num == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x02, 1024, 0, 0)
    elif proto_num == 17:
        l4 = struct.pack("!HHHH", sport, dport, 8, 0)
    else:
        l4 = struct.pack("!BBHHH", 8, 0, 0, 0, 0)
    total = 20 + len(l4)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto_num, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    checksum = 0
    for i in range(0, 20, 2):
        checksum += (header[i] << 8) + header[i + 1]
    while checksum >> 16:
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    header = header[:10] + struct.pack("!H", (~checksum) & 0xFFFF) + header[12:]
    sock.sendto(header + l4, (dst, 0))
    sock.close()


def main():
    args = parse_args()
    result = {"packet": args.packet, "iface": args.iface or "lo"}

    result["iface_setup"] = rename_iface(args, args.iface)
    dst = args.packet.split(",")[1]
    result["address_setup"] = add_address(args, args.iface or "lo", dst)

    rc, out, err = run(args, "-f", args.policy)
    if rc != 0:
        print(json.dumps({**result, "ok": False, "error": "policy failed to load", "detail": err.strip()}))
        return 1

    before, meta = counters(args)
    send_packet(args.packet)
    time.sleep(0.2)
    after, _ = counters(args)

    deltas = []
    accepted = None
    for key, value in after.items():
        delta = value - before.get(key, 0)
        if delta:
            verdict = meta["verdicts"].get(key, "fall-through")
            deltas.append(f"{key} +{delta} ({verdict})")
            if verdict == "accept":
                accepted = True
            elif verdict in ("drop", "reject") and accepted is None:
                accepted = False
    if accepted is None:
        accepted = all(p == "accept" for p in meta["policies"].values()) if meta["policies"] else False

    result.update({"ok": True, "accepted": accepted, "counter_deltas": deltas})
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
