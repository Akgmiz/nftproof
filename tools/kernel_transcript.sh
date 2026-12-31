#!/bin/bash
# Reproduces, from an empty directory, the claim in ARCHITECTURE.md section 8:
# real nftables kernel validation and real packet probes with no root and no VM.
#
# Every command below is echoed by `set -x`, and its real output follows it.
# Run as an ordinary unprivileged user on x86_64 Linux with user namespaces enabled.

set -x

id
sudo -n true || true

BASE=/workspace/alpine-verify
APKS=/tmp/nftproof-apks
rm -rf "$BASE" "$APKS"
mkdir -p "$BASE" "$APKS"
cd "$APKS" || exit 1

ALP=https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64
for pkg in \
  musl-1.2.5-r4 \
  libgcc-13.2.1_git20240309-r1 \
  libmnl-1.0.5-r2 \
  libnftnl-1.2.6-r0 \
  jansson-2.14-r4 \
  gmp-6.3.0-r1 \
  libncursesw-6.4_p20240420-r2 \
  readline-8.2.10-r0 \
  busybox-1.36.1-r31 \
  nftables-1.0.9-r2
do
  curl -sS -O "$ALP/$pkg.apk"
done
ls -l "$APKS"

cd "$BASE" || exit 1
for f in "$APKS"/*.apk; do tar xzf "$f" 2>/dev/null; done
ls "$BASE" "$BASE/usr/sbin" "$BASE/bin"

export LD_LIBRARY_PATH="$BASE/lib:$BASE/usr/lib"
NFT="$BASE/lib/ld-musl-x86_64.so.1 $BASE/usr/sbin/nft"
BB="$BASE/lib/ld-musl-x86_64.so.1 $BASE/bin/busybox"

$NFT --version

# ---------------------------------------------------------------- ruleset ---
cat > /tmp/nftproof-policy.nft <<'POLICY'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "eth0" tcp dport 22 counter accept
    iifname "eth0" udp dport 53 counter accept
    iifname "eth0" tcp dport 502 counter drop
  }
  chain output {
    type filter hook output priority 0; policy accept;
  }
}
POLICY
cat /tmp/nftproof-policy.nft

# ------------------------------------------------------- syntax check only ---
unshare -rn sh -c "$NFT -c -f /tmp/nftproof-policy.nft"
echo "nft -c -f exit=$?"

# a deliberately invalid ruleset, to show the check is not a rubber stamp
cat > /tmp/nftproof-bad.nft <<'BAD'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    tcp dport 22 accept
    this_is_not_a_match accept
  }
}
BAD
unshare -rn sh -c "$NFT -c -f /tmp/nftproof-bad.nft"
echo "nft -c -f (bad) exit=$?"

# --------------------------------------------- load in a throwaway netns ---
unshare -rn sh -c "$NFT -f /tmp/nftproof-policy.nft && $NFT list ruleset"

# ------------------------------------------------------------ packet probe ---
cat > /tmp/nftproof-probe.py <<'PROBE'
import socket, struct, subprocess, os, time, sys

NFT = ["/workspace/alpine-verify/lib/ld-musl-x86_64.so.1",
       "/workspace/alpine-verify/usr/sbin/nft"]
env = dict(os.environ)
env["LD_LIBRARY_PATH"] = "/workspace/alpine-verify/lib:/workspace/alpine-verify/usr/lib"

def nft(*args):
    return subprocess.run(NFT + list(args), capture_output=True, text=True, env=env)

def send(src, dst, sport, dport, proto=6, flags=0x02):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    payload = b""
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0)
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    total = 20 + len(l4)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    csum = 0
    for i in range(0, 20, 2):
        csum += (ip[i] << 8) + ip[i + 1]
    while csum >> 16:
        csum = (csum & 0xFFFF) + (csum >> 16)
    ip = ip[:10] + struct.pack("!H", (~csum) & 0xFFFF) + ip[12:]
    s.sendto(ip + l4, (dst, 0))
    s.close()

print("--- before any packet")
print(nft("list", "ruleset").stdout)

send("203.0.113.9", "127.0.0.1", 51000, 22, proto=6)      # tcp/22 -> counter accept
send("203.0.113.9", "127.0.0.1", 51001, 502, proto=6)     # tcp/502 -> counter drop
send("203.0.113.9", "127.0.0.1", 51002, 53, proto=17)     # udp/53 -> counter accept
time.sleep(0.3)

print("--- after three packets")
print(nft("list", "ruleset").stdout)
PROBE

unshare -rn sh -c "$BB ip link set lo name eth0 && $BB ip link set eth0 up && $BB ip addr show eth0 && $NFT -f /tmp/nftproof-policy.nft && python3 /tmp/nftproof-probe.py"

echo "done"
