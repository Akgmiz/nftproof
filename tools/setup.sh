#!/bin/bash
# Fetch a working nftables without root.
#
# Downloads nftables 1.0.9 and its libraries from Alpine, unpacks them under
# $BASE (default ~/.nftproof/alpine), and prints the version. nftproof
# runs them inside an unprivileged user namespace, where CAP_NET_ADMIN comes
# from the namespace rather than from root.
set -eu

BASE="${NFTPROOF_ALPINE:-$HOME/.nftproof/alpine}"
APKS="${TMPDIR:-/tmp}/nftproof-apks"
ALP="https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64"

mkdir -p "$BASE" "$APKS"
cd "$APKS"
for pkg in \
  musl-1.2.5-r4 libgcc-13.2.1_git20240309-r1 libmnl-1.0.5-r2 libnftnl-1.2.6-r0 \
  jansson-2.14-r4 gmp-6.3.0-r1 libncursesw-6.4_p20240420-r2 readline-8.2.10-r0 \
  busybox-1.36.1-r31 nftables-1.0.9-r2
do
  [ -f "$pkg.apk" ] || curl -sS -O "$ALP/$pkg.apk"
done

cd "$BASE"
for f in "$APKS"/*.apk; do tar xzf "$f" 2>/dev/null || true; done

LD_LIBRARY_PATH="$BASE/lib:$BASE/usr/lib" \
  "$BASE/lib/ld-musl-x86_64.so.1" "$BASE/usr/sbin/nft" --version
echo "installed under $BASE"
