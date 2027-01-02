#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2027 Subham Shah
#
# SPDX-License-Identifier: Apache-2.0
#
# Katran's base test fixtures and katran_tester's configuration for them, replayed against Katran's XDP
# program and the P4 port in ../../katran.p4 with BPF_PROG_TEST_RUN: first the output check, then the timing.
#
#   ./run.sh --build-only <katran> <folly> [<out dir>]                          build and check, no root
#   sudo env PATH="$PATH" [PIPELINE_ID=93] [CALLS=1000000] ./run.sh <katran> <folly> [<out dir>]
#
# <katran>: a Katran checkout (the numbers in README.md used f6efb2b3456661bb49220855fddce0336362f89b).
# <folly>: folly at the revision that Katran pins (tool/deps/github_hashes/facebook/folly-rev.txt); only
# folly/hash and the headers it includes are compiled. Both are read, not changed; the packets and the
# configuration are made from them into <out dir> (a new temporary directory if not given), which is kept.
# Needs what ../run.sh needs, and g++ with C++20. The P4 port is loaded as nikss pipeline 93, or PIPELINE_ID.
set -euo pipefail
BUILD_ONLY=0; [ "${1:-}" = --build-only ] && { BUILD_ONLY=1; shift; }
[ $# -ge 2 ] && [ $# -le 3 ] || { sed -n 9,17p "$0"; exit 2; }
KATRAN=$(realpath "$1"); FOLLY=$(realpath "$2"); OUT=${3:-$(mktemp -d)}; mkdir -p "$OUT"; OUT=$(realpath "$OUT")
HERE=$(cd "$(dirname "$0")" && pwd); TESTS=$(realpath "$HERE/../../../../tests"); ID=${PIPELINE_ID:-93}; CALLS=${CALLS:-1000000}
case "$ID" in ''|0*|*[!0-9]*|??????????*) echo "PIPELINE_ID must be a number from 1 to 999999999, without leading zeros" >&2; exit 2;; esac
case "$CALLS" in ''|0*|*[!0-9]*|??????????*) echo "CALLS must be a positive number" >&2; exit 2;; esac
echo "output in $OUT (kept)"
echo "kernel $(uname -r), $(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2- | sed "s/^ *//"), $(clang --version | head -1), $(g++ --version | head -1)"

# 0. What the exporter takes from these sources: folly::IPAddress::hash() (export.cpp repeats its statements)
#    and how KatranLb uses it, numbers VIPs and reals and keeps their rings (stubs/katran/lib/KatranLb.h).
need() { grep -qF -- "$2" "$1" || { echo "$1 does not have: $2" >&2; exit 1; }; }
need "$FOLLY/folly/IPAddressV4.h" 'static const uint32_t seed = AF_INET;'
need "$FOLLY/folly/IPAddressV4.h" 'uint32_t hashed = hash::fnv32_buf(&addr_, 4);'
need "$FOLLY/folly/IPAddressV4.h" 'return hash::hash_combine(seed, hashed);'
need "$FOLLY/folly/IPAddressV6.cpp" 'static const uint64_t seed = AF_INET6;'
need "$FOLLY/folly/IPAddressV6.cpp" 'hash::SpookyHashV2::Hash128(&addr_, 16, &hash1, &hash2);'
need "$FOLLY/folly/IPAddressV6.cpp" 'return hash::hash_combine(seed, hash1, hash2);'
need "$FOLLY/folly/IPAddressV6.cpp" 'return IPAddress::createIPv4(*this).hash();'
L="$KATRAN/katran/lib/KatranLb.cpp"
need "$L" 'ureal.updatedReal.hash = raddr.hash();'
need "$L" 'auto ch_positions = vip_iter->second.batchRealsUpdate(ureals);'
need "$L" 'keys[i] = vipNum * config_.chRingSize + chPositions[i].pos;'
need "$L" 'for (uint32_t i = 1; i < config_.maxReals; i++) {'
need "$L" 'auto vip_num = vipNums_[0];'
need "$L" 'vip_iter->second.setVipFlags(flag);'

# 1. Katran's XDP program, as ../run.sh builds it.
(cd "$KATRAN" && clang -I. -I/usr/include/x86_64-linux-gnu -D__KERNEL__ -D__TARGET_ARCH_x86 \
    -Wno-unused-value -Wno-pointer-sign -Wno-compare-distinct-pointer-types \
    -O2 -g -target bpf -mcpu=v1 -c katran/lib/bpf/balancer.bpf.c -o "$OUT/katran.o")

# 2. The P4 port, as ../run.sh builds it in cpumap mode.
(cd "$TESTS" && make -s -f ../runtime/kernel.mk BPFOBJ="$OUT/p4.o" P4FILE="$HERE/../../katran.p4" ARGS="" \
    P4C=p4c-ebpf P4ARGS="--Wdisable=unused --max-ternary-masks 3 --xdp2tc=cpumap --xdp" psa)

# 3. The exporter, from Katran's and folly's sources as they are, with stubs/ for what they include of
#    folly, glog and googletest; folly configured as its CMake build configures it on x86-64 Linux.
K="$KATRAN/katran/lib"
g++ -std=c++20 -O2 -Wall -Wno-sign-compare -I"$HERE/stubs" -I"$KATRAN" -I"$FOLLY" \
    -DFOLLY_NO_CONFIG -DFOLLY_HAVE_INT128_T=1 -DFOLLY_HAVE_UNALIGNED_ACCESS=1 -DFOLLY_HAVE_WEAK_SYMBOLS=1 \
    "$HERE/export.cpp" "$K/testing/tools/PacketBuilder.cpp" "$K/testing/utils/KatranTestProvision.cpp" \
    "$K/Vip.cpp" "$K/CHHelpers.cpp" "$K/MaglevBase.cpp" "$K/MaglevHash.cpp" "$K/MaglevHashV2.cpp" "$K/MurmurHash3.cpp" \
    "$K/tests/CHHelpersTest.cpp" "$K/tests/MurmurHash3Test.cpp" "$FOLLY/folly/hash/SpookyHashV2.cpp" \
    "$FOLLY/folly/hash/test/FnvHashTest.cpp" "$FOLLY/folly/hash/test/SpookyHashV2Test.cpp" -o "$OUT/katran_export"

# 4. The replay program, linked against the libbpf that p4c's runtime builds (as ../run.sh does).
R=$(realpath "$TESTS/../runtime/install")
B=$(find "$R" -name bpf.h -path "*bpf/bpf.h" -print -quit); A=$(find "$R" -name libbpf.a -not -path "*bootstrap*" -print -quit)
[ -n "$B" ] && [ -n "$A" ] && [ -e "$(dirname "$B")/libbpf.h" ] || { echo "no libbpf in $R: build p4c's eBPF runtime first" >&2; exit 1; }
gcc -O2 -Wall -Wno-stringop-overread -Wno-missing-field-initializers -I"$(dirname "$(dirname "$B")")" \
    "$HERE/katran_fixtures.c" "$A" -lelf -lz -o "$OUT/katran_fixtures"
echo "built katran.o, p4.o, katran_export and katran_fixtures"

# 5. Katran's and folly's unit tests of the hashes, the export, and the checks that need no root.
"$OUT/katran_export" selftest
"$OUT/katran_export" export "$OUT"
(cd "$OUT" && sha256sum fixtures.txt provision.txt rings.bin)
"$OUT/katran_fixtures" dry "$OUT/katran.o" "$OUT"
[ $BUILD_ONLY = 1 ] && exit 0

# 6. Load the P4 port with nikss-ctl and configure it from provision.txt: every VIP, and for each VIP whose
#    servers have its address family, one ActionSelector group with those servers (Katran has a ring per VIP).
exec 9> "/run/katran-bench-$ID.lock"; flock -n 9 || { echo "another run uses pipeline $ID" >&2; exit 1; }
MOUNTED=0; LOADED=0
FS=$(stat -f -c %T /sys/fs/bpf)
if [ "$FS" = sysfs ]; then mount bpffs /sys/fs/bpf -t bpf; MOUNTED=1
elif [ "$FS" != bpf_fs ]; then echo "/sys/fs/bpf holds a $FS file system, not bpffs" >&2; exit 1; fi
cleanup() {
    local rc=$?
    if [ $LOADED = 1 ] && ! nikss-ctl pipeline unload id "$ID" > /dev/null; then echo "could not unload nikss pipeline $ID" >&2; rc=1
    elif [ $MOUNTED = 1 ] && ! umount /sys/fs/bpf; then echo "could not unmount /sys/fs/bpf" >&2; rc=1; fi
    exit $rc
}
trap cleanup EXIT
[ ! -e "/sys/fs/bpf/pipeline$ID" ] || { echo "nikss pipeline $ID exists already; set PIPELINE_ID to a free number" >&2; exit 1; }
LOADED=1   # from here on the pipeline is ours, also if loading fails half-way
nikss-ctl pipeline load id "$ID" "$OUT/p4.o"
ref() { python3 -c "import json,sys; print(json.load(sys.stdin)[sys.argv[1]][sys.argv[2]])" "$1" "$2"; }
fam() { case $1 in *:*) echo v6;; *) echo v4;; esac; }
declare -A RADDR MEMBERS
while read -r kind a b _; do
    case $kind in real) RADDR[$a]=$b;; member) MEMBERS[$a]="${MEMBERS[$a]:-} $b";; esac
done < "$OUT/provision.txt"
T=ingress_table_forward_encap_
while read -r kind num a port proto _; do
    [ "$kind" = vip ] || continue
    f=$(fam "$a")
    nikss-ctl table add pipe "$ID" "ingress_table_vip_vip_$f" action id 1 key "$a" "$port" "$proto" data "$num"
    m=${MEMBERS[$num]:-}; same=1
    for r in $m; do [ "$(fam "${RADDR[$r]}")" = "$f" ] || same=0; done
    if [ -z "$m" ]; then echo "VIP $num ($a $port $proto): no servers, no group"; continue; fi
    if [ $same = 0 ]; then echo "VIP $num ($a $port $proto): servers of the other address family, which the P4 port cannot encapsulate; no group"; continue; fi
    if [ "$f" = v4 ]; then sel=as1 src=172.16.7.7; else sel=as2 src=fc00:2::7; fi   # as katran_fixtures.c expects
    gid=$(nikss-ctl action-selector create-group pipe "$ID" "$T$sel" | ref "$T$sel" added_group_ref)
    for r in $m; do
        mem=$(nikss-ctl action-selector add-member pipe "$ID" "$T$sel" action id 1 data "${RADDR[$r]}" "$src" | ref "$T$sel" added_member_ref)
        nikss-ctl action-selector add-to-group pipe "$ID" "$T$sel" "$mem" to "$gid"
    done
    nikss-ctl table add pipe "$ID" "${T}table_fwd_encap_$f" ref key "$num" data group "$gid"
    echo "VIP $num ($a $port $proto): group $gid with servers$(for r in $m; do printf ' %s' "${RADDR[$r]}"; done)"
done < "$OUT/provision.txt"
# Packets from BPF_PROG_TEST_RUN arrive on the loopback device (ifindex 1), and the port sends them back.
bpftool map update pinned "/sys/fs/bpf/pipeline$ID/maps/tx_port" key hex 01 00 00 00 value hex 01 00 00 00 00 00 00 00

# 7. The output check (Katran must give every expected packet, or nothing is timed), then the timing.
P4="/sys/fs/bpf/pipeline$ID/xdp_ingress_xdp-ingress"
"$OUT/katran_fixtures" check "$OUT/katran.o" "$OUT" "$P4"
"$OUT/katran_fixtures" time "$OUT/katran.o" "$OUT" "$P4" "$CALLS"
