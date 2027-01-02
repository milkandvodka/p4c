#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2027 Subham Shah
#
# SPDX-License-Identifier: Apache-2.0
#
# Katran's base test fixtures and katran_tester's configuration for them, replayed against Katran's XDP
# program and the P4 port in ../../katran.p4 with BPF_PROG_TEST_RUN: first the output check, then the timing.
#
#   ./run.sh --build <katran> <folly> <build dir>                          no root: builds and checks everything
#   sudo env PATH="$PATH" [PIPELINE_ID=93] [CALLS=1000000] [ORDER=0] ./run.sh --run <build dir>
#
# --build makes <build dir> (it must not exist): the two BPF objects, the exporter and its data, the replay
# program, and SHA256SUMS of them. --run builds nothing: it copies those files into a private directory, checks
# them against SHA256SUMS, loads the P4 port as nikss pipeline 93 (or PIPELINE_ID), and runs the check and the
# timing (CALLS per fixture for method A, ORDER to alternate the programs' order). It ends with SESSION_OK only
# if everything passed and it cleaned up: the pipeline unloaded, bpffs unmounted if it mounted it, its directory gone.
# <katran>: a Katran checkout (f6efb2b3456661bb49220855fddce0336362f89b for README.md); <folly>: folly at the
# revision that Katran pins (tool/deps/github_hashes/facebook/folly-rev.txt); both are only read.
# Needs what ../run.sh needs, and g++ with C++20 and bpftool to build.
set -euo pipefail
FILES="katran.o p4.o katran_export katran_fixtures fixtures.txt provision.txt rings.bin p4-xdp2tc.txt"
HERE=$(cd "$(dirname "$0")" && pwd)

if [ "${1:-}" = --build ] && [ $# = 4 ]; then
KATRAN=$(realpath "$2"); FOLLY=$(realpath "$3"); mkdir -- "$4"; OUT=$(realpath "$4")
TESTS=$(realpath "$HERE/../../../../tests")
echo "building in $OUT"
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

# 2. The P4 port, as ../run.sh builds it in cpumap mode, and what katran_fixtures.c relies on in its XDP code:
#    a packet marked to drop returns XDP_ABORTED; a packet for the kernel gets EtherType 0x0800 and its own in
#    xdp2tc_shared_map, which the TC program puts back; where that EtherType is, from the object's BTF.
(cd "$TESTS" && make -s -f ../runtime/kernel.mk BPFOBJ="$OUT/p4.o" P4FILE="$HERE/../../katran.p4" ARGS="" \
    P4C=p4c-ebpf P4ARGS="--Wdisable=unused --max-ternary-masks 3 --xdp2tc=cpumap --xdp" psa)
C="$OUT/p4.c"
grep -A1 -F 'if (ostd->drop) {' "$C" | grep -qF 'return XDP_ABORTED;' || { echo "$C: no XDP_ABORTED for a dropped packet" >&2; exit 1; }
need "$C" 'xdp2tc_md.pkt_ether_type = eth->h_proto;'
need "$C" 'eth->h_proto = bpf_htons(0x0800);'
need "$C" 'BPF_MAP_UPDATE_ELEM(xdp2tc_shared_map, &ebpf_zero, &xdp2tc_md, BPF_ANY);'
need "$C" '*ether_type = md->pkt_ether_type;'
bpftool btf dump file "$OUT/p4.o" format raw | awk '
    /^\[[0-9]+\] STRUCT / { s = ($3 == "'"'"'xdp2tc_metadata'"'"'") } s && /^\[[0-9]+\] STRUCT / { split($4, z, "="); size = z[2] }
    s && $1 == "'"'"'pkt_ether_type'"'"'" { split($3, b, "="); off = b[2] }
    END { if (!size || off == "" || off % 8) exit 1; printf "xdp2tc_metadata %d %d\n", size, off / 8 }' > "$OUT/p4-xdp2tc.txt" ||
    { echo "cannot find struct xdp2tc_metadata in the BTF of p4.o" >&2; exit 1; }

# 3. The exporter, from Katran's and folly's sources as they are, with stubs/ for what they include of
#    folly, fmt, glog and googletest; folly configured as its CMake build configures it on x86-64 Linux.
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

# 5. Katran's and folly's unit tests of the hashes, the export, the checks that need no root, the checksums.
"$OUT/katran_export" selftest
"$OUT/katran_export" export "$OUT"
"$OUT/katran_fixtures" dry "$OUT"
(cd "$OUT" && sha256sum $FILES > SHA256SUMS && cat SHA256SUMS)
echo BUILD_OK
exit 0
fi

[ "${1:-}" = --run ] && [ $# = 2 ] || { sed -n 9,21p "$0"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "--run needs root" >&2; exit 1; }
SRC=$(realpath "$2"); ID=${PIPELINE_ID:-93}; CALLS=${CALLS:-1000000}; ORDER=${ORDER:-0}
case "$ID" in ''|0*|*[!0-9]*|??????????*) echo "PIPELINE_ID must be a number from 1 to 999999999, without leading zeros" >&2; exit 2;; esac
case "$CALLS" in ''|0*|*[!0-9]*|??????????*) echo "CALLS must be a positive number" >&2; exit 2;; esac
case "$ORDER" in ''|*[!0-9]*|?????*) echo "ORDER must be a number" >&2; exit 2;; esac
P=""; MOUNTED=0; MOUNT_ID=""; OURS=0; DONE=0; BPFFS=/sys/fs/bpf
# The mount on top at $BPFFS: "<mount ID> <file system type>", or nothing (/proc/self/mountinfo lists stacked mounts
# in the order they were made).
topmount() {
    awk -v m="$BPFFS" '$5 == m { id = $1; t = ""; for (i = 7; i <= NF; i++) if ($i == "-") { t = $(i + 1); break } }
                       END { if (id != "") print id, t }' /proc/self/mountinfo
}
# bpffs on $BPFFS if nothing is there, remembering this run's mount by its ID.
mount_bpffs() {
    local fs top
    fs=$(stat -f -c %T "$BPFFS") || { echo "cannot stat $BPFFS" >&2; return 1; }
    if [ "$fs" = sysfs ]; then
        MOUNTED=1   # before mounting, so that a signal cannot lose it: cleanup then needs MOUNT_ID or stops
        mount bpffs "$BPFFS" -t bpf || return 1
        top=$(topmount) || { echo "cannot read /proc/self/mountinfo" >&2; return 1; }
        set -- $top
        [ "${2:-}" = bpf ] || { echo "no bpffs on $BPFFS after mounting it" >&2; return 1; }
        MOUNT_ID=$1
    elif [ "$fs" != bpf_fs ]; then echo "$BPFFS holds a $fs file system, not bpffs" >&2; return 1; fi
}
cleanup() {
    local rc=$? bad=0 left top
    if [ $OURS = 1 ] && [ -e "$BPFFS/pipeline$ID" ]; then
        nikss-ctl pipeline unload id "$ID" > /dev/null || { echo "CLEANUP: nikss-ctl could not unload pipeline $ID"; bad=1; }
        [ ! -e "$BPFFS/pipeline$ID" ] || { echo "CLEANUP: $BPFFS/pipeline$ID is still there"; bad=1; }
    fi
    # Unmount only this run's own mount (by its ID), only if it is on top and empty; stop if that cannot be told.
    if [ $MOUNTED = 1 ]; then
        if ! top=$(topmount); then echo "CLEANUP: cannot read /proc/self/mountinfo"; bad=1
        else
            set -- $top
            if [ -z "${1:-}" ]; then :   # nothing is mounted there
            elif [ -z "$MOUNT_ID" ] || [ "$1" != "$MOUNT_ID" ]; then echo "CLEANUP: $BPFFS is mount $1, not this run's (${MOUNT_ID:-unknown}); left alone"; bad=1
            elif ! left=$(ls -A "$BPFFS"); then echo "CLEANUP: cannot list $BPFFS"; bad=1
            elif [ -n "$left" ]; then echo "CLEANUP: $BPFFS, which this run mounted, is not empty; left mounted"; bad=1
            elif ! umount "$BPFFS"; then echo "CLEANUP: could not unmount $BPFFS"; bad=1
            elif ! top=$(topmount); then echo "CLEANUP: cannot read /proc/self/mountinfo after unmounting"; bad=1
            else set -- $top; [ "${1:-}" != "$MOUNT_ID" ] || { echo "CLEANUP: $BPFFS is still this run's mount"; bad=1; }
            fi
        fi
    fi
    if [ -n "$P" ]; then
        rm -rf -- "$P" || bad=1
        [ ! -e "$P" ] || { echo "CLEANUP: could not remove $P"; bad=1; }
    fi
    if [ $bad = 1 ]; then echo CLEANUP_FAILED; rc=1; else echo CLEANUP_OK; fi
    [ $rc = 0 ] && [ $DONE = 1 ] && echo SESSION_OK
    exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# One run at a time: a lock for these runs, and ../run.sh's lock for the pipeline number, /run/katran-bench-<id>.lock
# (for pipeline 93 the same lock as ../run.sh with PIPELINE_ID=93).
exec 8> /run/katran-fixtures.lock; flock -n 8 || { echo "another fixtures run is going on" >&2; exit 1; }
exec 9> "/run/katran-bench-$ID.lock"; flock -n 9 || { echo "another run uses pipeline $ID" >&2; exit 1; }
P=$(mktemp -d /tmp/katran-fixtures.XXXXXXXXXX)
echo "kernel $(uname -r), $(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2- | sed "s/^ *//")"
[ "$(cd "$SRC" && awk '{print $2}' SHA256SUMS | tr '\n' ' ')" = "$FILES " ] || { echo "$SRC/SHA256SUMS does not list $FILES" >&2; exit 1; }
for f in $FILES SHA256SUMS; do cp -- "$SRC/$f" "$P/$f"; done
(cd "$P" && sha256sum --strict -c --quiet SHA256SUMS && sha256sum $FILES) || { echo "the files differ from SHA256SUMS" >&2; exit 1; }
echo "copied and checked into $P"

# Load the P4 port with nikss-ctl and configure it from provision.txt: every VIP, and for each VIP whose servers
# have its address family, one ActionSelector group with those servers (Katran has a ring per VIP).
mount_bpffs
[ ! -e "$BPFFS/pipeline$ID" ] || { echo "nikss pipeline $ID exists already; set PIPELINE_ID to a free number" >&2; exit 1; }
OURS=1   # from here on the pipeline number is ours, also if loading fails half-way
nikss-ctl pipeline load id "$ID" "$P/p4.o"
ref() { python3 -c "import json,sys; print(json.load(sys.stdin)[sys.argv[1]][sys.argv[2]])" "$1" "$2"; }
fam() { case $1 in *:*) echo v6;; *) echo v4;; esac; }
declare -A RADDR MEMBERS
while read -r kind a b _; do
    case $kind in real) RADDR[$a]=$b;; member) MEMBERS[$a]="${MEMBERS[$a]:-} $b";; esac
done < "$P/provision.txt"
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
done < "$P/provision.txt"
# Packets from BPF_PROG_TEST_RUN arrive on the loopback device (ifindex 1), and the port sends them back.
bpftool map update pinned "$BPFFS/pipeline$ID/maps/tx_port" key hex 01 00 00 00 value hex 01 00 00 00 00 00 00 00

# The output check (Katran must give and count every expected packet, or nothing is timed), then the timing.
"$P/katran_fixtures" check "$P" "$BPFFS/pipeline$ID"
"$P/katran_fixtures" time "$P" "$BPFFS/pipeline$ID" "$CALLS" "$ORDER"
DONE=1
