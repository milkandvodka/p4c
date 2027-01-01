#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Subham Shah
#
# SPDX-License-Identifier: Apache-2.0
#
# Time per packet of Katran's C and of the P4 port in ../katran.p4, with BPF_PROG_TEST_RUN.
#
#   sudo env PATH="$PATH" [PIPELINE_ID=92] ./run.sh <katran checkout> [cpumap|head]   build, load, check, time
#   ./run.sh --build-only <katran checkout> [mode]                    build only, no root needed
#
# The P4 port is loaded as nikss pipeline 91, or PIPELINE_ID if set. The script stops if that pipeline
# exists already, and it unloads only the pipeline it loaded.
#
# The numbers in p4c#6276 used Katran at f6efb2b3456661bb49220855fddce0336362f89b and clang 18.
# p4c-ebpf, nikss-ctl, bpftool, clang, llc and python3 must be in PATH, and p4c's eBPF runtime
# (backends/ebpf/runtime, which builds libbpf) must be built, as for the PTF tests.
set -euo pipefail
BUILD_ONLY=0; [ "${1:-}" = --build-only ] && { BUILD_ONLY=1; shift; }
[ $# -ge 1 ] || { sed -n 7,16p "$0"; exit 2; }
KATRAN=$(realpath "$1"); MODE=${2:-cpumap}
case "$MODE" in cpumap|head) ;; *) echo "mode must be cpumap or head" >&2; exit 2;; esac
HERE=$(cd "$(dirname "$0")" && pwd); TESTS=$(realpath "$HERE/../../../tests"); OUT=$(mktemp -d); ID=${PIPELINE_ID:-91}
case "$ID" in ''|0*|*[!0-9]*|??????????*) echo "PIPELINE_ID must be a number from 1 to 999999999, without leading zeros" >&2; exit 2;; esac
echo "output in $OUT (kept)"
echo "kernel $(uname -r), $(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2- | sed "s/^ *//"), $(clang --version | head -1)"

# 1. Katran's XDP program, with the flags used for the numbers in p4c#6276 (x86, -mcpu=v1 like the P4 build).
(cd "$KATRAN" && clang -I. -I/usr/include/x86_64-linux-gnu -D__KERNEL__ -D__TARGET_ARCH_x86 \
    -Wno-unused-value -Wno-pointer-sign -Wno-compare-distinct-pointer-types \
    -O2 -g -target bpf -mcpu=v1 -c katran/lib/bpf/balancer.bpf.c -o "$OUT/katran.o")

# 2. The P4 port, built as p4c's PTF tests build it.
(cd "$TESTS" && make -s -f ../runtime/kernel.mk BPFOBJ="$OUT/p4.o" P4FILE="$HERE/../katran.p4" ARGS="" \
    P4C=p4c-ebpf P4ARGS="--Wdisable=unused --max-ternary-masks 3 --xdp2tc=$MODE --xdp" psa)

# 3. The benchmark program, linked against the libbpf that p4c's runtime builds.
R=$(realpath "$TESTS/../runtime/install")
B=$(find "$R" -name bpf.h -path "*bpf/bpf.h" -print -quit); A=$(find "$R" -name libbpf.a -not -path "*bootstrap*" -print -quit)
[ -n "$B" ] && [ -n "$A" ] && [ -e "$(dirname "$B")/libbpf.h" ] || { echo "no libbpf in $R: build p4c's eBPF runtime first" >&2; exit 1; }
H=$(dirname "$(dirname "$B")")
gcc -O2 -Wall -Wno-stringop-overread -Wno-missing-field-initializers -I"$H" "$HERE/katran_bench.c" "$A" \
    -lelf -lz -o "$OUT/katran_bench"
"$OUT/katran_bench" dry "$OUT/katran.o" > /dev/null
echo "built katran.o, p4.o and katran_bench"
[ $BUILD_ONLY = 1 ] && exit 0

# 4. Load the P4 port with nikss-ctl and program it as katran.py does: two VIPs (TCP port 443),
#    two servers each, behind the ActionSelectors.
# One run at a time per pipeline number. Other tools that load nikss pipelines do not take this lock,
# so use a pipeline number that nothing else uses at the same time.
exec 9> "/run/katran-bench-$ID.lock"; flock -n 9 || { echo "another run uses pipeline $ID" >&2; exit 1; }
FS=$(stat -f -c %T /sys/fs/bpf)
if [ "$FS" = sysfs ]; then mount bpffs /sys/fs/bpf -t bpf
elif [ "$FS" != bpf_fs ]; then echo "/sys/fs/bpf holds a $FS file system, not bpffs" >&2; exit 1; fi
if [ -e "/sys/fs/bpf/pipeline$ID" ]; then
    echo "nikss pipeline $ID exists already; set PIPELINE_ID to a free number" >&2
    exit 1
fi
# From here on the pipeline is ours, also if loading fails half-way.
trap 'nikss-ctl pipeline unload id "$ID" > /dev/null || { echo "could not unload nikss pipeline $ID" >&2; exit 1; }' EXIT
nikss-ctl pipeline load id $ID "$OUT/p4.o"
ref() { python3 -c "import json,sys; print(json.load(sys.stdin)[sys.argv[1]][sys.argv[2]])" "$1" "$2"; }
T=ingress_table_forward_encap_
for x in "v4 10.200.1.1" "v6 fc00:1::1"; do set -- $x
    nikss-ctl table add pipe $ID ingress_table_vip_vip_$1 action id 1 key $2 "443^0xffff" 6 data 1 priority 2
done
for x in "v4 as1 172.16.7.7 10.0.0.1 10.0.0.2" "v6 as2 fc00:2::7 fc00::1 fc00::2"; do set -- $x
    gid=$(nikss-ctl action-selector create-group pipe $ID $T$2 | ref $T$2 added_group_ref)
    for r in $4 $5; do
        m=$(nikss-ctl action-selector add-member pipe $ID $T$2 action id 1 data $r $3 | ref $T$2 added_member_ref)
        nikss-ctl action-selector add-to-group pipe $ID $T$2 $m to $gid
    done
    nikss-ctl table add pipe $ID ${T}table_fwd_encap_$1 ref key 1 data group $gid
done
# Packets from BPF_PROG_TEST_RUN arrive on the loopback device (ifindex 1), and the port sends them back.
bpftool map update pinned /sys/fs/bpf/pipeline$ID/maps/tx_port key hex 01 00 00 00 value hex 01 00 00 00 00 00 00 00

# 5. What the verifier says, then the output check and the timing.
"$OUT/katran_bench" stack "$OUT/katran.o" xdp
"$OUT/katran_bench" stack "$OUT/p4.o" xdp_ingress/xdp-ingress
"$OUT/katran_bench" run "$OUT/katran.o" "P4=/sys/fs/bpf/pipeline$ID/xdp_ingress_xdp-ingress"
