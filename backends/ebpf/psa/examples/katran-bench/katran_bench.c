// SPDX-FileCopyrightText: 2026 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Katran (C) and the P4 port of p4c #6280, same packets, one packet per run (repeat = 1: with repeat > 1 the
// kernel does not restore the packet, so later runs would see an already encapsulated packet).
//   katran_bench dry <katran.o>                         no root: checks the maps, prints the packets
//   katran_bench stack <obj> <section>                  root: loads one program, prints the verifier's statistics
//   katran_bench run <katran.o> <name>=<pinned prog>... root: checks every program's output, then times them
// The P4 programs are loaded and configured by nikss-ctl beforehand, as p4c's PTF tests do.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define RING 65537
#define BENCH_CPU 2   // the CPU the benchmark runs on; Katran's LRU for this CPU is filled in
#define CONNS 65536
#define F_LRU_BYPASS (1 << 1)  // balancer_consts.h
#define DIE(...) do { fprintf(stderr, "STOPPED: " __VA_ARGS__); fprintf(stderr, " (errno %d: %s)\n", errno, strerror(errno)); exit(1); } while (0)
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;

struct flow_key { u32 src[4], dst[4]; u16 port[2]; u8 proto; };                 // katran
struct vip_definition { u32 vip[4]; u16 port; u8 proto; };                       // katran
struct vip_meta { u32 flags, vip_num; };                                         // katran
struct real_pos_lru { u32 pos; u64 atime; };                                     // katran
struct real_definition { u32 dst[4]; u8 flags; };                                // katran
struct ctl_value { union { u64 value; u8 mac[6]; }; };                           // katran
struct lb_stats { u64 v1, v2; };                                                 // katran

static struct bpf_program *only(struct bpf_object *o, const char *sec) {
    struct bpf_program *p, *r = NULL;
    bpf_object__for_each_program(p, o) {
        int want = !strcmp(bpf_program__section_name(p), sec);
        bpf_program__set_autoload(p, want);
        if (want) { bpf_program__set_type(p, BPF_PROG_TYPE_XDP); bpf_program__set_expected_attach_type(p, 0); r = p; }
    }
    if (!r) DIE("no section %s", sec);
    return r;
}
static void nopin(struct bpf_object *o) {
    struct bpf_map *m;
    bpf_object__for_each_map(m, o) if (bpf_map__set_pin_path(m, NULL)) DIE("cannot unset the pin path");
}
static struct bpf_map *map(struct bpf_object *o, const char *name, size_t k, size_t v) {
    struct bpf_map *m = bpf_object__find_map_by_name(o, name);
    if (!m) DIE("no map %s", name);
    if (bpf_map__key_size(m) != k || bpf_map__value_size(m) != v)
        DIE("map %s has sizes %u/%u, expected %zu/%zu", name, bpf_map__key_size(m), bpf_map__value_size(m), k, v);
    return m;
}
static void set(struct bpf_map *m, const void *k, const void *v) {
    if (bpf_map_update_elem(bpf_map__fd(m), k, v, BPF_ANY)) DIE("cannot update map %s", bpf_map__name(m));
}
static void info(const char *name, int fd) {
    struct bpf_prog_info i = {0}; u32 n = sizeof i;
    if (bpf_prog_get_info_by_fd(fd, &i, &n)) DIE("prog info");
    printf("  %-24s instructions %5u  JIT %6u bytes  verifier processed %7u\n", name, i.xlated_prog_len / 8, i.jited_prog_len, i.verified_insns);
}

// ---- packets: the addresses of p4c's katran.py
static const u8 vip6[16] = {0xfc, 0, 0, 1, [15] = 1}, src6[16] = {0xfc, 0, 0, 9, [15] = 9};
static const u8 real6[2][16] = {{0xfc, 0, [15] = 1}, {0xfc, 0, [15] = 2}};
enum { TO_VIP4, TO_VIP6, OTHER4 };
static const char *cname[3] = {"IPv4 to a VIP", "IPv6 to a VIP", "IPv4 not to a VIP"};
static int packet(u8 *p, int c, u32 flow, int syn) {
    static const u8 eth[12] = {2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2};
    int v6 = c == TO_VIP6, l3 = v6 ? 40 : 20, pay = 26, len = 14 + l3 + 20 + pay;
    memset(p, 0, len); memcpy(p, eth, 12);
    u16 sport = 1024 + flow % 60000; u32 host = 1 + flow / 60000;
    u8 *ip = p + 14, *t = ip + l3;
    if (v6) {
        p[12] = 0x86; p[13] = 0xdd; ip[0] = 0x60; ip[5] = 20 + pay; ip[6] = 6; ip[7] = 33;
        memcpy(ip + 8, src6, 16); ip[23] = host; memcpy(ip + 24, vip6, 16);
    } else {
        p[12] = 8; ip[0] = 0x45; ip[3] = 20 + 20 + pay; ip[5] = 77; ip[8] = 33; ip[9] = 6;
        u8 a[8] = {192, 168, 9, host, 10, 200, 1, c == OTHER4 ? 2 : 1}; memcpy(ip + 12, a, 8);
        u32 s = 0; for (int i = 0; i < 20; i += 2) s += ip[i] << 8 | ip[i + 1];
        s = (s >> 16) + (s & 0xffff); s += s >> 16; ip[10] = ~s >> 8; ip[11] = ~s;
    }
    t[0] = sport >> 8; t[1] = sport; t[2] = 443 >> 8; t[3] = 443 & 255; t[12] = 0x50; t[13] = syn ? 2 : 16; t[14] = 255;
    return len;
}
static u32 run(int fd, u8 *in, int len, u8 *out, u32 *outlen, u32 *ret) {
    LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = in, .data_size_in = len, .repeat = 1);
    if (out) { o.data_out = out; o.data_size_out = 512; }
    if (bpf_prog_test_run_opts(fd, &o)) DIE("test run failed");
    if (outlen) *outlen = o.data_size_out;
    *ret = o.retval;
    return o.duration;
}
// A packet for a VIP must come back encapsulated for one of the two servers, with the original packet inside.
static int encap_ok(int c, const u8 *in, int len, const u8 *out, u32 olen) {
    int h = c == TO_VIP6 ? 40 : 20;
    if (olen != (u32)(len + h) || memcmp(out + 14 + h, in + 14, len - 14)) return 0;
    if (c == TO_VIP6) return out[20] == 41 && (!memcmp(out + 38, real6[0], 16) || !memcmp(out + 38, real6[1], 16));
    return out[23] == 4 && out[30] == 10 && out[31] == 0 && out[32] == 0 && (out[33] == 1 || out[33] == 2);
}
// Katran's count of TCP packets other than SYNs that missed its LRU, summed over all CPUs:
// stats[MAX_VIPS + LRU_MISS_CNTR].v2 (balancer_consts.h), a per-CPU array.
static u64 nonsyn_lru_misses(struct bpf_map *m) {
    int n = libbpf_num_possible_cpus(); if (n < 1) DIE("cannot count the CPUs");
    struct lb_stats v[n]; u32 key = 512 + 1;
    if (bpf_map_lookup_elem(bpf_map__fd(m), &key, v)) DIE("cannot read Katran's statistics");
    u64 sum = 0; for (int i = 0; i < n; i++) sum += v[i].v2;
    return sum;
}
static const char *verdict(u32 r) {
    static const char *v[] = {"ABORTED", "DROP", "PASS", "TX", "REDIRECT"};
    return r < 5 ? v[r] : "?";
}
static u64 number(const char *s, u64 max) {   // a whole number up to max, or stop
    char *end; errno = 0; unsigned long long v = strtoull(s, &end, 0);
    if (errno || end == s || *end || *s == '-' || v > max) DIE("not a valid number: %s", s);
    return v;
}
static int cmp(const void *a, const void *b) { u32 x = *(u32 *)a, y = *(u32 *)b; return (x > y) - (x < y); }

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(argv[1], "stack") && argc == 4) {   // the verifier's own numbers, BPF_LOG_STATS
        static char log[1 << 20];
        struct bpf_object *o = bpf_object__open(argv[2]); if (!o) DIE("open %s", argv[2]);
        struct bpf_program *p = only(o, argv[3]); nopin(o);
        bpf_program__set_log_buf(p, log, sizeof log); bpf_program__set_log_level(p, 4);
        if (bpf_object__load(o)) { fputs(log, stderr); DIE("cannot load %s", argv[2]); }
        char *s = strstr(log, "stack depth"), *q = strstr(log, "processed");
        char *e = s ? strchr(s, '\n') : NULL, *f = q ? strchr(q, '\n') : NULL;
        if (e) *e = 0;
        if (f) *f = 0;
        printf("%s: %s | %s\n", argv[2], s ? s : "no stack depth", q ? q : "");
        info(argv[2], bpf_program__fd(p));
        return 0;
    }
    if (!strcmp(argv[1], "fillring") && argc == 7) {   // fillring <pinned map> <first index> <count> <a> <b>: a, b, a, b, ...
        int m = bpf_obj_get(argv[2]); if (m < 0) DIE("cannot open %s", argv[2]);
        struct bpf_map_info mi = {0}; u32 n = sizeof mi;
        if (bpf_map_get_info_by_fd(m, &mi, &n) || mi.key_size != 4 || mi.value_size != 4) DIE("%s is not a u32 -> u32 map", argv[2]);
        u64 first = number(argv[3], ~0ULL), count = number(argv[4], ~0ULL);
        u32 v[2] = {(u32)number(argv[5], 0xffffffffULL), (u32)number(argv[6], 0xffffffffULL)};
        if (first > mi.max_entries || count > mi.max_entries - first) DIE("ring past the end of %s (%u entries)", argv[2], mi.max_entries);
        for (u32 i = 0; i < count; i++) { u32 k = first + i; if (bpf_map_update_elem(m, &k, &v[i & 1], BPF_ANY)) DIE("update %u", k); }
        printf("filled %llu positions of %s from %llu with %u, %u\n", count, argv[2], first, v[0], v[1]);
        return 0;
    }
    if (!strcmp(argv[1], "same") && argc == 4) {   // same <pinned prog A> <pinned prog B>: identical output for every packet?
        int a = bpf_obj_get(argv[2]), b = bpf_obj_get(argv[3]); if (a < 0 || b < 0) DIE("cannot open the programs");
        u8 in[512], oa[512], ob[512]; u32 la, lb, ra, rb; int n = 0;
        for (int c = 0; c < 3; c++) for (u32 f = 0; f < 10000; f++) {
            int len = packet(in, c, f, f & 1);
            run(a, in, len, oa, &la, &ra); run(b, in, len, ob, &lb, &rb); n++;
            if (ra != rb || la != lb || memcmp(oa, ob, la)) { printf("DIFFERENT: %s, flow %u (verdict %u/%u, %u/%u bytes)\n", cname[c], f, ra, rb, la, lb); return 1; }
        }
        printf("identical output for all %d packets (10000 flows each of: %s, %s, %s)\n", n, cname[0], cname[1], cname[2]);
        return 0;
    }
    if (strcmp(argv[1], "dry") && strcmp(argv[1], "run")) { fprintf(stderr, "unknown command or arguments: %s\n", argv[1]); return 2; }
    int dry = !strcmp(argv[1], "dry");

    // Two copies of Katran: F_LRU_BYPASS (picks the server on every packet, as the P4 port does) and with its LRU.
    struct bpf_object *k[2]; struct bpf_program *kp[2];
    struct bpf_map *kvip[2], *kring[2], *kreal[2], *kctl[2], *klru[2], *kfall[2], *kstats[2];
    for (int i = 0; i < 2; i++) {
        if (!(k[i] = bpf_object__open(argv[2]))) DIE("cannot open %s", argv[2]);
        kp[i] = only(k[i], "xdp");
        kvip[i] = map(k[i], "vip_map", sizeof(struct vip_definition), sizeof(struct vip_meta));
        kring[i] = map(k[i], "ch_rings", 4, 4); kreal[i] = map(k[i], "reals", 4, sizeof(struct real_definition));
        kctl[i] = map(k[i], "ctl_array", 4, sizeof(struct ctl_value)); klru[i] = map(k[i], "lru_mapping", 4, 4);
        kfall[i] = map(k[i], "fallback_cache", sizeof(struct flow_key), sizeof(struct real_pos_lru));
        kstats[i] = map(k[i], "stats", 4, sizeof(struct lb_stats));
        if (bpf_map__set_max_entries(kfall[i], CONNS)) DIE("max_entries");
    }
    if (dry) {
        printf("Katran maps ok\n");
        for (int c = 0; c < 3; c++) { u8 b[256]; int n = packet(b, c, 7, 1); printf("PKT%d ", c); for (int i = 0; i < n; i++) printf("%02x", b[i]); printf("\n"); }
        return 0;
    }
    cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(BENCH_CPU, &cs); if (sched_setaffinity(0, sizeof cs, &cs)) DIE("cannot run on CPU %d", BENCH_CPU);
    enum { MAXP = 16 }; int np = 0, fd[MAXP]; const char *name[MAXP];
    for (int i = 0; i < 2; i++) {
        if (bpf_object__load(k[i])) DIE("cannot load Katran");
        u32 zero = 0, cpu = BENCH_CPU;
        struct ctl_value mac = {.mac = {2, 0, 0, 0, 0, 9}}; set(kctl[i], &zero, &mac);
        struct vip_definition v = {.port = htons(443), .proto = 6}; struct vip_meta vm = {i == 0 ? F_LRU_BYPASS : 0, 0};
        memcpy(v.vip, "\x0a\xc8\x01\x01", 4); set(kvip[i], &v, &vm);
        memset(v.vip, 0, 16); memcpy(v.vip, vip6, 16); vm.vip_num = 1; set(kvip[i], &v, &vm);
        for (u32 r = 1; r <= 4; r++) {   // 1, 2: 10.0.0.1, 10.0.0.2; 3, 4: fc00::1, fc00::2 (F_IPV6)
            struct real_definition rd = {0};
            if (r <= 2) { u8 a[4] = {10, 0, 0, r}; memcpy(rd.dst, a, 4); } else { memcpy(rd.dst, real6[r - 3], 16); rd.flags = 1; }
            set(kreal[i], &r, &rd);
        }
        for (u32 j = 0; j < RING; j++) { u32 a = 1 + (j & 1), b = 3 + (j & 1), j6 = j + RING; set(kring[i], &j, &a); set(kring[i], &j6, &b); }
        int lru = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, "lru", sizeof(struct flow_key), sizeof(struct real_pos_lru), CONNS, NULL);
        if (lru < 0) DIE("cannot create the LRU");
        set(klru[i], &cpu, &lru);
    }
    struct bpf_insn e[] = {{.code = BPF_ALU64 | BPF_MOV | BPF_K, .imm = XDP_TX}, {.code = BPF_JMP | BPF_EXIT}};
    fd[np] = bpf_prog_load(BPF_PROG_TYPE_XDP, "empty", "GPL", e, 2, NULL); name[np++] = "empty program";
    if (fd[0] < 0) DIE("cannot load the empty program");
    fd[np] = bpf_program__fd(kp[0]); name[np++] = "Katran, LRU bypass";
    fd[np] = bpf_program__fd(kp[1]); name[np++] = "Katran, with LRU";
    if (argc - 3 > MAXP - 3) DIE("at most %d P4 programs", MAXP - 3);
    for (int a = 3; a < argc; a++) {
        char *eq = strchr(argv[a], '='); if (!eq) DIE("bad argument %s", argv[a]);
        *eq = 0; name[np] = argv[a]; if ((fd[np] = bpf_obj_get(eq + 1)) < 0) DIE("cannot open %s", eq + 1); np++;
    }

    printf("Programs as loaded by the kernel\n");
    for (int i = 1; i < np; i++) if (i != 2) info(name[i], fd[i]);

    // Katran sends packets for a VIP back with XDP_TX, the P4 port with XDP_REDIRECT to the same port, and both pass
    // other packets to the kernel unchanged. A program that fails for packets not to a VIP is not timed for them
    // (the P4 port in head mode, where the headers do not fit in front of the packet, p4c#6279).
    printf("\nOutput check: one flow, as a SYN and as an ACK\n");
    u8 in[512], out[512], buf[512]; u32 olen, ret; int skip[MAXP][3] = {{0}};
    for (int i = 1; i < np; i++) for (int c = 0; c < 3; c++) for (int syn = 1; syn >= 0; syn--) {
        int len = packet(in, c, 7, syn); run(fd[i], in, len, out, &olen, &ret);
        u32 want = c == OTHER4 ? XDP_PASS : i < 3 ? XDP_TX : XDP_REDIRECT;
        int good = ret == want && (c == OTHER4 ? olen == (u32)len && !memcmp(out, in, len) : encap_ok(c, in, len, out, olen));
        printf("  %-24s %-18s %-3s %-8s %3d -> %3u bytes, %s\n", name[i], cname[c], syn ? "SYN" : "ACK", verdict(ret), len, olen,
               !good ? "WRONG" : c == OTHER4 ? "passed unchanged" : "encapsulated correctly");
        if (!good && c != OTHER4) DIE("wrong packet from %s", name[i]);
        if (!good) skip[i][c] = 1;
    }

    enum { FLOWS = 1000, N = 20000, REP = 9, CHUNK = 200 };
    static u32 t[MAXP][N];
    printf("\nns per packet: median of %d packets (%d flows, TCP ACK, the LRU filled by SYNs first), %d rounds;\n"
           "the median round is shown, minus the empty program\n", N, FLOWS, REP);
    for (int c = 0; c < 3; c++) {
        for (int i = 0; i < np; i++) if (!skip[i][c]) for (u32 f = 0; f < FLOWS; f++) run(fd[i], buf, packet(buf, c, f, 1), NULL, NULL, &ret);
        u64 misses = nonsyn_lru_misses(kstats[1]);
        u32 med[MAXP][REP];
        for (int j = 0; j < REP; j++) {
            for (int ch = 0; ch < N / CHUNK; ch++) for (int o = 0; o < np; o++) {   // short turns in a changing order
                int i = (ch + o) % np;
                if (skip[i][c]) continue;
                for (int n = ch * CHUNK; n < (ch + 1) * CHUNK; n++) t[i][n] = run(fd[i], buf, packet(buf, c, (u32)n % FLOWS, 0), NULL, NULL, &ret);
            }
            for (int i = 0; i < np; i++) if (!skip[i][c]) { qsort(t[i], N, 4, cmp); med[i][j] = t[i][N / 2]; }
        }
        printf("\n%s\n", cname[c]);
        for (int i = 0; i < np; i++) if (!skip[i][c]) qsort(med[i], REP, 4, cmp);
        for (int i = 0; i < np; i++)
            if (skip[i][c]) printf("  %-24s not timed: its output check failed\n", name[i]); else printf("  %-24s %5d ns   (raw %u, rounds %u-%u)\n", name[i], (int)med[i][REP / 2] - (int)med[0][REP / 2], med[i][REP / 2], med[i][0], med[i][REP - 1]);
        if (c != OTHER4) printf("  (Katran with its LRU: %llu of the %d timed ACKs missed the LRU)\n", nonsyn_lru_misses(kstats[1]) - misses, REP * N);
    }
    printf("BENCH2_DONE\n");
}
