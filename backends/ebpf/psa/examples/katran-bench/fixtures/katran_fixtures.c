// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Replays Katran's base test fixtures, as katran_export writes them, against Katran's XDP program and the
// P4 port of p4c #6280, with BPF_PROG_TEST_RUN, one packet per call (repeat = 1, as Katran's BpfTester):
//   katran_fixtures dry   <katran.o> <data>                     no root: checks the data and Katran's maps
//   katran_fixtures check <katran.o> <data> [<pinned P4 prog>]  root: Katran must give every expected packet,
//                                                               then the P4 port's result for each fixture
//   katran_fixtures time  <katran.o> <data> <pinned P4 prog> [<calls>]   root: times each fixture that passed
// <data> holds fixtures.txt, provision.txt and rings.bin. Katran is loaded and configured here, with fresh
// maps for each command, as katran_tester configures it; the P4 port is loaded and configured by run.sh.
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
#define MAX_VIPS 512             // balancer_consts.h; the global counters follow the per-VIP ones in stats
#define LRU_CNTRS 0              // v1: packets to a VIP, v2: LRU misses
#define LRU_MISS_CNTR 1          // v1: TCP SYNs, v2: TCP packets other than SYNs that missed the LRU
#define FALLBACK_LRU_CNTR 3      // v1: packets that used fallback_cache (no per-CPU LRU)
#define XDP_TOTAL_CNTR 16        // then XDP_TX_CNTR, XDP_DROP_CNTR, XDP_PASS_CNTR
#define BENCH_CPU 2
#define PKT 4096
#define DIE(...) do { fprintf(stderr, "STOPPED: " __VA_ARGS__); fprintf(stderr, " (errno %d: %s)\n", errno, strerror(errno)); exit(1); } while (0)
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;

struct vip_definition { u32 vip[4]; u16 port; u8 proto; };                       // katran
struct vip_meta { u32 flags, vip_num; };                                         // katran
struct real_definition { u32 dst[4]; u8 flags; };                                // katran
struct ctl_value { union { u64 value; u8 mac[6]; }; };                           // katran
struct lb_stats { u64 v1, v2; };                                                 // katran
struct flow_key { u32 src[4], dst[4]; u16 port[2]; u8 proto; };                 // katran
struct real_pos_lru { u32 pos; u64 atime; };                                     // katran
struct quic_stats {                                                              // katran, lb_quic_packets_stats
    u64 ch_routed, cid_initial, cid_invalid_server_id, cid_invalid_server_id_sample, cid_routed,
        cid_unknown_real_dropped, cid_v0, cid_v1, cid_v2, cid_v3, dst_match_in_lru, dst_mismatch_in_lru,
        dst_not_found_in_lru, cid_server_id_zero;
};

// ---- the data from katran_export
enum { MAXF = 64, MAXV = 32, MAXR = 32, MAXQ = 64, MAXM = 8 };
struct fixture { int n; u32 ret, inlen, outlen; u8 *in, *out; char desc[256]; };
struct vipc { u32 num; char addr[64]; int v6; u8 a[16]; u16 port; u8 proto; u32 flags[2]; int nm; u32 m[MAXM]; };
struct realc { u32 num; char addr[64]; int v6; u8 a[16]; u8 flags; };
static struct fixture fx[MAXF]; static int nfx;
static struct vipc vip[MAXV]; static int nvip;
static struct realc real[MAXR]; static int nreal;
static u32 quic[MAXQ][2]; static int nquic;
static u32 down[MAXV][2]; static int ndown;
static u8 mac[6]; static u32 *rings;
static struct { char addr[64]; u64 pkts, bytes; } ureal[MAXR]; static int nureal;

static const char *verdict(u32 r) { static const char *v[] = {"ABORTED", "DROP", "PASS", "TX", "REDIRECT"}; return r < 5 ? v[r] : "?"; }
static int addr(const char *s, u8 *a) { memset(a, 0, 16); if (inet_pton(AF_INET, s, a) == 1) return 0; if (inet_pton(AF_INET6, s, a) == 1) return 1; DIE("not an address: %s", s); }
static const char *ntop(const u8 *a, int v6) { static char b[4][INET6_ADDRSTRLEN]; static int i; i = (i + 1) & 3; inet_ntop(v6 ? AF_INET6 : AF_INET, a, b[i], sizeof b[i]); return b[i]; }
static struct realc *realnum(u32 n) { for (int i = 0; i < nreal; i++) if (real[i].num == n) return &real[i]; return NULL; }
static u8 *unhex(const char *s, u32 *len) {
    size_t n = strlen(s); if (n % 2 || n / 2 > PKT) DIE("bad packet in fixtures.txt");
    u8 *b = malloc(n / 2 + 1); if (!b) DIE("out of memory");
    for (size_t i = 0; i < n / 2; i++) if (sscanf(s + 2 * i, "%2hhx", &b[i]) != 1) DIE("bad hex in fixtures.txt");
    *len = n / 2; return b;
}
static FILE *open_in(const char *dir, const char *name) {
    char p[4096]; snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "r"); if (!f) DIE("cannot open %s", p); return f;
}
static void load_data(const char *dir) {
    char *line = NULL; size_t cap = 0; FILE *f = open_in(dir, "fixtures.txt");
    while (getline(&line, &cap, f) > 0) {
        if (line[0] == '#') continue;
        line[strcspn(line, "\n")] = 0;
        char *save, *n = strtok_r(line, " ", &save), *r = strtok_r(NULL, " ", &save), *i = strtok_r(NULL, " ", &save),
             *o = strtok_r(NULL, " ", &save), *d = save;
        if (!n || !r || !i || !o || !d || nfx == MAXF) DIE("bad line in fixtures.txt");
        struct fixture *x = &fx[nfx++]; x->n = atoi(n); x->ret = atoi(r);
        if (x->n != nfx || x->ret > 4) DIE("fixtures.txt: fixture %d out of order", x->n);
        x->in = unhex(i, &x->inlen); x->out = unhex(o, &x->outlen); snprintf(x->desc, sizeof x->desc, "%s", d);
    }
    fclose(f); f = open_in(dir, "provision.txt");
    while (getline(&line, &cap, f) > 0) {
        char a[64]; u32 p, q, r, s, t; int k = -1;
        if (line[0] == '#') continue;
        if (sscanf(line, "mac %hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) == 6) continue;
        if (sscanf(line, "real %u %63s %u", &p, a, &q) == 3 && nreal < MAXR) {
            struct realc *x = &real[nreal++]; x->num = p; snprintf(x->addr, 64, "%s", a); x->v6 = addr(a, x->a); x->flags = q;
            if (q != (u32)x->v6) DIE("provision.txt: real %u flags %u", p, q);
            continue;
        }
        if (sscanf(line, "vip %u %63s %u %u %u %u", &p, a, &q, &r, &s, &t) == 6 && nvip < MAXV) {
            struct vipc *x = &vip[nvip]; if (p != (u32)nvip++) DIE("provision.txt: VIPs out of order");
            x->num = p; snprintf(x->addr, 64, "%s", a); x->v6 = addr(a, x->a); x->port = q; x->proto = r; x->flags[0] = s; x->flags[1] = t;
            continue;
        }
        if (sscanf(line, "member %u %u", &p, &q) == 2) {
            if (p >= (u32)nvip || vip[p].nm == MAXM || !realnum(q)) DIE("provision.txt: bad member");
            vip[p].m[vip[p].nm++] = q; continue;
        }
        if (sscanf(line, "quic %u %u", &p, &q) == 2 && nquic < MAXQ) { quic[nquic][0] = p; quic[nquic++][1] = q; k = 0; }
        else if (sscanf(line, "down %u %u", &p, &q) == 2 && ndown < MAXV) { down[ndown][0] = p; down[ndown++][1] = q; k = 0; }
        else if (sscanf(line, "upstream-real-stats %63s %u %u", a, &p, &q) == 3 && nureal < MAXR) {
            snprintf(ureal[nureal].addr, 64, "%s", a); ureal[nureal].pkts = p; ureal[nureal++].bytes = q; k = 0;
        }
        if (k) DIE("provision.txt: cannot read %s", line);
    }
    fclose(f); free(line);
    for (int i = 0; i < nquic; i++) if (!realnum(quic[i][1])) DIE("provision.txt: server id for an unknown real");
    for (int i = 0; i < ndown; i++) if (down[i][0] >= (u32)nvip) DIE("provision.txt: down real of an unknown VIP");
    f = open_in(dir, "rings.bin");
    size_t n = (size_t)nvip * RING; rings = malloc(n * 4 + 1);
    if (!rings || fread(rings, 4, n, f) != n || fgetc(f) != EOF) DIE("rings.bin does not hold %d rings", nvip);
    fclose(f);
    for (int v = 0; v < nvip; v++) for (u32 j = 0; j < RING; j++) {
        u32 x = rings[(size_t)v * RING + j]; int ok = vip[v].nm == 0 ? x == 0 : 0;
        for (int m = 0; m < vip[v].nm; m++) ok |= x == vip[v].m[m];
        if (!ok) DIE("rings.bin: VIP %d position %u holds %u, not one of its reals", v, j, x);
    }
}

// ---- how the P4 port should handle each fixture, from katran.p4 (p4c #6280 at e960c4e638) and the XDP code that
// p4c-ebpf makes of it. E: the same verdict and output as Katran. N: the same outcome, in the P4 port's way:
//  - forwarded: it keeps the Ethernet header, takes the outer source from its table, picks the server with its
//    ActionSelector's CRC32 and sends the packet with XDP_REDIRECT to the port it came in on;
//  - dropped: XDP_ABORTED, which p4c's PSA XDP code returns for a dropped packet (ebpfPsaDeparser.cpp);
//  - to the kernel: XDP_PASS with the EtherType set to 0x0800; with --xdp2tc=cpumap the original goes to
//    xdp2tc_shared_map, and the P4 port's TC program puts it back (ebpfPsaDeparser.cpp, ebpfPipeline.cpp).
// U: Katran does something that the P4 port does not have.
static const char p4class[] = "?NNNNUNNUUUUNNNENNUUUENNUUUUUUUUUUUUUUU";
static const char *p4missing(int n) {
    switch (n) {
    case 5: return "IPv4 VIP with IPv6 servers (IPv4 in IPv6)";
    case 8: case 9: return "answering ICMP echo requests";
    case 10: case 11: return "ICMP errors for the flow they quote";
    case 18: return "connection table (this fixture is an LRU hit)";
    case 19: case 20: return "hashing the destination port only";
    case 33: return "dropping packets larger than MAX_PCKT_SIZE";
    case 36: return "UDP flow migration (down reals)";
    default: return n >= 24 && n <= 38 ? "QUIC: connection IDs, server IDs and their LRU use" : "?";
    }
}
static const u8 p4src4[4] = {172, 16, 7, 7}, p4src6[16] = {0xfc, 0, 0, 2, [15] = 7};   // as run.sh programs it

// The VIP of a fixture's input packet, as Katran's lookup_vip: the exact port, then port 0.
static int fixture_vip(const struct fixture *f) {
    const u8 *p = f->in, *ip = p + 14, *dst; int v6, l4; u8 proto;
    if (f->inlen < 34) return -1;
    if (p[12] == 8 && p[13] == 0) { v6 = 0; proto = ip[9]; dst = ip + 16; l4 = 14 + (ip[0] & 15) * 4; }
    else if (p[12] == 0x86 && p[13] == 0xdd && f->inlen >= 54) { v6 = 1; proto = ip[6]; dst = ip + 24; l4 = 54; }
    else return -1;
    u16 port = (proto == 6 || proto == 17) && f->inlen >= (u32)l4 + 4 ? p[l4 + 2] << 8 | p[l4 + 3] : 0;
    for (int k = 0; k < 2; k++, port = 0)
        for (int v = 0; v < nvip; v++)
            if (vip[v].v6 == v6 && !memcmp(vip[v].a, dst, v6 ? 16 : 4) && vip[v].port == port && vip[v].proto == proto) return v;
    return -1;
}
static int is_member(const struct vipc *v, const u8 *a, int v6) {
    for (int m = 0; m < v->nm; m++) { struct realc *r = realnum(v->m[m]); if (r->v6 == v6 && !memcmp(r->a, a, v6 ? 16 : 4)) return 1; }
    return 0;
}
static u32 fold(const u8 *b, int n) { u32 s = 0; for (int i = 0; i < n; i += 2) s += b[i] << 8 | b[i + 1]; while (s >> 16) s = (s & 0xffff) + (s >> 16); return s; }
// Class N, forwarded: the packet, encapsulated as the P4 port does it for a server of the fixture's VIP.
// Writes the server.
static int p4_forward_ok(const struct fixture *f, const u8 *o, u32 olen, u32 ret, char *why, size_t wl, char *server) {
    int vi = fixture_vip(f); const u8 *in = f->in + 14, *x = o + 14;
    if (vi < 0) { snprintf(why, wl, "no VIP for this packet"); return 0; }
    const struct vipc *v = &vip[vi]; int h = v->v6 ? 40 : 20;
    if (ret != XDP_REDIRECT) { snprintf(why, wl, "verdict %s, not REDIRECT", verdict(ret)); return 0; }
    if (olen != f->inlen + h) { snprintf(why, wl, "%u bytes, not %u", olen, f->inlen + h); return 0; }
    if (memcmp(o, f->in, 14)) { snprintf(why, wl, "the Ethernet header changed"); return 0; }
    if (memcmp(o + 14 + h, in, f->inlen - 14)) { snprintf(why, wl, "the inner packet changed"); return 0; }
    if (!v->v6) {
        if (x[0] != 0x45 || x[1] != in[1] || (x[2] << 8 | x[3]) != (in[2] << 8 | in[3]) + 20 || x[4] || x[5] || x[6] || x[7] ||
            x[8] != 64 || x[9] != 4 || fold(x, 20) != 0xffff || memcmp(x + 12, p4src4, 4)) {
            snprintf(why, wl, "wrong outer IPv4 header"); return 0;
        }
        if (!is_member(v, x + 16, 0)) { snprintf(why, wl, "%s is not a server of VIP %u", ntop(x + 16, 0), v->num); return 0; }
        snprintf(server, 64, "%s", ntop(x + 16, 0));
    } else {
        if (x[0] >> 4 != 6 || ((x[0] & 15) << 4 | x[1] >> 4) != ((in[0] & 15) << 4 | in[1] >> 4) || (x[1] & 15) || x[2] || x[3] ||
            (u32)(x[4] << 8 | x[5]) != f->inlen - 14 || x[6] != 41 || x[7] != 64 || memcmp(x + 8, p4src6, 16)) {
            snprintf(why, wl, "wrong outer IPv6 header"); return 0;
        }
        if (!is_member(v, x + 24, 1)) { snprintf(why, wl, "%s is not a server of VIP %u", ntop(x + 24, 1), v->num); return 0; }
        snprintf(server, 64, "%s", ntop(x + 24, 1));
    }
    snprintf(why, wl, "IPv%d encapsulation to %s", v->v6 ? 6 : 4, server);
    return 1;
}
static int ether_0800(const struct fixture *f, const u8 *o, u32 olen) {   // unchanged but for the EtherType, 0x0800
    return olen == f->inlen && !memcmp(o, f->in, 12) && o[12] == 8 && !o[13] && !memcmp(o + 14, f->in + 14, olen - 14);
}
// Class N: the same outcome as Katran's in the P4 port's way (above). For a forwarded packet, writes the server.
static int p4_normal_ok(const struct fixture *f, const u8 *o, u32 olen, u32 ret, char *why, size_t wl, char *server) {
    if (f->ret == XDP_TX) return p4_forward_ok(f, o, olen, ret, why, wl, server);
    if (f->ret == XDP_DROP) {
        if (ret == XDP_ABORTED && olen == f->inlen && !memcmp(o, f->in, olen)) { snprintf(why, wl, "dropped (ABORTED), packet unchanged"); return 1; }
        snprintf(why, wl, "not dropped as the P4 port drops (ABORTED, packet unchanged)"); return 0;
    }
    if (f->ret == XDP_PASS && ret == XDP_PASS && ether_0800(f, o, olen)) { snprintf(why, wl, "to the kernel, packet unchanged but for the EtherType, 0x0800"); return 1; }
    snprintf(why, wl, "not passed as the P4 port passes (PASS, packet unchanged but for the EtherType, 0x0800)"); return 0;
}
static void describe(const struct fixture *f, const u8 *o, u32 olen, u32 ret, char *b, size_t n) {
    if (olen == f->inlen && !memcmp(o, f->in, olen)) snprintf(b, n, "%s, packet unchanged", verdict(ret));
    else if (ether_0800(f, o, olen)) snprintf(b, n, "%s, packet unchanged but for the EtherType, 0x0800", verdict(ret));
    else if (olen == f->inlen + 20 && o[12] == 8 && !o[13] && o[23] == 4) snprintf(b, n, "%s, IPv4 encapsulation to %s", verdict(ret), ntop(o + 30, 0));
    else if (olen == f->inlen + 40 && o[12] == 0x86 && (o[20] == 41 || o[20] == 4)) snprintf(b, n, "%s, IPv6 encapsulation to %s", verdict(ret), ntop(o + 38, 1));
    else snprintf(b, n, "%s, %u bytes", verdict(ret), olen);
}
static void hexdump(const char *what, const u8 *b, u32 n) { printf("      %s ", what); for (u32 i = 0; i < n; i++) printf("%02x", b[i]); printf("\n"); }
static void diff(const struct fixture *f, const u8 *o, u32 olen, u32 ret) {
    u32 i = 0; while (i < olen && i < f->outlen && o[i] == f->out[i]) i++;
    char d[160]; describe(f, o, olen, ret, d, sizeof d);
    printf("      expected %s, %u bytes; got %s; first difference at byte %u\n", verdict(f->ret), f->outlen, d, i);
    hexdump("expected", f->out, f->outlen); hexdump("got     ", o, olen);
}

// The check of class N itself: it must accept the P4 port's result for each class N fixture (for a forwarded
// packet, what forwarding_encap_v4 or forwarding_encap_v6 in katran.p4 make of it for a server of its VIP), and
// reject it with the wrong verdict, one byte less, or any one byte changed.
static int p4_selftest(void) {
    u8 o[PKT]; char why[200], s[64]; int bad = 0, n = 0, m = 0;
    for (int i = 0; i < nfx; i++) {
        const struct fixture *f = &fx[i]; int vi = fixture_vip(f); u32 olen = f->inlen, ret = f->ret;
        if (p4class[f->n] != 'N') continue;
        memcpy(o, f->in, f->inlen);
        if (f->ret == XDP_DROP) ret = XDP_ABORTED;
        if (f->ret == XDP_PASS) { o[12] = 8; o[13] = 0; }
        if (f->ret == XDP_TX && vi >= 0) {
            const struct vipc *v = &vip[vi]; const u8 *in = f->in + 14; u8 *x = o + 14; int h = v->v6 ? 40 : 20;
            ret = XDP_REDIRECT; olen = f->inlen + h;
            memset(x, 0, h); memcpy(x + h, in, f->inlen - 14);
            if (!v->v6) {
                u16 l = (in[2] << 8 | in[3]) + 20; x[0] = 0x45; x[1] = in[1]; x[2] = l >> 8; x[3] = l; x[8] = 64; x[9] = 4;
                memcpy(x + 12, p4src4, 4); memcpy(x + 16, realnum(v->m[0])->a, 4);
                u16 c = ~fold(x, 20); x[10] = c >> 8; x[11] = c;
            } else {
                u16 l = f->inlen - 14; x[0] = 0x60 | (in[0] & 15); x[1] = in[1] & 0xf0; x[4] = l >> 8; x[5] = l; x[6] = 41; x[7] = 64;
                memcpy(x + 8, p4src6, 16); memcpy(x + 24, realnum(v->m[0])->a, 16);
            }
        }
        n++;
        if (!p4_normal_ok(f, o, olen, ret, why, sizeof why, s)) printf("  the P4 check rejects a right packet for #%d: %s\n", f->n, why), bad = 1;
        for (u32 r = 0; r < 5; r++)
            if (r != ret && p4_normal_ok(f, o, olen, r, why, sizeof why, s)) printf("  the P4 check accepts #%d with verdict %s\n", f->n, verdict(r)), bad = 1;
        if (p4_normal_ok(f, o, olen - 1, ret, why, sizeof why, s)) printf("  the P4 check accepts #%d one byte shorter\n", f->n), bad = 1;
        for (u32 b = 0; b < olen; b++, m++) {
            o[b] ^= 0x80;
            if (p4_normal_ok(f, o, olen, ret, why, sizeof why, s)) printf("  the P4 check accepts #%d with byte %u changed\n", f->n, b), bad = 1;
            o[b] ^= 0x80;
        }
    }
    printf("P4 check (class N): accepts the P4 port's result for %d fixtures, rejects all %d one-byte changes of them\n", n, m);
    return bad || !n;
}

// ---- Katran's object and maps
struct katran { struct bpf_object *o; struct bpf_program *p; struct bpf_map *vip_map, *reals, *ch_rings, *ctl, *lru_mapping, *fallback,
                *stats, *quic_stats, *server_id, *down_map, *reals_stats, *vip_miss; };
static struct bpf_map *map(struct bpf_object *o, const char *name, enum bpf_map_type type, size_t k, size_t v, u32 max) {
    struct bpf_map *m = bpf_object__find_map_by_name(o, name);
    if (!m) DIE("no map %s", name);
    if (bpf_map__type(m) != type || bpf_map__key_size(m) != k || bpf_map__value_size(m) != v || bpf_map__max_entries(m) != max)
        DIE("map %s: type %d, sizes %u/%u, %u entries; expected %d, %zu/%zu, %u", name, bpf_map__type(m), bpf_map__key_size(m),
            bpf_map__value_size(m), bpf_map__max_entries(m), type, k, v, max);
    return m;
}
static void kopen(struct katran *k, const char *path) {
    struct bpf_program *p; struct bpf_map *m;
    if (!(k->o = bpf_object__open(path))) DIE("cannot open %s", path);
    k->p = NULL;
    bpf_object__for_each_program(p, k->o) {   // only balancer_ingress, as an XDP program
        int want = !strcmp(bpf_program__section_name(p), "xdp");
        bpf_program__set_autoload(p, want);
        if (want) { bpf_program__set_type(p, BPF_PROG_TYPE_XDP); bpf_program__set_expected_attach_type(p, 0); k->p = p; }
    }
    if (!k->p) DIE("no section xdp in %s", path);
    bpf_object__for_each_map(m, k->o) if (bpf_map__set_pin_path(m, NULL)) DIE("cannot unset the pin path");
    // The maps of the default build (balancer_maps.h, control_data_maps.h), as KatranLb uses them.
    k->vip_map = map(k->o, "vip_map", BPF_MAP_TYPE_HASH, sizeof(struct vip_definition), sizeof(struct vip_meta), MAX_VIPS);
    k->reals = map(k->o, "reals", BPF_MAP_TYPE_ARRAY, 4, sizeof(struct real_definition), 4096);
    k->ch_rings = map(k->o, "ch_rings", BPF_MAP_TYPE_ARRAY, 4, 4, MAX_VIPS * RING);
    k->ctl = map(k->o, "ctl_array", BPF_MAP_TYPE_ARRAY, 4, sizeof(struct ctl_value), 16);
    k->lru_mapping = map(k->o, "lru_mapping", BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 128);
    k->fallback = map(k->o, "fallback_cache", BPF_MAP_TYPE_LRU_HASH, sizeof(struct flow_key), sizeof(struct real_pos_lru), 1000);
    k->stats = map(k->o, "stats", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct lb_stats), 2 * MAX_VIPS);
    k->quic_stats = map(k->o, "quic_stats_map", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct quic_stats), 1);
    k->server_id = map(k->o, "server_id_map", BPF_MAP_TYPE_ARRAY, 4, 4, 0x00fffffe);
    k->down_map = map(k->o, "vip_to_down_reals_map", BPF_MAP_TYPE_HASH_OF_MAPS, sizeof(struct vip_definition), 4, MAX_VIPS);
    k->reals_stats = map(k->o, "reals_stats", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct lb_stats), 4096);
    k->vip_miss = map(k->o, "vip_miss_stats", BPF_MAP_TYPE_ARRAY, 4, sizeof(struct vip_definition), 1);
    // Maps of features that the fixtures' configuration does not have (katran_tester finds features by them).
    static const char *feature[] = {"decap_dst", "lpm_src_v4", "lpm_src_v6", "event_pipe", "global_lru_maps", "vip_lpm_map"};
    for (size_t i = 0; i < sizeof feature / sizeof *feature; i++)
        if (bpf_object__find_map_by_name(k->o, feature[i])) DIE("%s has map %s: not the default build", path, feature[i]);
}
static void set(struct bpf_map *m, const void *k, const void *v) { if (bpf_map_update_elem(bpf_map__fd(m), k, v, BPF_ANY)) DIE("cannot update map %s", bpf_map__name(m)); }
static void get(struct bpf_map *m, const void *k, void *v) { if (bpf_map_lookup_elem(bpf_map__fd(m), k, v)) DIE("cannot read map %s", bpf_map__name(m)); }
static struct vip_definition vipdef(const struct vipc *v) {
    struct vip_definition d; memset(&d, 0, sizeof d); memcpy(d.vip, v->a, v->v6 ? 16 : 4); d.port = htons(v->port); d.proto = v->proto; return d;
}
// profile 0: prepareLbData(lb) as in katran_tester's fixture run; 1: prepareLbData(lb, true) as in its perf run.
// What KatranLb writes (KatranLb.cpp: loadBpfProgs 859-925, addVip, updateRealsMap, programHashRing,
// modifyQuicRealsMapping, getOrCreateDownRealsInnerMapFd), then read back.
static void kload(struct katran *k, int profile) {
    if (bpf_object__load(k->o)) DIE("cannot load Katran");
    u32 zero = 0; struct ctl_value c; memset(&c, 0, sizeof c); memcpy(c.mac, mac, 6); set(k->ctl, &zero, &c);
    struct vip_definition none; memset(&none, 0, sizeof none); set(k->vip_miss, &zero, &none);
    for (int i = 0; i < nvip; i++) { struct vip_definition d = vipdef(&vip[i]); struct vip_meta m = {vip[i].flags[profile], vip[i].num}; set(k->vip_map, &d, &m); }
    for (int i = 0; i < nreal; i++) { struct real_definition r; memset(&r, 0, sizeof r); memcpy(r.dst, real[i].a, 16); r.flags = real[i].flags; set(k->reals, &real[i].num, &r); }
    u32 n = (u32)nvip * RING, *keys = malloc(n * 4); if (!keys) DIE("out of memory");
    for (u32 j = 0; j < n; j++) keys[j] = j;
    u32 count = n; if (bpf_map_update_batch(bpf_map__fd(k->ch_rings), keys, rings, &count, NULL) || count != n) DIE("cannot write ch_rings");
    for (int i = 0; i < nquic; i++) set(k->server_id, &quic[i][0], &quic[i][1]);
    for (int i = 0; i < ndown; i++) {
        LIBBPF_OPTS(bpf_map_create_opts, o, .map_flags = BPF_F_NO_PREALLOC);
        int inner = bpf_map_create(BPF_MAP_TYPE_HASH, "down_reals", 4, 1, 4096, &o); u8 dummy = 0;
        if (inner < 0 || bpf_map_update_elem(inner, &down[i][1], &dummy, BPF_ANY)) DIE("cannot make the down reals map");
        struct vip_definition d = vipdef(&vip[down[i][0]]); set(k->down_map, &d, &inner); close(inner);
    }
    // read back
    struct ctl_value c2; get(k->ctl, &zero, &c2); if (memcmp(c2.mac, mac, 6)) DIE("ctl_array");
    for (int i = 0; i < nvip; i++) { struct vip_definition d = vipdef(&vip[i]); struct vip_meta m; get(k->vip_map, &d, &m); if (m.vip_num != vip[i].num || m.flags != vip[i].flags[profile]) DIE("vip_map"); }
    for (int i = 0; i < nreal; i++) { struct real_definition r; get(k->reals, &real[i].num, &r); if (memcmp(r.dst, real[i].a, 16) || r.flags != real[i].flags) DIE("reals"); }
    for (u32 j = 0; j < n; j++) { u32 v; get(k->ch_rings, &j, &v); if (v != rings[j]) DIE("ch_rings position %u", j); }
    for (int i = 0; i < nquic; i++) { u32 v; get(k->server_id, &quic[i][0], &v); if (v != quic[i][1]) DIE("server_id_map"); }
    for (int i = 0; i < ndown; i++) {
        struct vip_definition d = vipdef(&vip[down[i][0]]); u32 id; u8 v; get(k->down_map, &d, &id);
        int fd = bpf_map_get_fd_by_id(id); if (fd < 0 || bpf_map_lookup_elem(fd, &down[i][1], &v) || v) DIE("vip_to_down_reals_map"); close(fd);
    }
    free(keys);
    printf("Katran configured (%s): %d VIPs, %d reals, %d rings of %d positions, %d server ids, %d down real(s); maps read back\n",
           profile ? "perf run, prepareLbData(lb, true)" : "fixture run, prepareLbData(lb)", nvip, nreal, nvip, RING, nquic, ndown);
}
static struct lb_stats stat(struct bpf_map *m, u32 key) {
    int n = libbpf_num_possible_cpus(); if (n < 1) DIE("cannot count the CPUs");
    struct lb_stats v[n], s = {0, 0}; get(m, &key, v);
    for (int i = 0; i < n; i++) { s.v1 += v[i].v1; s.v2 += v[i].v2; }
    return s;
}
static struct quic_stats quicstat(struct bpf_map *m) {
    int n = libbpf_num_possible_cpus(); if (n < 1) DIE("cannot count the CPUs");
    struct quic_stats v[n], s; u32 zero = 0; memset(&s, 0, sizeof s); get(m, &zero, v);
    for (int i = 0; i < n; i++) for (size_t j = 0; j < sizeof s / 8; j++) ((u64 *)&s)[j] += ((u64 *)&v[i])[j];
    return s;
}
struct snap { struct lb_stats lru, miss, fallback; struct quic_stats q; };
static struct snap snap(struct katran *k) {
    struct snap s = {stat(k->stats, MAX_VIPS + LRU_CNTRS), stat(k->stats, MAX_VIPS + LRU_MISS_CNTR), stat(k->stats, MAX_VIPS + FALLBACK_LRU_CNTR), quicstat(k->quic_stats)};
    return s;
}

static u32 run(int fd, const u8 *in, u32 len, u8 *out, u32 *olen, u32 *ret) {
    LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = in, .data_size_in = len, .repeat = 1);
    if (out) { o.data_out = out; o.data_size_out = PKT; }
    if (bpf_prog_test_run_opts(fd, &o)) DIE("test run failed");
    if (olen) *olen = o.data_size_out;
    *ret = o.retval;
    return o.duration;
}
static int exact(const struct fixture *f, const u8 *o, u32 olen, u32 ret) { return ret == f->ret && olen == f->outlen && !memcmp(o, f->out, olen); }
static void info(const char *name, int fd) {
    struct bpf_prog_info i; u32 n = sizeof i; memset(&i, 0, sizeof i);
    if (bpf_prog_get_info_by_fd(fd, &i, &n)) DIE("prog info");
    printf("  %-8s instructions %5u  JIT %6u bytes  verifier processed %7u\n", name, i.xlated_prog_len / 8, i.jited_prog_len, i.verified_insns);
}
static void pin_cpu(void) { cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(BENCH_CPU, &cs); if (sched_setaffinity(0, sizeof cs, &cs)) DIE("cannot run on CPU %d", BENCH_CPU); }

// ---- dry: everything that needs no root
static int dry(void) {
    int n[5] = {0}, bad = 0;
    if (nfx != (int)sizeof p4class - 2) { printf("  %d fixtures, but P4 classes for %zu\n", nfx, sizeof p4class - 2); return 1; }
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; n[f->ret]++;
        if ((f->ret == XDP_PASS || f->ret == XDP_DROP) && (f->inlen != f->outlen || memcmp(f->in, f->out, f->inlen)))
            printf("  #%d: a PASS or DROP fixture whose expected packet is not its input\n", f->n), bad = 1;
        char c = p4class[f->n];
        if (c == 'E' && (f->ret != XDP_PASS || f->in[12] != 8 || f->in[13])) printf("  #%d: class E but not an IPv4 packet for the kernel\n", f->n), bad = 1;
        if (c == 'N' && f->ret == XDP_PASS && f->in[12] == 8 && !f->in[13]) printf("  #%d: class N but an IPv4 packet for the kernel\n", f->n), bad = 1;
        if (c == 'N' && f->ret == XDP_TX) {
            int v = fixture_vip(f);
            if (v < 0 || !vip[v].nm) printf("  #%d: class N but not forwarded to a VIP with servers\n", f->n), bad = 1;
            else for (int m = 0; m < vip[v].nm; m++) if (realnum(vip[v].m[m])->v6 != vip[v].v6) printf("  #%d: class N, VIP with servers of the other family\n", f->n), bad = 1;
        }
    }
    bad |= p4_selftest();
    printf("%d fixtures: %d TX, %d PASS, %d DROP, %d other; %d VIPs, %d reals, %d server ids, %d down real(s)\n",
           nfx, n[XDP_TX], n[XDP_PASS], n[XDP_DROP], n[0] + n[XDP_REDIRECT], nvip, nreal, nquic, ndown);
    return bad;
}

// ---- check
static int check(struct katran *k, const char *p4path) {
    u8 out[PKT]; u32 olen, ret; int good = 0, lrubad = 0; struct snap s0 = snap(k);
    int kfd = bpf_program__fd(k->p);
    printf("\nKatran, the fixtures in order, fresh maps (one call each):\n");
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; struct snap a = snap(k);
        run(kfd, f->in, f->inlen, out, &olen, &ret);
        struct snap b = snap(k); int ok = exact(f, out, olen, ret);
        long dmiss = (long)(b.lru.v2 - a.lru.v2);
        const char *lru = strstr(f->desc, "LRU hit") ? (dmiss == 0 ? "LRU hit as described" : "NOT an LRU hit as described")
                        : strstr(f->desc, "LRU miss") ? (dmiss == 1 ? "LRU miss as described" : "NOT an LRU miss as described") : "";
        if (strstr(lru, "NOT")) lrubad++;
        good += ok;
        printf("  C  #%-2d %-4s %4u -> %4u bytes  %-9s | LRU misses +%ld, TCP SYN +%llu, TCP non-SYN misses +%llu, fallback LRU +%llu, QUIC CH +%llu, CID +%llu %s\n",
               f->n, verdict(ret), f->inlen, olen, ok ? "exact" : "DIFFERENT", dmiss, b.miss.v1 - a.miss.v1, b.miss.v2 - a.miss.v2,
               b.fallback.v1 - a.fallback.v1, b.q.ch_routed - a.q.ch_routed, b.q.cid_routed - a.q.cid_routed, lru);
        if (!ok) { printf("      %s\n", f->desc); diff(f, out, olen, ret); }
    }
    printf("Katran: %d of %d fixtures exact (verdict and every byte)\n", good, nfx);
    // Katran's own counters against what the fixtures say (spec 4.4)
    u64 want[4][2] = {{0}}; int bad = 0;
    for (int i = 0; i < nfx; i++) {
        int c = fx[i].ret == XDP_TX ? 1 : fx[i].ret == XDP_DROP ? 2 : fx[i].ret == XDP_PASS ? 3 : -1;
        want[0][0]++; want[0][1] += fx[i].inlen; if (c > 0) { want[c][0]++; want[c][1] += fx[i].inlen; }
    }
    static const char *xname[] = {"all", "TX", "DROP", "PASS"};
    for (int c = 0; c < 4; c++) {
        struct lb_stats s = stat(k->stats, MAX_VIPS + XDP_TOTAL_CNTR + c);
        int ok = s.v1 == want[c][0] && s.v2 == want[c][1]; bad |= !ok;
        printf("  XDP counter %-4s %3llu packets, %5llu bytes; the fixtures: %3llu, %5llu  %s\n", xname[c], s.v1, s.v2, want[c][0], want[c][1], ok ? "same" : "DIFFERENT");
    }
    for (int r = 0; r < nreal; r++) {   // packets per real: the fixtures' outer destinations
        u64 w = 0; struct realc *x = &real[r];
        for (int i = 0; i < nfx; i++) {
            struct fixture *f = &fx[i]; u32 h = x->v6 ? 40 : 20;
            if (f->ret == XDP_TX && f->outlen == f->inlen + h && !memcmp(f->out + (x->v6 ? 38 : 30), x->a, x->v6 ? 16 : 4) &&
                f->out[12] == (x->v6 ? 0x86 : 8)) w++;
        }
        struct lb_stats s = stat(k->reals_stats, x->num); int ok = s.v1 == w; bad |= !ok;
        u64 up = 0, upb = 0; for (int u = 0; u < nureal; u++) if (!strcmp(ureal[u].addr, x->addr)) { up = ureal[u].pkts; upb = ureal[u].bytes; }
        printf("  real %u %-8s %2llu packets, %4llu bytes; the fixtures: %2llu %s (upstream's counter check expects %llu, %llu)\n",
               x->num, x->addr, s.v1, s.v2, w, ok ? "same" : "DIFFERENT", up, upb);
    }
    int a1 = -1;   // the VIP of KatranTestUtil.cpp's per-VIP check: 10.200.1.1, port 80, TCP
    for (int v = 0; v < nvip; v++) if (!strcmp(vip[v].addr, "10.200.1.1") && vip[v].port == 80 && vip[v].proto == 6) a1 = v;
    if (a1 < 0) DIE("no VIP 10.200.1.1:80 TCP");
    struct snap e = snap(k); struct lb_stats v1 = stat(k->stats, vip[a1].num);
    printf("  Katran's counters against KatranTestUtil.cpp:135-170 (upstream's expectations, for information):\n");
    struct { const char *name; u64 got, up; } c[] = {
        {"VIP packets (LRU_CNTRS v1)", e.lru.v1 - s0.lru.v1, 25}, {"LRU misses (LRU_CNTRS v2)", e.lru.v2 - s0.lru.v2, 11},
        {"TCP SYNs (LRU_MISS_CNTR v1)", e.miss.v1 - s0.miss.v1, 2}, {"TCP non-SYN LRU misses (v2)", e.miss.v2 - s0.miss.v2, 6},
        {"fallback LRU hits", e.fallback.v1 - s0.fallback.v1, 19}, {"QUIC routed with CH", e.q.ch_routed, 7},
        {"QUIC routed with CID", e.q.cid_routed, 4}, {"QUIC CID v1", e.q.cid_v1, 4}, {"QUIC CID v2", e.q.cid_v2, 2},
        {"QUIC invalid server id", e.q.cid_invalid_server_id, 0}, {"QUIC unknown real dropped", e.q.cid_unknown_real_dropped, 2},
        {"QUIC server id 0", e.q.cid_server_id_zero, 1}, {"VIP 10.200.1.1:80 TCP packets", v1.v1, 4}, {"VIP 10.200.1.1:80 TCP bytes", v1.v2, 248}};
    for (size_t i = 0; i < sizeof c / sizeof *c; i++) printf("    %-31s %5llu   upstream expects %5llu  %s\n", c[i].name, c[i].got, c[i].up, c[i].got == c[i].up ? "" : "(differs)");
    if (good != nfx || lrubad || bad) { printf("STOPPED: Katran did not reproduce its fixtures, see above\n"); return 1; }
    printf("C_CHECK_OK\n");
    if (!p4path) return 0;

    int pfd = bpf_obj_get(p4path); if (pfd < 0) DIE("cannot open %s", p4path);
    int n[3] = {0}, fail = 0; char srv[MAXF][64]; memset(srv, 0, sizeof srv);
    printf("\nP4 port, the same fixtures (E: same output as Katran, N: the same outcome in the P4 port's way, U: not in the P4 port):\n");
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; char c = p4class[f->n], why[200] = "";
        run(pfd, f->in, f->inlen, out, &olen, &ret);
        if (c == 'E') {
            int ok = exact(f, out, olen, ret); n[0] += ok; fail |= !ok;
            printf("  P4 #%-2d E %-8s %4u -> %4u bytes  %s\n", f->n, verdict(ret), f->inlen, olen, ok ? "exact" : "FAILED");
            if (!ok) diff(f, out, olen, ret);
        } else if (c == 'N') {
            int ok = p4_normal_ok(f, out, olen, ret, why, sizeof why, srv[i]); n[1] += ok; fail |= !ok;
            printf("  P4 #%-2d N %-8s %4u -> %4u bytes  %s: %s\n", f->n, verdict(ret), f->inlen, olen, ok ? "same outcome" : "FAILED", why);
            if (!ok) diff(f, out, olen, ret);
        } else {
            describe(f, out, olen, ret, why, sizeof why); n[2]++;
            printf("  P4 #%-2d U %-8s %4u -> %4u bytes  not in the P4 port: %s; it gave %s\n", f->n, verdict(ret), f->inlen, olen, p4missing(f->n), why);
            if (f->n == 18) { char w[200]; if (p4_forward_ok(f, out, olen, ret, w, sizeof w, srv[i])) printf("      (forwarded like #2: %s)\n", w); }
        }
    }
    // One flow keeps its server: TOS and traffic class are not part of the flow; the same packet, the same server.
    int pairs[][2] = {{2, 3}, {2, 18}, {6, 7}};
    for (int p = 0; p < 3; p++) {
        const char *a = srv[pairs[p][0] - 1], *b = srv[pairs[p][1] - 1]; int ok = *a && !strcmp(a, b); fail |= !ok;
        printf("  P4 #%d and #%d: %s and %s, %s\n", pairs[p][0], pairs[p][1], *a ? a : "-", *b ? b : "-", ok ? "same server" : "NOT the same server");
    }
    printf("P4: %d exact (E), %d same outcome (N), %d not in the P4 port (U)\n", n[0], n[1], n[2]);
    if (fail) { printf("STOPPED: a fixture that the P4 port should handle failed, see above\n"); return 1; }
    printf("P4_CHECK_OK\n");
    return 0;
}

// ---- time: both methods, for each fixture whose output passed its check in this same configuration
static int gate(int prog, struct fixture *f, const u8 *o, u32 olen, u32 ret, char *why, size_t wl) {
    char s[64];
    if (prog == 0) return 1;   // the empty program
    if (prog == 1) { if (exact(f, o, olen, ret)) return 1; describe(f, o, olen, ret, why, wl); return 0; }
    char c = p4class[f->n];
    if (c == 'E') { if (exact(f, o, olen, ret)) return 1; describe(f, o, olen, ret, why, wl); return 0; }
    if (c == 'N') return p4_normal_ok(f, o, olen, ret, why, wl, s);
    snprintf(why, wl, "not in the P4 port: %s", p4missing(f->n));
    return 0;
}
static int cmp(const void *a, const void *b) { u32 x = *(u32 *)a, y = *(u32 *)b; return (x > y) - (x < y); }
static int timing(struct katran *k, const char *p4path, u32 calls) {
    enum { NP = 3, N = 20000, REP = 9, CHUNK = 200 };
    static const char *name[NP] = {"empty", "Katran", "P4"};
    static u32 t[NP][N]; u8 out[PKT]; u32 olen, ret, want[NP][MAXF]; int ok[NP][MAXF]; char why[200];
    int fd[NP];
    struct bpf_insn e[] = {{.code = BPF_ALU64 | BPF_MOV | BPF_K, .imm = XDP_TX}, {.code = BPF_JMP | BPF_EXIT}};
    if ((fd[0] = bpf_prog_load(BPF_PROG_TYPE_XDP, "empty", "GPL", e, 2, NULL)) < 0) DIE("cannot load the empty program");
    fd[1] = bpf_program__fd(k->p);
    if ((fd[2] = bpf_obj_get(p4path)) < 0) DIE("cannot open %s", p4path);
    printf("Programs as loaded by the kernel\n"); info("Katran", fd[1]); info("P4", fd[2]);

    printf("\nOutput check in this configuration, before timing (Katran: exact; P4: class E exact, class N the same outcome):\n");
    for (int i = 0; i < nfx; i++) for (int p = 0; p < NP; p++) {
        struct fixture *f = &fx[i]; run(fd[p], f->in, f->inlen, out, &olen, &ret); want[p][i] = ret;
        ok[p][i] = gate(p, f, out, olen, ret, why, sizeof why);
        if (p && !ok[p][i]) printf("  #%-2d %-6s not timed: %s\n", f->n, name[p], why);
    }
    int nt[NP] = {0}; for (int i = 0; i < nfx; i++) for (int p = 1; p < NP; p++) nt[p] += ok[p][i];
    printf("  timed: Katran %d fixtures, P4 %d fixtures\n", nt[1], nt[2]);

    printf("\nMethod A, as katran_tester --perf_testing (BpfTester::testPerfFromFixture): %u calls in a row per fixture and\n"
           "program, with an output buffer; the mean of the durations the kernel reports, no subtraction\n", calls);
    double meanA[NP][MAXF] = {{0}};
    for (int i = 0; i < nfx; i++) for (int q = 0; q < 2; q++) {
        int p = 1 + ((q + i) & 1); struct fixture *f = &fx[i]; u64 sum = 0;   // Katran first for odd fixtures, P4 first for even ones
        if (!ok[p][i]) continue;
        struct snap a = snap(k);
        for (u32 c = 0; c < calls; c++) { sum += run(fd[p], f->in, f->inlen, out, &olen, &ret); if (ret != want[p][i]) DIE("#%d %s: verdict %s during timing", f->n, name[p], verdict(ret)); }
        run(fd[p], f->in, f->inlen, out, &olen, &ret);
        if (!gate(p, f, out, olen, ret, why, sizeof why)) DIE("#%d %s: output changed during timing: %s", f->n, name[p], why);
        struct snap b = snap(k); meanA[p][i] = (double)sum / calls;
        printf("  A #%-2d %-6s %8.2f ns  (integer mean %llu, %u calls", f->n, name[p], meanA[p][i], sum / calls, calls);
        if (p == 1) printf(", Katran's LRU misses +%llu", b.lru.v2 - a.lru.v2);
        printf(")\n");
    }

    printf("\nMethod B, as ../katran_bench.c: %d calls per round, %d rounds, the programs take turns in chunks of %d in a changing\n"
           "order, no output buffer; the median round's median, minus the empty program's (raw and round range in brackets)\n", N, REP, CHUNK);
    int medB[NP][MAXF]; memset(medB, 0, sizeof medB);
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; u32 med[NP][REP];
        if (!ok[1][i] && !ok[2][i]) continue;
        for (int j = 0; j < REP; j++) {
            for (int ch = 0; ch < N / CHUNK; ch++) for (int o = 0; o < NP; o++) {
                int p = (ch + o) % NP; if (!ok[p][i]) continue;
                for (int c = ch * CHUNK; c < (ch + 1) * CHUNK; c++) {
                    t[p][c] = run(fd[p], f->in, f->inlen, NULL, NULL, &ret);
                    if (ret != want[p][i]) DIE("#%d %s: verdict %s during timing", f->n, name[p], verdict(ret));
                }
            }
            for (int p = 0; p < NP; p++) if (ok[p][i]) { qsort(t[p], N, 4, cmp); med[p][j] = t[p][N / 2]; }
        }
        for (int p = 0; p < NP; p++) if (ok[p][i]) {
            qsort(med[p], REP, 4, cmp); medB[p][i] = med[p][REP / 2];
            printf("  B #%-2d %-6s %5d ns  (raw %u, rounds %u-%u)\n", f->n, name[p], (int)med[p][REP / 2] - (int)med[0][REP / 2], med[p][REP / 2], med[p][0], med[p][REP - 1]);
        }
    }

    printf("\nSummary (ns; A: mean, B: median minus the empty program's; - = not timed)\n");
    printf("  fix  Katran verdict   A Katran     A P4   B Katran   B P4   B empty raw\n");
    for (int i = 0; i < nfx; i++) {
        char a1[16] = "-", a2[16] = "-", b1[16] = "-", b2[16] = "-", b0[16] = "-";
        if (ok[1][i]) { snprintf(a1, 16, "%.2f", meanA[1][i]); snprintf(b1, 16, "%d", medB[1][i] - medB[0][i]); }
        if (ok[2][i]) { snprintf(a2, 16, "%.2f", meanA[2][i]); snprintf(b2, 16, "%d", medB[2][i] - medB[0][i]); }
        if (ok[1][i] || ok[2][i]) snprintf(b0, 16, "%d", medB[0][i]);
        printf("  #%-2d  %-8s %c   %9s %9s %9s %6s %8s\n", fx[i].n, verdict(fx[i].ret), p4class[fx[i].n], a1, a2, b1, b2, b0);
    }
    printf("TIME_DONE\n");
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 4) { fprintf(stderr, "usage: %s dry|check|time <katran.o> <data dir> [<pinned P4 prog> [<calls>]]\n", argv[0]); return 2; }
    load_data(argv[3]);
    struct katran k; kopen(&k, argv[2]);
    if (dry()) { printf("STOPPED: the data is not as expected\n"); return 1; }
    printf("Katran's maps are as expected\n");
    if (!strcmp(argv[1], "dry") && argc == 4) { printf("DRY_OK\n"); return 0; }
    if (!strcmp(argv[1], "check") && argc <= 5) {
        pin_cpu(); kload(&k, 0);
        int r = check(&k, argc == 5 ? argv[4] : NULL);
        if (!r) printf("CHECK_DONE\n");
        return r;
    }
    if (!strcmp(argv[1], "time") && (argc == 5 || argc == 6)) {
        u32 calls = 1000000;   // katran_tester's default --repeat
        if (argc == 6) { char *end; unsigned long v = strtoul(argv[5], &end, 10); if (*end || !v || v > 100000000) DIE("bad number of calls"); calls = v; }
        pin_cpu(); kload(&k, 1);
        return timing(&k, argv[4], calls);
    }
    fprintf(stderr, "unknown command or arguments\n");
    return 2;
}
