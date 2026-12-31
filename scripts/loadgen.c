/* UDP query generator for scripts/bench-typical.py (Linux).
 *
 *   loadgen PORT FILE SECONDS WINDOW QPS DO OFFSET
 *
 * Sends the "name type" lines of FILE to 127.0.0.1:PORT, starting at OFFSET (0..1) of the
 * file. WINDOW queries are in flight over 16 sockets; QPS > 0 paces instead. Every query
 * has EDNS (1232 bytes), DO sets the DNSSEC OK bit. A query without an answer after 200 ms is
 * lost. Prints: answers lost noerror nxdomain other bytes p50_us p99_us
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SOCKS 16
#define SLOTS 64
struct q { unsigned char *p; int len; };
static struct { uint16_t id; uint64_t at; } slot[SOCKS][SLOTS];
static uint32_t hist[200000]; /* microseconds */

static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static int rtype(const char *s) {
    static const struct { const char *n; int v; } t[] = {{"A",1},{"NS",2},{"MX",15},{"TXT",16},{"AAAA",28},{"HTTPS",65}};
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) if (!strcmp(s, t[i].n)) return t[i].v;
    exit(3);
}
int main(int c, char **v) {
    if (c != 8) return 2;
    int window = atoi(v[4]), dobit = atoi(v[6]), per = window / SOCKS; double qps = atof(v[5]);
    if (per < 1) per = 1; if (per > SLOTS) per = SLOTS;
    FILE *f = fopen(v[2], "r"); if (!f) return 2;
    struct q *qs = 0; size_t n = 0, cap = 0; char line[400], name[300], type[16];
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%299s %15s", name, type) != 2) continue;
        if (n == cap) qs = realloc(qs, (cap = cap ? cap * 2 : 4096) * sizeof *qs);
        unsigned char b[400] = {0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}; int o = 12;
        for (char *l = strtok(name, "."); l; l = strtok(0, ".")) { int k = strlen(l); b[o++] = k; memcpy(b + o, l, k); o += k; }
        b[o++] = 0; int t = rtype(type); b[o++] = t >> 8; b[o++] = t; b[o++] = 0; b[o++] = 1;
        unsigned char opt[11] = {0, 0, 41, 1232 >> 8, 1232 & 255, 0, 0, dobit ? 128 : 0, 0, 0, 0};
        memcpy(b + o, opt, 11); o += 11;
        qs[n].p = malloc(o); memcpy(qs[n].p, b, o); qs[n++].len = o;
    }
    int fd[SOCKS]; struct pollfd pf[SOCKS]; struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(v[1]))};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    for (int i = 0; i < SOCKS; i++) {
        int big = 1 << 20; fd[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0); setsockopt(fd[i], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
        if (connect(fd[i], (void *)&a, sizeof a)) return 2; pf[i].fd = fd[i]; pf[i].events = POLLIN;
    }
    size_t at = (size_t)(atof(v[7]) * n) % n; uint16_t gen = 1; uint64_t start = now(), end = start + (uint64_t)(atof(v[3]) * 1e9), t = start, sent = 0;
    uint64_t ok = 0, lost = 0, r0 = 0, r3 = 0, rx = 0, bytes = 0; static unsigned char rb[SLOTS][1500];
    while ((t = now()) < end) {
        int got_any = 0;
        for (int i = 0; i < SOCKS; i++) {
            struct mmsghdr m[SLOTS]; struct iovec io[SLOTS]; memset(m, 0, sizeof m);
            for (int k = 0; k < per; k++) { io[k].iov_base = rb[k]; io[k].iov_len = 1500; m[k].msg_hdr.msg_iov = &io[k]; m[k].msg_hdr.msg_iovlen = 1; }
            int g = recvmmsg(fd[i], m, per, 0, 0); uint64_t r = now();
            for (int k = 0; k < g; k++) {
                uint16_t id = rb[k][0] << 8 | rb[k][1]; int s = id & (SLOTS - 1);
                if (s >= per || !slot[i][s].at || slot[i][s].id != id) continue;
                uint64_t us = (r - slot[i][s].at) / 1000; hist[us < 199999 ? us : 199999]++; slot[i][s].at = 0;
                ok++; bytes += m[k].msg_len; int rc = rb[k][3] & 15; if (rc == 0) r0++; else if (rc == 3) r3++; else rx++; got_any = 1;
            }
            int b = 0; memset(m, 0, sizeof m);
            for (int s = 0; s < per; s++) {
                if (slot[i][s].at) { if (r - slot[i][s].at < 200000000ull) continue; lost++; slot[i][s].at = 0; }
                if (qps > 0 && sent >= (r - start) * qps / 1e9) break;
                struct q *q = &qs[at]; if (++at == n) at = 0; uint16_t id = (gen++ << 6) | s;
                q->p[0] = id >> 8; q->p[1] = id; slot[i][s].id = id; slot[i][s].at = r; sent++;
                io[b].iov_base = q->p; io[b].iov_len = q->len; m[b].msg_hdr.msg_iov = &io[b]; m[b++].msg_hdr.msg_iovlen = 1;
            }
            for (int d = 0; d < b;) { int w = sendmmsg(fd[i], m + d, b - d, 0); if (w <= 0) break; d += w; }
        }
        if (!got_any && qps == 0) poll(pf, SOCKS, 1);
    }
    uint64_t sum = 0; int p50 = -1, p99 = -1;
    for (int i = 0; i < 200000; i++) { sum += hist[i]; if (p50 < 0 && sum * 2 >= ok) p50 = i; if (p99 < 0 && sum * 100 >= ok * 99) p99 = i; }
    printf("%lu %lu %lu %lu %lu %lu %d %d\n", ok, lost, r0, r3, rx, bytes, p50, p99);
    return 0;
}
