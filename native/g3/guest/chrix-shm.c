/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Guest-side CLI for Broker-mediated controlled kwshm over vsock port 4042.
 * Usage: chrix-shm list | create NAME SIZE | stat NAME | read NAME OFF LEN | write NAME OFF [DATA] | unlink NAME */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/vm_sockets.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SHM_PORT 4042
#define MAX_PAYLOAD (64 * 1024)
#define MAX_FRAME   (192 * 1024)

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t b64_encode(const unsigned char *in, size_t len, char *out) {
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = B64[(v >> 18) & 63]; out[o++] = B64[(v >> 12) & 63];
        out[o++] = B64[(v >> 6) & 63];  out[o++] = B64[v & 63];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        out[o++] = B64[(v >> 18) & 63]; out[o++] = B64[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? B64[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
    return o;
}

static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static size_t b64_decode(const char *in, size_t len, unsigned char *out) {
    size_t o = 0;
    for (size_t i = 0; i + 3 < len; i += 4) {
        int a = b64_val(in[i]), b = b64_val(in[i + 1]);
        int c = in[i + 2] == '=' ? -2 : b64_val(in[i + 2]);
        int d = in[i + 3] == '=' ? -2 : b64_val(in[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) break;
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        if (c >= 0) out[o++] = (unsigned char)(((b & 15) << 4) | (c >> 2));
        if (d >= 0) out[o++] = (unsigned char)(((c & 3) << 6) | d);
    }
    return o;
}

static int rw_all(int fd, void *buf, size_t n, int wr) {
    unsigned char *p = buf;
    while (n) {
        ssize_t k = wr ? write(fd, p, n) : read(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k; n -= (size_t)k;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: chrix-shm list|create|stat|read|write|unlink ...\n"); return 2; }
    static char req[MAX_FRAME];
    static char b64[MAX_PAYLOAD * 2];
    const char *op = argv[1];
    int raw_read = 0;

    if (!strcmp(op, "list")) {
        snprintf(req, sizeof(req), "{\"Op\":\"list\"}");
    } else if (!strcmp(op, "create") && argc == 4) {
        snprintf(req, sizeof(req), "{\"Op\":\"create\",\"Name\":\"%s\",\"Size\":%d}", argv[2], atoi(argv[3]));
    } else if ((!strcmp(op, "stat") || !strcmp(op, "unlink") || !strcmp(op, "close")) && argc == 3) {
        snprintf(req, sizeof(req), "{\"Op\":\"%s\",\"Name\":\"%s\"}", op, argv[2]);
    } else if (!strcmp(op, "read") && argc == 5) {
        raw_read = 1;
        snprintf(req, sizeof(req), "{\"Op\":\"read\",\"Name\":\"%s\",\"Offset\":%d,\"Length\":%d}", argv[2], atoi(argv[3]), atoi(argv[4]));
    } else if (!strcmp(op, "write") && (argc == 4 || argc == 5)) {
        static unsigned char data[MAX_PAYLOAD];
        size_t dlen = 0;
        if (argc == 5) { dlen = strlen(argv[4]); if (dlen > MAX_PAYLOAD) dlen = MAX_PAYLOAD; memcpy(data, argv[4], dlen); }
        else { while (dlen < MAX_PAYLOAD) { ssize_t k = read(0, data + dlen, MAX_PAYLOAD - dlen); if (k <= 0) break; dlen += (size_t)k; } }
        b64_encode(data, dlen, b64);
        snprintf(req, sizeof(req), "{\"Op\":\"write\",\"Name\":\"%s\",\"Offset\":%d,\"DataBase64\":\"%s\"}", argv[2], atoi(argv[3]), b64);
    } else {
        fprintf(stderr, "chrix-shm: invalid arguments\n"); return 2;
    }

    int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) { perror("vsock"); return 13; }
    struct sockaddr_vm sa = { .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = SHM_PORT };
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        fprintf(stderr, "chrix-shm: kwshm unavailable (%s)\n", strerror(errno));
        close(s); return 13;
    }
    uint32_t n = (uint32_t)strlen(req), rlen = 0;
    if (rw_all(s, &n, 4, 1) || rw_all(s, req, n, 1) || rw_all(s, &rlen, 4, 0) || rlen == 0 || rlen >= MAX_FRAME) {
        fprintf(stderr, "chrix-shm: broker denied or closed\n");
        close(s); return 13;
    }
    static char resp[MAX_FRAME];
    if (rw_all(s, resp, rlen, 0)) { close(s); return 13; }
    resp[rlen] = 0;
    close(s);

    int ok = strstr(resp, "\"ok\":true") != NULL;
    if (!ok) {
        fprintf(stderr, "%s\n", resp);
        const char *ep = strstr(resp, "\"errno\":");
        return ep ? atoi(ep + 8) : 13;
    }
    if (raw_read) {
        const char *p = strstr(resp, "\"dataBase64\":\"");
        if (p) {
            p += 14;
            const char *e = strchr(p, '"');
            if (e) {
                static unsigned char dec[MAX_PAYLOAD + 16];
                size_t k = b64_decode(p, (size_t)(e - p), dec);
                (void)rw_all(1, dec, k, 1);
            }
        }
    } else {
        printf("%s\n", resp);
    }
    return 0;
}
