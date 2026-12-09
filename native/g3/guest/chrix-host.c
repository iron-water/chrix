/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Guest-side client for Broker-allowlisted host commands over vsock port 4041.
 * Usage: chrix-host <name> [args...]  (or invoked via symlink /run/chrix/bin/<name>). */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/vm_sockets.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define HOSTCMD_PORT 4041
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

static int json_append_str(char *dst, size_t cap, size_t *pos, const char *s) {
    if (*pos + 2 >= cap) return -1;
    dst[(*pos)++] = '"';
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*pos + 8 >= cap) return -1;
        if (*p == '"' || *p == '\\') { dst[(*pos)++] = '\\'; dst[(*pos)++] = (char)*p; }
        else if (*p == '\n') { dst[(*pos)++] = '\\'; dst[(*pos)++] = 'n'; }
        else if (*p == '\r') { dst[(*pos)++] = '\\'; dst[(*pos)++] = 'r'; }
        else if (*p == '\t') { dst[(*pos)++] = '\\'; dst[(*pos)++] = 't'; }
        else if (*p < 0x20) { *pos += (size_t)snprintf(dst + *pos, cap - *pos, "\\u%04x", *p); }
        else dst[(*pos)++] = (char)*p;
    }
    dst[(*pos)++] = '"';
    dst[*pos] = 0;
    return 0;
}

static const char *json_find_str(const char *json, const char *key, size_t *out_len) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) { *out_len = 0; return NULL; }
    p += strlen(pat);
    const char *e = strchr(p, '"');
    if (!e) { *out_len = 0; return NULL; }
    *out_len = (size_t)(e - p);
    return p;
}

static int json_find_int(const char *json, const char *key, int fallback) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return fallback;
    return atoi(p + strlen(pat));
}

int main(int argc, char **argv) {
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    const char *cmd_name = base;
    int arg_start = 1;
    if (!strcmp(base, "chrix-host") || !strcmp(base, "kwcmd")) {
        if (argc < 2) { fprintf(stderr, "usage: chrix-host <name> [args...]\n"); return 2; }
        cmd_name = argv[1];
        arg_start = 2;
    }

    static unsigned char stdin_buf[MAX_PAYLOAD + 1];
    size_t stdin_len = 0;
    if (!isatty(0)) {
        while (stdin_len < MAX_PAYLOAD) {
            ssize_t k = read(0, stdin_buf + stdin_len, MAX_PAYLOAD - stdin_len);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) break;
            stdin_len += (size_t)k;
        }
    }
    static char b64_in[MAX_PAYLOAD * 2];
    b64_encode(stdin_buf, stdin_len, b64_in);

    char cwd[1024] = "/";
    if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "/");

    static char req[MAX_FRAME];
    size_t pos = (size_t)snprintf(req, sizeof(req), "{\"Name\":");
    if (json_append_str(req, sizeof(req), &pos, cmd_name)) return 126;
    pos += (size_t)snprintf(req + pos, sizeof(req) - pos, ",\"Args\":[");
    for (int i = arg_start; i < argc; i++) {
        if (i > arg_start) req[pos++] = ',';
        if (json_append_str(req, sizeof(req), &pos, argv[i])) return 126;
    }
    pos += (size_t)snprintf(req + pos, sizeof(req) - pos, "],\"Cwd\":");
    if (json_append_str(req, sizeof(req), &pos, cwd)) return 126;
    pos += (size_t)snprintf(req + pos, sizeof(req) - pos, ",\"StdinBase64\":\"%s\"}", b64_in);

    int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) { perror("vsock"); return 126; }
    struct sockaddr_vm sa = { .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = HOSTCMD_PORT };
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        fprintf(stderr, "chrix-host: host commands unavailable (%s)\n", strerror(errno));
        close(s); return 126;
    }
    uint32_t n = (uint32_t)pos, rlen = 0;
    if (rw_all(s, &n, 4, 1) || rw_all(s, req, n, 1) || rw_all(s, &rlen, 4, 0) || rlen == 0 || rlen >= MAX_FRAME) {
        fprintf(stderr, "chrix-host: broker channel closed or denied\n");
        close(s); return 126;
    }
    static char resp[MAX_FRAME];
    if (rw_all(s, resp, rlen, 0)) { close(s); return 126; }
    resp[rlen] = 0;
    close(s);

    int rc = json_find_int(resp, "Exit", 126);
    static unsigned char dec[MAX_PAYLOAD + 16];
    size_t slen = 0;
    const char *so = json_find_str(resp, "StdoutBase64", &slen);
    if (so && slen) { size_t k = b64_decode(so, slen, dec); (void)rw_all(1, dec, k, 1); }
    const char *se = json_find_str(resp, "StderrBase64", &slen);
    if (se && slen) { size_t k = b64_decode(se, slen, dec); (void)rw_all(2, dec, k, 1); }
    return rc;
}
