/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * https_get — minimal nbtls consumer: HTTPS GET over a non-blocking socket,
 * waiting with poll(2). Shows the caller's side of CONTRACT.md:
 *   O6  try first, wait only after NBTLS_WANT_*
 *   O3  after NBTLS_WANT_*, retry the same call with the same arguments
 *   O4  after nbtls_new, use the own SSL reference read-only
 *   drop order: nbtls_free, then SSL_free, then close
 *
 *   usage: https_get [host]        (default www.freebsd.org)
 */
#define _POSIX_C_SOURCE 200809L /* getaddrinfo & co. under -std=c11 on glibc */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/ssl.h>

#include "nbtls.h"

/* Wait for what nbtls asked for. */
static int wait_for(int fd, nbtls_status st) {
    struct pollfd p = {.fd = fd, .events = 0};
    if (st != NBTLS_WANT_WRITE)
        p.events |= POLLIN; /* WANT_READ, WANT_EITHER */
    if (st != NBTLS_WANT_READ)
        p.events |= POLLOUT; /* WANT_WRITE, WANT_EITHER */
    return poll(&p, 1, 10000) > 0 ? 0 : -1;
}

static int is_want(nbtls_status st) { return st == NBTLS_WANT_READ || st == NBTLS_WANT_WRITE || st == NBTLS_WANT_EITHER; }

static int tcp_connect(const char *host) {
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *res, *ai;
    int fd = -1;
    if (getaddrinfo(host, "443", &hints, &res) != 0)
        return -1;
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd >= 0 && connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd >= 0 && fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == -1) { /* nbtls needs O1 */
        close(fd);
        fd = -1;
    }
    return fd;
}

int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "www.freebsd.org";
    char err[NBTLS_ERROR_MAX], buf[16384], req[512];
    int rc = 1;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    nbtls_session *s = NULL;
    nbtls_status st;

    /* snprintf returns the untruncated length: check it before using it as a
     * size, or a long host makes the write loop read (and send) past req. */
    int len = snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host);
    if (len < 0 || (size_t)len >= sizeof req) {
        fprintf(stderr, "host name too long\n");
        return 1;
    }

    int fd = tcp_connect(host);
    if (fd < 0) {
        fprintf(stderr, "connect %s: %s\n", host, strerror(errno));
        return 1;
    }
    /* The caller configures TLS with OpenSSL: verification, SNI, ... */
    if ((ctx = SSL_CTX_new(TLS_client_method())) == NULL || SSL_CTX_set_default_verify_paths(ctx) != 1 ||
        (ssl = SSL_new(ctx)) == NULL) {
        fprintf(stderr, "OpenSSL setup failed\n");
        goto out;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_set_tlsext_host_name(ssl, host) != 1 || SSL_set1_host(ssl, host) != 1) {
        fprintf(stderr, "invalid host name\n");
        goto out;
    }

    /* ... nbtls does the I/O. It takes its own SSL reference (M1). */
    if ((s = nbtls_new(ssl, fd, NBTLS_ROLE_CLIENT, NBTLS_F_KTLS_TLS12)) == NULL) {
        fprintf(stderr, "nbtls_new refused\n");
        goto out;
    }

    while (is_want(st = nbtls_handshake(s)))
        if (wait_for(fd, st) != 0)
            goto timeout;
    if (st != NBTLS_OK)
        goto fail;
    printf("# %s, kernel TLS bits %u, verify %ld\n", SSL_get_version(ssl), nbtls_ktls(s), SSL_get_verify_result(ssl));

    size_t off = 0, n = 0;
    while (off < (size_t)len) {
        st = nbtls_write(s, (const uint8_t *)req + off, (size_t)len - off, &n);
        if (st == NBTLS_OK)
            off += n;
        else if (!is_want(st))
            goto fail;
        else if (wait_for(fd, st) != 0) /* then retry the same call (O3) */
            goto timeout;
    }

    size_t total = 0;
    int first = 1;
    for (;;) {
        st = nbtls_read(s, (uint8_t *)buf, sizeof buf - 1, &n);
        if (st == NBTLS_OK) {
            if (first) {
                buf[n] = '\0';
                buf[strcspn(buf, "\r\n")] = '\0';
                printf("%s\n", buf); /* status line */
                first = 0;
            }
            total += n;
        } else if (is_want(st)) {
            if (wait_for(fd, st) != 0)
                goto timeout;
        } else {
            break; /* NBTLS_EOF, or NBTLS_TRUNCATED from servers that just close */
        }
    }
    printf("# %zu bytes, ended with %s\n", total, st == NBTLS_EOF ? "close_notify" : st == NBTLS_TRUNCATED ? "truncation" : "error");
    if (st != NBTLS_EOF && st != NBTLS_TRUNCATED)
        goto fail;

    if (st == NBTLS_EOF) /* answer the peer's close_notify; after truncation there is no one to tell */
        while (is_want(st = nbtls_shutdown(s)))
            if (wait_for(fd, st) != 0)
                break;
    rc = 0;
    goto out;

timeout:
    fprintf(stderr, "timeout\n");
    goto out;
fail:
    nbtls_last_error(s, err, sizeof err);
    fprintf(stderr, "nbtls: status %d: %s\n", (int)st, err);
out:
    nbtls_free(s); /* then the caller's references (all accept NULL) */
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return rc;
}
