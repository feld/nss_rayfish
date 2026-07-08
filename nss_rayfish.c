/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Mark Felder
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * nss_rayfish - FreeBSD NSS module for Rayfish overlay VPN DNS resolution.
 *
 * This module intercepts host lookups for the .ray TLD and forwards them
 * to the Rayfish DNS server at 100.100.100.53.  All other lookups are
 * passed through (NS_NOTFOUND) so the next source in nsswitch.conf is tried.
 *
 * To use, add "rayfish" to the hosts line in /etc/nsswitch.conf:
 *   hosts: files rayfish dns
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <netinet/in.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>

#include <errno.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define _NS_PRIVATE
#include <nsswitch.h>

/* ------------------------------------------------------------------ */
/* Constants                                                          */
/* ------------------------------------------------------------------ */

#define RAYFISH_DNS_SERVER  "100.100.100.53"
#define RAYFISH_DNS_PORT    53
#define RAYFISH_TLD         ".ray"
#define RAYFISH_TLD_LEN     4

#define DNS_MAX_PACKET      1232
#define DNS_TIMEOUT_SEC     3
#define DNS_RETRIES         2
#define DNS_MAX_ADDRS       16
#define DNS_MAX_CNAME_DEPTH 4

/* ------------------------------------------------------------------ */
/* DNS wire-format helpers                                            */
/* ------------------------------------------------------------------ */

/*
 * Build a DNS query packet for a TYPE_A (or TYPE_AAAA) lookup.
 * Returns the packet length on success, or -1 on error.
 */
static int
build_dns_query(const char *hostname, int qtype, uint16_t qid,
    uint8_t *buf, size_t buflen)
{
    /*
     * DNS header: 12 bytes
     *   ID:      2 bytes
     *   flags:   2 bytes (0x0100 = standard query, RD=1)
     *   qdcount: 2 bytes (1)
     *   ancount: 2 bytes (0)
     *   nscount: 2 bytes (0)
     *   arcount: 2 bytes (0)
     */
    if (buflen < 12)
        return (-1);

    memset(buf, 0, 12);
    buf[0] = (qid >> 8) & 0xFF;
    buf[1] = qid & 0xFF;
    /* flags: standard recursive query */
    buf[2] = 0x01;  /* RD = 1 */
    buf[3] = 0x00;
    /* qdcount = 1 */
    buf[5] = 0x01;

    size_t off = 12;

    /* Encode the hostname as a sequence of length-prefixed labels */
    const char *p = hostname;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t labellen = (dot != NULL) ? (size_t)(dot - p) : strlen(p);
        if (labellen > 63 || off + labellen + 1 > buflen)
            return (-1);
        buf[off++] = (uint8_t)labellen;
        memcpy(buf + off, p, labellen);
        off += labellen;
        p = (dot != NULL) ? dot + 1 : p + labellen;
    }
    /* Root label (zero-length) */
    if (off + 1 > buflen)
        return (-1);
    buf[off++] = 0x00;

    /* QTYPE and QCLASS */
    if (off + 4 > buflen)
        return (-1);
    buf[off++] = (qtype >> 8) & 0xFF;
    buf[off++] = qtype & 0xFF;
    buf[off++] = 0x00;  /* CLASS_IN high byte */
    buf[off++] = 0x01;  /* CLASS_IN low byte */

    return ((int)off);
}

static int
dns_skip_name(const uint8_t *pkt, size_t pktlen, size_t off, size_t *new_off)
{
    size_t i = off;
    int loops = 0;

    while (i < pktlen) {
        uint8_t c = pkt[i];
        if (c == 0) {
            i++;
            *new_off = i;
            return (0);
        }
        if ((c & 0xC0) == 0xC0) {
            if (i + 1 >= pktlen)
                return (-1);
            i += 2;
            *new_off = i;
            return (0);
        }
        if ((c & 0xC0) != 0 || c > 63)
            return (-1);
        i += (size_t)c + 1;
        if (++loops > 128)
            return (-1);
    }

    return (-1);
}

static int
dns_expand_name(const uint8_t *pkt, size_t pktlen, size_t off,
    char *out, size_t outlen)
{
    size_t i = off, o = 0;
    int jumps = 0;

    if (outlen == 0)
        return (-1);

    while (i < pktlen) {
        uint8_t c = pkt[i];

        if (c == 0) {
            if (o == 0) {
                if (outlen < 2)
                    return (-1);
                out[o++] = '.';
            }
            out[o] = '\0';
            return (0);
        }

        if ((c & 0xC0) == 0xC0) {
            size_t ptr;
            if (i + 1 >= pktlen)
                return (-1);
            ptr = (size_t)(((c & 0x3f) << 8) | pkt[i + 1]);
            if (ptr >= pktlen)
                return (-1);
            i = ptr;
            if (++jumps > 32)
                return (-1);
            continue;
        }

        if ((c & 0xC0) != 0 || c > 63)
            return (-1);
        if (i + 1 + c > pktlen)
            return (-1);
        if (o != 0) {
            if (o + 1 >= outlen)
                return (-1);
            out[o++] = '.';
        }
        if (o + c >= outlen)
            return (-1);

        memcpy(out + o, pkt + i + 1, c);
        o += c;
        i += (size_t)c + 1;
    }

    return (-1);
}

/*
 * Send a DNS query via UDP and read the response.
 * Returns the response length, or -1 on error.
 */
static int
send_dns_query(const uint8_t *qbuf, int qlen, uint8_t *rbuf, size_t rbuflen,
    int *tc)
{
    struct sockaddr_in sa, peer;
    int fd, ret;
    socklen_t peerlen;
    struct timeval tv;

    *tc = 0;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(RAYFISH_DNS_PORT);
    if (inet_pton(AF_INET, RAYFISH_DNS_SERVER, &sa.sin_addr) != 1)
        return (-1);

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return (-1);

    tv.tv_sec = DNS_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    ret = (int)sendto(fd, qbuf, (socklen_t)qlen, 0,
                      (struct sockaddr *)&sa, sizeof(sa));
    if (ret != qlen) {
        close(fd);
        return (-1);
    }

    peerlen = sizeof(peer);
    ret = (int)recvfrom(fd, rbuf, rbuflen, 0,
                        (struct sockaddr *)&peer, &peerlen);
    close(fd);
    if (ret < 12)
        return (-1);

    if (peerlen != sizeof(peer) || peer.sin_family != AF_INET ||
        peer.sin_port != htons(RAYFISH_DNS_PORT) ||
        peer.sin_addr.s_addr != sa.sin_addr.s_addr)
        return (-1);

    if ((rbuf[2] & 0x02) != 0)
        *tc = 1;

    return (ret);
}

/*
 * Parse a DNS response and extract IPv4 (A) or IPv6 (AAAA) addresses.
 * Returns the number of addresses found, or -1 on error.
 *
 * rbuf must contain a valid DNS response packet of length rlen.
 * The addresses are written to addrs (up to max_addrs), each of size addrlen
 * (4 for AF_INET, 16 for AF_INET6).
 */
static int
send_dns_query_tcp(const uint8_t *qbuf, int qlen, uint8_t *rbuf, size_t rbuflen)
{
    struct sockaddr_in sa;
    struct timeval tv;
    uint8_t lenbuf[2];
    uint16_t msglen;
    size_t got;
    ssize_t n;
    int fd;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(RAYFISH_DNS_PORT);
    if (inet_pton(AF_INET, RAYFISH_DNS_SERVER, &sa.sin_addr) != 1)
        return (-1);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return (-1);

    tv.tv_sec = DNS_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return (-1);
    }

    lenbuf[0] = (uint8_t)((qlen >> 8) & 0xff);
    lenbuf[1] = (uint8_t)(qlen & 0xff);
    if (send(fd, lenbuf, sizeof(lenbuf), 0) != (ssize_t)sizeof(lenbuf) ||
        send(fd, qbuf, (size_t)qlen, 0) != (ssize_t)qlen) {
        close(fd);
        return (-1);
    }

    n = recv(fd, lenbuf, sizeof(lenbuf), MSG_WAITALL);
    if (n != (ssize_t)sizeof(lenbuf)) {
        close(fd);
        return (-1);
    }

    msglen = (uint16_t)((lenbuf[0] << 8) | lenbuf[1]);
    if (msglen < 12 || msglen > rbuflen) {
        close(fd);
        return (-1);
    }

    got = 0;
    while (got < msglen) {
        n = recv(fd, rbuf + got, msglen - got, 0);
        if (n <= 0) {
            close(fd);
            return (-1);
        }
        got += (size_t)n;
    }

    close(fd);
    return ((int)got);
}

static int
parse_dns_response(const uint8_t *rbuf, int rlen, uint16_t qid,
    int qtype, int addrlen, void *addrs, int max_addrs,
    char *cname, size_t cnamelen)
{
    size_t off;
    int qdcount, ancount, i, n;

    if (rlen < 12)
        return (-1);
    if ((((uint16_t)rbuf[0] << 8) | rbuf[1]) != qid)
        return (-1);
    if ((rbuf[2] & 0x80) == 0)
        return (-1);
    if ((rbuf[3] & 0x0F) != 0)
        return (-1);

    qdcount = ((int)rbuf[4] << 8) | rbuf[5];
    ancount = ((int)rbuf[6] << 8) | rbuf[7];
    off = 12;

    for (i = 0; i < qdcount; i++) {
        if (dns_skip_name(rbuf, (size_t)rlen, off, &off) != 0)
            return (-1);
        if (off + 4 > (size_t)rlen)
            return (-1);
        off += 4;
    }

    if (cname != NULL && cnamelen > 0)
        cname[0] = '\0';

    n = 0;
    for (i = 0; i < ancount; i++) {
        int type, class_, rdlen;

        if (dns_skip_name(rbuf, (size_t)rlen, off, &off) != 0)
            break;
        if (off + 10 > (size_t)rlen)
            break;

        type = ((int)rbuf[off] << 8) | rbuf[off + 1];
        class_ = ((int)rbuf[off + 2] << 8) | rbuf[off + 3];
        rdlen = ((int)rbuf[off + 8] << 8) | rbuf[off + 9];
        off += 10;

        if (off + (size_t)rdlen > (size_t)rlen)
            break;

        if (class_ == C_IN && type == qtype && rdlen == addrlen && n < max_addrs) {
            memcpy((uint8_t *)addrs + (size_t)n * (size_t)addrlen,
                rbuf + off, (size_t)addrlen);
            n++;
        } else if (class_ == C_IN && type == T_CNAME && cname != NULL &&
            cnamelen > 1 && cname[0] == '\0') {
            (void)dns_expand_name(rbuf, (size_t)rlen, off, cname, cnamelen);
        }

        off += (size_t)rdlen;
    }

    return (n);
}

/* ------------------------------------------------------------------ */
/* Core resolution logic                                              */
/* ------------------------------------------------------------------ */

static int
resolve_rayfish_addresses(const char *name, int af, uint8_t *addrs,
    int max_addrs, int *naddrs, int *h_errnop)
{
    char current[MAXDNAME];
    char cname[MAXDNAME];
    uint8_t qbuf[DNS_MAX_PACKET];
    uint8_t rbuf[DNS_MAX_PACKET];
    size_t nlen;
    int qlen, rlen, tries, tc;
    uint16_t qid;
    int qtype, addrlen;
    int depth;

    qtype = (af == AF_INET6) ? T_AAAA : T_A;
    addrlen = (af == AF_INET6) ? 16 : 4;

    nlen = strlen(name);
    if (nlen == 0 || nlen >= sizeof(current)) {
        *h_errnop = NETDB_INTERNAL;
        return (NS_UNAVAIL);
    }
    memcpy(current, name, nlen + 1);
    if (nlen > 0 && current[nlen - 1] == '.')
        current[nlen - 1] = '\0';

    for (depth = 0; depth <= DNS_MAX_CNAME_DEPTH; depth++) {
        for (tries = 0; tries < DNS_RETRIES; tries++) {
            qid = (uint16_t)arc4random();
            qlen = build_dns_query(current, qtype, qid, qbuf, sizeof(qbuf));
            if (qlen < 0) {
                *h_errnop = NETDB_INTERNAL;
                return (NS_UNAVAIL);
            }

            rlen = send_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), &tc);
            if (rlen < 0)
                continue;

            *naddrs = parse_dns_response(rbuf, rlen, qid, qtype, addrlen,
                addrs, max_addrs, cname, sizeof(cname));
            if (*naddrs > 0)
                return (NS_SUCCESS);
            if (*naddrs == 0)
                break;

            if (tc != 0) {
                rlen = send_dns_query_tcp(qbuf, qlen, rbuf, sizeof(rbuf));
                if (rlen > 0) {
                    *naddrs = parse_dns_response(rbuf, rlen, qid, qtype, addrlen,
                        addrs, max_addrs, cname, sizeof(cname));
                    if (*naddrs > 0)
                        return (NS_SUCCESS);
                    if (*naddrs == 0)
                        break;
                }
            }
        }

        if (cname[0] == '\0') {
            *h_errnop = HOST_NOT_FOUND;
            return (NS_NOTFOUND);
        }
        if (strlen(cname) >= sizeof(current)) {
            *h_errnop = NETDB_INTERNAL;
            return (NS_UNAVAIL);
        }
        strlcpy(current, cname, sizeof(current));
    }

    *h_errnop = HOST_NOT_FOUND;
    return (NS_NOTFOUND);
}

/*
 * Check if the hostname ends with .ray (case-insensitive).
 * Returns 1 if it does, 0 otherwise.
 */
static int
is_rayfish_domain(const char *hostname)
{
    size_t len;

    if (hostname == NULL)
        return (0);

    len = strlen(hostname);
    if (len == 0)
        return (0);

    /* Accept absolute FQDN form with trailing dot (e.g. host.ray.) */
    if (hostname[len - 1] == '.')
        len--;

    if (len <= RAYFISH_TLD_LEN)
        return (0);

    return (strncasecmp(hostname + len - RAYFISH_TLD_LEN,
        RAYFISH_TLD, RAYFISH_TLD_LEN) == 0);
}

/*
 * Resolve a .ray hostname using the Rayfish DNS server.
 * On success, populates hp with the host entry and returns NS_SUCCESS.
 * On failure, returns NS_NOTFOUND or NS_UNAVAIL.
 */
static int
resolve_rayfish(const char *name, int af, struct hostent *hp,
                char *buf, size_t buflen, int *h_errnop)
{
    uint8_t addrs[DNS_MAX_ADDRS * 16];
    int naddrs, addrlen, i, status;
    char *p, **addrptr, **aliasptr;
    size_t remaining;

    if (!is_rayfish_domain(name)) {
        *h_errnop = HOST_NOT_FOUND;
        return (NS_NOTFOUND);
    }

    addrlen = (af == AF_INET6) ? 16 : 4;

    status = resolve_rayfish_addresses(name, af, addrs, DNS_MAX_ADDRS,
        &naddrs, h_errnop);
    if (status != NS_SUCCESS)
        return (status);

    /*
     * Now we need to pack the result into the caller-provided buffer.
     * Layout:
     *   - char *h_addr_list[] (naddrs + 1 pointers)
     *   - char *h_aliases[]   (1 pointer: NULL)
     *   - char *h_name
     *   - address data (naddrs * addrlen bytes)
     *
     * Align pointers to ALIGN_BYTES (usually 4 or 8).
     */
    uintptr_t align = (uintptr_t)(sizeof(void *) - 1);
    p = buf;
    remaining = buflen;

    /* Align and allocate pointer array */
    {
        uintptr_t misalign = (uintptr_t)p & align;
        if (misalign) {
            size_t skip = (sizeof(void *) - misalign);
            if (skip > remaining)
                goto erange;
            p += skip;
            remaining -= skip;
        }
    }

    size_t ptrsize = (size_t)(naddrs + 2) * sizeof(char *);
    if (ptrsize > remaining)
        goto erange;
    addrptr = (char **)p;
    p += ptrsize;
    remaining -= ptrsize;

    /* Align for address data */
    {
        uintptr_t misalign = (uintptr_t)p & align;
        if (misalign) {
            size_t skip = (sizeof(void *) - misalign);
            if (skip > remaining)
                goto erange;
            p += skip;
            remaining -= skip;
        }
    }

    /* Copy addresses */
    size_t addrsize = (size_t)naddrs * (size_t)addrlen;
    if (addrsize > remaining)
        goto erange;
    memcpy(p, addrs, addrsize);
    for (i = 0; i < naddrs; i++)
        addrptr[i] = p + (size_t)i * (size_t)addrlen;
    addrptr[naddrs] = NULL;
    p += addrsize;
    remaining -= addrsize;

    if (((uintptr_t)p & align) != 0) {
        size_t skip = sizeof(void *) - ((uintptr_t)p & align);
        if (skip > remaining)
            goto erange;
        p += skip;
        remaining -= skip;
    }

    /* h_aliases: just an empty list */
    aliasptr = (char **)p;
    if (remaining < sizeof(char *))
        goto erange;
    aliasptr[0] = NULL;
    p += sizeof(char *);
    remaining -= sizeof(char *);

    /* Copy hostname */
    size_t hostnamelen = strlen(name) + 1;
    if (hostnamelen > remaining)
        goto erange;
    memcpy(p, name, hostnamelen);

    /* Fill in the hostent structure */
    memset(hp, 0, sizeof(*hp));
    hp->h_name = p;
    hp->h_addrtype = af;
    hp->h_length = addrlen;
    hp->h_addr_list = addrptr;
    hp->h_aliases = aliasptr;

    *h_errnop = NETDB_SUCCESS;
    return (NS_SUCCESS);

erange:
    errno = ERANGE;
    *h_errnop = NETDB_INTERNAL;
    return (NS_RETURN);
}

/* ------------------------------------------------------------------ */
/* NSS method implementations                                         */
/* ------------------------------------------------------------------ */

/*
 * gethostbyname2_r: resolve a hostname for a specific address family.
 *
 * va_list: const char *name, int af, struct hostent *hp,
 *          char *buf, size_t buflen, int *ret_errno, int *h_errnop
 */
static int
nss_rayfish_gethostbyname2_r(void *retval, void *mdata __unused, va_list ap)
{
    const char *name;
    int af, herr, status;
    int *ret_errnop, *h_errnop;
    struct hostent *hp, **result;
    char *buf;
    size_t buflen;

    name = va_arg(ap, const char *);
    af = va_arg(ap, int);
    hp = va_arg(ap, struct hostent *);
    buf = va_arg(ap, char *);
    buflen = va_arg(ap, size_t);
    ret_errnop = va_arg(ap, int *);
    h_errnop = va_arg(ap, int *);

    result = (struct hostent **)retval;
    *result = NULL;

    if (!is_rayfish_domain(name))
        return (NS_NOTFOUND);

    herr = NETDB_INTERNAL;
    status = resolve_rayfish(name, af, hp, buf, buflen, &herr);
    if (status == NS_SUCCESS)
        *result = hp;

    if (ret_errnop != NULL)
        *ret_errnop = (status == NS_RETURN) ? ERANGE : 0;
    if (h_errnop != NULL)
        *h_errnop = herr;

    return (status);
}

/*
 * gethostbyaddr_r: reverse lookup.
 *
 * We only handle addresses that look like they could be Rayfish addresses
 * (the .ray TLD is not easily reverse-mapped, so we pass through).
 */
static int
nss_rayfish_gethostbyaddr_r(void *retval, void *mdata __unused, va_list ap)
{
    void *addr __unused;
    socklen_t len __unused;
    int af __unused;
    int *ret_errnop, *h_errnop;
    struct hostent *hp __unused, **result;
    char *buf __unused;
    size_t buflen __unused;

    addr = va_arg(ap, void *);
    len = va_arg(ap, socklen_t);
    af = va_arg(ap, int);
    hp = va_arg(ap, struct hostent *);
    buf = va_arg(ap, char *);
    buflen = va_arg(ap, size_t);
    ret_errnop = va_arg(ap, int *);
    h_errnop = va_arg(ap, int *);

    result = (struct hostent **)retval;
    *result = NULL;
    if (ret_errnop != NULL)
        *ret_errnop = 0;
    if (h_errnop != NULL)
        *h_errnop = HOST_NOT_FOUND;
    return (NS_NOTFOUND);
}

/*
 * getaddrinfo: resolve a hostname to a list of addrinfo structures.
 *
 * va_list: const char *name, const struct addrinfo *pai,
 *          struct addrinfo **result
 */
static int
append_addrinfo_nodes(struct addrinfo **head, struct addrinfo **tail,
    const uint8_t *addrs, int naddrs, int af, const struct addrinfo *pai)
{
    int i;

    for (i = 0; i < naddrs; i++) {
        struct addrinfo *ai;

        if (af == AF_INET6) {
            struct sockaddr_in6 *sin6;
            ai = calloc(1, sizeof(*ai) + sizeof(*sin6));
            if (ai == NULL)
                return (-1);
            sin6 = (struct sockaddr_in6 *)(ai + 1);
            sin6->sin6_len = sizeof(*sin6);
            sin6->sin6_family = AF_INET6;
            memcpy(&sin6->sin6_addr, addrs + (size_t)i * 16, 16);
            ai->ai_family = AF_INET6;
            ai->ai_addrlen = sizeof(*sin6);
            ai->ai_addr = (struct sockaddr *)sin6;
        } else {
            struct sockaddr_in *sin;
            ai = calloc(1, sizeof(*ai) + sizeof(*sin));
            if (ai == NULL)
                return (-1);
            sin = (struct sockaddr_in *)(ai + 1);
            sin->sin_len = sizeof(*sin);
            sin->sin_family = AF_INET;
            memcpy(&sin->sin_addr, addrs + (size_t)i * 4, 4);
            ai->ai_family = AF_INET;
            ai->ai_addrlen = sizeof(*sin);
            ai->ai_addr = (struct sockaddr *)sin;
        }

        if (pai != NULL) {
            ai->ai_flags = pai->ai_flags;
            ai->ai_socktype = pai->ai_socktype;
            ai->ai_protocol = pai->ai_protocol;
        }

        if (*tail != NULL)
            (*tail)->ai_next = ai;
        else
            *head = ai;
        *tail = ai;
    }

    return (0);
}

static int
nss_rayfish_getaddrinfo(void *retval, void *mdata __unused, va_list ap)
{
    const char *name;
    const struct addrinfo *pai;
    struct addrinfo **result, *head, *tail, *cur;
    uint8_t addrs[DNS_MAX_ADDRS * 16];
    int naddrs, herr, status;

    name = va_arg(ap, const char *);
    pai = va_arg(ap, const struct addrinfo *);
    result = (struct addrinfo **)retval;
    *result = NULL;

    if (!is_rayfish_domain(name))
        return (NS_NOTFOUND);

    head = NULL;
    tail = NULL;

    if (pai != NULL && pai->ai_family == AF_INET6) {
        status = resolve_rayfish_addresses(name, AF_INET6, addrs,
            DNS_MAX_ADDRS, &naddrs, &herr);
        if (status != NS_SUCCESS)
            return (status);
        if (append_addrinfo_nodes(&head, &tail, addrs, naddrs,
            AF_INET6, pai) != 0)
            goto fail;
    } else if (pai != NULL && pai->ai_family == AF_INET) {
        status = resolve_rayfish_addresses(name, AF_INET, addrs,
            DNS_MAX_ADDRS, &naddrs, &herr);
        if (status != NS_SUCCESS)
            return (status);
        if (append_addrinfo_nodes(&head, &tail, addrs, naddrs,
            AF_INET, pai) != 0)
            goto fail;
    } else {
        status = resolve_rayfish_addresses(name, AF_INET6, addrs,
            DNS_MAX_ADDRS, &naddrs, &herr);
        if (status == NS_SUCCESS) {
            if (append_addrinfo_nodes(&head, &tail, addrs, naddrs,
                AF_INET6, pai) != 0)
                goto fail;
        } else if (status != NS_NOTFOUND) {
            goto fail;
        }

        status = resolve_rayfish_addresses(name, AF_INET, addrs,
            DNS_MAX_ADDRS, &naddrs, &herr);
        if (status == NS_SUCCESS) {
            if (append_addrinfo_nodes(&head, &tail, addrs, naddrs,
                AF_INET, pai) != 0)
                goto fail;
        } else if (status != NS_NOTFOUND) {
            goto fail;
        }

        if (head == NULL)
            return (NS_NOTFOUND);
    }

    *result = head;
    return (NS_SUCCESS);

fail:
    cur = head;
    while (cur != NULL) {
        struct addrinfo *next = cur->ai_next;
        free(cur);
        cur = next;
    }
    *result = NULL;
    return (NS_UNAVAIL);
}

/*
 * ghbyname: used by getipnodebyname(3).
 * Allocates heap storage, caller must freehostent().
 */
static int
nss_rayfish_ghbyname(void *retval, void *mdata __unused, va_list ap)
{
    const char *name;
    int af, *errp, h_errnop, status;
    struct hostent *hp, **result;
    void *bufp;
    char *buf;
    size_t buflen = 2048;

    name = va_arg(ap, const char *);
    af = va_arg(ap, int);
    errp = va_arg(ap, int *);

    result = (struct hostent **)retval;
    *result = NULL;

    if (!is_rayfish_domain(name))
        return (NS_NOTFOUND);

    bufp = malloc(sizeof(struct hostent) + buflen);
    if (bufp == NULL)
        return (NS_UNAVAIL);

    hp = (struct hostent *)bufp;
    buf = (char *)(hp + 1);

    status = resolve_rayfish(name, af, hp, buf, buflen, &h_errnop);
    if (status != NS_SUCCESS) {
        free(bufp);
        hp = NULL;
    }

    *result = hp;
    if (errp != NULL)
        *errp = h_errnop;
    return (status);
}

/*
 * ghbyaddr: used by getipnodebyaddr(3).
 * Pass through - not our domain.
 */
static int
nss_rayfish_ghbyaddr(void *retval, void *mdata __unused, va_list ap)
{
    void *src __unused;
    int af __unused, *errp __unused;
    size_t len __unused;
    struct hostent **result;

    src = va_arg(ap, void *);
    len = va_arg(ap, size_t);
    af = va_arg(ap, int);
    errp = va_arg(ap, int *);

    result = (struct hostent **)retval;
    *result = NULL;

    return (NS_NOTFOUND);
}

/* ------------------------------------------------------------------ */
/* Method table and registration                                      */
/* ------------------------------------------------------------------ */

/* Forward declaration */
ns_mtab *nss_module_register(const char *, unsigned int *,
    nss_module_unregister_fn *);

static ns_mtab methods[] = {
    { NSDB_HOSTS, "gethostbyname2_r",   nss_rayfish_gethostbyname2_r,   NULL },
    { NSDB_HOSTS, "gethostbyaddr_r",    nss_rayfish_gethostbyaddr_r,    NULL },
    { NSDB_HOSTS, "getaddrinfo",        nss_rayfish_getaddrinfo,        NULL },
    { NSDB_HOSTS, "ghbyname",           nss_rayfish_ghbyname,           NULL },
    { NSDB_HOSTS, "ghbyaddr",           nss_rayfish_ghbyaddr,           NULL },
};

/*
 * nss_module_register - called by the NSS infrastructure when the
 * module is loaded.  Returns a method table mapping (database, name)
 * tuples to handler functions.
 */
ns_mtab *
nss_module_register(const char *source __unused, unsigned int *mtabsize,
                    nss_module_unregister_fn *unreg)
{
    *mtabsize = sizeof(methods) / sizeof(methods[0]);
    *unreg = NULL;
    return (methods);
}
