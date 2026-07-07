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

#define DNS_MAX_PACKET      512
#define DNS_TIMEOUT_SEC     3

/* ------------------------------------------------------------------ */
/* DNS wire-format helpers                                            */
/* ------------------------------------------------------------------ */

/*
 * Build a DNS query packet for a TYPE_A (or TYPE_AAAA) lookup.
 * Returns the packet length on success, or -1 on error.
 */
static int
build_dns_query(const char *hostname, int qtype, uint8_t *buf, size_t buflen)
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
    /* ID: use a random-ish value based on address of hostname + pid */
    uint16_t id = (uint16_t)((uintptr_t)hostname & 0xFFFF) ^ (uint16_t)getpid();
    buf[0] = (id >> 8) & 0xFF;
    buf[1] = id & 0xFF;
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

/*
 * Send a DNS query via UDP and read the response.
 * Returns the response length, or -1 on error.
 */
static int
send_dns_query(const uint8_t *qbuf, int qlen, uint8_t *rbuf, size_t rbuflen)
{
    struct sockaddr_in sa;
    int fd, ret;
    fd_set fds;
    struct timeval tv;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(RAYFISH_DNS_PORT);
    if (inet_pton(AF_INET, RAYFISH_DNS_SERVER, &sa.sin_addr) != 1)
        return (-1);

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return (-1);

    ret = (int)sendto(fd, qbuf, (socklen_t)qlen, 0,
                      (struct sockaddr *)&sa, sizeof(sa));
    if (ret < 0) {
        close(fd);
        return (-1);
    }

    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    tv.tv_sec = DNS_TIMEOUT_SEC;
    tv.tv_usec = 0;

    ret = select(fd + 1, &fds, NULL, NULL, &tv);
    if (ret <= 0) {
        close(fd);
        return (-1);
    }

    ret = (int)recvfrom(fd, rbuf, rbuflen, 0, NULL, NULL);
    close(fd);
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
parse_dns_response(const uint8_t *rbuf, int rlen, int addrlen,
                   void *addrs, int max_addrs)
{
    const uint8_t *p;
    int ancount, i, n;

    if (rlen < 12)
        return (-1);

    /* Check that the response has the QR bit set (0x8000) */
    if ((rbuf[2] & 0x80) == 0)
        return (-1);

    /* Check rcode in flags low byte */
    if ((rbuf[3] & 0x0F) != 0)
        return (-1);

    ancount = (rbuf[6] << 8) | rbuf[7];
    if (ancount < 0)
        return (-1);

    /* Skip the question section (after the header) */
    p = rbuf + 12;
    /* Skip the question name (sequence of labels) */
    for (i = 0; (size_t)(p - rbuf) < (size_t)rlen && *p != 0; ) {
        if ((*p & 0xC0) == 0xC0) {
            /* Compression pointer: skip 2 bytes */
            p += 2;
            break;
        }
        p += 1 + *p;
    }
    if ((size_t)(p - rbuf) >= (size_t)rlen)
        return (-1);
    p++; /* skip the root label */
    /* Skip QTYPE and QCLASS (4 bytes) */
    p += 4;

    /* Now parse answer records */
    n = 0;
    for (i = 0; i < ancount; i++) {
        const uint8_t *rr;

        if ((size_t)(p - rbuf) >= (size_t)rlen)
            break;

        /* Skip the name (could be compressed) */
        rr = p;
        while ((size_t)(rr - rbuf) < (size_t)rlen) {
            if (*rr == 0) {
                rr++;
                break;
            }
            if ((*rr & 0xC0) == 0xC0) {
                rr += 2;
                break;
            }
            rr += 1 + *rr;
        }
        if ((size_t)(rr - rbuf) >= (size_t)rlen)
            break;
        p = rr;

        /* We need at least TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) */
        if ((size_t)(p + 10 - rbuf) > (size_t)rlen)
            break;

        int type  = (p[0] << 8) | p[1];
        int rdlen = (p[8] << 8) | p[9];
        p += 10;

        if ((size_t)(p + rdlen - rbuf) > (size_t)rlen)
            break;

        if (n < max_addrs) {
            if (addrlen == 4 && type == T_A && rdlen == 4) {
                memcpy((uint8_t *)addrs + (size_t)n * addrlen, p, 4);
                n++;
            } else if (addrlen == 16 && type == T_AAAA && rdlen == 16) {
                memcpy((uint8_t *)addrs + (size_t)n * addrlen, p, 16);
                n++;
            }
        }

        p += rdlen;
    }

    return (n);
}

/* ------------------------------------------------------------------ */
/* Core resolution logic                                              */
/* ------------------------------------------------------------------ */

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
    char qname[MAXDNAME];
    size_t nlen;
    uint8_t qbuf[DNS_MAX_PACKET];
    uint8_t rbuf[DNS_MAX_PACKET];
    uint8_t addrs[16 * 16]; /* max 16 addresses */
    int qlen, rlen, naddrs, addrlen, i;
    char *p, **addrptr, **aliasptr;
    size_t remaining;
    int nptr;

    if (!is_rayfish_domain(name)) {
        *h_errnop = HOST_NOT_FOUND;
        return (NS_NOTFOUND);
    }

    /* Normalize absolute names by trimming final dot for wire encoding. */
    nlen = strlen(name);
    if (nlen >= sizeof(qname)) {
        *h_errnop = NETDB_INTERNAL;
        return (NS_UNAVAIL);
    }
    memcpy(qname, name, nlen + 1);
    if (nlen > 0 && qname[nlen - 1] == '.')
        qname[nlen - 1] = '\0';

    addrlen = (af == AF_INET6) ? 16 : 4;
    int qtype = (af == AF_INET6) ? T_AAAA : T_A;

    qlen = build_dns_query(qname, qtype, qbuf, sizeof(qbuf));
    if (qlen < 0) {
        *h_errnop = NETDB_INTERNAL;
        return (NS_UNAVAIL);
    }

    rlen = send_dns_query(qbuf, qlen, rbuf, sizeof(rbuf));
    if (rlen < 0) {
        *h_errnop = TRY_AGAIN;
        return (NS_TRYAGAIN);
    }

    naddrs = parse_dns_response(rbuf, rlen, addrlen, addrs,
                                sizeof(addrs) / addrlen);
    if (naddrs <= 0) {
        *h_errnop = HOST_NOT_FOUND;
        return (NS_NOTFOUND);
    }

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

    /* Number of pointers needed: h_addr_list (naddrs+1) + h_aliases (1) */
    nptr = naddrs + 1 + 1;  /* addr_list + aliases */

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

    size_t ptrsize = (size_t)nptr * sizeof(char *);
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
    int af, h_errnop;
    struct hostent *hp, **result;
    char *buf;
    size_t buflen;
    int status;

    name = va_arg(ap, const char *);
    af = va_arg(ap, int);
    hp = va_arg(ap, struct hostent *);
    buf = va_arg(ap, char *);
    buflen = va_arg(ap, size_t);
    /* skip ret_errno */
    (void)va_arg(ap, int);
    h_errnop = va_arg(ap, int);

    result = (struct hostent **)retval;
    *result = NULL;

    if (!is_rayfish_domain(name)) {
        /* Not our domain; let the next source handle it */
        return (NS_NOTFOUND);
    }

    status = resolve_rayfish(name, af, hp, buf, buflen, &h_errnop);
    if (status == NS_SUCCESS)
        *result = hp;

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
    int af __unused, len __unused, ret_errno __unused, h_errnop __unused;
    struct hostent *hp __unused, **result;
    char *buf __unused;
    size_t buflen __unused;

    /* Skip parameters but don't use them — we're punting */
    addr = va_arg(ap, void *);
    len = va_arg(ap, socklen_t);
    af = va_arg(ap, int);
    hp = va_arg(ap, struct hostent *);
    buf = va_arg(ap, char *);
    buflen = va_arg(ap, size_t);
    ret_errno = va_arg(ap, int);
    h_errnop = va_arg(ap, int);

    result = (struct hostent **)retval;
    *result = NULL;

    /* Reverse lookups: pass through to next source */
    return (NS_NOTFOUND);
}

/*
 * getaddrinfo: resolve a hostname to a list of addrinfo structures.
 *
 * va_list: const char *name, const struct addrinfo *pai,
 *          struct addrinfo **result
 */
static int
nss_rayfish_getaddrinfo(void *retval, void *mdata __unused, va_list ap)
{
    const char *name;
    char qname[MAXDNAME];
    size_t nlen;
    const struct addrinfo *pai;
    struct addrinfo **result, *ai, *prev;
    int af, naddrs, addrlen, i;
    uint8_t addrs[16 * 16];
    uint8_t qbuf[DNS_MAX_PACKET], rbuf[DNS_MAX_PACKET];
    int qlen, rlen;
    struct sockaddr_in *sin;
    struct sockaddr_in6 *sin6;

    name = va_arg(ap, const char *);
    pai = va_arg(ap, const struct addrinfo *);
    result = (struct addrinfo **)retval;
    *result = NULL;

    if (!is_rayfish_domain(name))
        return (NS_NOTFOUND);

    /* Normalize absolute names by trimming final dot for wire encoding. */
    nlen = strlen(name);
    if (nlen >= sizeof(qname))
        return (NS_UNAVAIL);
    memcpy(qname, name, nlen + 1);
    if (nlen > 0 && qname[nlen - 1] == '.')
        qname[nlen - 1] = '\0';

    /* If pai specifies a family, use it; otherwise try both starting with
     * AF_INET6 (if pai says AI_ALL or AI_UNSPEC, we'll try both). */
    if (pai != NULL && pai->ai_family != AF_UNSPEC)
        af = pai->ai_family;
    else
        af = AF_INET;  /* default to v4 for simplicity */

    /* Try the specified AF first */
    addrlen = (af == AF_INET6) ? 16 : 4;
    int qtype = (af == AF_INET6) ? T_AAAA : T_A;

    qlen = build_dns_query(qname, qtype, qbuf, sizeof(qbuf));
    if (qlen < 0)
        return (NS_UNAVAIL);

    rlen = send_dns_query(qbuf, qlen, rbuf, sizeof(rbuf));
    if (rlen < 0)
        return (NS_TRYAGAIN);

    naddrs = parse_dns_response(rbuf, rlen, addrlen, addrs,
                                sizeof(addrs) / addrlen);
    if (naddrs <= 0)
        return (NS_NOTFOUND);

    prev = NULL;
    for (i = 0; i < naddrs; i++) {
        ai = (struct addrinfo *)calloc(1, sizeof(struct addrinfo));
        if (ai == NULL)
            goto fail;
        if (af == AF_INET6) {
            sin6 = (struct sockaddr_in6 *)calloc(1, sizeof(*sin6));
            if (sin6 == NULL) {
                free(ai);
                goto fail;
            }
            sin6->sin6_len = sizeof(*sin6);
            sin6->sin6_family = AF_INET6;
            memcpy(&sin6->sin6_addr, (uint8_t *)addrs + (size_t)i * 16, 16);
            ai->ai_family = AF_INET6;
            ai->ai_addrlen = sizeof(*sin6);
            ai->ai_addr = (struct sockaddr *)sin6;
        } else {
            sin = (struct sockaddr_in *)calloc(1, sizeof(*sin));
            if (sin == NULL) {
                free(ai);
                goto fail;
            }
            sin->sin_len = sizeof(*sin);
            sin->sin_family = AF_INET;
            memcpy(&sin->sin_addr, (uint8_t *)addrs + (size_t)i * 4, 4);
            ai->ai_family = AF_INET;
            ai->ai_addrlen = sizeof(*sin);
            ai->ai_addr = (struct sockaddr *)sin;
        }
        ai->ai_socktype = (pai != NULL) ? pai->ai_socktype : SOCK_STREAM;
        ai->ai_protocol = (pai != NULL) ? pai->ai_protocol : 0;

        if (prev != NULL)
            prev->ai_next = ai;
        else
            *result = ai;
        prev = ai;
    }

    return (NS_SUCCESS);

fail:
    /* Free partial list */
    ai = *result;
    while (ai != NULL) {
        struct addrinfo *next = ai->ai_next;
        free(ai->ai_addr);
        free(ai);
        ai = next;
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
    size_t buflen = 1024;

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
