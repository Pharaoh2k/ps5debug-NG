// SPDX-License-Identifier: GPL-3.0-only
//
// Lets Visual Studio find the console by itself: "Attach to Process > Find"
// lists it under Auto Detected.  VS multicasts a WS-Discovery Probe for type
// msvsmon (SOAP over UDP, 239.255.255.250:3702); msvsmon answers each with a
// ProbeMatches message carrying an MsvsmonInstance element.  This thread
// answers the same way.  IpAddress="+" tells VS to use the address the
// answer came from, so the console shows up as <ps5-ip>:4026.

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "sdk_shim.h"
#include "vsremote.h"
#include "vr_sys.h"
#include "net.h"

#define WSD_GROUP  "239.255.255.250"
#define WSD_PORT   3702
#define VS_MACHINE_NAME    "PS5-ps5debug-NG"      // VS's name for the console; also answered by name lookups
#define MAX_DGRAM  8192
#define SEEN_IDS   32           // recent probe MessageIDs (VS repeats each probe ~7 times)
#define DEFAULT_NS "http://www.microsoft.com/visualstudio/debugger/discovery/17.0"

struct ip_mreq_ps5 {
    uint32_t imr_multiaddr;
    uint32_t imr_interface;
};

// The text between start and end (after the first start), or 0.
static int between(const char *s, const char *start, const char *end, char *out, size_t max) {
    const char *a = strstr(s, start);
    if (!a) return 0;
    a += strlen(start);
    const char *b = strstr(a, end);
    if (!b || (size_t)(b - a) >= max) return 0;
    memcpy(out, a, (size_t)(b - a));
    out[b - a] = 0;
    return 1;
}

// The discovery namespace VS's probe uses for msvsmon (versioned), so the
// answer speaks the same one.
static void probe_namespace(const char *probe, char *out, size_t max) {
    const char *p = strstr(probe, "visualstudio/debugger/discovery/");
    snprintf(out, max, "%s", DEFAULT_NS);
    if (!p) return;
    const char *a = p, *b = p;
    while (a > probe && a[-1] != '"') a--;
    while (*b && *b != '"') b++;
    if (*b == '"' && (size_t)(b - a) < max) {
        memcpy(out, a, (size_t)(b - a));
        out[b - a] = 0;
    }
}

static int is_msvsmon_probe(const char *msg) {
    if (!strstr(msg, "discovery/Probe<") && !strstr(msg, "discovery/Probe ")) return 0;
    const char *types = strstr(msg, "Types>");
    return !types || strstr(msg, "msvsmon") != NULL;   // no Types: matches everything
}

void *vsremote_discovery_thread(void *arg) {
    (void)arg;
    int fd = sceNetSocket("vsremote_wsd", AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        vr_log("[DISC] no socket; VS will not auto-detect the console");
        return NULL;
    }
    int32_t one = 1;
    sceNetSetsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sceNetSetsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port = sceNetHtons(WSD_PORT);
    if (sceNetBind(fd, (void *)&sa, sizeof(sa)) != 0) {
        vr_log("[DISC] cannot bind UDP %d; VS will not auto-detect the console", WSD_PORT);
        sceNetSocketClose(fd);
        return NULL;
    }
    struct ip_mreq_ps5 mreq = {0, 0};
    sceNetInetPton(AF_INET, WSD_GROUP, &mreq.imr_multiaddr);
    if (sceNetSetsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0) {
        vr_log("[DISC] cannot join %s; VS will not auto-detect the console", WSD_GROUP);
        sceNetSocketClose(fd);
        return NULL;
    }

    // This instance's identity: stable while the payload runs.
    uint8_t g[16];
    vr_random_bytes(g, sizeof(g));
    char endpoint[64];
    snprintf(endpoint, sizeof(endpoint),
             "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12],
             g[13], g[14], g[15]);
    uint32_t instance = (uint32_t)(vr_time_100ns() / 10000000ULL) | 1;
    uint32_t fw = kernel_get_fw_version();
    uint16_t fwh = (uint16_t)(fw >> 16);
    char version[16];
    snprintf(version, sizeof(version), "%u.%02u", ((fwh >> 12) & 0xF) * 10 + ((fwh >> 8) & 0xF),
             ((fwh >> 4) & 0xF) * 10 + (fwh & 0xF));
    vr_log("[DISC] answering msvsmon discovery on %s:%d", WSD_GROUP, WSD_PORT);

    static char msg[MAX_DGRAM + 1], reply[4096];
    static char seen[SEEN_IDS][128];
    int seen_next = 0;
    for (uint32_t number = 1;; ) {
        struct sockaddr_in from;
        uint32_t flen = sizeof(from);
        int n = sceNetRecvfrom(fd, msg, MAX_DGRAM, 0, (void *)&from, &flen);
        if (n <= 0) {
            int err = *sceNetErrnoLoc();
            if (err == 0xA3 || err == EBADF) break;
            continue;
        }
        msg[n] = 0;
        if (!is_msvsmon_probe(msg)) continue;
        char relates[128], ns[160];
        if (!between(msg, "MessageID>", "<", relates, sizeof(relates))) continue;
        // SOAP over UDP repeats every message with the same MessageID; answer
        // each probe once, as msvsmon does (answering every copy makes VS's
        // list flicker).
        int dup = 0;
        for (int i = 0; i < SEEN_IDS && !dup; i++) dup = !strcmp(seen[i], relates);
        if (dup) continue;
        snprintf(seen[seen_next], sizeof(seen[0]), "%s", relates);
        seen_next = (seen_next + 1) % SEEN_IDS;
        probe_namespace(msg, ns, sizeof(ns));
        uint8_t m[16];
        vr_random_bytes(m, sizeof(m));
        int len = snprintf(reply, sizeof(reply),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
            "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
            " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
            " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
            " xmlns:dp0=\"%s\">"
            "<soap:Header>"
            "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>"
            "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>"
            "<wsa:MessageID>urn:uuid:%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x</wsa:MessageID>"
            "<wsa:RelatesTo>%s</wsa:RelatesTo>"
            "<wsd:AppSequence InstanceId=\"%u\" MessageNumber=\"%u\"></wsd:AppSequence>"
            "</soap:Header>"
            "<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>"
            "<wsa:EndpointReference><wsa:Address>urn::uuid:%s</wsa:Address></wsa:EndpointReference>"
            "<wsd:Types>dp0:msvsmon</wsd:Types>"
            "<wsd:MetadataVersion>1</wsd:MetadataVersion>"
            "<dp0:MsvsmonInstance dp0:IpAddress=\"+\" dp0:Port=\"%d\" dp0:MachineName=\"" VS_MACHINE_NAME "\""
            " dp0:AuthMode=\"3\" dp0:Architecture=\"x64\" dp0:DevLicenseExpiry=\"2650466880000000000\""
            " dp0:WindowsVersion=\"%s\"/>"
            "</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>",
            ns, m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[10], m[11], m[12],
            m[13], m[14], m[15], relates, instance, number++, endpoint, VSREMOTE_PORT, version);
        if (len <= 0 || (size_t)len >= sizeof(reply)) continue;
        int sent = sceNetSendto(fd, reply, (size_t)len, 0, (void *)&from, sizeof(from));
        vr_log("[DISC] probe from %s:%u -> %s", inet_ntoa(from.sin_addr), sceNetNtohs(from.sin_port),
               sent == len ? "answered" : "send failed");
    }
    sceNetSocketClose(fd);
    return NULL;
}

// ---- name lookups ----------------------------------------------------------------
//
// After "Select", Windows looks up the advertised machine name (mDNS
// "<name>.local", LLMNR "<name>", NetBIOS) and VS waits until that fails,
// about four seconds, and again on every refresh while the name is not
// cached.  Answer mDNS and LLMNR queries for VS_MACHINE_NAME (over IPv4 and
// IPv6) completely: A with the console's IPv4 address, AAAA with its IPv6
// link-local address (the server listens on both).  Negative AAAA answers do
// not help: Windows still waits out its timeout and does not cache them.

#define MDNS_GROUP  "224.0.0.251"
#define MDNS_PORT   5353
#define LLMNR_GROUP "224.0.0.252"
#define LLMNR_PORT  5355

// The console's address on the route to peer (the interface the query came on).
static int local_ip_for(const struct sockaddr_in *peer, uint32_t *ip) {
    int s = sceNetSocket("vsremote_route", AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in me;
    uint32_t len = sizeof(me);
    int rc = (sceNetConnect(s, (void *)peer, sizeof(*peer)) == 0
              && sceNetGetsockname(s, (void *)&me, &len) == 0) ? 0 : -1;
    sceNetSocketClose(s);
    if (rc == 0) *ip = me.sin_addr.s_addr;
    return rc;
}

// The first question's name (lower case, dot-separated), type and class;
// returns the offset after it, or 0 if malformed (compressed names are not
// expected in a question).
static size_t dns_question(const uint8_t *m, size_t n, char *name, size_t max, uint16_t *type,
                           uint16_t *cls) {
    size_t p = 12, out = 0;
    while (p < n && m[p]) {
        size_t l = m[p++];
        if (l > 63 || p + l > n || out + l + 2 > max) return 0;
        if (out) name[out++] = '.';
        for (size_t i = 0; i < l; i++) {
            char c = (char)m[p + i];
            name[out++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        p += l;
    }
    if (p + 5 > n) return 0;
    name[out] = 0;
    p++;
    *type = (uint16_t)(m[p] << 8 | m[p + 1]);
    *cls = (uint16_t)(m[p + 2] << 8 | m[p + 3]);
    return p + 4;
}

static size_t put_name(uint8_t *o, const char *dotted) {
    size_t p = 0;
    while (*dotted) {
        const char *dot = strchr(dotted, '.');
        size_t l = dot ? (size_t)(dot - dotted) : strlen(dotted);
        o[p++] = (uint8_t)l;
        memcpy(o + p, dotted, l);
        p += l;
        dotted += l + (dot ? 1 : 0);
    }
    o[p++] = 0;
    return p;
}

static size_t put_u16(uint8_t *o, uint16_t v) { o[0] = (uint8_t)(v >> 8); o[1] = (uint8_t)v; return 2; }
static size_t put_u32(uint8_t *o, uint32_t v) { put_u16(o, (uint16_t)(v >> 16)); put_u16(o + 2, (uint16_t)v); return 4; }

// The console's IPv4 address as the netctl service reports it (for answers
// to queries that came over IPv6).
static int console_ipv4(uint32_t *ip) {
    char text[16] = {0};
    if (net_get_ip_address(text) < 0) return -1;
    text[15] = 0;
    return sceNetInetPton(AF_INET, text, ip) == 1 ? 0 : -1;
}

// The console's IPv6 link-local address, learned from the first query that
// arrives over IPv6 (the address on that interface).
static pthread_mutex_t g_v6_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_v6[16];
static int     g_v6_known;

static int local_ip6_for(const struct sockaddr_in6 *peer, uint8_t out[16]) {
    int s = sceNetSocket("vsremote_route6", AF_INET6, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in6 me;
    uint32_t len = sizeof(me);
    int rc = (sceNetConnect(s, (void *)peer, sizeof(*peer)) == 0
              && sceNetGetsockname(s, (void *)&me, &len) == 0) ? 0 : -1;
    sceNetSocketClose(s);
    if (rc == 0) memcpy(out, &me.sin6_addr, 16);
    return rc;
}

static int console_ipv6(uint8_t out[16]) {
    pthread_mutex_lock(&g_v6_lock);
    int known = g_v6_known;
    if (known) memcpy(out, g_v6, 16);
    pthread_mutex_unlock(&g_v6_lock);
    return known ? 0 : -1;
}

struct name_cfg {
    int         llmnr, v6;
    const char *group;                  // multicast group (IPv4 dotted or IPv6)
};

static const struct name_cfg k_name_cfgs[] = {
    {0, 0, MDNS_GROUP}, {1, 0, LLMNR_GROUP}, {0, 1, "ff02::fb"}, {1, 1, "ff02::1:3"},
};

struct ipv6_mreq_ps5 {
    uint8_t  ipv6mr_multiaddr[16];
    uint32_t ipv6mr_interface;          // 0: the default interface
};

static void *name_thread(void *arg) {
    const struct name_cfg *cfg = (const struct name_cfg *)arg;
    int llmnr = cfg->llmnr, v6 = cfg->v6;
    int port = llmnr ? LLMNR_PORT : MDNS_PORT;
    char proto[16];
    snprintf(proto, sizeof(proto), "%s%s", llmnr ? "LLMNR" : "mDNS", v6 ? "/IPv6" : "");
    char want[64];
    snprintf(want, sizeof(want), "%s", VS_MACHINE_NAME);
    for (char *c = want; *c; c++) if (*c >= 'A' && *c <= 'Z') *c = (char)(*c + 32);
    if (!llmnr) strcat(want, ".local");

    int fd = sceNetSocket("vsremote_name", v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;
    int32_t one = 1;
    sceNetSetsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sceNetSetsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    int bound, joined;
    if (v6) {
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_len = sizeof(sa6);
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = sceNetHtons((uint16_t)port);
        bound = sceNetBind(fd, (void *)&sa6, sizeof(sa6)) == 0;
        struct ipv6_mreq_ps5 m6;
        memset(&m6, 0, sizeof(m6));
        sceNetInetPton(AF_INET6, cfg->group, m6.ipv6mr_multiaddr);
        joined = bound && sceNetSetsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof(m6)) == 0;
    } else {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_len = sizeof(sa);
        sa.sin_family = AF_INET;
        sa.sin_port = sceNetHtons((uint16_t)port);
        bound = sceNetBind(fd, (void *)&sa, sizeof(sa)) == 0;
        struct ip_mreq_ps5 mreq = {0, 0};
        sceNetInetPton(AF_INET, cfg->group, &mreq.imr_multiaddr);
        joined = bound && sceNetSetsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == 0;
    }
    if (!joined) {
        vr_log("[NAME] cannot listen for %s queries", proto);
        sceNetSocketClose(fd);
        return NULL;
    }
    vr_log("[NAME] answering %s queries for %s", proto, want);

    uint8_t q[1500], r[512];
    for (;;) {
        struct sockaddr_in6 from;               // large enough for either family
        uint32_t flen = sizeof(from);
        int n = sceNetRecvfrom(fd, q, sizeof(q), 0, (void *)&from, &flen);
        if (n <= 0) {
            int err = *sceNetErrnoLoc();
            if (err == 0xA3 || err == EBADF) break;
            continue;
        }
        if (n < 12 || (q[2] & 0x80) || q[4] != 0 || q[5] == 0) continue;   // responses, no question
        char name[256];
        uint16_t type, cls;
        size_t qend = dns_question(q, (size_t)n, name, sizeof(name), &type, &cls);
        if (!qend || strcmp(name, want)) continue;
        int is_a = type == 1 || type == 255;
        int is_aaaa = type == 28;
        if (!is_a && !is_aaaa) continue;
        if (v6) {                                   // learn our link-local address
            uint8_t a6[16];
            if (local_ip6_for(&from, a6) == 0 && a6[0] == 0xFE && (a6[1] & 0xC0) == 0x80) {
                pthread_mutex_lock(&g_v6_lock);
                memcpy(g_v6, a6, 16);
                g_v6_known = 1;
                pthread_mutex_unlock(&g_v6_lock);
            }
        }
        uint32_t ip = 0;
        uint8_t ip6[16];
        if (is_a && (v6 ? console_ipv4(&ip) : local_ip_for((const struct sockaddr_in *)&from, &ip)))
            continue;
        if (is_aaaa && console_ipv6(ip6))
            continue;                               // not known yet: stay silent

        uint16_t src_port = sceNetNtohs(v6 ? from.sin6_port : ((struct sockaddr_in *)&from)->sin_port);
        int legacy = !llmnr && src_port != MDNS_PORT;      // a plain DNS client asking mDNS
        int unicast = llmnr || legacy || (cls & 0x8000);
        int with_question = llmnr || legacy;
        size_t p = 0;
        memcpy(r, q, 2);                                    // id (0 for mDNS)
        if (!llmnr && !legacy) r[0] = r[1] = 0;
        p = 2;
        p += put_u16(r + p, llmnr ? 0x8000 : 0x8400);       // response (+ authoritative)
        p += put_u16(r + p, (uint16_t)with_question);
        p += put_u16(r + p, 1);                             // one answer
        p += put_u16(r + p, 0);
        p += put_u16(r + p, 0);
        if (with_question) {
            memcpy(r + p, q + 12, qend - 12);
            p += qend - 12;
        }
        uint16_t rclass = (llmnr || legacy) ? 1 : 0x8001;  // IN (+ cache flush)
        if (is_a) {
            p += put_name(r + p, want);
            p += put_u16(r + p, 1);                         // A
            p += put_u16(r + p, rclass);
            p += put_u32(r + p, 120);
            p += put_u16(r + p, 4);
            memcpy(r + p, &ip, 4);
            p += 4;
        } else {
            p += put_name(r + p, want);
            p += put_u16(r + p, 28);                        // AAAA
            p += put_u16(r + p, rclass);
            p += put_u32(r + p, 120);
            p += put_u16(r + p, 16);
            memcpy(r + p, ip6, 16);
            p += 16;
        }
        struct sockaddr_in6 to = from;
        if (!unicast) {                                     // mDNS multicast answer
            if (v6) {
                to.sin6_port = sceNetHtons(MDNS_PORT);
                sceNetInetPton(AF_INET6, "ff02::fb", &to.sin6_addr);
            } else {
                struct sockaddr_in *t4 = (struct sockaddr_in *)&to;
                t4->sin_port = sceNetHtons(MDNS_PORT);
                sceNetInetPton(AF_INET, MDNS_GROUP, &t4->sin_addr.s_addr);
            }
        }
        int sent = sceNetSendto(fd, r, p, 0, (void *)&to, flen);
        vr_log("[NAME] %s %s query -> %s", proto, is_a ? "A" : "AAAA",
               sent == (int)p ? "answered" : "send failed");
    }
    sceNetSocketClose(fd);
    return NULL;
}

void vsremote_start_name_responders(void) {
    for (size_t i = 0; i < sizeof(k_name_cfgs) / sizeof(k_name_cfgs[0]); i++) {
        pthread_t t;
        if (pthread_create(&t, NULL, name_thread, (void *)&k_name_cfgs[i]) == 0) pthread_detach(t);
    }
}
