// SPDX-License-Identifier: GPL-3.0-only

#include "protocol.h"
#include "sdk_shim.h"
#include "net.h"
#include "kern_rw_fast.h"
#include "proc_field_offsets.h"
#include <stdarg.h>
#include <sys/stat.h>

extern int find_titleid(const uint8_t *buf, size_t len, char *out);
extern int find_contentid(const uint8_t *buf, size_t len, char *out, size_t out_size);
extern int sceKernelGetAppInfo(pid_t pid, void *info);

#define PROC_NEXT_OFFSET           0x00
#define PROC_SELFINFO_NAME_SIZE    32

struct cmd_console_notify_packet {
    uint32_t messageType;
    uint32_t length;
} __attribute__((packed));

struct cmd_console_print_packet {
    uint32_t length;
} __attribute__((packed));

typedef struct notify_request {
    char useless1[45];
    char message[3075];
} notify_request_t;

int console_reboot_handle(int fd, struct cmd_packet *packet) {
    (void)fd; (void)packet;
    sceKernelReboot();
    return 0;
}

int console_end_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int console_print_handle(int fd, struct cmd_packet *packet) {
    struct cmd_console_print_packet *pp = (struct cmd_console_print_packet *)packet->data;
    if (!pp) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }
    void *data = net_alloc_buffer(pp->length);
    if (!data) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }
    memset(data, 0, pp->length);
    net_recv_all(fd, data, (int)pp->length, 1);
    klog_puts((const char *)data);
    net_send_int32(fd, CMD_SUCCESS);
    free(data);
    return 0;
}

int console_notify_handle(int fd, struct cmd_packet *packet) {
    struct cmd_console_notify_packet *np = (struct cmd_console_notify_packet *)packet->data;
    if (!np) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }
    void *data = net_alloc_buffer(np->length);
    if (!data) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }
    memset(data, 0, np->length);
    net_recv_all(fd, data, (int)np->length, 1);

    notify_request_t req;
    memset(&req, 0, sizeof(req));
    uint32_t copy = np->length;
    if (copy >= sizeof(req.message)) copy = sizeof(req.message) - 1;
    memcpy(req.message, data, copy);
    req.message[copy] = 0;
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);

    net_send_int32(fd, CMD_SUCCESS);
    free(data);
    return 0;
}

int console_info_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

#define META_MAX_FILE_SIZE (256u * 1024u)

static uint8_t *meta_read_file(const char *path, size_t *out_len) {
    if (out_len) *out_len = 0;
    int fdf = open(path, O_RDONLY, 0);
    if (fdf < 0) return NULL;

    struct stat st;
    size_t cap = 65536;
    if (fstat(fdf, &st) == 0 && st.st_size > 0) {
        if ((uint64_t)st.st_size > META_MAX_FILE_SIZE)
            cap = META_MAX_FILE_SIZE;
        else
            cap = (size_t)st.st_size;
    }

    uint8_t *buf = (uint8_t *)malloc(cap + 1);
    if (!buf) {
        close(fdf);
        return NULL;
    }

    size_t total = 0;
    while (total < cap) {
        long n = read(fdf, buf + total, cap - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fdf);
    if (total == 0) {
        free(buf);
        return NULL;
    }
    buf[total] = '\0';
    if (out_len) *out_len = total;
    return buf;
}

static int sfo_get_string(const uint8_t *sfo, size_t sfo_len,
                          const char *want_key, char *out, size_t out_max) {
    if (out_max == 0) return -1;
    out[0] = '\0';
    if (sfo_len < 20) return -1;
    if (sfo[0] != 0 || sfo[1] != 'P' || sfo[2] != 'S' || sfo[3] != 'F') return -1;
    uint32_t key_table  = *(const uint32_t *)(sfo + 8);
    uint32_t data_table = *(const uint32_t *)(sfo + 12);
    uint32_t nentries   = *(const uint32_t *)(sfo + 16);
    if (key_table  > sfo_len) return -1;
    if (data_table > sfo_len) return -1;
    if (nentries > 1024 || 20 + (size_t)nentries * 16 > sfo_len) return -1;
    size_t want_len = strlen(want_key);
    for (uint32_t i = 0; i < nentries; i++) {
        size_t eoff = 20 + (size_t)i * 16;
        if (eoff + 16 > sfo_len) return -1;
        const uint8_t *e = sfo + eoff;
        uint16_t key_off   = *(const uint16_t *)(e + 0);
        uint32_t param_len = *(const uint32_t *)(e + 4);
        uint32_t data_off  = *(const uint32_t *)(e + 12);
        size_t key_abs = (size_t)key_table + key_off;
        if (key_abs + want_len + 1 > sfo_len) continue;
        if (memcmp(sfo + key_abs, want_key, want_len) != 0) continue;
        if (sfo[key_abs + want_len] != '\0') continue;
        size_t data_abs = (size_t)data_table + data_off;
        if (data_abs >= sfo_len) return -1;
        size_t avail = sfo_len - data_abs;
        size_t copy = param_len < avail ? param_len : avail;
        if (copy >= out_max) copy = out_max - 1;
        memcpy(out, sfo + data_abs, copy);
        out[copy] = '\0';
        while (copy > 0 && out[copy - 1] == '\0') copy--;
        out[copy] = '\0';
        return out[0] ? 0 : -2;
    }
    return -2;
}

struct cmd_console_foreground_app_response {
    uint32_t pid;
    char     titleid[16];
    char     contentid[64];
    char     name[40];
    char     app_ver[16];
} __attribute__((packed));

/* Match a JSON object key ("key" : "value") and extract its string value.
 * Requires a colon after the key so values inside localizedParameters cannot
 * falsely match. */
static int json_get_string(const uint8_t *json, size_t json_len,
                           const char *key, char *out, size_t out_max) {
    if (out_max == 0) return -1;
    out[0] = '\0';
    char needle[64];
    int nl = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nl <= 0 || (size_t)nl >= sizeof(needle)) return -1;
    size_t need_len = (size_t)nl;
    const uint8_t *end = json + json_len;

    for (size_t i = 0; i + need_len <= json_len; i++) {
        if (memcmp(json + i, needle, need_len) != 0) continue;
        const uint8_t *p = json + i + need_len;
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
            p++;
        if (p >= end || *p != ':') continue;
        p++;
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
            p++;
        if (p >= end || *p != '"') continue;
        p++;
        size_t copy = 0;
        while (p < end && *p != '"' && copy < out_max - 1) {
            if (*p == '\\' && p + 1 < end) p++;
            out[copy++] = (char)(*p++);
        }
        out[copy] = '\0';
        if (copy > 0) return 0;
    }
    return -2;
}

static int meta_is_safe_segment(const char *s) {
    if (!s || !s[0]) return 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '/' || c == '\\' || c <= 0x1F || c >= 0x7F) return 0;
        if (c == '.' && p[1] == '.') return 0;
    }
    return 1;
}

static int meta_is_game_titleid(const char *tid) {
    if (!tid) return 0;
    return (strncmp(tid, "PPSA", 4) == 0 || strncmp(tid, "CUSA", 4) == 0)
        && strlen(tid) == 9;
}

static int meta_extract_sfo_file(const char *path, char *out, size_t out_max) {
    size_t len = 0;
    uint8_t *buf = meta_read_file(path, &len);
    if (!buf) return -1;
    int rc = -1;
    if (len >= 20 && buf[0] == 0 && buf[1] == 'P' && buf[2] == 'S' && buf[3] == 'F') {
        if (sfo_get_string(buf, len, "APP_VER", out, out_max) == 0)
            rc = 0;
        else if (sfo_get_string(buf, len, "VERSION", out, out_max) == 0)
            rc = 0;
    }
    free(buf);
    return rc;
}

static int meta_extract_json_file(const char *path, char *out, size_t out_max) {
    static const char *const keys[] = {
        "contentVersion",
        "applicationVersion",
        "originContentVersion",
        "masterVersion",
        NULL
    };
    size_t len = 0;
    uint8_t *buf = meta_read_file(path, &len);
    if (!buf) return -1;
    int rc = -1;
    const uint8_t *p = buf;
    while (len > 0 && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) {
        p++;
        len--;
    }
    if (len >= 2 && *p == '{') {
        for (int i = 0; keys[i]; i++) {
            if (json_get_string(p, len, keys[i], out, out_max) == 0) {
                rc = 0;
                break;
            }
        }
    }
    free(buf);
    return rc;
}

static int meta_probe_dir(const char *dir, int prefer_json, char *out, size_t out_max) {
    char path[256];
    if (prefer_json) {
        snprintf(path, sizeof(path), "%s/param.json", dir);
        if (meta_extract_json_file(path, out, out_max) == 0) return 0;
        snprintf(path, sizeof(path), "%s/sce_sys/param.json", dir);
        if (meta_extract_json_file(path, out, out_max) == 0) return 0;
        snprintf(path, sizeof(path), "%s/param.sfo", dir);
        if (meta_extract_sfo_file(path, out, out_max) == 0) return 0;
        snprintf(path, sizeof(path), "%s/sce_sys/param.sfo", dir);
        if (meta_extract_sfo_file(path, out, out_max) == 0) return 0;
    } else {
        snprintf(path, sizeof(path), "%s/param.sfo", dir);
        if (meta_extract_sfo_file(path, out, out_max) == 0) return 0;
        snprintf(path, sizeof(path), "%s/sce_sys/param.sfo", dir);
        if (meta_extract_sfo_file(path, out, out_max) == 0) return 0;
        snprintf(path, sizeof(path), "%s/param.json", dir);
        if (meta_extract_json_file(path, out, out_max) == 0) return 0;
        snprintf(path, sizeof(path), "%s/sce_sys/param.json", dir);
        if (meta_extract_json_file(path, out, out_max) == 0) return 0;
    }
    return -1;
}

/* Probe deadlock-free paths (never /proc/<pid>/root, which can block in VFS
 * while the target process is stopped in ptrace). Live sandbox patch0/app0
 * mounts take priority so updates, external M.2/USB games, and FSELF dumps
 * report their active version accurately. */
static int meta_resolve_app_version(const char *titleid, const char *contentid,
                                    char *out, size_t out_max) {
    if (!meta_is_safe_segment(titleid) || !out || out_max == 0) return -1;
    out[0] = '\0';

    int prefer_json = (strncmp(titleid, "PPSA", 4) == 0);
    int have_cid    = meta_is_safe_segment(contentid);
    char dir[256];

    static const char *const sandbox_subs[] = { "patch0", "app0", NULL };
    for (int si = 0; sandbox_subs[si]; si++) {
        for (int inst = 0; inst < 3; inst++) {
            snprintf(dir, sizeof(dir), "/mnt/sandbox/%s_%03d/%s",
                     titleid, inst, sandbox_subs[si]);
            if (meta_probe_dir(dir, prefer_json, out, out_max) == 0) return 0;
        }
        if (have_cid) {
            snprintf(dir, sizeof(dir), "/mnt/sandbox/%s_000/%s",
                     contentid, sandbox_subs[si]);
            if (meta_probe_dir(dir, prefer_json, out, out_max) == 0) return 0;
        }
    }

    static const char *const static_fmts[] = {
        "/user/patch/%s",
        "/mnt/ext0/user/patch/%s",
        "/mnt/ext1/user/patch/%s",
        "/system_data/priv/appmeta/%s",
        "/system_data/priv/appmeta/external/%s",
        "/user/appmeta/%s",
        "/user/appmeta/external/%s",
        "/mnt/ext0/user/appmeta/%s",
        "/mnt/ext1/user/appmeta/%s",
        "/mnt/ext0/user/appmeta/external/%s",
        "/mnt/ext1/user/appmeta/external/%s",
        "/user/app/%s",
        "/mnt/ext0/user/app/%s",
        "/mnt/ext1/user/app/%s",
        "/system_ex/app/%s",
        NULL
    };
    for (int i = 0; static_fmts[i]; i++) {
        snprintf(dir, sizeof(dir), static_fmts[i], titleid);
        if (meta_probe_dir(dir, prefer_json, out, out_max) == 0) return 0;
    }

    return -1;
}

static volatile int g_fg_ver_cache_lock = 0;
static uint32_t     g_fg_ver_cache_pid  = 0;
static char         g_fg_ver_cache_tid[16];
static char         g_fg_ver_cache_ver[16];

int console_foreground_app_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    struct cmd_console_foreground_app_response resp;
    memset(&resp, 0, sizeof(resp));

    struct proc_field_offsets off;
    if (proc_get_field_offsets(&off) != 0) {
        net_send_int32(fd, CMD_SUCCESS);
        net_send_all(fd, &resp, sizeof(resp));
        return 0;
    }

    intptr_t allproc_head = (intptr_t)KERNEL_ADDRESS_ALLPROC;
    intptr_t kproc = 0;
    if (kernel_copyout_fast(allproc_head, &kproc, sizeof(kproc)) != 0) {
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    /* Walk all eboot.bin processes and score via sceKernelGetAppInfo so a real
     * foreground game (PPSA/CUSA BigApp) beats background/homebrew eboot.bin. */
    intptr_t found_proc  = 0;
    int32_t  found_pid   = 0;
    int      found_score = -1;
    char     found_ai_tid[16];
    memset(found_ai_tid, 0, sizeof(found_ai_tid));

    intptr_t cur = kproc;
    for (uint32_t guard = 0; cur != 0 && guard < 0x1000; guard++) {
        char nm[PROC_SELFINFO_NAME_SIZE + 1];
        nm[PROC_SELFINFO_NAME_SIZE] = 0;
        if (kernel_copyout_fast(cur + off.name, nm, PROC_SELFINFO_NAME_SIZE) == 0
            && nm[0] != 0
            && strncmp(nm, "eboot.bin", 9) == 0
            && (nm[9] == '\0' || nm[9] == ' ')) {
            int32_t pid_val = 0;
            kernel_copyout_fast(cur + KERNEL_OFFSET_PROC_P_PID, &pid_val, sizeof(pid_val));
            if (pid_val > 0) {
                int  score = 1;
                char ai_tid[16];
                memset(ai_tid, 0, sizeof(ai_tid));

                uint8_t aibuf[0x80];
                memset(aibuf, 0, sizeof(aibuf));
                if (sceKernelGetAppInfo((pid_t)pid_val, aibuf) == 0) {
                    uint32_t app_id = *(const uint32_t *)(aibuf + 0);
                    if (app_id != 0) score += 5;
                    if (find_titleid(aibuf, sizeof(aibuf), ai_tid) == 0) {
                        score += meta_is_game_titleid(ai_tid) ? 100 : 10;
                    }
                }

                if (score > found_score) {
                    found_score = score;
                    found_proc  = cur;
                    found_pid   = pid_val;
                    memcpy(found_ai_tid, ai_tid, sizeof(found_ai_tid));
                }
            }
        }
        intptr_t next = 0;
        if (kernel_copyout_fast(cur + PROC_NEXT_OFFSET, &next, sizeof(next)) != 0) break;
        cur = next;
    }

    if (found_proc == 0) {
        net_send_int32(fd, CMD_SUCCESS);
        net_send_all(fd, &resp, sizeof(resp));
        return 0;
    }

    void *proc_buf = kernel_get_proc_struct_fast((uint32_t)found_pid);
    if (!proc_buf) {
        resp.pid = (uint32_t)found_pid;
        memcpy(resp.name, "eboot.bin", 9);
        if (found_ai_tid[0]) {
            memcpy(resp.titleid, found_ai_tid,
                   sizeof(resp.titleid) < sizeof(found_ai_tid)
                       ? sizeof(resp.titleid) : sizeof(found_ai_tid));
        }
        net_send_int32(fd, CMD_SUCCESS);
        net_send_all(fd, &resp, sizeof(resp));
        return 0;
    }
    const uint8_t *p = (const uint8_t *)proc_buf;

    resp.pid = (uint32_t)found_pid;
    memcpy(resp.name, p + off.name, PROC_SELFINFO_NAME_SIZE);

    if (find_contentid(p + 0x440, 0x200, resp.contentid, sizeof(resp.contentid)) != 0) {
        memcpy(resp.contentid, p + off.contentid, sizeof(resp.contentid));
        resp.contentid[sizeof(resp.contentid) - 1] = '\0';
    }

    char titleid_z[17];
    memset(titleid_z, 0, sizeof(titleid_z));
    if (found_ai_tid[0]) {
        snprintf(titleid_z, sizeof(titleid_z), "%s", found_ai_tid);
    } else if (find_titleid(p + 0x440, 0x200, titleid_z) != 0) {
        memcpy(titleid_z, p + off.titleid, 16);
        titleid_z[16] = '\0';
    }
    memcpy(resp.titleid, titleid_z, sizeof(resp.titleid));

    int cache_hit = 0;
    while (__sync_lock_test_and_set(&g_fg_ver_cache_lock, 1)) {}
    if (g_fg_ver_cache_pid == (uint32_t)found_pid
        && titleid_z[0]
        && strcmp(g_fg_ver_cache_tid, titleid_z) == 0
        && g_fg_ver_cache_ver[0]) {
        memcpy(resp.app_ver, g_fg_ver_cache_ver, sizeof(resp.app_ver));
        cache_hit = 1;
    }
    __sync_lock_release(&g_fg_ver_cache_lock);

    if (!cache_hit && titleid_z[0]) {
        char ver[16];
        memset(ver, 0, sizeof(ver));
        if (meta_resolve_app_version(titleid_z, resp.contentid,
                                     ver, sizeof(ver)) == 0 && ver[0]) {
            memcpy(resp.app_ver, ver, sizeof(resp.app_ver));
            while (__sync_lock_test_and_set(&g_fg_ver_cache_lock, 1)) {}
            g_fg_ver_cache_pid = (uint32_t)found_pid;
            snprintf(g_fg_ver_cache_tid, sizeof(g_fg_ver_cache_tid), "%s", titleid_z);
            memcpy(g_fg_ver_cache_ver, ver, sizeof(g_fg_ver_cache_ver));
            __sync_lock_release(&g_fg_ver_cache_lock);
        }
    }

    free(proc_buf);

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &resp, sizeof(resp));
    return 0;
}

int console_handle(int fd, struct cmd_packet *packet) {
    switch (packet->cmd) {
        case 0xBDDD0001u: return console_reboot_handle(fd, packet);
        case 0xBDDD0002u: return console_end_handle(fd, packet);
        case 0xBDDD0003u: return console_print_handle(fd, packet);
        case 0xBDDD0004u: return console_notify_handle(fd, packet);
        case 0xBDDD0005u: return console_info_handle(fd, packet);
        case 0xBDDD0006u: return console_foreground_app_handle(fd, packet);
        default:      return 1;
    }
}

__attribute__((noinline))
void klog_format_log(const char *fmt, ...)
{
    char formatted[300];
    va_list ap;
    va_start(ap, fmt);
    vsprintf(formatted, fmt, ap);
    va_end(ap);
    printf("[ps5debug] %s\n", formatted);
}

struct klog_sin {
    uint8_t  sin_len;
    uint8_t  sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

int g_klog_listen_fd = -1;

__attribute__((noinline))
void *klog_server_thread(void *arg)
{
    (void)arg;

    int s = sceNetSocket((const char *)0, 2, 1, 0);
    if (s < 0) return (void *)0;

    int one = 1;
    sceNetSetsockopt(s, 0xFFFF, 0x0004, &one, 4);
    sceNetSetsockopt(s, 0xFFFF, 0x0200, &one, 4);
    sceNetSetsockopt(s, 0xFFFF, 0x0008, &one, 4);

    struct klog_sin sin;
    memset(&sin, 0, 16);
    sin.sin_family = 2;
    sin.sin_port   = 0xA00C;
    sin.sin_addr   = 0;

    if (sceNetBind(s, &sin, 16) < 0)   return (void *)0;
    if (sceNetListen(s, 5) < 0)        return (void *)0;

    g_klog_listen_fd = s;

    char rbuf[0x1000];
    struct timespec ts;

    for (;;) {
        scePthreadYield();
        int connfd = sceNetAccept(s, (void *)0, (void *)0);
        if (connfd < 0) {

            int err = *sceNetErrnoLoc();
            if (err == 0xA3 || err == EBADF) {
                sceNetSocketClose(s);
                g_klog_listen_fd = -1;
                return (void *)0;
            }
            continue;
        }
        if (connfd == 0) continue;

        int32_t nosig = 1;
        sceNetSetsockopt(connfd, 0xFFFF, 0x0800, &nosig, 4);

        int klog_fd = open("/dev/klog", 0, 0);

        if (klog_fd == -1) {
            write(connfd, "Cannot open /dev/klog\n", 0x17);
            return (void *)0;
        }

        write(connfd, "Successfully opened klog!\n", 0x0A);

        for (;;) {
            ts.tv_sec  = 0;
            ts.tv_nsec = 100000000L;
            nanosleep(&ts, (struct timespec *)0);

            int err_val = 0;
            unsigned int err_len = 4;
            int gso = sceNetGetsockopt(connfd, 0xFFFF, 0x1007, &err_val, &err_len);
            if ((gso | err_val) != 0) break;

            long n = read(klog_fd, rbuf, 0xFFF);
            if (n > 0) {
                rbuf[n] = 0;
                long expect = n + 1;
                if (write(connfd, rbuf, (unsigned long)expect) != expect)
                    break;
            }

        }

        klog_format_log("klog client disconnected");
        close(klog_fd);
        close(connfd);
    }
}
