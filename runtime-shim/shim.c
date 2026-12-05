/*
 * NeutronCore Runtime Translation Engine Shim (libneutron_shim.so)
 * Layer 4 (Proton-style Compatibility & Containment Layer)
 *
 * Modes:
 *   - Enforcing Mode (default / profile / universal zero-config):
 *       1. Network & IP translation (bind / connect) + outbound containment
 *       2. Filesystem path virtualization (explicit VFS maps + NEUTRON_AUTO_VFS)
 *       3. Sensitive host path denial + unsafe shell/execve containment
 *   - Learning / Auto-Profiler Mode (NEUTRON_LEARN_MODE=1):
 *       Observes ports, outbound IPs, and legacy hardcoded paths used during
 *       normal execution, writing structured events to NEUTRON_LEARN_LOG so
 *       `neutron-run --learn` auto-generates a least-privilege device profile.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static FILE *(*real_fopen_fn)(const char *, const char *) = NULL;
static ssize_t (*real_recv_fn)(int, void *, size_t, int) = NULL;

/* Keep event details valid JSON even when they contain quotes or control bytes. */
static void json_escape(const char *src, char *dst, size_t dst_len) {
    size_t used = 0;
    if (!dst_len) return;
    for (const unsigned char *p = (const unsigned char *)(src ? src : ""); *p; p++) {
        const char *escape = NULL;
        char unicode_escape[7];
        if (*p == '"') escape = "\\\"";
        else if (*p == '\\') escape = "\\\\";
        else if (*p == '\n') escape = "\\n";
        else if (*p == '\r') escape = "\\r";
        else if (*p == '\t') escape = "\\t";
        else if (*p < 0x20) {
            snprintf(unicode_escape, sizeof(unicode_escape), "\\u%04x", *p);
            escape = unicode_escape;
        }
        if (escape) {
            size_t n = strlen(escape);
            if (used + n >= dst_len) break;
            memcpy(dst + used, escape, n);
            used += n;
        } else {
            if (used + 1 >= dst_len) break;
            dst[used++] = (char)*p;
        }
    }
    dst[used] = '\0';
}

static int env_enabled(const char *name) {
    const char *v = getenv(name);
    return v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0);
}

static void init_real_fopen(void) {
    if (!real_fopen_fn) {
        real_fopen_fn = dlsym(RTLD_NEXT, "fopen");
    }
}

static void write_json_event(const char *target_env, const char *event,
                             const char *action, const char *details) {
    init_real_fopen();
    const char *profile = getenv("NEUTRON_PROFILE_NAME");
    if (!profile || profile[0] == '\0') profile = "universal";

    FILE *out = stderr;
    FILE *opened = NULL;
    const char *log_path = getenv(target_env);
    if (log_path && log_path[0] != '\0' && real_fopen_fn) {
        opened = real_fopen_fn(log_path, "a");
        if (opened) out = opened;
    }

    time_t now = time(NULL);
    char profile_json[256], event_json[128], action_json[128], details_json[1024];
    json_escape(profile, profile_json, sizeof(profile_json));
    json_escape(event, event_json, sizeof(event_json));
    json_escape(action, action_json, sizeof(action_json));
    json_escape(details, details_json, sizeof(details_json));
    fprintf(out,
            "{\"timestamp\":%ld,\"profile\":\"%s\",\"layer\":\"Layer 4 - Translation Shim\","
            "\"event\":\"%s\",\"action\":\"%s\",\"pid\":%d,\"details\":\"%s\"}\n",
            (long)now, profile_json, event_json, action_json, (int)getpid(), details_json);
    fflush(out);
    if (opened) fclose(opened);
}

static void log_shim_event(const char *event, const char *action, const char *details) {
    write_json_event("NEUTRON_SHIM_LOG", event, action, details);
}

static void log_learn_event(const char *event, const char *details) {
    write_json_event("NEUTRON_LEARN_LOG", event, "OBSERVED", details);
}

static const char *basename_of(const char *path) {
    if (!path) return "";
    const char *unix_slash = strrchr(path, '/');
    const char *windows_slash = strrchr(path, '\\');
    const char *separator = unix_slash;
    if (!separator || (windows_slash && windows_slash > separator)) {
        separator = windows_slash;
    }
    return separator ? separator + 1 : path;
}

static int csv_contains_str(const char *csv, const char *needle, int case_insensitive) {
    if (!csv || !needle || needle[0] == '\0') return 0;
    char buf[2048];
    snprintf(buf, sizeof(buf), "%s", csv);
    char *saveptr = NULL;
    for (char *tok = strtok_r(buf, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
        while (*tok == ' ') tok++;
        if (case_insensitive ? (strcasecmp(tok, needle) == 0) : (strcmp(tok, needle) == 0)) {
            return 1;
        }
    }
    return 0;
}

static int port_in_csv(const char *csv, uint16_t port) {
    if (!csv || csv[0] == '\0') return 0;
    if (strcmp(csv, "*") == 0) return port != 0;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    return csv_contains_str(csv, port_str, 0);
}

static int translate_ip_if_mapped(uint32_t *ip_network_order, char *old_buf, size_t old_len,
                                  char *new_buf, size_t new_len) {
    const char *maps = getenv("NEUTRON_IP_TRANSLATE");
    if (!maps || maps[0] == '\0') return 0;

    struct in_addr cur;
    cur.s_addr = *ip_network_order;
    char cur_str[INET_ADDRSTRLEN] = "";
    if (!inet_ntop(AF_INET, &cur, cur_str, sizeof(cur_str))) return 0;

    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", maps);
    char *saveptr = NULL;
    for (char *pair = strtok_r(buf, ",", &saveptr); pair; pair = strtok_r(NULL, ",", &saveptr)) {
        char *eq = strchr(pair, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *from_ip = pair;
        const char *to_ip = eq + 1;
        if (strcmp(cur_str, from_ip) == 0) {
            struct in_addr dst;
            if (inet_pton(AF_INET, to_ip, &dst) == 1) {
                *ip_network_order = dst.s_addr;
                snprintf(old_buf, old_len, "%s", from_ip);
                snprintf(new_buf, new_len, "%s", to_ip);
                return 1;
            }
        }
    }
    return 0;
}

static void ensure_parent_dirs(const char *file_path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", file_path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
}

/* Extract two-level legacy prefix like /opt/legacy_plc from /opt/legacy_plc/state.log */
static int extract_auto_vfs_prefix(const char *path, char *prefix_out, size_t prefix_len) {
    static const char *const roots[] = {"/opt/", "/srv/", "/data/", "/var/log/", NULL};
    for (int i = 0; roots[i] != NULL; i++) {
        size_t rlen = strlen(roots[i]);
        if (strncmp(path, roots[i], rlen) == 0 && path[rlen] != '\0') {
            const char *rest = path + rlen;
            const char *slash = strchr(rest, '/');
            size_t total = slash ? (size_t)(slash - path) : strlen(path);
            if (total > 0 && total < prefix_len) {
                memcpy(prefix_out, path, total);
                prefix_out[total] = '\0';
                return 1;
            }
        }
    }
    return 0;
}

/*
 * Evaluate path against deny rules, explicit VFS maps, and automatic VFS.
 * Returns -1 if denied, 1 if virtualized into out_buf, 0 if untouched.
 */
static int evaluate_path(const char *path, char *out_buf, size_t out_len) {
    if (!path || path[0] == '\0' || !env_enabled("NEUTRON_SHIM_ACTIVE")) return 0;

    int learn_mode = env_enabled("NEUTRON_LEARN_MODE");

    if (!learn_mode) {
        const char *deny_csv = getenv("NEUTRON_DENY_PATHS");
        if (deny_csv && deny_csv[0] != '\0') {
            char buf[2048];
            snprintf(buf, sizeof(buf), "%s", deny_csv);
            char *saveptr = NULL;
            for (char *prefix = strtok_r(buf, ",", &saveptr); prefix;
                 prefix = strtok_r(NULL, ",", &saveptr)) {
                while (*prefix == ' ') prefix++;
                size_t plen = strlen(prefix);
                if (plen > 0 && strncmp(path, prefix, plen) == 0) {
                    char detail[320];
                    snprintf(detail, sizeof(detail), "Denied host path access: %.250s", path);
                    log_shim_event("PATH_ACCESS", "BLOCKED", detail);
                    errno = EACCES;
                    return -1;
                }
            }
        }
    }

    const char *vfs_csv = getenv("NEUTRON_VFS_MAPS");
    if (vfs_csv && vfs_csv[0] != '\0') {
        char buf[2048];
        snprintf(buf, sizeof(buf), "%s", vfs_csv);
        char *saveptr = NULL;
        for (char *pair = strtok_r(buf, ",", &saveptr); pair;
             pair = strtok_r(NULL, ",", &saveptr)) {
            char *eq = strchr(pair, '=');
            if (!eq) continue;
            *eq = '\0';
            const char *legacy_prefix = pair;
            const char *sandbox_prefix = eq + 1;
            size_t l_len = strlen(legacy_prefix);
            if (l_len > 0 && strncmp(path, legacy_prefix, l_len) == 0 &&
                (path[l_len] == '/' || path[l_len] == '\0')) {
                snprintf(out_buf, out_len, "%s%s", sandbox_prefix, path + l_len);
                ensure_parent_dirs(out_buf);
                char detail[512];
                snprintf(detail, sizeof(detail), "Virtualized %.180s -> %.180s", path, out_buf);
                log_shim_event("PATH_VIRTUALIZED", "TRANSLATED", detail);
                return 1;
            }
        }
    }

    if (env_enabled("NEUTRON_AUTO_VFS") || learn_mode) {
        char legacy_prefix[PATH_MAX];
        if (extract_auto_vfs_prefix(path, legacy_prefix, sizeof(legacy_prefix))) {
            const char *vfs_root = getenv("NEUTRON_AUTO_VFS_ROOT");
            if (!vfs_root || vfs_root[0] == '\0') vfs_root = "/tmp/neutron_vfs/universal";
            snprintf(out_buf, out_len, "%s%s", vfs_root, path);
            ensure_parent_dirs(out_buf);
            if (learn_mode) {
                log_learn_event("LEARN_VFS", legacy_prefix);
            } else {
                char detail[512];
                snprintf(detail, sizeof(detail), "Auto-virtualized %.180s -> %.180s", path, out_buf);
                log_shim_event("AUTO_PATH_VIRTUALIZED", "TRANSLATED", detail);
            }
            return 1;
        }
    }

    return 0;
}

static int is_blocked_binary(const char *pathname, char *const argv[]) {
    const char *blocked_csv = getenv("NEUTRON_BLOCKED_EXECS");
    if (!blocked_csv || blocked_csv[0] == '\0') {
        blocked_csv = "sh,bash,dash,zsh,ash,cmd.exe,powershell.exe,nc,ncat,curl,wget,cat,id,whoami,python,python3";
    }
    const char *base = basename_of(pathname);
    if (csv_contains_str(blocked_csv, base, 1)) return 1;
    if (argv && argv[1]) {
        const char *arg1_base = basename_of(argv[1]);
        if (csv_contains_str(blocked_csv, arg1_base, 1)) return 1;
    }
    return 0;
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    static int (*real_bind)(int, const struct sockaddr *, socklen_t) = NULL;
    if (!real_bind) real_bind = dlsym(RTLD_NEXT, "bind");

    if (addr && addr->sa_family == AF_INET && env_enabled("NEUTRON_SHIM_ACTIVE")) {
        struct sockaddr_in rewritten;
        memcpy(&rewritten, addr, sizeof(rewritten));
        uint16_t port = ntohs(rewritten.sin_port);

        if (env_enabled("NEUTRON_LEARN_MODE")) {
            if (port != 0) {
                char ip_str[INET_ADDRSTRLEN] = "0.0.0.0";
                inet_ntop(AF_INET, &rewritten.sin_addr, ip_str, sizeof(ip_str));
                char detail[64];
                snprintf(detail, sizeof(detail), "%s:%u", ip_str, port);
                log_learn_event("LEARN_BIND", detail);
            }
            return real_bind(sockfd, addr, addrlen);
        }

        char old_ip[INET_ADDRSTRLEN] = "", new_ip[INET_ADDRSTRLEN] = "";
        if (translate_ip_if_mapped(&rewritten.sin_addr.s_addr, old_ip, sizeof(old_ip),
                                   new_ip, sizeof(new_ip))) {
            char detail[160];
            snprintf(detail, sizeof(detail), "Translated bind %s:%u -> %s:%u",
                     old_ip, port, new_ip, port);
            log_shim_event("BIND_IP_TRANSLATED", "TRANSLATED", detail);
            return real_bind(sockfd, (const struct sockaddr *)&rewritten, addrlen);
        }

        const char *lb_ports = getenv("NEUTRON_LOOPBACK_PORTS");
        if (rewritten.sin_addr.s_addr == htonl(INADDR_ANY) && port_in_csv(lb_ports, port)) {
            char detail[160];
            snprintf(detail, sizeof(detail), "Translated wildcard 0.0.0.0:%u -> 127.0.0.1:%u",
                     port, port);
            rewritten.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            log_shim_event("BIND_LOOPBACK_TRANSLATED", "TRANSLATED", detail);
            return real_bind(sockfd, (const struct sockaddr *)&rewritten, addrlen);
        }
    }
    return real_bind(sockfd, addr, addrlen);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    static int (*real_connect)(int, const struct sockaddr *, socklen_t) = NULL;
    if (!real_connect) real_connect = dlsym(RTLD_NEXT, "connect");

    if (addr && env_enabled("NEUTRON_SHIM_ACTIVE")) {
        if (addr->sa_family == AF_INET) {
            struct sockaddr_in rewritten;
            memcpy(&rewritten, addr, sizeof(rewritten));
            uint16_t port = ntohs(rewritten.sin_port);

            if (env_enabled("NEUTRON_LEARN_MODE")) {
                char ip_str[INET_ADDRSTRLEN] = "";
                inet_ntop(AF_INET, &rewritten.sin_addr, ip_str, sizeof(ip_str));
                log_learn_event("LEARN_CONNECT", ip_str);
                return real_connect(sockfd, addr, addrlen);
            }

            char old_ip[INET_ADDRSTRLEN] = "", new_ip[INET_ADDRSTRLEN] = "";
            if (translate_ip_if_mapped(&rewritten.sin_addr.s_addr, old_ip, sizeof(old_ip),
                                       new_ip, sizeof(new_ip))) {
                char detail[160];
                snprintf(detail, sizeof(detail), "Translated connect %s:%u -> %s:%u",
                         old_ip, port, new_ip, port);
                log_shim_event("CONNECT_IP_TRANSLATED", "TRANSLATED", detail);
                return real_connect(sockfd, (const struct sockaddr *)&rewritten, addrlen);
            }

            if (env_enabled("NEUTRON_BLOCK_OUTBOUND")) {
                uint32_t ip = ntohl(rewritten.sin_addr.s_addr);
                char ip_str[INET_ADDRSTRLEN] = "unknown";
                inet_ntop(AF_INET, &rewritten.sin_addr, ip_str, sizeof(ip_str));
                const char *allowed_csv = getenv("NEUTRON_ALLOWED_IPS");
                if ((ip & 0xFF000000U) != 0x7F000000U &&
                    !csv_contains_str(allowed_csv, ip_str, 0)) {
                    char detail[160];
                    snprintf(detail, sizeof(detail), "Blocked outbound TCP connect to %s:%u",
                             ip_str, port);
                    log_shim_event("OUTBOUND_CONNECT", "BLOCKED", detail);
                    errno = EACCES;
                    return -1;
                }
            }
        } else if (addr->sa_family == AF_INET6 &&
                   !env_enabled("NEUTRON_LEARN_MODE") &&
                   env_enabled("NEUTRON_BLOCK_OUTBOUND")) {
            const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
            if (!IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr)) {
                log_shim_event("OUTBOUND_CONNECT6", "BLOCKED",
                               "Blocked non-loopback IPv6 outbound connect");
                errno = EACCES;
                return -1;
            }
        }
    }
    return real_connect(sockfd, addr, addrlen);
}

/* Record recv activity without logging clinical or otherwise sensitive payload bytes. */
ssize_t recv(int sockfd, void *buf, size_t len, int flags) {
    if (!real_recv_fn) real_recv_fn = dlsym(RTLD_NEXT, "recv");
    ssize_t received = real_recv_fn(sockfd, buf, len, flags);
    if (env_enabled("NEUTRON_SHIM_ACTIVE")) {
        char detail[128];
        snprintf(detail, sizeof(detail), "fd=%d requested=%zu received=%zd",
                 sockfd, len, received);
        log_shim_event("RECV", received < 0 ? "ERROR" : "OBSERVED", detail);
    }
    return received;
}

int open(const char *pathname, int flags, ...) {
    static int (*real_open)(const char *, int, ...) = NULL;
    if (!real_open) real_open = dlsym(RTLD_NEXT, "open");

    mode_t mode = 0;
    int has_mode = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    has_mode = has_mode || ((flags & O_TMPFILE) == O_TMPFILE);
#endif
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    char translated[PATH_MAX];
    int rc = evaluate_path(pathname, translated, sizeof(translated));
    if (rc < 0) return -1;
    const char *target = (rc == 1) ? translated : pathname;
    return has_mode ? real_open(target, flags, mode) : real_open(target, flags);
}

int open64(const char *pathname, int flags, ...) {
    static int (*real_open64)(const char *, int, ...) = NULL;
    if (!real_open64) real_open64 = dlsym(RTLD_NEXT, "open64");

    mode_t mode = 0;
    int has_mode = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    has_mode = has_mode || ((flags & O_TMPFILE) == O_TMPFILE);
#endif
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    char translated[PATH_MAX];
    int rc = evaluate_path(pathname, translated, sizeof(translated));
    if (rc < 0) return -1;
    const char *target = (rc == 1) ? translated : pathname;
    return has_mode ? real_open64(target, flags, mode) : real_open64(target, flags);
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    static int (*real_openat)(int, const char *, int, ...) = NULL;
    if (!real_openat) real_openat = dlsym(RTLD_NEXT, "openat");

    mode_t mode = 0;
    int has_mode = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    has_mode = has_mode || ((flags & O_TMPFILE) == O_TMPFILE);
#endif
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    char translated[PATH_MAX];
    int rc = evaluate_path(pathname, translated, sizeof(translated));
    if (rc < 0) return -1;
    const char *target = (rc == 1) ? translated : pathname;
    return has_mode ? real_openat(dirfd, target, flags, mode) : real_openat(dirfd, target, flags);
}

FILE *fopen(const char *pathname, const char *mode) {
    init_real_fopen();
    char translated[PATH_MAX];
    int rc = evaluate_path(pathname, translated, sizeof(translated));
    if (rc < 0) return NULL;
    return real_fopen_fn((rc == 1) ? translated : pathname, mode);
}

int execve(const char *pathname, char *const argv[], char *const envp[]) {
    static int (*real_execve)(const char *, char *const[], char *const[]) = NULL;
    if (!real_execve) real_execve = dlsym(RTLD_NEXT, "execve");

    if (env_enabled("NEUTRON_SHIM_ACTIVE") && !env_enabled("NEUTRON_LEARN_MODE") &&
        is_blocked_binary(pathname, argv)) {
        char detail[256];
        snprintf(detail, sizeof(detail), "Blocked execve(%s)", pathname);
        log_shim_event("SHELL_EXECVE", "BLOCKED", detail);
        errno = EACCES;
        return -1;
    }
    return real_execve(pathname, argv, envp);
}

int posix_spawn(pid_t *pid, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]) {
    static int (*real_posix_spawn)(pid_t *, const char *,
                                   const posix_spawn_file_actions_t *,
                                   const posix_spawnattr_t *,
                                   char *const[], char *const[]) = NULL;
    if (!real_posix_spawn) real_posix_spawn = dlsym(RTLD_NEXT, "posix_spawn");

    if (env_enabled("NEUTRON_SHIM_ACTIVE") && !env_enabled("NEUTRON_LEARN_MODE") &&
        is_blocked_binary(path, argv)) {
        char detail[256];
        snprintf(detail, sizeof(detail), "Blocked posix_spawn(%s)", path);
        log_shim_event("SHELL_SPAWN", "BLOCKED", detail);
        return EACCES;
    }
    return real_posix_spawn(pid, path, file_actions, attrp, argv, envp);
}
