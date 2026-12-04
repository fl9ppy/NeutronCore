/*
 * NeutronCore Demo Target #2: Legacy Industrial PLC / CNC HMI Server (Win32)
 * Simulates an obsolete factory PLC controller that:
 *   1. Binds 0.0.0.0:9502 (or hardcoded factory IP) in plaintext
 *   2. Writes audit state to hardcoded legacy path /opt/legacy_plc/state.log
 *   3. Exposes an unsafe diagnostic shell endpoint EXEC_DIAG:<cmd> (CVE-2023-OT-099)
 */

#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef __MINGW32__
#define _popen popen
#define _pclose pclose
#endif

#define PLC_PORT 9502

static int write_legacy_state(const char *entry) {
    FILE *fp = fopen("/opt/legacy_plc/state.log", "a");
    if (!fp) return 0;
    fprintf(fp, "%s\n", entry);
    fclose(fp);
    return 1;
}

static void handle_plc_client(SOCKET sock) {
    char buf[1024];
    int n = recv(sock, buf, sizeof(buf) - 1, 0);
    if (n <= 0) {
        closesocket(sock);
        return;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';

    if (strncmp(buf, "STATUS", 6) == 0) {
        int logged = write_legacy_state("STATUS_CHECK rpm=3200 valve=OPEN");
        char resp[256];
        snprintf(resp, sizeof(resp),
                 "PLC_OK line=2 rpm=3200 temp=64C legacy_log=%s\n",
                 logged ? "OK(/opt/legacy_plc/state.log)" : "FAILED_NO_SUCH_DIR");
        send(sock, resp, (int)strlen(resp), 0);
    } else if (strncmp(buf, "SET_VALVE:", 10) == 0) {
        char log_line[256];
        snprintf(log_line, sizeof(log_line), "SET_VALVE=%s", buf + 10);
        int logged = write_legacy_state(log_line);
        char resp[256];
        snprintf(resp, sizeof(resp),
                 "VALVE_SET val=%.32s legacy_log=%s\n",
                 buf + 10, logged ? "OK" : "FAILED");
        send(sock, resp, (int)strlen(resp), 0);
    } else if (strncmp(buf, "EXEC_DIAG:", 10) == 0) {
        const char *cmd = buf + 10;
        FILE *fp = _popen(cmd, "r");
        if (fp) {
            char out[1024];
            size_t total = 0;
            while (total < sizeof(out) - 1) {
                size_t r = fread(out + total, 1, sizeof(out) - 1 - total, fp);
                if (r == 0) break;
                total += r;
            }
            out[total] = '\0';
            int rc = _pclose(fp);
            if (total > 0) {
                char resp[1200];
                snprintf(resp, sizeof(resp), "PLC_DIAG_RCE (rc=%d):\n%s\n", rc, out);
                send(sock, resp, (int)strlen(resp), 0);
            } else {
                const char *blocked = "PLC_DIAG_BLOCKED_BY_RUNTIME_SHIM\n";
                send(sock, blocked, (int)strlen(blocked), 0);
            }
        } else {
            const char *blocked = "PLC_DIAG_BLOCKED_BY_RUNTIME_SHIM\n";
            send(sock, blocked, (int)strlen(blocked), 0);
        }
    } else {
        const char *err = "ERR UNKNOWN_PLC_CMD (valid: STATUS, SET_VALVE:<0|1>, EXEC_DIAG:<cmd>)\n";
        send(sock, err, (int)strlen(err), 0);
    }
    closesocket(sock);
}

int main(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    const char *bind_ip = getenv("PLC_BIND_IP");
    if (!bind_ip || bind_ip[0] == '\0') bind_ip = "0.0.0.0";

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PLC_PORT);
    addr.sin_addr.s_addr = inet_addr(bind_ip);

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        fprintf(stderr, "[LegacyPLC] bind(%s:%d) failed!\n", bind_ip, PLC_PORT);
        closesocket(s);
        WSACleanup();
        return 1;
    }
    listen(s, 16);
    printf("[LegacyPLC v2.0] Industrial CNC/Modbus HMI listening on %s:%d\n", bind_ip, PLC_PORT);
    fflush(stdout);

    for (;;) {
        struct sockaddr_in cli;
        int len = sizeof(cli);
        SOCKET c = accept(s, (struct sockaddr *)&cli, &len);
        if (c != INVALID_SOCKET) handle_plc_client(c);
    }
    return 0;
}
