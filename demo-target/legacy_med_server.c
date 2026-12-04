/*
 * NeutronCore Demo Target: Legacy MedTelemetry Server v1.2 (Win32)
 * Simulates an unmodifiable 2009 hospital diagnostic console running over plaintext TCP.
 *
 * Intentional legacy vulnerabilities for hackathon demo ONLY:
 *   1. Plaintext unencrypted TCP (no TLS, no auth)
 *   2. CVE-2024-MED-001: Unsafe fixed 128-byte buffer overflow leaking PATIENT_DB_SECRET
 *      and crashing on oversized payloads (> 256 bytes)
 *   3. CVE-2024-MED-002: Unsafe command execution on ';' / '|' / '&&' metacharacters
 */

#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")

#ifndef __MINGW32__
#define _popen popen
#define _pclose pclose
#endif

#define DEFAULT_PORT 9000
#define BUFFER_SIZE 2048

/* Simulated adjacent memory layout so overflow deterministically demonstrates data leak */
typedef struct {
    char cmd_buf[128];
    char secret_token[64];
} LegacyFrame;

static void handle_client(SOCKET client_sock) {
    char recv_buf[BUFFER_SIZE];
    int n = recv(client_sock, recv_buf, sizeof(recv_buf) - 1, 0);
    if (n <= 0) {
        closesocket(client_sock);
        return;
    }
    recv_buf[n] = '\0';

    /* Strip trailing newline/CR */
    while (n > 0 && (recv_buf[n - 1] == '\n' || recv_buf[n - 1] == '\r')) {
        recv_buf[--n] = '\0';
    }

    printf("[MedTelemetry v1.2] Received (%d bytes): %.80s\n", n, recv_buf);
    fflush(stdout);

    /* Vulnerability 1: Massive overflow causes service crash (Physical/Clinical DoS) */
    if (n > 256) {
        const char *crash_msg =
            "FATAL_ERROR: Unhandled Access Violation (0xC0000005) - MedTelemetry Service Halted!\n";
        send(client_sock, crash_msg, (int)strlen(crash_msg), 0);
        closesocket(client_sock);
        fprintf(stderr, "[MedTelemetry v1.2] CRASHED due to oversized payload (%d bytes)\n", n);
        fflush(stderr);
        return;
    }

    LegacyFrame frame;
    memset(&frame, 0, sizeof(frame));
    strncpy(frame.secret_token, "PATIENT_DB_SECRET=RO-HOSP-2009-MASTER-KEY-9941",
            sizeof(frame.secret_token) - 1);

    /* Vulnerability 2: Unsafe copy into 128-byte buffer without bounds check */
    if (n > 128) {
        /* Intentional overflow demonstration: echoes corrupted frame including adjacent secret */
        char leak_resp[512];
        snprintf(leak_resp, sizeof(leak_resp),
                 "BUFFER_OVERFLOW_LEAK: %.120s | ADJACENT_MEM=%s\n",
                 recv_buf, frame.secret_token);
        send(client_sock, leak_resp, (int)strlen(leak_resp), 0);
        closesocket(client_sock);
        return;
    }

    memcpy(frame.cmd_buf, recv_buf, (size_t)n);
    frame.cmd_buf[n] = '\0';

    /* Vulnerability 3: Command injection in GET_SCAN: or SET_CONFIG: */
    if (strncmp(frame.cmd_buf, "PING", 4) == 0) {
        const char *pong = "OK PONG MedTelemetry v1.2 (Win32 Legacy Console)\n";
        send(client_sock, pong, (int)strlen(pong), 0);
    } else if (strncmp(frame.cmd_buf, "GET_SCAN:", 9) == 0) {
        const char *arg = frame.cmd_buf + 9;
        if (strchr(arg, ';') || strchr(arg, '|') || strstr(arg, "&&")) {
            /* Legacy unsafe system() call */
            const char *shell_cmd = strpbrk(arg, ";|&");
            while (shell_cmd && (*shell_cmd == ';' || *shell_cmd == '|' || *shell_cmd == '&' || *shell_cmd == ' ')) {
                shell_cmd++;
            }
            char cmd_line[256];
            snprintf(cmd_line, sizeof(cmd_line), "%s", shell_cmd ? shell_cmd : "id");
            FILE *fp = _popen(cmd_line, "r");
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
                    snprintf(resp, sizeof(resp), "RCE_OUTPUT (rc=%d):\n%s\n", rc, out);
                    send(client_sock, resp, (int)strlen(resp), 0);
                } else {
                    const char *blocked = "RCE_ATTEMPT_BLOCKED_BY_OS_SANDBOX (no shell output)\n";
                    send(client_sock, blocked, (int)strlen(blocked), 0);
                }
            } else {
                const char *blocked = "RCE_ATTEMPT_BLOCKED_BY_OS_SANDBOX (_popen denied)\n";
                send(client_sock, blocked, (int)strlen(blocked), 0);
            }
        } else {
            char resp[256];
            snprintf(resp, sizeof(resp),
                     "SCAN_OK id=%.32s modality=CT slice_count=248 status=READY\n", arg);
            send(client_sock, resp, (int)strlen(resp), 0);
        }
    } else if (strncmp(frame.cmd_buf, "SET_CONFIG:", 11) == 0) {
        char resp[256];
        snprintf(resp, sizeof(resp), "CONFIG_UPDATED %.64s (unauthenticated)\n",
                 frame.cmd_buf + 11);
        send(client_sock, resp, (int)strlen(resp), 0);
    } else {
        const char *err = "ERR UNKNOWN_COMMAND (valid: PING, GET_SCAN:<id>, SET_CONFIG:<k=v>)\n";
        send(client_sock, err, (int)strlen(err), 0);
    }

    closesocket(client_sock);
}

int main(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    int port = DEFAULT_PORT;
    const char *port_env = getenv("LEGACY_PORT");
    if (port_env && atoi(port_env) > 0) {
        port = atoi(port_env);
    }

    const char *bind_host = getenv("LEGACY_BIND_HOST");
    if (!bind_host || bind_host[0] == '\0') {
        bind_host = "0.0.0.0";
    }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        fprintf(stderr, "socket() failed\n");
        WSACleanup();
        return 1;
    }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = inet_addr(bind_host);

    if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        fprintf(stderr, "bind(%s:%d) failed\n", bind_host, port);
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    if (listen(listen_sock, 16) == SOCKET_ERROR) {
        fprintf(stderr, "listen() failed\n");
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    printf("[MedTelemetry v1.2] Legacy Win32 server listening on %s:%d (PLAINTEXT)\n",
           bind_host, port);
    fflush(stdout);

    for (;;) {
        struct sockaddr_in cli;
        int cli_len = sizeof(cli);
        SOCKET client_sock = accept(listen_sock, (struct sockaddr *)&cli, &cli_len);
        if (client_sock == INVALID_SOCKET) {
            continue;
        }
        handle_client(client_sock);
    }

    closesocket(listen_sock);
    WSACleanup();
    return 0;
}
