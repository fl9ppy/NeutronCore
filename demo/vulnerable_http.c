/* Isolated lab target: intentionally vulnerable Windows HTTP command server. */
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PORT 18080
#define REQUEST_CAP 8192

static void respond(SOCKET client, int status, const char *reason, const char *body) {
    char header[512];
    int body_len = (int)strlen(body);
    int n = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n", status, reason, body_len);
    send(client, header, n, 0);
    send(client, body, body_len, 0);
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void url_decode(char *s) {
    char *src = s, *dst = s;
    while (*src) {
        if (*src == '%' && src[1] && src[2]) {
            int hi = hexval(src[1]), lo = hexval(src[2]);
            if (hi >= 0 && lo >= 0) { *dst++ = (char)((hi << 4) | lo); src += 3; continue; }
        }
        *dst++ = (*src == '+') ? ' ' : *src;
        src++;
    }
    *dst = '\0';
}

static void handle(SOCKET client) {
    char request[REQUEST_CAP];
    int got = recv(client, request, sizeof(request) - 1, 0);
    if (got <= 0) { closesocket(client); return; }
    request[got] = '\0';
    char method[16] = {0}, target[4096] = {0};
    if (sscanf(request, "%15s %4095s", method, target) != 2 || strcmp(method, "GET") != 0) {
        respond(client, 400, "Bad Request", "expected GET\n"); closesocket(client); return;
    }
    if (strcmp(target, "/health") == 0) {
        respond(client, 200, "OK", "OK legacy-http-v1\n"); closesocket(client); return;
    }
    if (strcmp(target, "/") == 0) {
        respond(client, 200, "OK", "Legacy HTTP Console v1. Use /run?cmd=echo+hello\n"); closesocket(client); return;
    }
    if (strncmp(target, "/run?cmd=", 9) != 0) {
        respond(client, 404, "Not Found", "not found\n"); closesocket(client); return;
    }

    char command[2048];
    strncpy(command, target + 9, sizeof(command) - 1);
    command[sizeof(command) - 1] = '\0';
    url_decode(command);

    /* Intentional command injection: the lab service runs untrusted input. */
    FILE *pipe = _popen(command, "r");
    if (!pipe) {
        respond(client, 500, "Internal Server Error", "command failed\n");
    } else {
        char output[2048] = {0};
        size_t used = fread(output, 1, sizeof(output) - 1, pipe);
        output[used] = '\0';
        _pclose(pipe);
        respond(client, 200, "OK", output);
    }
    closesocket(client);
}

int main(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) return 2;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR || listen(listener, 8) == SOCKET_ERROR) {
        fprintf(stderr, "bind/listen failed on 127.0.0.1:%d\n", PORT);
        closesocket(listener); WSACleanup(); return 3;
    }
    printf("[LegacyHttp.exe] listening on 127.0.0.1:%d\n", PORT); fflush(stdout);
    for (;;) {
        SOCKET client = accept(listener, NULL, NULL);
        if (client != INVALID_SOCKET) handle(client);
    }
}
