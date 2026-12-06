/* Isolated lab target: intentionally vulnerable Windows HTTP file viewer. */
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
        respond(client, 200, "OK", "OK legacy-lfi-v1\n"); closesocket(client); return;
    }
    if (strncmp(target, "/view?file=", 11) != 0) {
        respond(client, 404, "Not Found", "not found\n"); closesocket(client); return;
    }

    char requested[2048], path[2200];
    strncpy(requested, target + 11, sizeof(requested) - 1);
    requested[sizeof(requested) - 1] = '\0';
    url_decode(requested);
    if (strstr(requested, "../") || strstr(requested, "..\\")) {
        printf("[vulnerable] path traversal request observed\n"); fflush(stdout);
    }

    /* Intentional LFI/path traversal: untrusted path is joined without normalization. */
    snprintf(path, sizeof(path), "www/%s", requested);
    FILE *file = fopen(path, "rb");
    if (!file) {
        respond(client, 404, "Not Found", "file not found\n"); closesocket(client); return;
    }
    char body[4096];
    size_t used = fread(body, 1, sizeof(body) - 1, file);
    fclose(file);
    body[used] = '\0';
    respond(client, 200, "OK", body);
    closesocket(client);
}

int main(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    int port = 18080;
    const char *port_text = getenv("NEUTRON_BACKEND_PORT");
    if (!port_text || !port_text[0]) port_text = getenv("LFI_PORT");
    if (port_text && atoi(port_text) > 0 && atoi(port_text) <= 65535) port = atoi(port_text);
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) return 2;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR || listen(listener, 8) == SOCKET_ERROR) {
        fprintf(stderr, "bind/listen failed on 127.0.0.1:%d\n", port);
        closesocket(listener); WSACleanup(); return 3;
    }
    printf("[LegacyLfi.exe] listening on 127.0.0.1:%d\n", port); fflush(stdout);
    for (;;) {
        SOCKET client = accept(listener, NULL, NULL);
        if (client != INVALID_SOCKET) handle(client);
    }
}
