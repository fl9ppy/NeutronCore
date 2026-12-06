/* Isolated lab target: intentionally vulnerable Linux HTTP file viewer. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUEST_CAP 8192

static void respond(int client, int status, const char *reason, const char *body) {
    char header[512];
    size_t body_len = strlen(body);
    int n = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n", status, reason, body_len);
    (void)send(client, header, (size_t)n, 0);
    (void)send(client, body, body_len, 0);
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
            if (hi >= 0 && lo >= 0) {
                *dst++ = (char)((hi << 4) | lo);
                src += 3;
                continue;
            }
        }
        *dst++ = (*src == '+') ? ' ' : *src;
        src++;
    }
    *dst = '\0';
}

static void handle(int client) {
    char request[REQUEST_CAP];
    ssize_t got = recv(client, request, sizeof(request) - 1, 0);
    if (got <= 0) return;
    request[got] = '\0';

    char method[16] = {0}, target[4096] = {0};
    if (sscanf(request, "%15s %4095s", method, target) != 2 || strcmp(method, "GET") != 0) {
        respond(client, 400, "Bad Request", "expected GET\n");
        return;
    }
    if (strcmp(target, "/health") == 0) {
        respond(client, 200, "OK", "OK legacy-lfi-linux-v1\n");
        return;
    }
    if (strncmp(target, "/view?file=", 11) != 0) {
        respond(client, 404, "Not Found", "not found\n");
        return;
    }

    char requested[2048], path[2200];
    strncpy(requested, target + 11, sizeof(requested) - 1);
    requested[sizeof(requested) - 1] = '\0';
    url_decode(requested);
    if (strstr(requested, "../") || strstr(requested, "..\\")) {
        fprintf(stderr, "[vulnerable] path traversal request observed\n");
    }

    /* Intentional LFI/path traversal: untrusted input is joined without normalization. */
    snprintf(path, sizeof(path), "www/%s", requested);
    FILE *file = fopen(path, "rb");
    if (!file) {
        respond(client, 404, "Not Found", "file not found\n");
        return;
    }
    char body[4096];
    size_t used = fread(body, 1, sizeof(body) - 1, file);
    fclose(file);
    body[used] = '\0';
    respond(client, 200, "OK", body);
}

int main(void) {
    int port = 18080;
    const char *port_text = getenv("NEUTRON_BACKEND_PORT");
    if (!port_text || !port_text[0]) port_text = getenv("LFI_PORT");
    if (port_text && atoi(port_text) > 0 && atoi(port_text) <= 65535) port = atoi(port_text);

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        perror("socket");
        return 2;
    }
    int reuse = 1;
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(listener, 8) < 0) {
        fprintf(stderr, "bind/listen failed on 127.0.0.1:%d: %s\n", port, strerror(errno));
        close(listener);
        return 3;
    }
    printf("[LegacyLfiLinux] listening on 127.0.0.1:%d\n", port);
    fflush(stdout);
    for (;;) {
        int client = accept(listener, NULL, NULL);
        if (client >= 0) {
            handle(client);
            close(client);
        }
    }
}
