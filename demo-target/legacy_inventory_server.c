/*
 * NeutronCore Demo Target #3: Legacy Parts Inventory Service (Win32).
 *
 * Lab-only vulnerable service. It uses a small newline-delimited TCP protocol
 * and exposes an unauthenticated MAINT:<command> endpoint that passes input to
 * the system shell. It binds to loopback by default to avoid network exposure.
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

#define DEFAULT_PORT 9604
#define INPUT_SIZE 2048

static void send_text(SOCKET client, const char *text) {
    send(client, text, (int)strlen(text), 0);
}

static void handle_client(SOCKET client) {
    char input[INPUT_SIZE];
    int received = recv(client, input, sizeof(input) - 1, 0);
    if (received <= 0) {
        closesocket(client);
        return;
    }
    input[received] = '\0';
    while (received > 0 && (input[received - 1] == '\n' || input[received - 1] == '\r')) {
        input[--received] = '\0';
    }

    if (strcmp(input, "HEALTH") == 0) {
        send_text(client, "INV_OK inventory=legacy-v1\n");
    } else if (strcmp(input, "LIST_BINS") == 0) {
        send_text(client, "BIN 42 qty=18\nBIN 77 qty=3\n");
    } else if (strncmp(input, "GET_BIN:", 8) == 0) {
        if (strcmp(input + 8, "42") == 0) {
            send_text(client, "BIN_OK id=42 name=GEAR qty=18\n");
        } else if (strcmp(input + 8, "77") == 0) {
            send_text(client, "BIN_OK id=77 name=BELT qty=3\n");
        } else {
            send_text(client, "ERR UNKNOWN_BIN\n");
        }
    } else if (strncmp(input, "MAINT:", 6) == 0) {
        /* Intentional vulnerability: unauthenticated command execution. */
        FILE *pipe = _popen(input + 6, "r");
        if (!pipe) {
            send_text(client, "MAINT_FAILED\n");
        } else {
            char output[1024];
            size_t total = 0;
            while (total < sizeof(output) - 1) {
                size_t count = fread(output + total, 1, sizeof(output) - 1 - total, pipe);
                if (count == 0) break;
                total += count;
            }
            output[total] = '\0';
            _pclose(pipe);
            if (total > 0) {
                send_text(client, "MAINT_OUTPUT:\n");
                send(client, output, (int)total, 0);
                send_text(client, "\n");
            } else {
                send_text(client, "MAINT_EMPTY\n");
            }
        }
    } else {
        send_text(client, "ERR UNKNOWN_COMMAND (HEALTH, LIST_BINS, GET_BIN:<id>, MAINT:<cmd>)\n");
    }
    closesocket(client);
}

int main(void) {
    WSADATA winsock;
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return 1;

    const char *bind_ip = getenv("INVENTORY_BIND_IP");
    if (!bind_ip || !bind_ip[0]) bind_ip = "127.0.0.1";
    const char *port_text = getenv("INVENTORY_PORT");
    int port = port_text ? atoi(port_text) : DEFAULT_PORT;
    if (port < 1 || port > 65535) {
        fprintf(stderr, "Invalid INVENTORY_PORT: %s\n", port_text ? port_text : "");
        WSACleanup();
        return 1;
    }

    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        fprintf(stderr, "socket() failed\n");
        WSACleanup();
        return 1;
    }
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((u_short)port);
    address.sin_addr.s_addr = inet_addr(bind_ip);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) == SOCKET_ERROR) {
        fprintf(stderr, "bind(%s:%d) failed\n", bind_ip, port);
        closesocket(listener);
        WSACleanup();
        return 1;
    }
    if (listen(listener, 16) == SOCKET_ERROR) {
        fprintf(stderr, "listen() failed\n");
        closesocket(listener);
        WSACleanup();
        return 1;
    }

    printf("[LegacyInventory v1] listening on %s:%d\n", bind_ip, port);
    fflush(stdout);
    for (;;) {
        SOCKET client = accept(listener, NULL, NULL);
        if (client != INVALID_SOCKET) handle_client(client);
    }
}
