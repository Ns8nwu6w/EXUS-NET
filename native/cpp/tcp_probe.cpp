#include <iostream>
#include <string>
#include <cstdlib>
#include <cerrno>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>
#endif

/*
 * NEXUS-NET
 * Basic TCP connectivity probe.
 * Use only on authorized systems.
 */

int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "Usage: tcp_probe <host> <port>\n";
        return 1;
    }

    const std::string host = argv[1];
    const int port = std::atoi(argv[2]);

    if (port < 1 || port > 65535) {
        std::cerr << "Invalid port.\n";
        return 1;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* result = nullptr;
    const std::string service = std::to_string(port);

    if (getaddrinfo(host.c_str(), service.c_str(),
                    &hints, &result) != 0) {
        std::cerr << "Address resolution failed.\n";
        return 1;
    }

    bool connected = false;

    for (addrinfo* item = result; item != nullptr; item = item->ai_next) {
        int sock = static_cast<int>(
            socket(item->ai_family, item->ai_socktype, item->ai_protocol)
        );

        if (sock < 0) {
            continue;
        }

        if (connect(sock, item->ai_addr, item->ai_addrlen) == 0) {
            connected = true;
        }

#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif

        if (connected) {
            break;
        }
    }

    freeaddrinfo(result);

    std::cout << (connected ? "Reachable\n" : "Not reachable\n");
    return connected ? 0 : 2;
}
