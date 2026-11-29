#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

/*
 * NEXUS-NET
 * IPv4 subnet utility.
 * Authorized network diagnostics only.
 */

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: subnet <IPv4-address>\n");
        return 1;
    }

    unsigned int a, b, c, d;
    char extra;

    if (sscanf(argv[1], "%u.%u.%u.%u%c",
               &a, &b, &c, &d, &extra) != 4 ||
        a > 255 || b > 255 || c > 255 || d > 255) {
        fprintf(stderr, "Invalid IPv4 address.\n");
        return 1;
    }

    uint32_t ip = (a << 24) | (b << 16) | (c << 8) | d;

    printf("IPv4: %u.%u.%u.%u\n", a, b, c, d);
    printf("Numeric value: %u\n", ip);

    return 0;
}
