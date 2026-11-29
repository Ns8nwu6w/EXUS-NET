#!/usr/bin/env bash
set -euo pipefail

mkdir -p build

cc -Wall -Wextra -O2 native/c/subnet.c -o build/subnet

c++ -Wall -Wextra -O2 native/cpp/tcp_probe.cpp -o build/tcp_probe

echo "NEXUS-NET native tools built successfully."
