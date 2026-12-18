"""Command-line interface for NEXUS-NET."""

import argparse
import json

from nexus.discovery import discover_hosts, subnet_info
from nexus.signature import get_signature


def parse_ports(value: str) -> tuple[int, ...]:
    ports: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(item) for item in part.split("-", 1))
            if start > end:
                raise argparse.ArgumentTypeError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports or any(not 1 <= port <= 65535 for port in ports):
        raise argparse.ArgumentTypeError("Ports must be between 1 and 65535.")
    return tuple(sorted(ports))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="NEXUS-NET private network diagnostics")
    parser.add_argument("--subnet", help="Authorized private IPv4 subnet, e.g. 192.168.1.0/24")
    parser.add_argument("--info", action="store_true", help="Show subnet calculations without scanning")
    parser.add_argument("--ports", type=parse_ports, default=(22, 80, 443),
                        help="Comma-separated ports/ranges, e.g. 22,80,443 or 8000-8010")
    parser.add_argument("--timeout", type=float, default=0.5, help="TCP timeout in seconds")
    parser.add_argument("--workers", type=int, default=64, help="Parallel workers")
    parser.add_argument("--hostnames", action="store_true", help="Resolve reverse hostnames")
    parser.add_argument("--signature", action="store_true", help="Display the project signature digest")
    args = parser.parse_args(argv)

    if args.signature:
        print(get_signature())
        return 0
    if not args.subnet:
        parser.print_help()
        return 0
    try:
        if args.info:
            print(json.dumps(subnet_info(args.subnet), indent=2))
        else:
            results = discover_hosts(
                args.subnet,
                ports=args.ports,
                timeout=max(0.05, args.timeout),
                workers=max(1, args.workers),
                include_hostnames=args.hostnames,
            )
            print(json.dumps(results, indent=2))
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
