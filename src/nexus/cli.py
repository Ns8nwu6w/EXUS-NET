"""Command-line interface for NEXUS-NET."""

import argparse
import json

from nexus.discovery import discover_hosts
from nexus.signature import get_signature


def main():
    parser = argparse.ArgumentParser(
        description="NEXUS-NET private network diagnostics"
    )

    parser.add_argument(
        "--subnet",
        help="Authorized private IPv4 subnet, e.g. 192.168.1.0/24",
    )

    parser.add_argument(
        "--signature",
        action="store_true",
        help="Display the project signature digest",
    )

    args = parser.parse_args()

    if args.signature:
        print(get_signature())
        return

    if not args.subnet:
        parser.print_help()
        return

    try:
        results = discover_hosts(args.subnet)
        print(json.dumps(results, indent=2))
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
