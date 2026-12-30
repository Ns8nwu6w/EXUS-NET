"""Command-line interface for NEXUS-NET."""

import argparse
import json

from nexus.discovery import (
    PORT_PROFILES,
    discover_hosts,
    full_report,
    ipv6_info,
    mac_vendor,
    measure_latency,
    merge_subnets,
    risk_report,
    split_subnet,
    subnet_info,
    vlsm_plan,
    wake_on_lan,
)
from nexus import __version__
from nexus.image_info import image_info
from nexus.signature import get_signature


def parse_ports(value: str) -> tuple[int, ...]:
    ports: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start, end = (int(item) for item in part.split("-", 1))
                if start > end:
                    raise argparse.ArgumentTypeError(f"Invalid port range: {part}")
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"Invalid port value: {part!r} (example: 22,80,443 or 8000-8010)"
            ) from None
    if not ports or any(not 1 <= port <= 65535 for port in ports):
        raise argparse.ArgumentTypeError("Ports must be between 1 and 65535.")
    return tuple(sorted(ports))


def _print(value) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="NEXUS-NET private network diagnostics (authorized networks only)"
    )
    parser.add_argument("--subnet", help="Authorized private IPv4 subnet, e.g. 192.168.1.0/24")
    parser.add_argument("--info", action="store_true", help="Show subnet calculations without scanning")
    parser.add_argument("--split", type=int, metavar="PREFIX",
                        help="Split the subnet into equal subnets with this prefix length, e.g. --split 26")
    parser.add_argument("--vlsm", metavar="HOSTS",
                        help="VLSM plan inside --subnet for host counts, e.g. --vlsm 50,20,10,2")
    parser.add_argument("--merge", metavar="CIDRS",
                        help="Merge private subnets into a supernet, e.g. --merge 192.168.1.0/25,192.168.1.128/25")
    parser.add_argument("--ipv6", metavar="CIDR",
                        help="IPv6 ULA/link-local calculator, e.g. --ipv6 fd00::/64")
    parser.add_argument("--ports", type=parse_ports, default=None,
                        help="Comma-separated ports/ranges, e.g. 22,80,443 or 8000-8010")
    parser.add_argument("--profile", choices=sorted(PORT_PROFILES),
                        help="Ready-made port profile: " + ", ".join(sorted(PORT_PROFILES)))
    parser.add_argument("--timeout", type=float, default=0.5, help="TCP timeout in seconds")
    parser.add_argument("--workers", type=int, default=64, help="Parallel workers")
    parser.add_argument("--hostnames", action="store_true", help="Resolve reverse hostnames")
    parser.add_argument("--banners", action="store_true", help="Grab service banners from open ports")
    parser.add_argument("--risk", action="store_true",
                        help="Add open-port risk classification with recommendations")
    parser.add_argument("--report", action="store_true",
                        help="Full defensive report: subnet info, hosts, banners optional, risks")
    parser.add_argument("--latency", metavar="HOST:PORT",
                        help="Measure TCP latency/jitter, e.g. --latency 192.168.1.1:443")
    parser.add_argument("--wol", metavar="MAC", help="Wake-on-LAN: send magic packet to this MAC")
    parser.add_argument("--broadcast", default="255.255.255.255",
                        help="Broadcast address for --wol (default 255.255.255.255)")
    parser.add_argument("--mac", metavar="MAC", help="Look up MAC vendor from built-in OUI table")
    parser.add_argument("--image-info", metavar="PATH",
                        help="Read a local photo's EXIF/GPS metadata as JSON "
                             "(read on this machine only, nothing is uploaded; "
                             "GPS coordinates stay hidden unless --show-location)")
    parser.add_argument("--show-location", action="store_true",
                        help="With --image-info: reveal the photo's GPS "
                             "coordinates and map links. By using this flag you "
                             "confirm the photo is yours or you have explicit "
                             "permission to inspect it, and you accept full "
                             "legal responsibility; tracking people or violating "
                             "privacy is prohibited. The tool only reads "
                             "metadata already in the file, locally.")
    parser.add_argument("--version", action="version",
                        version=f"NEXUS-NET {__version__}")
    parser.add_argument("--signature", action="store_true", help="Display the project signature digest")
    args = parser.parse_args(argv)

    if args.image_info:
        try:
            _print(image_info(args.image_info, show_location=args.show_location))
        except ValueError as error:
            parser.error(str(error))
        return 0
    if args.signature:
        print(get_signature())
        return 0
    try:
        if args.ipv6:
            _print(ipv6_info(args.ipv6))
            return 0
        if args.merge:
            _print(merge_subnets([item.strip() for item in args.merge.split(",") if item.strip()]))
            return 0
        if args.mac:
            _print(mac_vendor(args.mac))
            return 0
        if args.wol:
            _print(wake_on_lan(args.wol, broadcast=args.broadcast))
            return 0
        if args.latency:
            host, _, port = args.latency.rpartition(":")
            if not host or not port.isdigit():
                parser.error("--latency must look like 192.168.1.1:443")
            _print(measure_latency(host, int(port), timeout=max(0.05, args.timeout)))
            return 0
        if not args.subnet:
            parser.print_help()
            return 0
        ports = args.ports or PORT_PROFILES[args.profile or "basic"]
        if args.split is not None:
            _print(split_subnet(args.subnet, args.split))
        elif args.vlsm:
            counts = [int(item) for item in args.vlsm.split(",") if item.strip()]
            _print(vlsm_plan(args.subnet, counts))
        elif args.info:
            _print(subnet_info(args.subnet))
        elif args.report:
            _print(full_report(
                args.subnet, ports=ports, timeout=max(0.05, args.timeout),
                workers=max(1, args.workers), include_hostnames=args.hostnames,
                include_banners=args.banners,
            ))
        else:
            results = discover_hosts(
                args.subnet, ports=ports, timeout=max(0.05, args.timeout),
                workers=max(1, args.workers), include_hostnames=args.hostnames,
            )
            if args.banners:
                from nexus.discovery import grab_banner
                for host in results:
                    host["banners"] = {
                        str(port): grab_banner(host["host"], port, max(0.05, args.timeout))
                        for port in host["open_ports"]
                    }
            if args.risk:
                _print({"hosts": results, **risk_report(results)})
            else:
                _print(results)
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
