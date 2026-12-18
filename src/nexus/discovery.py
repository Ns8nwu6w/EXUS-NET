"""Network discovery and TCP diagnostics for authorized private networks."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import socket

PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
MAX_ADDRESSES = 256


def validate_subnet(subnet: str) -> ipaddress.IPv4Network:
    """Accept private IPv4 subnets only, up to 256 addresses."""
    try:
        network = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError as error:
        raise ValueError(f"Invalid subnet: {subnet!r}") from error
    if network.version != 4 or not any(
        network.subnet_of(private) for private in PRIVATE_NETWORKS
    ):
        raise ValueError("Only authorized private IPv4 networks are supported.")
    if network.num_addresses > MAX_ADDRESSES:
        raise ValueError(
            f"Subnet is too large; maximum supported size is {MAX_ADDRESSES} addresses."
        )
    return network  # type: ignore[return-value]


def subnet_info(subnet: str) -> dict:
    """Return calculated details for an authorized private subnet."""
    network = validate_subnet(subnet)
    total = network.num_addresses
    usable = total if network.prefixlen >= 31 else total - 2
    first = network.network_address if network.prefixlen >= 31 else network.network_address + 1
    last = network.broadcast_address if network.prefixlen >= 31 else network.broadcast_address - 1
    return {
        "cidr": str(network),
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address),
        "subnet_mask": str(network.netmask),
        "wildcard_mask": str(network.hostmask),
        "first_usable": str(first),
        "last_usable": str(last),
        "total_addresses": total,
        "usable_hosts": usable,
        "is_private": True,
    }


def check_host(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check TCP connectivity to one host and port."""
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((host, port)) == 0
    except OSError:
        return False


def reverse_hostname(host: str) -> str | None:
    try:
        return socket.gethostbyaddr(host)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def discover_hosts(
    subnet: str,
    ports=(22, 80, 443),
    timeout: float = 0.5,
    workers: int = 64,
    include_hostnames: bool = False,
) -> list[dict]:
    """Check TCP ports on a private subnet in parallel."""
    network = validate_subnet(subnet)
    ports = tuple(dict.fromkeys(int(port) for port in ports))
    if not ports or any(not 1 <= port <= 65535 for port in ports):
        raise ValueError("Ports must be between 1 and 65535.")
    hosts = [str(address) for address in network.hosts()] or [str(network.network_address)]

    def check(address: str) -> dict | None:
        open_ports = [port for port in ports if check_host(address, port, timeout)]
        if not open_ports:
            return None
        result = {"host": address, "open_ports": open_ports}
        if include_hostnames:
            result["hostname"] = reverse_hostname(address)
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        results = list(executor.map(check, hosts))
    return [result for result in results if result is not None]
