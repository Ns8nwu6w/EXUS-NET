"""Network discovery and TCP diagnostics for authorized private networks."""

import ipaddress
import socket


PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def validate_subnet(subnet: str):
    """Accept private IPv4 subnets only."""
    network = ipaddress.ip_network(subnet, strict=False)

    if network.version != 4 or not any(
        network.subnet_of(private) for private in PRIVATE_NETWORKS
    ):
        raise ValueError("Only authorized private IPv4 networks are supported.")

    if network.num_addresses > 256:
        raise ValueError("Subnet is too large; maximum supported size is 256 addresses.")

    return network


def check_host(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check TCP connectivity to one host and port."""
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def discover_hosts(subnet: str, ports=(22, 80, 443), timeout: float = 0.5):
    """Check common TCP ports on addresses in a private subnet."""
    network = validate_subnet(subnet)
    results = []

    for address in network.hosts():
        open_ports = [
            port for port in ports
            if check_host(str(address), port, timeout)
        ]
        if open_ports:
            results.append({
                "host": str(address),
                "open_ports": open_ports,
            })

    return results
