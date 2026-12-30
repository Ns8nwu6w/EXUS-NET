"""Network discovery and TCP diagnostics for authorized private networks."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
import statistics
import time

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


def split_subnet(subnet: str, new_prefix: int) -> list[dict]:
    """Split an authorized private subnet into equal smaller subnets.

    ``new_prefix`` must be between the subnet's own prefix length and 32.
    Returns one :func:`subnet_info` dict per resulting subnet.
    """
    network = validate_subnet(subnet)
    if not network.prefixlen <= new_prefix <= 32:
        raise ValueError(
            f"New prefix must be between /{network.prefixlen} and /32."
        )
    return [subnet_info(str(part)) for part in network.subnets(new_prefix=new_prefix)]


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


# --- Advanced defensive/admin features (v1.2.0) ---------------------------
# Feature ideas inspired by well-known network tools (Nmap service/banner
# detection, Angry IP Scanner export/vendor lookup, Fing device naming,
# Advanced IP Scanner Wake-on-LAN, and GitHub VLSM/IPv6 planners).
# All code here is original; scanning stays limited to private networks
# the user owns or is authorized to test.

PORT_PROFILES: dict[str, tuple[int, ...]] = {
    "basic": (22, 80, 443),
    "web": (80, 443, 8000, 8080, 8443),
    "remote": (22, 3389, 5900),
    "files": (21, 139, 445, 2049),
    "database": (1433, 3306, 5432, 6379, 27017),
    "iot": (80, 443, 554, 1883, 8883),
    "full": (21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 554, 1433,
             1883, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443,
             8883, 27017),
}

# port -> (service, risk level, recommendation)
PORT_RISKS: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "high", "Plain-text credentials; prefer SFTP/FTPS and disable FTP if unused."),
    22: ("SSH", "medium", "Use key authentication and disable password login."),
    23: ("Telnet", "critical", "Unencrypted; disable Telnet and use SSH instead."),
    25: ("SMTP", "medium", "Ensure it is not an open relay; require authentication."),
    53: ("DNS", "medium", "Restrict recursion to your own network."),
    80: ("HTTP", "medium", "Prefer HTTPS; redirect HTTP to HTTPS where possible."),
    110: ("POP3", "high", "Plain-text mail access; use POP3S or IMAPS."),
    139: ("NetBIOS", "high", "Legacy file sharing; block at the router/firewall."),
    143: ("IMAP", "medium", "Use IMAPS (993) with TLS."),
    443: ("HTTPS", "low", "Keep TLS certificates and the server updated."),
    445: ("SMB", "high", "Never expose SMB beyond your LAN; keep it patched."),
    554: ("RTSP", "medium", "Camera stream; change default passwords, isolate on a VLAN."),
    1433: ("MSSQL", "high", "Database port; restrict to application servers only."),
    1883: ("MQTT", "medium", "Require authentication and prefer MQTT over TLS (8883)."),
    2049: ("NFS", "high", "Restrict exports to trusted hosts."),
    3306: ("MySQL", "high", "Database port; bind to localhost or a private VLAN."),
    3389: ("RDP", "high", "Use a VPN or gateway; enable Network Level Authentication."),
    5432: ("PostgreSQL", "high", "Database port; restrict by pg_hba and firewall."),
    5900: ("VNC", "high", "Tunnel VNC through SSH/VPN; never expose directly."),
    6379: ("Redis", "critical", "Often unauthenticated; bind locally and set a password."),
    8000: ("HTTP-alt", "medium", "Check what app this is; put it behind HTTPS/auth."),
    8080: ("HTTP-proxy/alt", "medium", "Admin panels often live here; protect with auth/HTTPS."),
    8443: ("HTTPS-alt", "low", "Keep the service and certificate updated."),
    8883: ("MQTT-TLS", "low", "Good: encrypted MQTT; still require authentication."),
    27017: ("MongoDB", "critical", "Enable authentication and bind to private interfaces."),
}


def port_risk(port: int) -> dict:
    """Classify an open TCP port's exposure risk with a recommendation."""
    service, level, advice = PORT_RISKS.get(
        port, ("unknown", "medium", "Identify this service; close it if it is not needed.")
    )
    return {"port": port, "service": service, "risk": level, "recommendation": advice}


def risk_report(hosts: list[dict]) -> dict:
    """Summarize risks across discovery results, worst first."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings = []
    for host in hosts:
        for port in host.get("open_ports", []):
            findings.append({"host": host["host"], **port_risk(port)})
    findings.sort(key=lambda item: (order[item["risk"]], item["host"], item["port"]))
    counts = {level: 0 for level in order}
    for finding in findings:
        counts[finding["risk"]] += 1
    return {"counts": counts, "findings": findings}


def validate_private_host(host: str) -> str:
    """Accept a single private IPv4 host address only."""
    try:
        address = ipaddress.ip_address(host.strip())
    except ValueError as error:
        raise ValueError(f"Invalid host: {host!r}") from error
    if address.version != 4 or not any(
        address in private for private in PRIVATE_NETWORKS
    ):
        raise ValueError("Only authorized private IPv4 hosts are supported.")
    return str(address)


def grab_banner(host: str, port: int, timeout: float = 1.0) -> str | None:
    """Read a service banner (first line) from an open private-host port."""
    host = validate_private_host(host)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            if port in (80, 8000, 8080):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = sock.recv(512)
    except OSError:
        return None
    text = data.decode("utf-8", "replace").strip()
    return text.splitlines()[0][:200] if text else None


def measure_latency(host: str, port: int = 443, samples: int = 5,
                    timeout: float = 1.0) -> dict:
    """Measure TCP connect latency/jitter to a private host port."""
    host = validate_private_host(host)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    times: list[float] = []
    for _ in range(max(1, samples)):
        start = time.perf_counter()
        ok = check_host(host, port, timeout)
        if ok:
            times.append((time.perf_counter() - start) * 1000)
    if not times:
        return {"host": host, "port": port, "reachable": False, "samples": 0}
    jitter = statistics.pstdev(times) if len(times) > 1 else 0.0
    return {
        "host": host, "port": port, "reachable": True, "samples": len(times),
        "min_ms": round(min(times), 2), "avg_ms": round(statistics.mean(times), 2),
        "max_ms": round(max(times), 2), "jitter_ms": round(jitter, 2),
    }


_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")

# Small built-in OUI table for common vendors (first 3 bytes).
MAC_VENDORS: dict[str, str] = {
    "00:1a:2b": "Cisco", "00:0c:29": "VMware", "00:50:56": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM", "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "00:1b:63": "Apple", "3c:15:c2": "Apple", "f0:18:98": "Apple",
    "00:1c:c4": "Hewlett Packard", "3c:d9:2b": "Hewlett Packard",
    "00:14:22": "Dell", "f8:b1:56": "Dell", "00:1e:c9": "Dell",
    "00:25:90": "Super Micro", "00:1f:29": "Hewlett Packard",
    "00:04:20": "Slim Devices", "00:17:88": "Philips Hue",
    "ec:fa:bc": "Espressif (ESP)", "24:0a:c4": "Espressif (ESP)",
    "30:ae:a4": "Espressif (ESP)", "a4:cf:12": "Espressif (ESP)",
    "00:1d:0f": "TP-Link", "50:c7:bf": "TP-Link", "ac:84:c6": "TP-Link",
    "00:1e:58": "D-Link", "1c:7e:e5": "D-Link",
    "00:09:5b": "Netgear", "20:e5:2a": "Netgear",
    "00:24:01": "D-Link", "00:26:f2": "Netgear",
    "00:0f:66": "Cisco-Linksys", "00:16:b6": "Cisco-Linksys",
    "00:1a:11": "Google", "f4:f5:d8": "Google", "54:60:09": "Google",
    "00:17:c4": "Quanta", "00:23:ae": "Dell",
    "5c:f9:dd": "Intel", "00:1b:21": "Intel", "8c:16:45": "Intel",
    "00:15:5d": "Microsoft Hyper-V", "00:03:ff": "Microsoft",
}


def normalize_mac(mac: str) -> str:
    mac = mac.strip()
    if not _MAC_RE.match(mac):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return mac.replace("-", ":").lower()


def mac_vendor(mac: str) -> dict:
    """Look up the vendor for a MAC address from the built-in OUI table."""
    normalized = normalize_mac(mac)
    oui = normalized[:8]
    first_byte = int(normalized[:2], 16)
    return {
        "mac": normalized,
        "oui": oui,
        "vendor": MAC_VENDORS.get(oui, "unknown"),
        "locally_administered": bool(first_byte & 0x02),
        "multicast": bool(first_byte & 0x01),
    }


def magic_packet(mac: str) -> bytes:
    """Build a Wake-on-LAN magic packet for a MAC address."""
    normalized = normalize_mac(mac)
    raw = bytes(int(part, 16) for part in normalized.split(":"))
    return b"\xff" * 6 + raw * 16


def wake_on_lan(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> dict:
    """Send a Wake-on-LAN magic packet to wake your own device."""
    packet = magic_packet(mac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, port))
    return {"mac": normalize_mac(mac), "broadcast": broadcast, "port": port,
            "packet_bytes": len(packet), "sent": True}


def ipv6_info(value: str) -> dict:
    """Calculate details for a private/ULA or link-local IPv6 network."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as error:
        raise ValueError(f"Invalid IPv6 network: {value!r}") from error
    if network.version != 6:
        raise ValueError("Not an IPv6 network.")
    address = network.network_address
    # is_private also covers documentation/reserved ranges; accept only
    # unique-local (fc00::/7) and link-local (fe80::/10), like the web UI.
    is_ula = address in ipaddress.ip_network("fc00::/7")
    if not (is_ula or address.is_link_local):
        raise ValueError("Only private (ULA) or link-local IPv6 networks are supported.")
    total = network.num_addresses
    return {
        "cidr": str(network),
        "network_address": str(address),
        "expanded": address.exploded,
        "prefix_length": network.prefixlen,
        "first_address": str(address),
        "last_address": str(network.broadcast_address),
        "total_addresses": total,
        "type": "link-local" if address.is_link_local else "unique-local (ULA)",
        "reverse_zone": address.reverse_pointer,
    }


def merge_subnets(subnets: list[str]) -> dict:
    """Merge private subnets into the smallest covering supernet + exact list."""
    if not subnets:
        raise ValueError("Provide at least one subnet.")
    networks = [validate_subnet(item) for item in subnets]
    collapsed = list(ipaddress.collapse_addresses(networks))
    first = min(network.network_address for network in networks)
    last = max(network.broadcast_address for network in networks)
    supernet = ipaddress.ip_network(
        f"{first}/{32 - (int(first) ^ int(last)).bit_length()}", strict=False
    )
    return {
        "input": [str(network) for network in networks],
        "exact_merge": [str(network) for network in collapsed],
        "supernet": str(supernet),
        "supernet_addresses": supernet.num_addresses,
    }


def vlsm_plan(subnet: str, host_counts: list[int]) -> dict:
    """Plan VLSM subnets inside a private network for requested host counts."""
    network = validate_subnet(subnet)
    if not host_counts or any(count < 1 for count in host_counts):
        raise ValueError("Host counts must be positive integers.")
    # Largest first, each block sized to the smallest fitting power of two.
    requests = sorted(host_counts, reverse=True)
    allocations = []
    cursor = int(network.network_address)
    end = int(network.broadcast_address)
    for hosts in requests:
        size = 1
        while size - 2 < hosts:
            size *= 2
        prefix = 32 - (size.bit_length() - 1)
        aligned = (cursor + size - 1) // size * size
        if aligned + size - 1 > end:
            raise ValueError(
                f"Not enough space in {network} for a subnet of {hosts} hosts."
            )
        block = ipaddress.ip_network(f"{ipaddress.ip_address(aligned)}/{prefix}")
        info = subnet_info(str(block))
        info["requested_hosts"] = hosts
        allocations.append(info)
        cursor = aligned + size
    used = sum(item["total_addresses"] for item in allocations)
    return {
        "base": str(network),
        "allocations": allocations,
        "used_addresses": used,
        "free_addresses": network.num_addresses - used,
    }


def full_report(subnet: str, ports=(22, 80, 443), timeout: float = 0.5,
                workers: int = 64, include_hostnames: bool = False,
                include_banners: bool = False) -> dict:
    """Comprehensive defensive report: subnet info, hosts, risks, summary."""
    info = subnet_info(subnet)
    hosts = discover_hosts(subnet, ports=ports, timeout=timeout, workers=workers,
                           include_hostnames=include_hostnames)
    if include_banners:
        for host in hosts:
            host["banners"] = {
                str(port): grab_banner(host["host"], port, timeout)
                for port in host["open_ports"]
            }
    risks = risk_report(hosts)
    return {
        "subnet": info,
        "hosts_found": len(hosts),
        "hosts": hosts,
        "risk_counts": risks["counts"],
        "findings": risks["findings"],
    }
