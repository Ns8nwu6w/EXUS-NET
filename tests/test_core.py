import hashlib

import pytest

from nexus.signature import get_signature, verify_signature
from nexus.discovery import validate_subnet


def test_signature_is_sha256():
    signature = get_signature()
    assert len(signature) == 64
    assert signature == hashlib.sha256(b"xu_51").hexdigest()


def test_signature_verification():
    assert verify_signature(get_signature())


def test_invalid_signature():
    assert not verify_signature("invalid")


def test_private_subnet():
    network = validate_subnet("192.168.1.0/24")
    assert network.num_addresses == 256


def test_public_subnet_rejected():
    with pytest.raises(ValueError):
        validate_subnet("8.8.8.0/24")


def test_large_subnet_rejected():
    with pytest.raises(ValueError):
        validate_subnet("10.0.0.0/16")


def test_subnet_info():
    from nexus.discovery import subnet_info

    info = subnet_info("192.168.1.10/24")
    assert info["network_address"] == "192.168.1.0"
    assert info["broadcast_address"] == "192.168.1.255"
    assert info["usable_hosts"] == 254


def test_discover_hosts_parallel(monkeypatch):
    from nexus import discovery

    monkeypatch.setattr(
        discovery,
        "check_host",
        lambda host, port, timeout=0.5: host.endswith(".1") and port == 80,
    )
    results = discovery.discover_hosts("192.168.1.0/30", ports=(80, 443), workers=4)
    assert results == [{"host": "192.168.1.1", "open_ports": [80]}]
