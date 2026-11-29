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
