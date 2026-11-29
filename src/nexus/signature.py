"""Project signature utilities."""

import hashlib

SIGNATURE_ID = "xu_51"


def get_signature() -> str:
    """Return the one-way SHA-256 digest of the project signature."""
    return hashlib.sha256(SIGNATURE_ID.encode("utf-8")).hexdigest()


def verify_signature(expected: str) -> bool:
    """Verify a supplied SHA-256 signature digest."""
    return get_signature() == expected.strip().lower()
