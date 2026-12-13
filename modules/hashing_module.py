
import hashlib
import hmac


def generate_hash(data: str | bytes) -> str:
    """
    Generate a SHA-256 hash.

    Args:
        data: Input string or bytes.

    Returns:
        SHA-256 digest as a hexadecimal string.
    """

    if isinstance(data, str):
        data = data.encode("utf-8")

    if not isinstance(data, bytes):
        raise TypeError("Data must be a string or bytes.")

    digest = hashlib.sha256(data).hexdigest()

    return digest


def verify_hash(data: str | bytes, expected_hash: str) -> bool:
    """
    Verify data against an expected SHA-256 hash.

    Returns:
        True if hashes match, otherwise False.
    """

    if not isinstance(expected_hash, str):
        raise TypeError("Expected hash must be a string.")

    calculated_hash = generate_hash(data)

    return hmac.compare_digest(
        calculated_hash,
        expected_hash
    )
