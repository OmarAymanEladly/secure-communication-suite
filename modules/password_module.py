
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError


# Configure Argon2id password hashing
password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)


def hash_password(password: str) -> str:
    """Hash a password using Argon2id."""

    if not isinstance(password, str):
        raise TypeError("Password must be a string.")

    if not password:
        raise ValueError("Password cannot be empty.")

    return password_hasher.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against its stored Argon2id hash."""

    if not isinstance(password, str) or not isinstance(stored_hash, str):
        raise TypeError("Password and stored hash must be strings.")

    try:
        return password_hasher.verify(stored_hash, password)

    except (VerifyMismatchError, VerificationError):
        return False
