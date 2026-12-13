
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from argon2.low_level import hash_secret_raw, Type

from modules.rsa_module import generate_key_pair


# Argon2id configuration
TIME_COST = 3
MEMORY_COST = 65536
PARALLELISM = 4
KEY_LENGTH = 32
SALT_LENGTH = 16


def derive_protection_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from the user's password."""

    if not isinstance(password, str) or not password:
        raise ValueError("A valid password is required.")

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=TIME_COST,
        memory_cost=MEMORY_COST,
        parallelism=PARALLELISM,
        hash_len=KEY_LENGTH,
        type=Type.ID
    )


def protect_private_key(private_key_pem: bytes, password: str) -> dict:
    """Encrypt an RSA private key using AES-256-GCM."""

    if not isinstance(private_key_pem, bytes):
        raise TypeError("Private key must be bytes.")

    salt = get_random_bytes(SALT_LENGTH)
    nonce = get_random_bytes(12)

    protection_key = derive_protection_key(password, salt)

    cipher = AES.new(protection_key, AES.MODE_GCM, nonce=nonce)

    ciphertext, tag = cipher.encrypt_and_digest(private_key_pem)

    return {
        "salt": salt,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag
    }


def unlock_private_key(
    protected_key: dict,
    password: str
) -> bytes:
    """Decrypt an RSA private key using the user's password."""

    protection_key = derive_protection_key(
        password,
        protected_key["salt"]
    )

    cipher = AES.new(
        protection_key,
        AES.MODE_GCM,
        nonce=protected_key["nonce"]
    )

    try:
        return cipher.decrypt_and_verify(
            protected_key["ciphertext"],
            protected_key["tag"]
        )

    except ValueError:
        raise ValueError(
            "Incorrect password or corrupted private key."
        ) from None


def create_user_key_bundle(password: str) -> dict:
    """
    Generate separate RSA key pairs for encryption and signing.
    Protect both private keys using the user's password.
    """

    encryption_public, encryption_private = generate_key_pair()
    signing_public, signing_private = generate_key_pair()

    return {
        "encryption_public_key": encryption_public,
        "encryption_private_key": protect_private_key(
            encryption_private, password
        ),
        "signing_public_key": signing_public,
        "signing_private_key": protect_private_key(
            signing_private, password
        )
    }
