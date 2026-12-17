
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256


def generate_key_pair() -> tuple[bytes, bytes]:
    """
    Generate an RSA-2048 public/private key pair.

    Returns:
        public_key: PEM-encoded public key.
        private_key: PEM-encoded private key.
    """

    key = RSA.generate(2048)

    public_key = key.public_key().export_key(format="PEM")
    private_key = key.export_key(format="PEM")

    return public_key, private_key


def derive_public_key(private_key_pem: bytes) -> bytes:
    """Return the PEM-encoded public key belonging to a private key."""

    private_key = RSA.import_key(private_key_pem)

    if not private_key.has_private():
        raise ValueError("A private RSA key is required.")

    return private_key.public_key().export_key(format="PEM")


def encrypt_key(aes_key: bytes, public_key_pem: bytes) -> bytes:
    """
    Encrypt a 256-bit AES key using RSA-OAEP with SHA-256.

    Args:
        aes_key: Original AES key (32 bytes).
        public_key_pem: Recipient's RSA public key.

    Returns:
        Encrypted AES key.
    """

    if len(aes_key) != 32:
        raise ValueError("AES key must be 32 bytes.")

    public_key = RSA.import_key(public_key_pem)

    if public_key.size_in_bits() != 2048:
        raise ValueError("RSA key must be 2048 bits.")

    cipher = PKCS1_OAEP.new(
        public_key,
        hashAlgo=SHA256
    )

    encrypted_key = cipher.encrypt(aes_key)

    return encrypted_key


def decrypt_key(
    encrypted_key: bytes,
    private_key_pem: bytes
) -> bytes:
    """
    Decrypt an AES key using RSA-OAEP with SHA-256.

    Args:
        encrypted_key: RSA-encrypted AES key.
        private_key_pem: Recipient's RSA private key.

    Returns:
        Original AES key.
    """

    private_key = RSA.import_key(private_key_pem)

    if not private_key.has_private():
        raise ValueError("A private RSA key is required.")

    if private_key.size_in_bits() != 2048:
        raise ValueError("RSA key must be 2048 bits.")

    cipher = PKCS1_OAEP.new(
        private_key,
        hashAlgo=SHA256
    )

    decrypted_key = cipher.decrypt(encrypted_key)

    return decrypted_key
