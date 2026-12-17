
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def generate_key() -> bytes:
    """
    Generate a secure random AES-256 key.
    """
    return get_random_bytes(32)


def encrypt_message(
    plaintext: str,
    key: bytes,
    associated_data: bytes = b""
) -> dict:
    """
    Encrypt a plaintext message using AES-256-GCM.

    The associated data is authenticated but not encrypted. Decryption
    fails unless exactly the same associated data is supplied.

    Returns:
        Dictionary containing nonce, ciphertext and tag.
    """

    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")

    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string.")

    nonce = get_random_bytes(12)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(associated_data)

    ciphertext, tag = cipher.encrypt_and_digest(
        plaintext.encode("utf-8")
    )

    return {
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag
    }


def decrypt_message(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    tag: bytes,
    associated_data: bytes = b""
) -> str:
    """
    Decrypt an AES-GCM encrypted message.
    Verifies the authentication tag before returning plaintext.
    """

    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(associated_data)

    plaintext = cipher.decrypt_and_verify(ciphertext, tag)

    return plaintext.decode("utf-8")
