
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256


def sign_message(message: str, private_key_pem: bytes) -> bytes:
    """
    Sign a message using RSA-PSS and SHA-256.
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    private_key = RSA.import_key(private_key_pem)

    if not private_key.has_private():
        raise ValueError("A private key is required for signing.")

    if private_key.size_in_bits() != 2048:
        raise ValueError("RSA key must be 2048 bits.")

    message_hash = SHA256.new(message.encode("utf-8"))

    signer = pss.new(private_key)

    return signer.sign(message_hash)


def verify_signature(
    message: str,
    signature: bytes,
    public_key_pem: bytes
) -> bool:
    """
    Verify an RSA-PSS digital signature.

    Returns True if valid, False otherwise.
    """

    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    public_key = RSA.import_key(public_key_pem)

    if public_key.has_private():
        raise ValueError("A public key is required for verification.")

    if public_key.size_in_bits() != 2048:
        raise ValueError("RSA key must be 2048 bits.")

    message_hash = SHA256.new(message.encode("utf-8"))

    verifier = pss.new(public_key)

    try:
        verifier.verify(message_hash, signature)
        return True
    except (ValueError, TypeError):
        return False
