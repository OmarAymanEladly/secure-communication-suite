
from modules.aes_module import (
    generate_key,
    encrypt_message,
    decrypt_message
)

from modules.rsa_module import (
    encrypt_key,
    decrypt_key
)


def encrypt_for_receiver(plaintext: str, receiver_public_key: bytes) -> dict:
    """
    Encrypt a message for a receiver using hybrid encryption.

    AES-256-GCM encrypts the message.
    RSA-OAEP encrypts the AES key.
    """

    # 1. Generate a random AES-256 key
    aes_key = generate_key()

    # 2. Encrypt the message using AES-GCM
    encrypted_message = encrypt_message(plaintext, aes_key)

    # 3. Encrypt the AES key using the receiver's RSA public key
    encrypted_aes_key = encrypt_key(aes_key, receiver_public_key)

    # 4. Package everything needed by the receiver
    return {
        "encrypted_aes_key": encrypted_aes_key,
        "nonce": encrypted_message["nonce"],
        "ciphertext": encrypted_message["ciphertext"],
        "tag": encrypted_message["tag"]
    }


def decrypt_from_sender(
    package: dict,
    receiver_private_key: bytes,
    associated_data: bytes = b""
) -> str:
    """
    Decrypt a received hybrid-encrypted message.

    RSA-OAEP recovers the AES key.
    AES-256-GCM verifies and decrypts the message.
    """

    # 1. Recover the AES key using the receiver's RSA private key
    aes_key = decrypt_key(
        package["encrypted_aes_key"],
        receiver_private_key
    )

    # 2. Decrypt and authenticate the message using AES-GCM
    plaintext = decrypt_message(
        package["ciphertext"],
        aes_key,
        package["nonce"],
        package["tag"],
        associated_data
    )

    return plaintext



def encrypt_for_participants(
    plaintext: str,
    sender_public_key: bytes,
    receiver_public_key: bytes,
    associated_data: bytes = b""
) -> dict:
    """
    Encrypt one message for both sender and receiver.

    The message is encrypted once using AES-GCM.
    The AES key is encrypted separately for each participant.
    """

    # Generate one random AES-256 key
    aes_key = generate_key()

    # Encrypt the message once
    encrypted_message = encrypt_message(
        plaintext,
        aes_key,
        associated_data
    )

    # Encrypt the AES key for the sender
    sender_encrypted_key = encrypt_key(
        aes_key,
        sender_public_key
    )

    # Encrypt the same AES key for the receiver
    receiver_encrypted_key = encrypt_key(
        aes_key,
        receiver_public_key
    )

    return {
        "encrypted_aes_key_sender": sender_encrypted_key,
        "encrypted_aes_key": receiver_encrypted_key,
        "nonce": encrypted_message["nonce"],
        "ciphertext": encrypted_message["ciphertext"],
        "tag": encrypted_message["tag"]
    }
