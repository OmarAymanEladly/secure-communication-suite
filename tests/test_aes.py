
import pytest

from modules.aes_module import (
    generate_key,
    encrypt_message,
    decrypt_message
)

from Crypto.Cipher import AES


def test_key_generation():
    key = generate_key()

    assert len(key) == 32


def test_encryption_decryption():
    key = generate_key()
    message = "Hello Bob! This is a secure message."

    encrypted = encrypt_message(message, key)

    assert encrypted["ciphertext"] != message.encode("utf-8")

    decrypted = decrypt_message(
        encrypted["ciphertext"],
        key,
        encrypted["nonce"],
        encrypted["tag"]
    )

    assert decrypted == message


def test_modified_ciphertext():
    key = generate_key()
    message = "Confidential information"

    encrypted = encrypt_message(message, key)

    modified = bytearray(encrypted["ciphertext"])
    modified[0] ^= 1

    with pytest.raises(ValueError):
        decrypt_message(
            bytes(modified),
            key,
            encrypted["nonce"],
            encrypted["tag"]
        )


def test_wrong_key():
    key1 = generate_key()
    key2 = generate_key()

    encrypted = encrypt_message("Secret message", key1)

    with pytest.raises(ValueError):
        decrypt_message(
            encrypted["ciphertext"],
            key2,
            encrypted["nonce"],
            encrypted["tag"]
        )


def test_invalid_key_size():
    with pytest.raises(ValueError):
        encrypt_message("Hello", b"short")
