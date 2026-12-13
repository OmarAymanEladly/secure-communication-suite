
import pytest

from Crypto.Random import get_random_bytes

from modules.rsa_module import (
    generate_key_pair,
    encrypt_key,
    decrypt_key
)


def test_key_pair_generation():
    public_key, private_key = generate_key_pair()

    assert public_key.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert private_key.startswith(b"-----BEGIN RSA PRIVATE KEY-----")


def test_encryption_decryption():
    public_key, private_key = generate_key_pair()

    aes_key = get_random_bytes(32)

    encrypted_key = encrypt_key(aes_key, public_key)

    decrypted_key = decrypt_key(encrypted_key, private_key)

    assert decrypted_key == aes_key


def test_wrong_private_key():
    public_key, private_key = generate_key_pair()

    _, another_private_key = generate_key_pair()

    aes_key = get_random_bytes(32)

    encrypted_key = encrypt_key(aes_key, public_key)

    with pytest.raises(ValueError):
        decrypt_key(encrypted_key, another_private_key)


def test_modified_encrypted_key():
    public_key, private_key = generate_key_pair()

    aes_key = get_random_bytes(32)

    encrypted_key = encrypt_key(aes_key, public_key)

    modified = bytearray(encrypted_key)
    modified[0] ^= 1

    with pytest.raises(ValueError):
        decrypt_key(bytes(modified), private_key)


def test_invalid_aes_key_size():
    public_key, _ = generate_key_pair()

    invalid_key = get_random_bytes(16)

    with pytest.raises(ValueError):
        encrypt_key(invalid_key, public_key)
