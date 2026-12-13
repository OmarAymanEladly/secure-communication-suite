
import pytest

from modules.communication import (
    encrypt_for_receiver,
    decrypt_from_sender
)
from modules.rsa_module import generate_key_pair


def test_hybrid_encryption_decryption():
    public_key, private_key = generate_key_pair()

    message = "This is a secure communication test."

    package = encrypt_for_receiver(message, public_key)
    decrypted_message = decrypt_from_sender(package, private_key)

    assert decrypted_message == message


def test_wrong_private_key():
    public_key, _ = generate_key_pair()
    _, wrong_private_key = generate_key_pair()

    package = encrypt_for_receiver("Secret message", public_key)

    with pytest.raises(ValueError):
        decrypt_from_sender(package, wrong_private_key)


def test_modified_ciphertext():
    public_key, private_key = generate_key_pair()

    package = encrypt_for_receiver("Secret message", public_key)

    modified_package = package.copy()
    modified_ciphertext = bytearray(modified_package["ciphertext"])
    modified_ciphertext[0] ^= 1
    modified_package["ciphertext"] = bytes(modified_ciphertext)

    with pytest.raises(ValueError):
        decrypt_from_sender(modified_package, private_key)


def test_modified_authentication_tag():
    public_key, private_key = generate_key_pair()

    package = encrypt_for_receiver("Secret message", public_key)

    modified_package = package.copy()
    modified_tag = bytearray(modified_package["tag"])
    modified_tag[0] ^= 1
    modified_package["tag"] = bytes(modified_tag)

    with pytest.raises(ValueError):
        decrypt_from_sender(modified_package, private_key)
