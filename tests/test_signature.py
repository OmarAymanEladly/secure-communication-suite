
import pytest

from modules.signature_module import (
    sign_message,
    verify_signature
)

from modules.rsa_module import generate_key_pair


def test_valid_signature():
    public_key, private_key = generate_key_pair()

    message = "This is an authenticated message."

    signature = sign_message(message, private_key)

    assert verify_signature(message, signature, public_key) is True


def test_modified_message():
    public_key, private_key = generate_key_pair()

    message = "Original message"

    signature = sign_message(message, private_key)

    assert verify_signature(
        "Modified message",
        signature,
        public_key
    ) is False


def test_wrong_public_key():
    _, private_key = generate_key_pair()
    wrong_public_key, _ = generate_key_pair()

    message = "Secret communication"

    signature = sign_message(message, private_key)

    assert verify_signature(message, signature, wrong_public_key) is False


def test_modified_signature():
    public_key, private_key = generate_key_pair()

    message = "Digital signature test"

    signature = sign_message(message, private_key)

    modified_signature = bytearray(signature)
    modified_signature[0] ^= 1

    assert verify_signature(
        message,
        bytes(modified_signature),
        public_key
    ) is False


def test_signing_with_public_key_fails():
    public_key, _ = generate_key_pair()

    with pytest.raises(ValueError):
        sign_message("Test message", public_key)


def test_verification_with_private_key_fails():
    _, private_key = generate_key_pair()

    signature = b"invalid signature"

    with pytest.raises(ValueError):
        verify_signature("Test message", signature, private_key)


def test_invalid_message_type():
    public_key, private_key = generate_key_pair()

    with pytest.raises(TypeError):
        sign_message(123, private_key)

    with pytest.raises(TypeError):
        verify_signature(123, b"signature", public_key)
