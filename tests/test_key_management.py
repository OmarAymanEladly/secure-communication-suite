
import pytest

from modules.key_management import (
    protect_private_key,
    unlock_private_key,
    create_user_key_bundle
)


def test_private_key_protection():
    private_key = b"example-private-key"
    password = "StrongPassword123!"

    protected = protect_private_key(private_key, password)

    assert protected["ciphertext"] != private_key
    assert protected["salt"]
    assert protected["nonce"]
    assert protected["tag"]


def test_private_key_unlocking():
    private_key = b"example-private-key"
    password = "StrongPassword123!"

    protected = protect_private_key(private_key, password)

    recovered = unlock_private_key(protected, password)

    assert recovered == private_key


def test_wrong_password():
    protected = protect_private_key(
        b"example-private-key",
        "CorrectPassword123!"
    )

    with pytest.raises(ValueError):
        unlock_private_key(protected, "WrongPassword123!")


def test_modified_encrypted_key():
    protected = protect_private_key(
        b"example-private-key",
        "StrongPassword123!"
    )

    modified = protected.copy()
    ciphertext = bytearray(modified["ciphertext"])
    ciphertext[0] ^= 1
    modified["ciphertext"] = bytes(ciphertext)

    with pytest.raises(ValueError):
        unlock_private_key(modified, "StrongPassword123!")


def test_random_salts_and_nonces():
    private_key = b"example-private-key"
    password = "StrongPassword123!"

    first = protect_private_key(private_key, password)
    second = protect_private_key(private_key, password)

    assert first["salt"] != second["salt"]
    assert first["nonce"] != second["nonce"]


def test_invalid_private_key_type():
    with pytest.raises(TypeError):
        protect_private_key("not bytes", "StrongPassword123!")


def test_user_key_bundle():
    bundle = create_user_key_bundle("StrongPassword123!")

    assert bundle["encryption_public_key"].startswith(b"-----BEGIN PUBLIC KEY-----")
    assert bundle["signing_public_key"].startswith(b"-----BEGIN PUBLIC KEY-----")

    encryption_private = unlock_private_key(
        bundle["encryption_private_key"],
        "StrongPassword123!"
    )

    signing_private = unlock_private_key(
        bundle["signing_private_key"],
        "StrongPassword123!"
    )

    assert encryption_private.startswith(b"-----BEGIN RSA PRIVATE KEY-----")
    assert signing_private.startswith(b"-----BEGIN RSA PRIVATE KEY-----")
