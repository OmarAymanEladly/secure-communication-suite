
import pytest

from modules.hashing_module import (
    generate_hash,
    verify_hash
)


def test_hash_generation():
    result = generate_hash("Hello World")

    assert len(result) == 64


def test_known_sha256_hash():
    result = generate_hash("abc")

    expected = (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )

    assert result == expected


def test_hash_verification():
    message = "Hello Bob!"

    message_hash = generate_hash(message)

    assert verify_hash(message, message_hash) is True


def test_modified_message():
    original = "Hello Bob!"

    original_hash = generate_hash(original)

    modified = "Hello Alice!"

    assert verify_hash(modified, original_hash) is False


def test_bytes_input():
    data = b"Hello World"

    result = generate_hash(data)

    assert result == generate_hash("Hello World")


def test_invalid_input():
    with pytest.raises(TypeError):
        generate_hash(12345)
