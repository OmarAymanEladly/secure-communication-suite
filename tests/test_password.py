
import pytest

from modules.password_module import hash_password, verify_password


def test_password_hashing():
    password = "SecurePassword123!"

    stored_hash = hash_password(password)

    assert isinstance(stored_hash, str)
    assert stored_hash != password
    assert stored_hash.startswith("$argon2id$")


def test_correct_password():
    password = "SecurePassword123!"
    stored_hash = hash_password(password)

    assert verify_password(password, stored_hash) is True


def test_incorrect_password():
    stored_hash = hash_password("SecurePassword123!")

    assert verify_password("WrongPassword123!", stored_hash) is False


def test_random_salts():
    password = "SecurePassword123!"

    hash1 = hash_password(password)
    hash2 = hash_password(password)

    assert hash1 != hash2


def test_empty_password():
    with pytest.raises(ValueError):
        hash_password("")


def test_invalid_password_type():
    with pytest.raises(TypeError):
        hash_password(123)


def test_invalid_verification_input():
    with pytest.raises(TypeError):
        verify_password(123, "some_hash")

    with pytest.raises(TypeError):
        verify_password("password", None)
