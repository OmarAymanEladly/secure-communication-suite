
import re

from argon2.exceptions import HashingError

from modules.password_module import hash_password, verify_password
from modules.key_management import (
    KeyIntegrityError,
    create_user_key_bundle,
    unlock_private_key
)
from modules.rsa_module import derive_public_key
from modules.database import (
    register_user,
    get_user_by_username,
    get_user_keys
)


# ASCII only, so a lookalike such as a Cyrillic "a" cannot imitate another
# user. Names start and end with a letter or digit because the interface
# renders names as Markdown, where "_bob_" would be displayed as "bob".
USERNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.-]{1,30}[a-z0-9]")


def normalize_username(username: str) -> str:
    """Return the canonical form of a username, or raise ValueError."""

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username cannot be empty.")

    normalized = username.strip().lower()

    if not USERNAME_PATTERN.fullmatch(normalized):
        raise ValueError(
            "Username must be 3-32 characters: English letters, digits, "
            "'.', '_' or '-', starting and ending with a letter or digit."
        )

    return normalized


def register(username: str, password: str) -> int:
    """Register a new user and generate their cryptographic keys."""

    username = normalize_username(username)

    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")

    if get_user_by_username(username):
        raise ValueError("Username already exists.")

    # Hash the password for authentication
    password_hash = hash_password(password)

    # Generate separate encryption and signing key pairs
    key_bundle = create_user_key_bundle(password)

    # Store account and protected keys
    user_id = register_user(
        username,
        password_hash,
        key_bundle
    )

    return user_id


def login(username: str, password: str):
    """
    Authenticate a user and unlock their private keys.

    Returns user information and unlocked private keys.
    Returns None if credentials are incorrect.
    Raises KeyIntegrityError if the stored keys are damaged or replaced.
    """

    if not isinstance(password, str):
        return None

    try:
        username = normalize_username(username)
    except ValueError:
        return None

    user = get_user_by_username(username)

    if user is None:
        return None

    if not verify_password(password, user["password_hash"]):
        return None

    # The password is already verified, so any failure from here on means
    # that the stored keys are damaged, not that the login is wrong.
    try:
        key_bundle = get_user_keys(user["id"])

        if key_bundle is None:
            raise KeyIntegrityError("This account has no stored keys.")

        encryption_private = unlock_private_key(
            key_bundle["encryption_private_key"],
            password
        )

        signing_private = unlock_private_key(
            key_bundle["signing_private_key"],
            password
        )

        encryption_public = derive_public_key(encryption_private)
        signing_public = derive_public_key(signing_private)

    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        HashingError
    ) as error:
        raise KeyIntegrityError(
            "Your stored private keys are damaged and cannot be unlocked."
        ) from error

    if (
        key_bundle["encryption_public_key"] != encryption_public
        or key_bundle["signing_public_key"] != signing_public
    ):
        raise KeyIntegrityError(
            "Your stored public keys do not match your private keys. "
            "They may have been replaced by someone else."
        )

    return {
        "id": user["id"],
        "username": user["username"],
        "encryption_public_key": encryption_public,
        "encryption_private_key": encryption_private,
        "signing_public_key": signing_public,
        "signing_private_key": signing_private
    }
