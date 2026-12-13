
from modules.password_module import hash_password, verify_password
from modules.key_management import (
    create_user_key_bundle,
    unlock_private_key
)
from modules.database import (
    register_user,
    get_user_by_username,
    get_user_keys
)


def register(username: str, password: str) -> int:
    """Register a new user and generate their cryptographic keys."""

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username cannot be empty.")

    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")

    username = username.strip()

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
    """

    if not isinstance(username, str) or not isinstance(password, str):
        return None

    user = get_user_by_username(username.strip())

    if user is None:
        return None

    if not verify_password(password, user["password_hash"]):
        return None

    # Retrieve encrypted private keys
    key_bundle = get_user_keys(user["id"])

    if key_bundle is None:
        return None

    try:
        encryption_private = unlock_private_key(
            key_bundle["encryption_private_key"],
            password
        )

        signing_private = unlock_private_key(
            key_bundle["signing_private_key"],
            password
        )

    except ValueError:
        return None

    return {
        "id": user["id"],
        "username": user["username"],
        "encryption_public_key": key_bundle["encryption_public_key"],
        "encryption_private_key": encryption_private,
        "signing_public_key": key_bundle["signing_public_key"],
        "signing_private_key": signing_private
    }
