import pytest

import modules.database as database

from modules.authentication import login, normalize_username, register
from modules.key_management import KeyIntegrityError, key_fingerprint
from modules.rsa_module import derive_public_key, generate_key_pair


PASSWORD = "AlicePassword123!"


@pytest.fixture
def alice_id(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    database.initialize_database()

    return register("alice", PASSWORD)


def set_key_column(user_id, column, value):
    with database.get_connection() as connection:
        connection.execute(
            f"UPDATE user_keys SET {column} = ? WHERE user_id = ?",
            (value, user_id)
        )


def test_public_key_is_derived_from_private_key():
    public_key, private_key = generate_key_pair()

    assert derive_public_key(private_key) == public_key

    with pytest.raises(ValueError):
        derive_public_key(public_key)


@pytest.mark.parametrize(
    "column", ["encryption_public_key", "signing_public_key"]
)
def test_replaced_public_key_is_detected_at_login(alice_id, column):
    attacker_key, _ = generate_key_pair()

    set_key_column(alice_id, column, attacker_key)

    with pytest.raises(KeyIntegrityError, match="replaced"):
        login("alice", PASSWORD)


def test_damaged_private_key_is_not_reported_as_wrong_password(alice_id):
    protected = database.get_user_keys(alice_id)["signing_private_key"]
    protected["tag"] = bytes(16)

    set_key_column(
        alice_id,
        "signing_private_key_encrypted",
        database._serialize_protected_key(protected)
    )

    with pytest.raises(KeyIntegrityError, match="damaged"):
        login("alice", PASSWORD)

    assert login("alice", "WrongPassword123!") is None


def test_unreadable_private_key_record_is_reported(alice_id):
    set_key_column(alice_id, "encryption_private_key_encrypted", b"garbage")

    with pytest.raises(KeyIntegrityError):
        login("alice", PASSWORD)


def test_fingerprint_changes_with_either_key():
    original = key_fingerprint(b"encryption", b"signing")

    assert len(original.replace(" ", "")) == 64
    assert original == key_fingerprint(b"encryption", b"signing")
    assert original != key_fingerprint(b"other", b"signing")
    assert original != key_fingerprint(b"encryption", b"other")


@pytest.mark.parametrize("lookalike", [
    "\u0430lice",
    "alice\u200b",
    "al ice",
    "_alice_",
    "ab",
    "a" * 33
])
def test_lookalike_and_invalid_usernames_are_refused(alice_id, lookalike):
    with pytest.raises(ValueError):
        register(lookalike, PASSWORD)


def test_username_case_is_ignored(alice_id):
    assert normalize_username("  Alice ") == "alice"

    with pytest.raises(ValueError, match="already exists"):
        register("ALICE", PASSWORD)

    assert login("Alice", PASSWORD)["id"] == alice_id
