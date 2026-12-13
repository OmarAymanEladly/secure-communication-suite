
import pytest

import modules.database as database

from modules.password_module import hash_password
from modules.key_management import create_user_key_bundle


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    """Create an isolated database for each test."""

    test_path = tmp_path / "test_database.db"

    monkeypatch.setattr(database, "DATABASE_PATH", test_path)

    database.initialize_database()

    return test_path


@pytest.fixture
def registered_user(test_db):
    """Create a test user with cryptographic keys."""

    username = "alice"
    password_hash = hash_password("AlicePassword123!")
    key_bundle = create_user_key_bundle("AlicePassword123!")

    user_id = database.register_user(
        username,
        password_hash,
        key_bundle
    )

    return user_id, key_bundle


def test_user_registration(test_db, registered_user):
    user_id, _ = registered_user

    user = database.get_user_by_username("alice")

    assert user is not None
    assert user["id"] == user_id
    assert user["username"] == "alice"
    assert user["password_hash"].startswith("$argon2id$")


def test_duplicate_username(test_db, registered_user):
    with pytest.raises(Exception):
        database.register_user(
            "alice",
            hash_password("AnotherPassword123!"),
            create_user_key_bundle("AnotherPassword123!")
        )


def test_get_user_by_id(test_db, registered_user):
    user_id, _ = registered_user

    user = database.get_user_by_id(user_id)

    assert user is not None
    assert user["username"] == "alice"


def test_get_user_keys(test_db, registered_user):
    user_id, original_bundle = registered_user

    stored_keys = database.get_user_keys(user_id)

    assert stored_keys is not None
    assert (
        stored_keys["encryption_public_key"]
        == original_bundle["encryption_public_key"]
    )
    assert (
        stored_keys["signing_public_key"]
        == original_bundle["signing_public_key"]
    )
    assert (
        stored_keys["encryption_private_key"]
        == original_bundle["encryption_private_key"]
    )
    assert (
        stored_keys["signing_private_key"]
        == original_bundle["signing_private_key"]
    )


def test_get_all_users(test_db, registered_user):
    user_id, _ = registered_user

    users = database.get_all_users()

    assert len(users) == 1
    assert users[0]["username"] == "alice"

    assert database.get_all_users(exclude_user_id=user_id) == []


def test_save_and_retrieve_message(test_db, registered_user):
    sender_id, _ = registered_user

    receiver_bundle = create_user_key_bundle("BobPassword123!")

    receiver_id = database.register_user(
        "bob",
        hash_password("BobPassword123!"),
        receiver_bundle
    )

    message_id = database.save_message(
        sender_id=sender_id,
        receiver_id=receiver_id,
        encrypted_aes_key=b"encrypted-aes-key",
        nonce=b"123456789012",
        ciphertext=b"encrypted-message",
        authentication_tag=b"authentication-tag",
        signature=b"digital-signature"
    )

    conversation = database.get_conversation(sender_id, receiver_id)

    assert len(conversation) == 1
    assert conversation[0]["id"] == message_id
    assert conversation[0]["sender_id"] == sender_id
    assert conversation[0]["receiver_id"] == receiver_id
    assert conversation[0]["ciphertext"] == b"encrypted-message"


def test_empty_conversation(test_db, registered_user):
    sender_id, _ = registered_user

    receiver_id = database.register_user(
        "bob",
        hash_password("BobPassword123!"),
        create_user_key_bundle("BobPassword123!")
    )

    conversation = database.get_conversation(sender_id, receiver_id)

    assert conversation == []


def test_message_fields_are_stored_as_base64_text(
    test_db, registered_user
):
    import sqlite3

    sender_id, _ = registered_user

    receiver_id = database.register_user(
        "bob",
        hash_password("BobPassword123!"),
        create_user_key_bundle("BobPassword123!")
    )

    message_id = database.save_message(
        sender_id=sender_id,
        receiver_id=receiver_id,
        encrypted_aes_key=b"encrypted-aes-key",
        sender_encrypted_aes_key=b"sender-encrypted-aes-key",
        nonce=b"123456789012",
        ciphertext=b"encrypted-message",
        authentication_tag=b"authentication-tag",
        signature=b"digital-signature"
    )

    with sqlite3.connect(test_db) as connection:
        stored = connection.execute("""
            SELECT
                encrypted_aes_key,
                sender_encrypted_aes_key,
                nonce,
                ciphertext,
                authentication_tag,
                signature,
                typeof(ciphertext)
            FROM messages
            WHERE id = ?
        """, (message_id,)).fetchone()

    assert stored[-1] == "text"
    assert stored[0] == "ZW5jcnlwdGVkLWFlcy1rZXk="
    assert stored[3] == "ZW5jcnlwdGVkLW1lc3NhZ2U="

    retrieved = database.get_message_by_id(message_id)

    assert retrieved["ciphertext"] == b"encrypted-message"
    assert (
        retrieved["sender_encrypted_aes_key"]
        == b"sender-encrypted-aes-key"
    )


def test_legacy_blob_messages_are_migrated_to_base64_text(
    tmp_path, monkeypatch
):
    import sqlite3

    legacy_path = tmp_path / "legacy.db"
    monkeypatch.setattr(database, "DATABASE_PATH", legacy_path)

    # Create a database using the previous BLOB-based schema.
    with sqlite3.connect(legacy_path) as connection:

        connection.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            INSERT INTO users (id, username, password_hash)
            VALUES
                (1, 'alice', 'hash'),
                (2, 'bob', 'hash')
        """)

        connection.execute("""
            CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                encrypted_aes_key BLOB NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                authentication_tag BLOB NOT NULL,
                signature BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                sender_encrypted_aes_key BLOB,
                FOREIGN KEY (sender_id) REFERENCES users(id),
                FOREIGN KEY (receiver_id) REFERENCES users(id)
            )
        """)

        connection.execute("""
            INSERT INTO messages (
                id,
                sender_id,
                receiver_id,
                encrypted_aes_key,
                sender_encrypted_aes_key,
                nonce,
                ciphertext,
                authentication_tag,
                signature
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            7,
            1,
            2,
            b"old-aes-key",
            b"old-sender-key",
            b"old-nonce",
            b"old-ciphertext",
            b"old-tag",
            b"old-signature"
        ))

    # Run the migration.
    database.initialize_database()

    with sqlite3.connect(legacy_path) as connection:

        declared_types = {
            row[1]: row[2]
            for row in connection.execute(
                "PRAGMA table_info(messages)"
            )
        }

        raw_ciphertext, storage_type = connection.execute("""
            SELECT ciphertext, typeof(ciphertext)
            FROM messages
            WHERE id = 7
        """).fetchone()

    assert declared_types["ciphertext"] == "TEXT"
    assert storage_type == "text"
    assert raw_ciphertext == "b2xkLWNpcGhlcnRleHQ="

    migrated = database.get_message_by_id(7)

    assert migrated["ciphertext"] == b"old-ciphertext"
    assert migrated["encrypted_aes_key"] == b"old-aes-key"
    assert (
        migrated["sender_encrypted_aes_key"]
        == b"old-sender-key"
    )