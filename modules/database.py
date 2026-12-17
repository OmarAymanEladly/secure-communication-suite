
import sqlite3
import json
import base64
import binascii

from contextlib import contextmanager
from pathlib import Path


DATABASE_PATH = Path(__file__).resolve().parent.parent / "database.db"


@contextmanager
def get_connection():
    """Open, commit or roll back, and close a database connection."""

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _as_base64_text(value):
    """Convert legacy bytes to Base64 text; preserve already encoded text."""

    if value is None:
        return None

    if isinstance(value, str):
        return value

    return base64.b64encode(bytes(value)).decode("ascii")


def _encode_message_value(value):
    """Encode bytes for TEXT storage."""

    if value is None:
        return None

    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError("Message cryptographic fields must be bytes.")

    return base64.b64encode(bytes(value)).decode("ascii")


def _decode_message_row(row):
    """Decode one message's cryptographic fields from Base64."""

    if row is None:
        return None

    message = dict(row)

    fields = (
        "encrypted_aes_key",
        "sender_encrypted_aes_key",
        "nonce",
        "ciphertext",
        "authentication_tag",
        "signature",
    )

    for field in fields:
        value = message.get(field)

        if value is not None:
            if isinstance(value, str):
                message[field] = base64.b64decode(
                    value,
                    validate=True
                )
            else:
                # Compatibility with legacy BLOB values.
                message[field] = bytes(value)

    return message


def initialize_database():
    """Create tables and migrate existing message fields to Base64 TEXT."""

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS user_keys (
                user_id INTEGER PRIMARY KEY,
                encryption_public_key BLOB NOT NULL,
                encryption_private_key_encrypted BLOB NOT NULL,
                signing_public_key BLOB NOT NULL,
                signing_private_key_encrypted BLOB NOT NULL,
                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                encrypted_aes_key TEXT NOT NULL,
                sender_encrypted_aes_key TEXT,
                nonce TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                authentication_tag TEXT NOT NULL,
                signature TEXT NOT NULL,
                message_uuid TEXT,
                message_hash TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (sender_id) REFERENCES users(id),
                FOREIGN KEY (receiver_id) REFERENCES users(id)
            )
        """)

        columns = connection.execute(
            "PRAGMA table_info(messages)"
        ).fetchall()

        column_info = {
            column["name"]: column
            for column in columns
        }

        added_columns = {
            "sender_encrypted_aes_key": "BLOB",
            "message_uuid": "TEXT",
            "message_hash": "TEXT",
        }

        missing_columns = [
            name for name in added_columns
            if name not in column_info
        ]

        if missing_columns:

            for name in missing_columns:
                connection.execute(
                    f"ALTER TABLE messages "
                    f"ADD COLUMN {name} {added_columns[name]}"
                )

            columns = connection.execute(
                "PRAGMA table_info(messages)"
            ).fetchall()

            column_info = {
                column["name"]: column
                for column in columns
            }

        message_fields = (
            "encrypted_aes_key",
            "sender_encrypted_aes_key",
            "nonce",
            "ciphertext",
            "authentication_tag",
            "signature",
        )

        needs_migration = any(
            column_info[field]["type"].upper() != "TEXT"
            for field in message_fields
        )

        if needs_migration:

            rows = connection.execute(
                "SELECT * FROM messages ORDER BY id"
            ).fetchall()

            connection.execute("""
                CREATE TABLE messages_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_id INTEGER NOT NULL,
                    receiver_id INTEGER NOT NULL,
                    encrypted_aes_key TEXT NOT NULL,
                    sender_encrypted_aes_key TEXT,
                    nonce TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    authentication_tag TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    message_uuid TEXT,
                    message_hash TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (sender_id) REFERENCES users(id),
                    FOREIGN KEY (receiver_id) REFERENCES users(id)
                )
            """)

            for row in rows:

                values = dict(row)

                encoded_values = {
                    field: _as_base64_text(values.get(field))
                    for field in message_fields
                }

                connection.execute("""
                    INSERT INTO messages_new (
                        id,
                        sender_id,
                        receiver_id,
                        encrypted_aes_key,
                        sender_encrypted_aes_key,
                        nonce,
                        ciphertext,
                        authentication_tag,
                        signature,
                        message_uuid,
                        message_hash,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    values["id"],
                    values["sender_id"],
                    values["receiver_id"],
                    encoded_values["encrypted_aes_key"],
                    encoded_values["sender_encrypted_aes_key"],
                    encoded_values["nonce"],
                    encoded_values["ciphertext"],
                    encoded_values["authentication_tag"],
                    encoded_values["signature"],
                    values["message_uuid"],
                    values["message_hash"],
                    values["created_at"],
                ))

            connection.execute("DROP TABLE messages")

            connection.execute("""
                ALTER TABLE messages_new
                RENAME TO messages
            """)

        # A message copied into a second row is refused by this index.
        # Creating it fails if someone removed it and copied a row. The app
        # must still start then: get_conversation marks the copy.
        try:
            connection.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_uuid
                ON messages (message_uuid)
            """)
        except sqlite3.IntegrityError:
            pass


def _serialize_protected_key(protected_key: dict) -> bytes:
    """Serialize an encrypted private-key package into bytes."""

    encoded = {
        field: base64.b64encode(value).decode("ascii")
        for field, value in protected_key.items()
    }

    return json.dumps(encoded).encode("utf-8")


def _deserialize_protected_key(data: bytes) -> dict:
    """Restore an encrypted private-key package from bytes."""

    encoded = json.loads(data.decode("utf-8"))

    return {
        field: base64.b64decode(value)
        for field, value in encoded.items()
    }


def register_user(
    username: str,
    password_hash: str,
    key_bundle: dict
) -> int:
    """Register a user and save their cryptographic keys."""

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username cannot be empty.")

    if not isinstance(password_hash, str) or not password_hash:
        raise ValueError("Password hash cannot be empty.")

    required_keys = {
        "encryption_public_key",
        "encryption_private_key",
        "signing_public_key",
        "signing_private_key"
    }

    if (
        not isinstance(key_bundle, dict)
        or not required_keys.issubset(key_bundle)
    ):
        raise ValueError("Invalid cryptographic key bundle.")

    username = username.strip()

    encryption_private = _serialize_protected_key(
        key_bundle["encryption_private_key"]
    )

    signing_private = _serialize_protected_key(
        key_bundle["signing_private_key"]
    )

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO users (username, password_hash)
            VALUES (?, ?)
        """, (username, password_hash))

        user_id = cursor.lastrowid

        connection.execute("""
            INSERT INTO user_keys (
                user_id,
                encryption_public_key,
                encryption_private_key_encrypted,
                signing_public_key,
                signing_private_key_encrypted
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            user_id,
            key_bundle["encryption_public_key"],
            encryption_private,
            key_bundle["signing_public_key"],
            signing_private
        ))

    return user_id


def get_user_by_username(username: str):
    """Retrieve a user account using its username."""

    with get_connection() as connection:

        user = connection.execute("""
            SELECT id, username, password_hash, created_at
            FROM users
            WHERE username = ?
        """, (username.strip(),)).fetchone()

    return dict(user) if user else None


def get_user_by_id(user_id: int):
    """Retrieve a user account using its ID."""

    with get_connection() as connection:

        user = connection.execute("""
            SELECT id, username, created_at
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    return dict(user) if user else None


def get_user_keys(user_id: int):
    """Retrieve a user's public keys and encrypted private keys."""

    with get_connection() as connection:

        keys = connection.execute("""
            SELECT *
            FROM user_keys
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    if keys is None:
        return None

    return {
        "encryption_public_key": bytes(
            keys["encryption_public_key"]
        ),
        "encryption_private_key": _deserialize_protected_key(
            keys["encryption_private_key_encrypted"]
        ),
        "signing_public_key": bytes(
            keys["signing_public_key"]
        ),
        "signing_private_key": _deserialize_protected_key(
            keys["signing_private_key_encrypted"]
        )
    }


def _as_key_bytes(value) -> bytes:
    """Return a stored key as bytes, even if it was replaced by text."""

    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def get_public_keys(user_id: int):
    """Retrieve only a user's public keys."""

    with get_connection() as connection:

        keys = connection.execute("""
            SELECT encryption_public_key, signing_public_key
            FROM user_keys
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    if keys is None:
        return None

    return {
        "encryption_public_key": _as_key_bytes(
            keys["encryption_public_key"]
        ),
        "signing_public_key": _as_key_bytes(
            keys["signing_public_key"]
        )
    }


def get_all_users(exclude_user_id: int = None) -> list:
    """Retrieve registered users, optionally excluding one user."""

    with get_connection() as connection:

        if exclude_user_id is None:

            users = connection.execute("""
                SELECT id, username
                FROM users
                ORDER BY username
            """).fetchall()

        else:

            users = connection.execute("""
                SELECT id, username
                FROM users
                WHERE id != ?
                ORDER BY username
            """, (exclude_user_id,)).fetchall()

    return [dict(user) for user in users]


def save_message(
    sender_id: int,
    receiver_id: int,
    encrypted_aes_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    authentication_tag: bytes,
    signature: bytes,
    sender_encrypted_aes_key: bytes = None,
    message_uuid: str = None,
    message_hash: str = None,
    created_at: str = None
) -> int:
    """Store a message using Base64 TEXT for cryptographic fields."""

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO messages (
                sender_id,
                receiver_id,
                encrypted_aes_key,
                sender_encrypted_aes_key,
                nonce,
                ciphertext,
                authentication_tag,
                signature,
                message_uuid,
                message_hash,
                created_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                COALESCE(?, CURRENT_TIMESTAMP)
            )
        """, (
            sender_id,
            receiver_id,
            _encode_message_value(encrypted_aes_key),
            _encode_message_value(sender_encrypted_aes_key),
            _encode_message_value(nonce),
            _encode_message_value(ciphertext),
            _encode_message_value(authentication_tag),
            _encode_message_value(signature),
            message_uuid,
            message_hash,
            created_at
        ))

        return cursor.lastrowid


def get_conversation(user1_id: int, user2_id: int) -> list:
    """
    Retrieve messages exchanged between two users.

    Decode each message independently. A corrupted message is returned
    with a marker so it does not prevent the rest of the conversation
    from loading. A repeated message_uuid is marked as a duplicate, in
    case someone removed the unique index and copied a row.
    """

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *
            FROM messages
            WHERE
                (sender_id = ? AND receiver_id = ?)
                OR
                (sender_id = ? AND receiver_id = ?)
            ORDER BY created_at ASC, id ASC
        """, (
            user1_id,
            user2_id,
            user2_id,
            user1_id
        )).fetchall()

    messages = []
    seen_uuids = set()

    for row in rows:

        try:
            message = _decode_message_row(row)
            message["_corrupted"] = False

        except (
            binascii.Error,
            ValueError,
            TypeError,
            UnicodeDecodeError
        ):
            # Preserve the row's metadata and raw values.
            # Do not attempt to decrypt this message in the UI.
            message = dict(row)
            message["_corrupted"] = True

        message_uuid = message["message_uuid"]

        message["_duplicate"] = message_uuid in seen_uuids

        if message_uuid is not None:
            seen_uuids.add(message_uuid)

        messages.append(message)

    return messages


def message_exists(message_uuid: str) -> bool:
    """Check whether a message with this unique ID is already stored."""

    with get_connection() as connection:

        row = connection.execute("""
            SELECT 1
            FROM messages
            WHERE message_uuid = ?
        """, (message_uuid,)).fetchone()

    return row is not None


def get_message_by_id(message_id: int):
    """Retrieve and decode one message using its ID."""

    with get_connection() as connection:

        message = connection.execute("""
            SELECT *
            FROM messages
            WHERE id = ?
        """, (message_id,)).fetchone()

    return _decode_message_row(message)


if __name__ == "__main__":
    initialize_database()
    print("Database initialized successfully.")
