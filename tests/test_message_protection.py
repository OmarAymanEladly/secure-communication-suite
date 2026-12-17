"""Attacks by someone who can write directly to the database file."""

import pytest

import modules.database as database

from modules.authentication import register, login
from modules.hashing_module import generate_hash
from modules.messaging import (
    CorruptedMessageDataError,
    DuplicateMessageError,
    InvalidSignatureError,
    MessageAuthenticationError,
    MessageIntegrityError,
    MessageVerificationError,
    _build_signed_payload,
    prepare_message,
    receive_message,
    send_message,
    store_message
)
from modules.signature_module import sign_message


SECRET = "Transfer 100 to Bob"


@pytest.fixture
def users(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    database.initialize_database()

    sessions = {}

    for name in ("alice", "bob", "mallory"):
        register(name, f"{name}-Password123!")
        sessions[name] = login(name, f"{name}-Password123!")

    return sessions


def update_message(message_id, **changes):
    """Change columns of a stored message, as a database attacker could."""

    assignments = ", ".join(f"{column} = ?" for column in changes)

    with database.get_connection() as connection:
        connection.execute(
            f"UPDATE messages SET {assignments} WHERE id = ?",
            (*changes.values(), message_id)
        )


def stored_envelope(message_id):
    """Load a stored message in the form used for signing."""

    envelope = database.get_message_by_id(message_id)
    envelope["tag"] = envelope["authentication_tag"]
    envelope["encrypted_aes_key_sender"] = (
        envelope["sender_encrypted_aes_key"]
    )

    return envelope


def recompute_hash(message_id):
    """Make the stored hash match the modified message again."""

    envelope = stored_envelope(message_id)

    update_message(
        message_id,
        message_hash=generate_hash(_build_signed_payload(envelope, envelope))
    )


def changed_metadata(users):
    return {
        "sender": {"sender_id": users["mallory"]["id"]},
        "receiver": {"receiver_id": users["mallory"]["id"]},
        "time": {"created_at": "2001-01-01 00:00:00"},
        "message_id": {"message_uuid": "another-id"}
    }


@pytest.mark.parametrize(
    "change", ["sender", "receiver", "time", "message_id"]
)
def test_changed_metadata_fails_hash_check(users, change):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)

    update_message(message_id, **changed_metadata(users)[change])

    reader = "alice" if change == "receiver" else "bob"

    with pytest.raises(MessageIntegrityError):
        receive_message(users[reader], message_id)


@pytest.mark.parametrize(
    "change", ["sender", "receiver", "time", "message_id"]
)
def test_changed_metadata_with_new_hash_fails_signature(users, change):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)

    update_message(message_id, **changed_metadata(users)[change])
    recompute_hash(message_id)

    reader = "alice" if change == "receiver" else "bob"

    with pytest.raises(InvalidSignatureError):
        receive_message(users[reader], message_id)


def test_message_signed_again_by_another_user_is_rejected(users):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)

    update_message(message_id, sender_id=users["mallory"]["id"])
    recompute_hash(message_id)

    envelope = stored_envelope(message_id)

    signature = sign_message(
        _build_signed_payload(envelope, envelope),
        users["mallory"]["signing_private_key"]
    )

    update_message(
        message_id,
        signature=database._encode_message_value(signature)
    )

    # Hash and signature are now valid for Mallory. Only AES-GCM objects.
    with pytest.raises(MessageAuthenticationError):
        receive_message(users["bob"], message_id)


def test_wrong_message_hash_is_rejected(users):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)

    update_message(message_id, message_hash=generate_hash("something else"))

    with pytest.raises(MessageIntegrityError):
        receive_message(users["bob"], message_id)


def test_message_cannot_be_stored_twice(users):
    envelope = prepare_message(users["alice"], users["bob"]["id"], SECRET)

    store_message(envelope)

    with pytest.raises(DuplicateMessageError):
        store_message(envelope)


def test_copied_row_is_marked_as_duplicate(users):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)

    with database.get_connection() as connection:
        connection.execute("DROP INDEX idx_messages_uuid")

        row = dict(connection.execute(
            "SELECT * FROM messages WHERE id = ?", (message_id,)
        ).fetchone())
        del row["id"]

        connection.execute(
            f"INSERT INTO messages ({', '.join(row)}) "
            f"VALUES ({', '.join('?' * len(row))})",
            tuple(row.values())
        )

    conversation = database.get_conversation(
        users["alice"]["id"], users["bob"]["id"]
    )

    assert [item["_duplicate"] for item in conversation] == [False, True]


def test_replay_is_refused_even_without_the_unique_index(users):
    envelope = prepare_message(users["alice"], users["bob"]["id"], SECRET)
    store_message(envelope)

    with database.get_connection() as connection:
        connection.execute("DROP INDEX idx_messages_uuid")

    with pytest.raises(DuplicateMessageError):
        store_message(envelope)


def test_old_timestamp_is_not_accepted_for_a_new_message(users):
    envelope = prepare_message(users["alice"], users["bob"]["id"], SECRET)
    envelope["created_at"] = "2001-01-01 00:00:00"

    with pytest.raises(MessageVerificationError, match="timestamp"):
        store_message(envelope)


@pytest.mark.parametrize("value", ["not base64!", "\u0430\u0430\u0430\u0430"])
def test_malformed_base64_is_reported_as_corrupted(users, value):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)
    send_message(users["alice"], users["bob"]["id"], "Second message")

    update_message(message_id, ciphertext=value)

    with pytest.raises(CorruptedMessageDataError):
        receive_message(users["bob"], message_id)

    conversation = database.get_conversation(
        users["alice"]["id"], users["bob"]["id"]
    )

    assert [item["_corrupted"] for item in conversation] == [True, False]


def test_messages_without_the_new_fields_are_not_trusted(users):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)

    update_message(message_id, message_uuid=None, message_hash=None)

    with pytest.raises(CorruptedMessageDataError):
        receive_message(users["bob"], message_id)


def test_plaintext_is_never_written_to_the_database(users):
    message_id = send_message(users["alice"], users["bob"]["id"], SECRET)

    stored = database.DATABASE_PATH.read_bytes()

    assert SECRET.encode() not in stored
    assert b"alice-Password123!" not in stored

    # These values are stored as Base64, so compare their decoded content.
    message = database.get_message_by_id(message_id)
    assert SECRET.encode() not in message["ciphertext"]

    keys = database.get_user_keys(users["alice"]["id"])

    for name in ("encryption_private_key", "signing_private_key"):
        assert b"PRIVATE KEY" not in keys[name]["ciphertext"]


def test_blank_message_and_message_to_self_are_rejected(users):
    with pytest.raises(ValueError):
        send_message(users["alice"], users["bob"]["id"], "   ")

    with pytest.raises(ValueError):
        send_message(users["alice"], users["alice"]["id"], SECRET)
