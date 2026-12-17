
import pytest
import base64

import modules.database as database

from modules.authentication import register, login
from modules.messaging import send_message, receive_message

import base64
import modules.messaging as messaging

from modules.messaging import MessageAuthenticationError


@pytest.fixture
def messaging_setup(tmp_path, monkeypatch):
    """Create two registered users in an isolated database."""

    test_path = tmp_path / "messaging_test.db"

    monkeypatch.setattr(database, "DATABASE_PATH", test_path)

    database.initialize_database()

    register("alice", "AlicePassword123!")
    register("bob", "BobPassword123!")

    alice = login("alice", "AlicePassword123!")
    bob = login("bob", "BobPassword123!")

    return alice, bob


def test_send_and_receive_message(messaging_setup):
    alice, bob = messaging_setup

    original_message = "Hello Bob, this is a secure message!"

    message_id = send_message(
        alice,
        bob["id"],
        original_message
    )

    received = receive_message(bob, message_id)

    assert received["plaintext"] == original_message
    assert received["sender_username"] == "alice"
    assert received["receiver_id"] == bob["id"]
    assert received["signature_valid"] is True



def test_unauthorized_message_access(messaging_setup):
    alice, bob = messaging_setup

    from modules.authentication import register, login

    # Create a third user who is not part of the conversation
    register("charlie", "CharliePassword123!")
    charlie = login("charlie", "CharliePassword123!")

    message_id = send_message(
        alice,
        bob["id"],
        "Private message"
    )

    # Charlie must not be able to read Alice and Bob's message
    with pytest.raises(PermissionError):
        receive_message(charlie, message_id)


def test_modified_ciphertext_rejected(messaging_setup):
    alice, bob = messaging_setup

    message_id = send_message(
        alice,
        bob["id"],
        "Original message"
    )

    with database.get_connection() as connection:
        message = connection.execute(
            "SELECT ciphertext FROM messages WHERE id = ?",
            (message_id,)
        ).fetchone()

        # Decode Base64 into original binary data
        modified = bytearray(
            base64.b64decode(message["ciphertext"])
        )

        # Modify one byte
        modified[0] ^= 1

        # Encode the modified bytes back to Base64
        encoded = base64.b64encode(
            bytes(modified)
        ).decode("ascii")

        connection.execute(
            "UPDATE messages SET ciphertext = ? WHERE id = ?",
            (encoded, message_id)
        )

    with pytest.raises(ValueError):
        receive_message(bob, message_id)


def test_modified_signature_rejected(messaging_setup):
    alice, bob = messaging_setup

    message_id = send_message(
        alice,
        bob["id"],
        "Original message"
    )

    with database.get_connection() as connection:
        message = connection.execute(
            "SELECT signature FROM messages WHERE id = ?",
            (message_id,)
        ).fetchone()

        # Decode Base64 into original binary data
        modified = bytearray(
            base64.b64decode(message["signature"])
        )

        # Modify one byte
        modified[0] ^= 1

        # Encode the modified bytes back to Base64
        encoded = base64.b64encode(
            bytes(modified)
        ).decode("ascii")

        connection.execute(
            "UPDATE messages SET signature = ? WHERE id = ?",
            (encoded, message_id)
        )

    with pytest.raises(ValueError):
        receive_message(bob, message_id)

def test_empty_message_rejected(messaging_setup):
    alice, bob = messaging_setup

    with pytest.raises(ValueError):
        send_message(alice, bob["id"], "")



def test_sender_can_read_own_message(messaging_setup):
    alice, bob = messaging_setup

    original_message = "Alice should be able to read her sent message."

    message_id = send_message(
        alice,
        bob["id"],
        original_message
    )

    received = receive_message(alice, message_id)

    assert received["plaintext"] == original_message
    assert received["sender_username"] == "alice"
    assert received["signature_valid"] is True


def test_receiver_can_read_message(messaging_setup):
    alice, bob = messaging_setup

    original_message = "Bob can read this message."

    message_id = send_message(
        alice,
        bob["id"],
        original_message
    )

    received = receive_message(bob, message_id)

    assert received["plaintext"] == original_message
    assert received["sender_username"] == "alice"


def test_unrelated_user_cannot_read_message(messaging_setup):
    alice, bob = messaging_setup

    from modules.authentication import register, login

    register("charlie", "CharliePassword123!")
    charlie = login("charlie", "CharliePassword123!")

    message_id = send_message(
        alice,
        bob["id"],
        "Private message"
    )

    with pytest.raises(PermissionError):
        receive_message(charlie, message_id)



def test_aes_gcm_authentication_failure(messaging_setup, monkeypatch):
    """
    Test AES-GCM integrity verification independently
    of the SHA-256 hash and RSA-PSS signature checks.
    """

    alice, bob = messaging_setup

    # 1. Create a valid encrypted and signed message.
    message_id = messaging.send_message(
        alice,
        bob["id"],
        "Original message for AES-GCM testing"
    )

    # 2. Read the stored ciphertext from SQLite.
    with database.get_connection() as connection:

        message = connection.execute(
            "SELECT ciphertext FROM messages WHERE id = ?",
            (message_id,)
        ).fetchone()

        # Decode the Base64 ciphertext.
        ciphertext = bytearray(
            base64.b64decode(message["ciphertext"])
        )

        # 3. Change one ciphertext byte.
        ciphertext[0] ^= 1

        # Store the modified ciphertext as valid Base64.
        modified_ciphertext = base64.b64encode(
            bytes(ciphertext)
        ).decode("ascii")

        connection.execute(
            """
            UPDATE messages
            SET ciphertext = ?
            WHERE id = ?
            """,
            (modified_ciphertext, message_id)
        )

    # 4. Temporarily bypass the SHA-256 and RSA-PSS checks.
    # This allows the modified ciphertext to reach AES-GCM.
    for check in ("verify_hash", "verify_signature"):
        monkeypatch.setattr(
            messaging,
            check,
            lambda *args, **kwargs: True
        )

    # 5. AES-GCM must reject the modified ciphertext.
    with pytest.raises(MessageAuthenticationError):
        messaging.receive_message(
            bob,
            message_id
        )

