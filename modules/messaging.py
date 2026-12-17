
import base64
import json
import sqlite3
import uuid

from datetime import datetime, timedelta, timezone

from modules.communication import (
    encrypt_for_participants,
    decrypt_from_sender
)

from modules.hashing_module import (
    generate_hash,
    verify_hash
)

from modules.signature_module import (
    sign_message,
    verify_signature
)

from modules.database import (
    get_public_keys,
    get_user_by_id,
    save_message,
    get_message_by_id,
    message_exists
)


# --------------------------------------------------
# Custom Exceptions
# --------------------------------------------------

class MessageVerificationError(ValueError):
    """Base class for message integrity and format errors."""


class MessageIntegrityError(MessageVerificationError):
    """Raised when the SHA-256 hash of a message does not match."""


class InvalidSignatureError(MessageVerificationError):
    """Raised when RSA-PSS signature verification fails."""


class MessageAuthenticationError(MessageVerificationError):
    """Raised when authenticated decryption fails."""


class CorruptedMessageDataError(MessageVerificationError):
    """Raised when stored message data is malformed or incomplete."""


class DuplicateMessageError(MessageVerificationError):
    """Raised when a message that was already stored is submitted again."""


# --------------------------------------------------
# Constants
# --------------------------------------------------

METADATA_FIELDS = (
    "message_uuid",
    "sender_id",
    "receiver_id",
    "created_at"
)

PACKAGE_FIELDS = (
    "encrypted_aes_key_sender",
    "encrypted_aes_key",
    "nonce",
    "ciphertext",
    "tag"
)

# Matches the format of SQLite's CURRENT_TIMESTAMP (UTC).
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

MAX_CLOCK_DIFFERENCE = timedelta(minutes=5)


# --------------------------------------------------
# Helper Functions
# --------------------------------------------------

def _canonical_json(fields: dict) -> str:
    """Serialize fields so that equal content always gives equal text."""

    return json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":")
    )


def _build_associated_data(metadata: dict) -> bytes:
    """
    Build the AES-GCM associated data from a message's metadata.

    A signature alone does not stop someone from removing it and signing
    the same ciphertext as themselves. Binding the sender into the GCM tag
    does, because changing the tag requires the AES key.
    """

    return _canonical_json(
        {field: metadata[field] for field in METADATA_FIELDS}
    ).encode("utf-8")


def _build_signed_payload(metadata: dict, package: dict) -> str:
    """Create a canonical representation of the whole message."""

    fields = {field: metadata[field] for field in METADATA_FIELDS}

    for field in PACKAGE_FIELDS:
        fields[field] = base64.b64encode(package[field]).decode("ascii")

    return _canonical_json(fields)


def _verify_envelope(envelope: dict, signing_public_key: bytes) -> None:
    """
    Check a message's SHA-256 hash and RSA-PSS signature.

    The hash detects changes. It has no key, so an attacker could
    recompute it. The signature proves who sent the message, as long as
    the sender's stored public key is genuine.
    """

    signed_payload = _build_signed_payload(envelope, envelope)

    try:
        hash_matches = verify_hash(
            signed_payload,
            envelope["message_hash"]
        )

        signature_valid = verify_signature(
            signed_payload,
            envelope["signature"],
            signing_public_key
        )

    except (TypeError, ValueError, IndexError) as error:
        raise CorruptedMessageDataError(
            "Corrupted message data: invalid hash or signature format."
        ) from error

    if not hash_matches:
        raise MessageIntegrityError(
            "Integrity check failed: the SHA-256 hash does not match."
        )

    if not signature_valid:
        raise InvalidSignatureError(
            "Invalid signature: RSA-PSS verification failed."
        )


def _check_timestamp(created_at: str) -> None:
    """Reject a new message whose signed time is not close to now."""

    try:
        sent_at = datetime.strptime(created_at, TIMESTAMP_FORMAT)
    except (TypeError, ValueError) as error:
        raise CorruptedMessageDataError(
            "Corrupted message data: invalid timestamp."
        ) from error

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if abs(now - sent_at) > MAX_CLOCK_DIFFERENCE:
        raise MessageVerificationError(
            "The message timestamp is too far from the current time."
        )


# --------------------------------------------------
# Send Message
# --------------------------------------------------

def prepare_message(
    sender_session: dict,
    receiver_id: int,
    plaintext: str
) -> dict:
    """
    Encrypt, hash and sign a message without storing it.

    The returned envelope contains no plaintext and no usable key, so it
    can be handed to a delivery service.
    """

    if not isinstance(plaintext, str) or not plaintext.strip():
        raise ValueError("Message cannot be empty.")

    if not isinstance(sender_session, dict) or "id" not in sender_session:
        raise ValueError("Invalid sender session.")

    sender_id = sender_session["id"]

    if sender_id == receiver_id:
        raise ValueError("You cannot send a message to yourself.")

    receiver_keys = get_public_keys(receiver_id)

    if receiver_keys is None:
        raise ValueError("Receiver does not exist or has no keys.")

    metadata = {
        "message_uuid": str(uuid.uuid4()),
        "sender_id": sender_id,
        "receiver_id": receiver_id,
        "created_at": datetime.now(timezone.utc).strftime(TIMESTAMP_FORMAT)
    }

    # Encrypt using AES-GCM and RSA-OAEP
    package = encrypt_for_participants(
        plaintext,
        sender_session["encryption_public_key"],
        receiver_keys["encryption_public_key"],
        _build_associated_data(metadata)
    )

    signed_payload = _build_signed_payload(metadata, package)

    return {
        **metadata,
        **package,
        "message_hash": generate_hash(signed_payload),
        "signature": sign_message(
            signed_payload,
            sender_session["signing_private_key"]
        )
    }


def store_message(envelope: dict) -> int:
    """Verify a prepared message and store it in the database."""

    _check_timestamp(envelope["created_at"])

    sender_keys = get_public_keys(envelope["sender_id"])

    if sender_keys is None:
        raise MessageVerificationError("Unknown sender.")

    if get_public_keys(envelope["receiver_id"]) is None:
        raise MessageVerificationError("Unknown receiver.")

    _verify_envelope(envelope, sender_keys["signing_public_key"])

    # The unique index also refuses duplicates, but someone with access to
    # the database could have removed it.
    if message_exists(envelope["message_uuid"]):
        raise DuplicateMessageError("This message was already delivered.")

    try:
        return save_message(
            sender_id=envelope["sender_id"],
            receiver_id=envelope["receiver_id"],
            encrypted_aes_key=envelope["encrypted_aes_key"],
            sender_encrypted_aes_key=envelope["encrypted_aes_key_sender"],
            nonce=envelope["nonce"],
            ciphertext=envelope["ciphertext"],
            authentication_tag=envelope["tag"],
            signature=envelope["signature"],
            message_uuid=envelope["message_uuid"],
            message_hash=envelope["message_hash"],
            created_at=envelope["created_at"]
        )

    except sqlite3.IntegrityError as error:
        raise DuplicateMessageError(
            "This message was already delivered."
        ) from error


def send_message(sender_session: dict, receiver_id: int, plaintext: str) -> int:
    """Encrypt and sign a message, then store it in the database."""

    return store_message(
        prepare_message(sender_session, receiver_id, plaintext)
    )


# --------------------------------------------------
# Receive Message
# --------------------------------------------------

def receive_message(receiver_session: dict, message_id: int) -> dict:
    """Verify and decrypt a message for either participant."""

    if not isinstance(receiver_session, dict) or "id" not in receiver_session:
        raise ValueError("Invalid user session.")

    # Retrieve message and handle malformed Base64
    try:
        message = get_message_by_id(message_id)

    except (ValueError, TypeError) as error:
        raise CorruptedMessageDataError(
            "Corrupted message data: invalid Base64 encoding."
        ) from error

    if message is None:
        raise ValueError("Message does not exist.")

    # Validate required fields
    required_fields = (
        "id",
        "sender_id",
        "receiver_id",
        "sender_encrypted_aes_key",
        "encrypted_aes_key",
        "nonce",
        "ciphertext",
        "authentication_tag",
        "signature",
        "message_uuid",
        "message_hash",
        "created_at"
    )

    if any(
        field not in message or message[field] is None
        for field in required_fields
    ):
        raise CorruptedMessageDataError(
            "Corrupted message data: required fields are missing."
        )

    current_user_id = receiver_session["id"]
    sender_id = message["sender_id"]
    receiver_id = message["receiver_id"]

    # Authorization check
    if current_user_id not in (sender_id, receiver_id):
        raise PermissionError(
            "You are not authorized to read this message."
        )

    envelope = {
        "message_uuid": message["message_uuid"],
        "sender_id": sender_id,
        "receiver_id": receiver_id,
        "created_at": message["created_at"],
        "encrypted_aes_key_sender": message["sender_encrypted_aes_key"],
        "encrypted_aes_key": message["encrypted_aes_key"],
        "nonce": message["nonce"],
        "ciphertext": message["ciphertext"],
        "tag": message["authentication_tag"],
        "message_hash": message["message_hash"],
        "signature": message["signature"]
    }

    # Retrieve sender's signing public key
    sender_keys = get_public_keys(sender_id)

    if sender_keys is None:
        raise CorruptedMessageDataError(
            "Sender's cryptographic keys are unavailable."
        )

    _verify_envelope(envelope, sender_keys["signing_public_key"])

    # Select the AES key for the current participant
    if current_user_id == sender_id:
        encrypted_aes_key = envelope["encrypted_aes_key_sender"]
    else:
        encrypted_aes_key = envelope["encrypted_aes_key"]

    decryption_package = {
        "encrypted_aes_key": encrypted_aes_key,
        "nonce": envelope["nonce"],
        "ciphertext": envelope["ciphertext"],
        "tag": envelope["tag"]
    }

    # Recover AES key and decrypt
    try:
        plaintext = decrypt_from_sender(
            decryption_package,
            receiver_session["encryption_private_key"],
            _build_associated_data(envelope)
        )

    except (ValueError, TypeError, KeyError) as error:
        raise MessageAuthenticationError(
            "Authentication failed: encrypted message could not "
            "be authenticated or decrypted."
        ) from error

    sender = get_user_by_id(sender_id)

    return {
        "message_id": message["id"],
        "sender_id": sender_id,
        "sender_username": sender["username"] if sender else "Unknown",
        "receiver_id": receiver_id,
        "plaintext": plaintext,
        "signature_valid": True,
        "created_at": message["created_at"]
    }
