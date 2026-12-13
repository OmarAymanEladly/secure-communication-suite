
import json
import base64
import binascii

from modules.communication import (
    encrypt_for_participants,
    decrypt_from_sender
)

from modules.signature_module import (
    sign_message,
    verify_signature
)

from modules.database import (
    get_user_keys,
    get_user_by_id,
    save_message,
    get_message_by_id
)


# --------------------------------------------------
# Custom Exceptions
# --------------------------------------------------

class MessageVerificationError(ValueError):
    """Base class for message integrity and format errors."""


class InvalidSignatureError(MessageVerificationError):
    """Raised when RSA-PSS signature verification fails."""


class MessageAuthenticationError(MessageVerificationError):
    """Raised when authenticated decryption fails."""


class CorruptedMessageDataError(MessageVerificationError):
    """Raised when stored message data is malformed or incomplete."""


# --------------------------------------------------
# Helper Functions
# --------------------------------------------------

def _build_signed_payload(package: dict) -> str:
    """Create a canonical representation of the entire encrypted package."""

    fields = [
        "encrypted_aes_key_sender",
        "encrypted_aes_key",
        "nonce",
        "ciphertext",
        "tag"
    ]

    encoded_package = {
        field: base64.b64encode(package[field]).decode("ascii")
        for field in fields
    }

    return json.dumps(
        encoded_package,
        sort_keys=True,
        separators=(",", ":")
    )


# --------------------------------------------------
# Send Message
# --------------------------------------------------

def send_message(sender_session: dict, receiver_id: int, plaintext: str) -> int:
    """Encrypt and sign a message, then store it in the database."""

    if not isinstance(plaintext, str) or not plaintext:
        raise ValueError("Message cannot be empty.")

    if not isinstance(sender_session, dict) or "id" not in sender_session:
        raise ValueError("Invalid sender session.")

    sender_id = sender_session["id"]

    if sender_id == receiver_id:
        raise ValueError("You cannot send a message to yourself.")

    receiver_keys = get_user_keys(receiver_id)

    if receiver_keys is None:
        raise ValueError("Receiver does not exist or has no keys.")

    # Encrypt using AES-GCM and RSA-OAEP
    package = encrypt_for_participants(
        plaintext,
        sender_session["encryption_public_key"],
        receiver_keys["encryption_public_key"]
    )

    # Sign the complete encrypted package
    signed_payload = _build_signed_payload(package)

    signature = sign_message(
        signed_payload,
        sender_session["signing_private_key"]
    )

    # Store encrypted package and signature
    return save_message(
        sender_id=sender_id,
        receiver_id=receiver_id,
        encrypted_aes_key=package["encrypted_aes_key"],
        sender_encrypted_aes_key=package["encrypted_aes_key_sender"],
        nonce=package["nonce"],
        ciphertext=package["ciphertext"],
        authentication_tag=package["tag"],
        signature=signature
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

    except (binascii.Error, UnicodeDecodeError, TypeError) as error:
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

    # Convert cryptographic fields to bytes
    try:
        package = {
            "encrypted_aes_key_sender": bytes(
                message["sender_encrypted_aes_key"]
            ),
            "encrypted_aes_key": bytes(
                message["encrypted_aes_key"]
            ),
            "nonce": bytes(message["nonce"]),
            "ciphertext": bytes(message["ciphertext"]),
            "tag": bytes(message["authentication_tag"])
        }

        signature = bytes(message["signature"])

    except (TypeError, ValueError) as error:
        raise CorruptedMessageDataError(
            "Corrupted message data: invalid cryptographic field format."
        ) from error

    # Retrieve sender's signing public key
    sender_keys = get_user_keys(sender_id)

    if sender_keys is None:
        raise CorruptedMessageDataError(
            "Sender's cryptographic keys are unavailable."
        )

    # Verify RSA-PSS signature
    signed_payload = _build_signed_payload(package)

    try:
        is_valid = verify_signature(
            signed_payload,
            signature,
            sender_keys["signing_public_key"]
        )

    except (TypeError, ValueError, IndexError) as error:
        raise CorruptedMessageDataError(
            "Corrupted message data: invalid signature format."
        ) from error

    if not is_valid:
        raise InvalidSignatureError(
            "Invalid signature: RSA-PSS verification failed."
        )

    # Select the AES key for the current participant
    if current_user_id == sender_id:
        encrypted_aes_key = package["encrypted_aes_key_sender"]
    else:
        encrypted_aes_key = package["encrypted_aes_key"]

    decryption_package = {
        "encrypted_aes_key": encrypted_aes_key,
        "nonce": package["nonce"],
        "ciphertext": package["ciphertext"],
        "tag": package["tag"]
    }

    # Recover AES key and decrypt
    try:
        plaintext = decrypt_from_sender(
            decryption_package,
            receiver_session["encryption_private_key"]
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
