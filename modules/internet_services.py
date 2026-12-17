"""
Internet Services Security Module.

Delivers messages over a TLS 1.3 connection. The message is encrypted and
signed before it is sent, so there are two independent layers:

- TLS protects the connection and proves the server's identity.
- The message's own encryption and signature protect its content, so the
  delivery server can check a message but cannot read it.
"""

import base64
import hashlib
import json
import socket
import socketserver
import ssl
import struct
import threading

from pathlib import Path

from modules.messaging import (
    METADATA_FIELDS,
    PACKAGE_FIELDS,
    MessageVerificationError,
    store_message
)


CERTIFICATE_DIRECTORY = Path(__file__).resolve().parent.parent / "certs"

BYTE_FIELDS = PACKAGE_FIELDS + ("signature",)
TEXT_FIELDS = ("message_uuid", "created_at", "message_hash")
ID_FIELDS = ("sender_id", "receiver_id")

MAX_FRAME_SIZE = 1024 * 1024
TIMEOUT_SECONDS = 10


class DeliveryRejectedError(Exception):
    """Raised when the delivery server refuses a message."""


# --------------------------------------------------
# Wire Format
# --------------------------------------------------

def encode_envelope(envelope: dict) -> bytes:
    """Serialize a prepared message for transmission."""

    fields = {
        field: envelope[field]
        for field in METADATA_FIELDS + ("message_hash",)
    }

    for field in BYTE_FIELDS:
        fields[field] = base64.b64encode(envelope[field]).decode("ascii")

    return json.dumps(fields).encode("utf-8")


def decode_envelope(data: bytes) -> dict:
    """Parse a received message, raising ValueError if it is malformed."""

    fields = json.loads(data.decode("utf-8"))

    if not isinstance(fields, dict):
        raise ValueError("A message must be a JSON object.")

    envelope = {}

    for field in ID_FIELDS:
        if type(fields.get(field)) is not int:
            raise ValueError(f"Invalid field: {field}")
        envelope[field] = fields[field]

    for field in TEXT_FIELDS + BYTE_FIELDS:
        if not isinstance(fields.get(field), str):
            raise ValueError(f"Invalid field: {field}")
        envelope[field] = fields[field]

    for field in BYTE_FIELDS:
        envelope[field] = base64.b64decode(envelope[field], validate=True)

    return envelope


def _receive_exactly(connection: ssl.SSLSocket, size: int) -> bytes:
    data = bytearray()

    while len(data) < size:
        chunk = connection.recv(size - len(data))

        if not chunk:
            raise ConnectionError("The connection was closed early.")

        data += chunk

    return bytes(data)


def _send_frame(connection: ssl.SSLSocket, data: bytes) -> None:
    """Send data prefixed with its length as a 4-byte integer."""

    if len(data) > MAX_FRAME_SIZE:
        raise ValueError("The message is too large.")

    connection.sendall(struct.pack("!I", len(data)) + data)


def _receive_frame(connection: ssl.SSLSocket) -> bytes:
    size = struct.unpack("!I", _receive_exactly(connection, 4))[0]

    if size > MAX_FRAME_SIZE:
        raise ValueError("The message is too large.")

    return _receive_exactly(connection, size)


# --------------------------------------------------
# Server
# --------------------------------------------------

class SecureDeliveryServer(socketserver.ThreadingTCPServer):
    """Accepts encrypted messages over TLS, verifies and stores them."""

    daemon_threads = True

    def __init__(
        self,
        certificate_file: str,
        key_file: str,
        host: str = "127.0.0.1",
        port: int = 0
    ):
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self._tls.load_cert_chain(certificate_file, key_file)

        # BaseRequestHandler is unused: finish_request does the work.
        super().__init__((host, port), socketserver.BaseRequestHandler)

    @property
    def port(self) -> int:
        return self.server_address[1]

    def start(self) -> None:
        """Serve requests in a background thread."""

        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()

    def finish_request(self, request, client_address):
        # The TLS handshake happens here, in the connection's own thread,
        # so a slow client cannot block other clients.
        request.settimeout(TIMEOUT_SECONDS)

        try:
            with self._tls.wrap_socket(request, server_side=True) as tls:
                response = self._process(_receive_frame(tls))
                _send_frame(tls, json.dumps(response).encode("utf-8"))

        except (OSError, ValueError):
            # A failed handshake or a broken client concerns only that
            # client. Nothing has been stored.
            return

    @staticmethod
    def _process(data: bytes) -> dict:
        try:
            message_id = store_message(decode_envelope(data))

        except MessageVerificationError as error:
            return {"status": "rejected", "reason": str(error)}

        except ValueError:
            return {"status": "rejected", "reason": "Malformed message."}

        except Exception:
            # For example a locked database or an out-of-range number. The
            # client still gets an answer, without internal details.
            return {
                "status": "rejected",
                "reason": "The server could not process the message."
            }

        return {"status": "delivered", "message_id": message_id}


# --------------------------------------------------
# Client
# --------------------------------------------------

def deliver_message(
    envelope: dict,
    port: int,
    trusted_certificate: str,
    host: str = "127.0.0.1"
) -> dict:
    """
    Send a prepared message to a delivery server over TLS 1.3.

    Only the given certificate is trusted. Raises ssl.SSLError if the
    server cannot prove its identity, before any data is sent, and
    DeliveryRejectedError if the server refuses the message.
    """

    context = ssl.create_default_context(cafile=trusted_certificate)
    context.minimum_version = ssl.TLSVersion.TLSv1_3

    with socket.create_connection(
        (host, port), timeout=TIMEOUT_SECONDS
    ) as connection:

        with context.wrap_socket(connection, server_hostname=host) as tls:

            _send_frame(tls, encode_envelope(envelope))

            response = json.loads(_receive_frame(tls))

            details = {
                "tls_version": tls.version(),
                "cipher": tls.cipher()[0],
                "server_certificate_sha256": hashlib.sha256(
                    tls.getpeercert(binary_form=True)
                ).hexdigest()
            }

    if response["status"] != "delivered":
        raise DeliveryRejectedError(response["reason"])

    return {"message_id": response["message_id"], **details}
