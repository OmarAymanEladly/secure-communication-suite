import json
import socket
import ssl
import struct

import pytest

import modules.database as database
import scripts.generate_certificate as generate_certificate_module

from modules.authentication import login, register
from modules.hashing_module import generate_hash
from modules.internet_services import (
    MAX_FRAME_SIZE,
    DeliveryRejectedError,
    SecureDeliveryServer,
    decode_envelope,
    deliver_message,
    encode_envelope
)
from modules.messaging import (
    _build_signed_payload,
    prepare_message,
    receive_message
)
from scripts.generate_certificate import generate_certificate


SECRET = "Sent over TLS"


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    return generate_certificate(tmp_path_factory.mktemp("certs"))


@pytest.fixture
def server(certificate):
    server = SecureDeliveryServer(*certificate)
    server.start()
    yield server
    server.stop()


@pytest.fixture
def users(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    database.initialize_database()

    sessions = []

    for name in ("alice", "bob"):
        register(name, f"{name}-Password123!")
        sessions.append(login(name, f"{name}-Password123!"))

    return sessions


def message_count():
    with database.get_connection() as connection:
        return connection.execute(
            "SELECT COUNT(*) FROM messages"
        ).fetchone()[0]


def test_message_is_delivered_over_tls(users, server, certificate):
    alice, bob = users

    envelope = prepare_message(alice, bob["id"], SECRET)
    receipt = deliver_message(envelope, server.port, certificate[0])

    assert receipt["tls_version"] == "TLSv1.3"
    assert receive_message(bob, receipt["message_id"])["plaintext"] == SECRET


def test_delivery_server_never_receives_the_plaintext(users):
    alice, bob = users

    envelope = prepare_message(alice, bob["id"], SECRET)

    assert SECRET.encode() not in encode_envelope(envelope)
    assert SECRET.encode() not in b"".join(
        value for value in envelope.values() if isinstance(value, bytes)
    )


def test_envelope_survives_encoding(users):
    alice, bob = users

    envelope = prepare_message(alice, bob["id"], SECRET)

    assert decode_envelope(encode_envelope(envelope)) == envelope


def test_untrusted_certificate_is_refused(users, server, tmp_path):
    alice, bob = users

    other_certificate, _ = generate_certificate(tmp_path / "other")
    envelope = prepare_message(alice, bob["id"], SECRET)

    with pytest.raises(ssl.SSLCertVerificationError):
        deliver_message(envelope, server.port, other_certificate)

    assert message_count() == 0


def test_certificate_for_another_host_is_refused(
    users, tmp_path, monkeypatch
):
    """Trusting a certificate is not enough: it must name the server."""

    alice, bob = users

    monkeypatch.setattr(
        generate_certificate_module, "DEFAULT_HOSTS", ("example.com",)
    )
    certificate = generate_certificate(tmp_path / "example")

    server = SecureDeliveryServer(*certificate)
    server.start()

    try:
        with pytest.raises(ssl.SSLCertVerificationError, match="127.0.0.1"):
            deliver_message(
                prepare_message(alice, bob["id"], SECRET),
                server.port,
                certificate[0]
            )
    finally:
        server.stop()


def test_replayed_message_is_rejected(users, server, certificate):
    alice, bob = users

    envelope = prepare_message(alice, bob["id"], SECRET)
    deliver_message(envelope, server.port, certificate[0])

    with pytest.raises(DeliveryRejectedError, match="already delivered"):
        deliver_message(envelope, server.port, certificate[0])

    assert message_count() == 1


def test_forged_sender_is_rejected(users, server, certificate):
    """Bob cannot submit a message in Alice's name."""

    alice, bob = users

    envelope = prepare_message(bob, alice["id"], SECRET)
    envelope["sender_id"], envelope["receiver_id"] = alice["id"], bob["id"]
    envelope["message_hash"] = generate_hash(
        _build_signed_payload(envelope, envelope)
    )

    with pytest.raises(DeliveryRejectedError, match="signature"):
        deliver_message(envelope, server.port, certificate[0])

    assert message_count() == 0


@pytest.mark.parametrize("data", [
    b"not json",
    b"[]",
    b"{}",
    b"\xff\xfe",
    b'{"sender_id": true}'
])
def test_malformed_message_is_rejected(data):
    with pytest.raises(ValueError):
        decode_envelope(data)

    assert SecureDeliveryServer._process(data)["status"] == "rejected"


@pytest.mark.parametrize("field, value", [
    ("sender_id", True),
    ("receiver_id", "2"),
    ("message_uuid", 5),
    ("message_hash", None),
    ("ciphertext", ["a"])
])
def test_field_with_wrong_type_is_rejected(users, field, value):
    alice, bob = users

    fields = json.loads(
        encode_envelope(prepare_message(alice, bob["id"], SECRET))
    )
    fields[field] = value

    with pytest.raises(ValueError, match=f"Invalid field: {field}"):
        decode_envelope(json.dumps(fields).encode())


def test_unexpected_server_error_still_gets_an_answer(
    users, server, certificate
):
    alice, bob = users

    envelope = prepare_message(alice, bob["id"], SECRET)
    envelope["sender_id"] = 2 ** 70

    with pytest.raises(DeliveryRejectedError, match="could not process"):
        deliver_message(envelope, server.port, certificate[0])


def test_server_survives_broken_clients(users, server, certificate):
    alice, bob = users

    address = ("127.0.0.1", server.port)

    # No TLS at all
    with socket.create_connection(address, timeout=5) as plain:
        plain.sendall(b"GET / HTTP/1.1\r\n\r\n")

    # TLS, but announcing an oversized message
    context = ssl.create_default_context(cafile=certificate[0])

    with socket.create_connection(address, timeout=5) as connection:
        with context.wrap_socket(
            connection, server_hostname="127.0.0.1"
        ) as tls:
            tls.sendall(struct.pack("!I", MAX_FRAME_SIZE + 1))
            assert tls.recv(1) == b""

    envelope = prepare_message(alice, bob["id"], SECRET)

    assert deliver_message(envelope, server.port, certificate[0])


def test_old_tls_versions_are_refused(server, certificate):
    context = ssl.create_default_context(cafile=certificate[0])
    context.maximum_version = ssl.TLSVersion.TLSv1_2

    with socket.create_connection(
        ("127.0.0.1", server.port), timeout=5
    ) as connection:
        with pytest.raises((ssl.SSLError, ConnectionError)):
            context.wrap_socket(connection, server_hostname="127.0.0.1")
