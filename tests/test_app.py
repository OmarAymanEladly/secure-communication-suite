"""Tests of the real interface, using Streamlit's headless test runner."""

from pathlib import Path

import pytest

from streamlit.testing.v1 import AppTest

import modules.database as database
import modules.internet_services as internet_services

from modules.authentication import login, register
from modules.messaging import send_message
from modules.rsa_module import generate_key_pair
from scripts.generate_certificate import generate_certificate


MAIN = str(Path(__file__).resolve().parent.parent / "main.py")


@pytest.fixture(autouse=True)
def accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    database.initialize_database()

    return {
        name: register(name, f"{name}-Password123!")
        for name in ("alice", "bob")
    }


def open_app():
    return AppTest.from_file(MAIN, default_timeout=30).run()


def log_in(name):
    app = open_app()
    app.text_input[0].input(name)
    app.text_input[1].input(f"{name}-Password123!")

    return app.button[0].click().run()


def open_conversation(name, contact):
    return log_in(name).selectbox(key="contact").select(contact).run()


def texts(elements):
    return [element.value for element in elements]


def test_register_through_the_interface():
    app = open_app()

    for field, value in zip(
        app.text_input[2:5],
        ("carol", "carol-Password123!", "carol-Password123!")
    ):
        field.input(value)

    app.button[1].click().run()

    assert not app.exception
    assert database.get_user_by_username("carol") is not None


def test_two_users_exchange_a_message():
    alice = open_conversation("alice", "bob")
    alice.chat_input[0].set_value("Hello *Bob*").run()

    bob = open_conversation("bob", "alice")

    assert not alice.exception and not bob.exception
    assert "Hello *Bob*" in texts(bob.text)
    assert any("verified" in value for value in texts(bob.caption))


def test_message_is_not_rendered_as_markdown(accounts):
    content = "![x](http://attacker.example/x.png)"

    send_message(
        login("alice", "alice-Password123!"), accounts["bob"], content
    )

    bob = open_conversation("bob", "alice")

    assert content in texts(bob.text)
    assert not any("attacker" in value for value in texts(bob.markdown))


def test_tampering_after_reading_is_shown(accounts):
    message_id = send_message(
        login("alice", "alice-Password123!"), accounts["bob"], "Original"
    )

    bob = open_conversation("bob", "alice")
    assert "Original" in texts(bob.text)

    with database.get_connection() as connection:
        connection.execute(
            "UPDATE messages SET created_at = '2001-01-01 00:00:00' "
            "WHERE id = ?",
            (message_id,)
        )

    bob.run()

    assert "Original" not in texts(bob.text)
    assert any("Integrity check failed" in v for v in texts(bob.error))


def test_replaced_key_blocks_login(accounts):
    attacker_key, _ = generate_key_pair()

    with database.get_connection() as connection:
        connection.execute(
            "UPDATE user_keys SET encryption_public_key = ? "
            "WHERE user_id = ?",
            (attacker_key, accounts["bob"])
        )

    app = log_in("bob")

    assert app.session_state.user is None
    assert any("Login blocked" in value for value in texts(app.error))


def test_fingerprint_shown_to_contact_matches_own():
    alice = log_in("alice")
    bob = open_conversation("bob", "alice")

    alice_own = alice.sidebar.code[0].value
    bob_own = bob.sidebar.code[0].value
    alice_seen_by_bob = bob.main.code[0].value

    assert alice_seen_by_bob == alice_own
    assert alice_seen_by_bob != bob_own


def test_clearing_the_contact_closes_the_conversation():
    app = open_conversation("alice", "bob")
    assert app.chat_input

    app.selectbox(key="contact").set_value(None).run()

    assert not app.chat_input


def test_conversation_stays_open_when_someone_registers():
    app = open_conversation("alice", "bob")

    register("aaron", "aaron-Password123!")
    app.run()

    assert app.selectbox(key="contact").value == "bob"
    assert app.chat_input


def test_logout_clears_the_session():
    app = open_conversation("alice", "bob")
    app.chat_input[0].set_value("Private").run()
    assert app.session_state.decrypted_messages

    next(b for b in app.button if b.label == "Logout").click().run()

    assert app.session_state.user is None
    assert not app.session_state.decrypted_messages


def test_copied_row_does_not_stop_the_app(accounts):
    """The unique index cannot be recreated while a copied row exists."""

    message_id = send_message(
        login("alice", "alice-Password123!"), accounts["bob"], "Original"
    )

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

    bob = open_conversation("bob", "alice")

    assert not bob.exception
    assert texts(bob.text) == ["Original"]
    assert any("Repeated message" in value for value in texts(bob.error))


def test_forgery_is_rechecked_when_the_genuine_key_returns(accounts):
    """A cached result must not outlive the key it was verified with."""

    alice = login("alice", "alice-Password123!")
    genuine_key = alice["signing_public_key"]
    attacker_public, attacker_private = generate_key_pair()

    def set_signing_key(key):
        with database.get_connection() as connection:
            connection.execute(
                "UPDATE user_keys SET signing_public_key = ? "
                "WHERE user_id = ?",
                (key, accounts["alice"])
            )

    set_signing_key(attacker_public)
    send_message(
        {**alice, "signing_private_key": attacker_private},
        accounts["bob"],
        "Forged"
    )

    bob = open_conversation("bob", "alice")
    set_signing_key(genuine_key)
    bob.run()

    assert "Forged" not in texts(bob.text)
    assert any("Invalid digital signature" in v for v in texts(bob.error))


def test_damaged_public_key_does_not_stop_the_app(accounts):
    with database.get_connection() as connection:
        connection.execute(
            "UPDATE user_keys SET signing_public_key = 'damaged' "
            "WHERE user_id = ?",
            (accounts["alice"],)
        )

    assert not open_conversation("bob", "alice").exception


def test_delivery_page_sends_a_message(tmp_path, monkeypatch):
    generate_certificate(tmp_path / "certs")
    monkeypatch.setattr(
        internet_services, "CERTIFICATE_DIRECTORY", tmp_path / "certs"
    )

    alice = open_conversation("alice", "bob")
    alice.radio[0].set_value("Secure delivery (TLS)").run()
    alice.text_input[0].input("Delivered over TLS")
    alice.button[0].click().run()

    assert not alice.exception and not alice.error
    assert "TLSv1.3" in alice.table[0].value.to_string()

    bob = open_conversation("bob", "alice")

    assert "Delivered over TLS" in texts(bob.text)
