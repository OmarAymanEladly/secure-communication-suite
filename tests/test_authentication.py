
import pytest

import modules.database as database

from modules.authentication import register, login


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    test_path = tmp_path / "test_database.db"

    monkeypatch.setattr(database, "DATABASE_PATH", test_path)

    database.initialize_database()


def test_user_registration(test_db):
    user_id = register("alice", "AlicePassword123!")

    assert isinstance(user_id, int)
    assert user_id > 0


def test_duplicate_registration(test_db):
    register("alice", "AlicePassword123!")

    with pytest.raises(ValueError):
        register("alice", "AnotherPassword123!")


def test_login_success(test_db):
    register("alice", "AlicePassword123!")

    session = login("alice", "AlicePassword123!")

    assert session is not None
    assert session["username"] == "alice"
    assert session["encryption_private_key"]
    assert session["signing_private_key"]


def test_login_wrong_password(test_db):
    register("alice", "AlicePassword123!")

    session = login("alice", "WrongPassword123!")

    assert session is None


def test_login_unknown_user(test_db):
    session = login("unknown", "SomePassword123!")

    assert session is None


def test_registration_short_password(test_db):
    with pytest.raises(ValueError):
        register("alice", "123")


def test_registration_empty_username(test_db):
    with pytest.raises(ValueError):
        register("", "AlicePassword123!")
