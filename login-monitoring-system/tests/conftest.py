import pytest

from app import create_app
from app.database import get_db
from config import TestConfig


@pytest.fixture
def app(tmp_path):
    class Cfg(TestConfig):
        DATABASE = str(tmp_path / "test.db")
    return create_app(Cfg)


@pytest.fixture
def client(app):
    return app.test_client()


GOOD_PW = "Str0ngPass"


def register(client, username="alice", email=None, password=GOOD_PW):
    return client.post("/register", data={
        "username": username, "email": email or f"{username}@example.com",
        "password": password, "confirm": password})


def login(client, username, password, ip="10.0.0.1"):
    return client.post("/login", data={"username": username, "password": password},
                       environ_overrides={"REMOTE_ADDR": ip})


def query(app, sql, params=()):
    with app.app_context():
        return [dict(r) for r in get_db().execute(sql, params).fetchall()]
