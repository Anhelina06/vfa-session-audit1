# -*- coding: utf-8 -*-
import os, sys, json
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app  # noqa: E402


class Clock(object):
    """Controllable clock for timeout tests (seconds)."""
    def __init__(self, t=1_000_000.0):
        self.t = t
    def __call__(self):
        return self.t
    def advance(self, secs):
        self.t += secs


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(clock):
    # fresh in-memory DB per test; registry uses the controllable clock
    return create_app(db_path=":memory:", registry_clock=clock)


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username="admin", password="admin123"):
    r = client.post("/login", json={"username": username, "password": password})
    token = r.headers.get("Authorization")
    body = r.get_json() or {}
    return r, token, body.get("csrf_token")
