# -*- coding: utf-8 -*-
"""Security-property tests (tests 17-25), including the V-05 regression."""
import os, sys, logging
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from conftest import login  # noqa: E402
from session_registry import SessionRegistry  # noqa: E402


def test_random_tokens(client):
    _, t1, _ = login(client)
    _, t2, _ = login(client)
    assert t1 != t2


def test_only_digest_stored():
    reg = SessionRegistry()
    reg.create("some-jti", "admin", "csrf")
    # the raw jti/jwt must not be present; only its sha256 digest is a key
    rows = reg._db.execute("SELECT sid_hash FROM sessions").fetchall()
    assert rows and rows[0][0] != "some-jti"
    assert len(rows[0][0]) == 64               # sha256 hex
    assert reg.raw_jwt_is_stored() is False


def test_rotation_invalidates_old():
    reg = SessionRegistry()
    reg.create("old", "admin", "c1")
    reg.revoke("old")                           # rotate away the old session
    reg.create("new", "admin", "c2")
    assert reg.check("old") is None
    assert reg.check("new") is not None


def test_logout_revokes(client):
    _, token, csrf = login(client)
    client.post("/logout", headers={"Authorization": token, "X-CSRF-Token": csrf})
    assert client.get("/get/1", headers={"Authorization": token}).status_code == 401


def test_idle_expiry():
    clk = type("C", (), {"t": 1_000_000.0})()
    reg = SessionRegistry(clock=lambda: clk.t)
    reg.create("j", "admin", "c")
    clk.t += 901
    assert reg.check("j") is None


def test_absolute_expiry():
    clk = type("C", (), {"t": 1_000_000.0})()
    reg = SessionRegistry(clock=lambda: clk.t)
    reg.create("j", "admin", "c")
    # keep it active but push past the 3600 s absolute ceiling
    for _ in range(5):
        clk.t += 800
        reg.check("j")
    clk.t += 1
    assert reg.check("j") is None


def test_csrf_bound_to_session(client):
    _, token_a, csrf_a = login(client, "admin", "admin123")
    _, token_b, csrf_b = login(client, "admin", "admin123")
    # CSRF from session A must not authorize an action on session B
    r = client.post("/logout", headers={"Authorization": token_b, "X-CSRF-Token": csrf_a})
    assert r.status_code == 403


def test_unknown_token(client):
    r = client.get("/get/1", headers={"Authorization": "not.a.jwt"})
    assert r.status_code == 403


def test_password_not_written_to_stdout(client, capsys, caplog):
    """V-05 regression: the password must never reach stdout/stderr/logs."""
    pw = "admin123"
    with caplog.at_level(logging.INFO):
        client.post("/login", json={"username": "admin", "password": pw})
    out = capsys.readouterr()
    assert pw not in out.out and pw not in out.err
    assert pw not in caplog.text
