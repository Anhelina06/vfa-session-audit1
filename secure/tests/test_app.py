# -*- coding: utf-8 -*-
"""HTTP-level tests of the hardened app via Flask test client (tests 1-8)."""
import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from conftest import login  # noqa: E402


def test_cookie_flags(app):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_login_rotation(client):
    _, t1, _ = login(client)
    _, t2, _ = login(client)
    assert t1 and t2 and t1 != t2              # fresh token each login


def test_logout_method_and_csrf(client):
    _, token, csrf = login(client)
    # wrong HTTP method is not allowed
    assert client.get("/logout").status_code == 405
    # POST without CSRF header is rejected
    r = client.post("/logout", headers={"Authorization": token})
    assert r.status_code == 403


def test_logout_revocation(client):
    _, token, csrf = login(client)
    assert client.post("/logout", headers={"Authorization": token,
                                           "X-CSRF-Token": csrf}).status_code == 200
    # token no longer usable after logout
    r = client.get("/get/1", headers={"Authorization": token})
    assert r.status_code == 401


def test_profile_csrf(client):
    _, token, csrf = login(client)
    # without CSRF -> rejected
    r1 = client.post("/profile", headers={"Authorization": token},
                     json={"new_password": "brand-new-pass"})
    assert r1.status_code == 403
    # with CSRF -> accepted
    r2 = client.post("/profile", headers={"Authorization": token, "X-CSRF-Token": csrf},
                     json={"new_password": "brand-new-pass"})
    assert r2.status_code == 200


def test_login_csrf(client):
    # login hands back a per-session CSRF token used to guard state-changing POSTs
    _, token, csrf = login(client)
    assert csrf and len(csrf) >= 20


def test_authorization(client):
    # non-admin user cannot read arbitrary customer records
    _, atoken, _ = login(client, "alice", "alice-pass")
    assert client.post("/fetch/customer", headers={"Authorization": atoken},
                       json={"id": 1}).status_code == 403
    # admin can
    _, token, _ = login(client, "admin", "admin123")
    assert client.post("/fetch/customer", headers={"Authorization": token},
                       json={"id": 1}).status_code == 200


def test_no_cache(client):
    _, token, _ = login(client)
    r = client.get("/get/1", headers={"Authorization": token})
    assert r.headers.get("Cache-Control") == "no-store"
