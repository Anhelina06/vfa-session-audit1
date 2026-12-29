import secrets
from conftest import login
from app.session_registry import ActiveSession


def test_cookie_flags(site):
    assert site.config["SESSION_COOKIE_HTTPONLY"] and site.config["SESSION_COOKIE_SECURE"]
    assert site.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_login_rotation(client):
    assert login(client)["Authorization"] != login(client)["Authorization"]


def test_logout_method_and_csrf(client):
    h = login(client)
    del h["X-CSRF-Token"]
    assert client.get("/logout").status_code == 405
    assert client.post("/logout", headers=h).status_code == 403


def test_logout_revocation(client, site):
    h = login(client)
    assert client.post("/logout", headers=h).status_code == 200
    with site.app_context():
        assert ActiveSession.query.count() == 0


def test_profile_csrf(client, site):
    h = login(client)
    form = dict(
        old_password=site.credentials["owner"], new_password=secrets.token_urlsafe(24)
    )
    assert (
        client.post(
            "/profile", headers={"Authorization": h["Authorization"]}, json=form
        ).status_code
        == 403
    )
    assert client.post("/profile", headers=h, json=form).status_code == 200


def test_login_csrf(client):
    assert len(login(client)["X-CSRF-Token"]) >= 32


def test_authorization(client):
    for role, status in [("member", 403), ("owner", 200)]:
        assert (
            client.post(
                "/fetch/customer", headers=login(client, role), json={"id": 1}
            ).status_code
            == status
        )


def test_no_cache(client):
    r = client.get("/get/1", headers=login(client))
    assert r.headers["Cache-Control"] == "no-store"
    assert "cc_num" not in r.json and "password" not in r.json
