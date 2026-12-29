import logging
from freezegun import freeze_time
from conftest import login
from app.session_registry import ActiveSession, digest, current


def test_random_tokens(client):
    first, second = login(client), login(client)
    assert first["X-CSRF-Token"] != second["X-CSRF-Token"]


def test_only_digest_stored(site, client):
    h = login(client)
    c = site.extensions["jwt_policy"].validate(h["Authorization"])
    with site.app_context():
        row = ActiveSession.query.one()
        assert row.sid_hash == digest(c["jti"])
        assert row.csrf_hash == digest(h["X-CSRF-Token"])


def test_rotation_invalidates_old(site, client):
    h = login(client)
    c = site.extensions["jwt_policy"].validate(h["Authorization"])
    assert client.post("/logout", headers=h).status_code == 200
    login(client)
    with site.app_context():
        assert current(c) is None and ActiveSession.query.count() == 1


def test_logout_revokes(client, site):
    h = login(client)
    assert client.post("/logout", headers=h).json["LoggedOut"]
    with site.app_context():
        assert not ActiveSession.query.first()


def test_idle_expiry(client, site):
    with freeze_time("2026-12-29 09:00:00") as clock:
        h = login(client)
        clock.tick(901)
        assert client.get("/get/1", headers=h).status_code == 401
        with site.app_context():
            assert ActiveSession.query.count() == 0


def test_absolute_expiry(client, site):
    with freeze_time("2026-12-29 09:00:00") as clock:
        h = login(client)
        claims = site.extensions["jwt_policy"].validate(h["Authorization"])
        for step in [800, 800, 800, 800, 399]:
            clock.tick(step)
            assert client.get("/get/1", headers=h).status_code == 200
        clock.tick(1)
        with site.app_context():
            assert current(claims) is None


def test_csrf_bound_to_session(client):
    a, b = login(client), login(client)
    assert a["X-CSRF-Token"] != b["X-CSRF-Token"]
    b["X-CSRF-Token"] = a["X-CSRF-Token"]
    assert client.post("/logout", headers=b).status_code == 403


def test_unknown_token(client):
    assert client.get("/get/1").status_code == 401


def test_password_not_written_to_stdout(client, capsys, caplog, site):
    with caplog.at_level(logging.INFO):
        h = login(client)
    out = capsys.readouterr()
    assert "login_ok" in caplog.text
    for item in [site.credentials["owner"], *h.values()]:
        assert all(item not in dest for dest in (out.out, out.err, caplog.text))
    print("stdout, stderr, app log: password, JWT and CSRF absent. Login event present.")
