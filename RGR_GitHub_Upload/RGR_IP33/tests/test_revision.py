import secrets
import jwt
import pytest
from freezegun import freeze_time
from app.app import create_app, db
from app.session_registry import ActiveSession, LOCK_THRESHOLD, record_failure, locked
from app.jwt_policy import JwtPolicy
from conftest import login


def test_no_key_configuration(monkeypatch):
    monkeypatch.delenv("JWT_KEY_FILE")
    with pytest.raises(RuntimeError, match="is required"):
        create_app()


def test_no_key_file(key_file):
    key_file.unlink()
    with pytest.raises(RuntimeError, match="Cannot read"):
        create_app()
    assert not key_file.exists()


def test_short_file(key_file):
    key_file.write_bytes(secrets.token_bytes(31))
    with pytest.raises(ValueError, match="32 bytes"):
        create_app()


def test_admin_access_only(client):
    for name, status in [("member", 403), ("owner", 200)]:
        assert client.get("/get/1", headers=login(client, name)).status_code == status


def test_password_requires_current(client):
    h = login(client)
    assert (
        client.post(
            "/profile", headers=h, json={"new_password": secrets.token_urlsafe(24)}
        ).status_code
        == 403
    )


def test_password_change_ends_all_own_sessions(client, site):
    h = login(client)
    login(client)
    other = login(client, "member")
    replacement = secrets.token_urlsafe(24)
    result = client.post(
        "/profile",
        headers=h,
        json=dict(old_password=site.credentials["owner"], new_password=replacement),
    )
    assert result.status_code == 200
    with site.app_context():
        assert ActiveSession.query.one().uid == 2
    assert client.post("/logout", headers=other).status_code == 200
    site.credentials["owner"] = replacement
    assert login(client)


def test_none_excluded_by_algorithm_policy(key_file):
    from unittest.mock import patch

    p = JwtPolicy(key_file.read_bytes())
    with patch("app.jwt_policy.jwt.decode", wraps=jwt.decode) as decode:
        p.validate(p.issue("1", "example"))
    options = decode.call_args.kwargs
    assert options["algorithms"] == ["HS256"]
    assert "none" not in options["algorithms"]
    assert options["options"]["verify_signature"] is True


def test_registry_contents(site, client):
    h = login(client)
    with site.app_context():
        row = ActiveSession.query.one()
        serialized = repr([getattr(row, c.name) for c in row.__table__.columns])
        assert all(v not in serialized for v in h.values())


def test_throttle_state_without_login_requests(site):
    with site.app_context(), freeze_time("2026-12-29 09:00:00") as clock:
        for _ in range(LOCK_THRESHOLD - 1):
            record_failure("member")
        assert not locked("member")
        record_failure("member")
        db.session.commit()
        assert locked("member") and not locked("owner")
        clock.tick(299)
        assert locked("member")
        clock.tick(1)
        assert not locked("member")
