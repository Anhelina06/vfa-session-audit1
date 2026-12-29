import secrets
import pytest
import jwt
from freezegun import freeze_time
from app.jwt_policy import JwtPolicy, ISSUER, AUDIENCE, REQUIRED
from app.session_registry import ActiveSession
from conftest import login


@pytest.fixture
def policy(key_file):
    return JwtPolicy(key_file.read_bytes())


def sample(p):
    return p.issue("1", secrets.token_urlsafe(32))


def test_issue_and_validate(policy):
    c = policy.validate(sample(policy))
    assert c["iss"] == ISSUER and c["aud"] == AUDIENCE and c["sub"] == "1"
    assert c["exp"] - c["iat"] == 3600 and set(c) == set(REQUIRED)


def test_absolute_timeout_is_enforced_at_3600_seconds(policy):
    with freeze_time("2026-12-29T10:00:00Z") as clock:
        token = sample(policy)
        clock.tick(3599)
        assert policy.validate(token)["sub"] == "1"
        print("t=3599 VALID")
        for t in (3600, 3601):
            clock.tick(1)
            with pytest.raises(jwt.ExpiredSignatureError):
                policy.validate(token)
            print(f"t={t} ExpiredSignatureError")


def test_idle_timeout_is_enforced_at_900_seconds(client):
    with freeze_time("2026-12-29T10:00:00Z") as clock:
        one, two = login(client), login(client)
        clock.tick(900)
        assert client.get("/get/1", headers=one).status_code == 200
        clock.tick(1)
        assert client.get("/get/1", headers=two).status_code == 401
        print("idle=900 OK, separate session idle=901 DENIED")


def test_logout_revokes_only_selected_session(client, site):
    a, b = login(client), login(client)
    assert client.post("/logout", headers=a).status_code == 200
    with site.app_context():
        assert ActiveSession.query.count() == 1
    assert client.get("/get/1", headers=b).status_code == 200


def test_required_claim_configuration(policy):
    import unittest.mock as m

    with m.patch("app.jwt_policy.jwt.decode", wraps=jwt.decode) as decode:
        policy.validate(sample(policy))
    assert set(decode.call_args.kwargs["options"]["require"]) == {
        "exp",
        "iat",
        "nbf",
        "aud",
        "iss",
        "sub",
        "jti",
    }


def test_tampered_signature_is_rejected(policy):
    # Use a separate, unrelated test installation to verify key separation.
    other = JwtPolicy(secrets.token_bytes(48))
    with pytest.raises(jwt.InvalidSignatureError):
        other.validate(sample(policy))


def test_wrong_audience_is_rejected(policy, monkeypatch):
    token = sample(policy)
    monkeypatch.setattr("app.jwt_policy.AUDIENCE", "alternate-test-service")
    with pytest.raises(jwt.InvalidAudienceError):
        policy.validate(token)


def test_wrong_key_length_fails_closed():
    with pytest.raises(ValueError):
        JwtPolicy(secrets.token_bytes(31))
