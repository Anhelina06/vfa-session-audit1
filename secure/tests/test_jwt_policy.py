# -*- coding: utf-8 -*-
"""Unit tests for the JWT policy and session registry (tests 9-16)."""
import os, sys, uuid, datetime
import pytest, jwt

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from jwt_policy import JwtPolicy, WeakKeyError, AUDIENCE, ISSUER, ALGO  # noqa: E402
from session_registry import SessionRegistry  # noqa: E402

KEY = b"k" * 48  # >= 32 bytes


class FakeClock(object):
    def __init__(self, t): self.t = t
    def __call__(self): return datetime.datetime.fromtimestamp(self.t, datetime.timezone.utc)
    def advance(self, s): self.t += s


def test_issue_and_validate():
    p = JwtPolicy(KEY)
    tok = p.issue(sub="admin", jti=str(uuid.uuid4()))
    claims = p.validate(tok)
    assert claims["sub"] == "admin" and claims["iss"] == ISSUER and claims["aud"] == AUDIENCE
    assert claims["exp"] - claims["iat"] == 3600


def test_absolute_timeout_is_enforced_at_3600_seconds():
    clk = FakeClock(1_000_000)
    p = JwtPolicy(KEY, clock=clk)
    tok = p.issue(sub="admin", jti="j")
    p2 = JwtPolicy(KEY, clock=lambda: datetime.datetime.fromtimestamp(1_000_000 + 3601, datetime.timezone.utc))
    with pytest.raises(jwt.ExpiredSignatureError):
        p2.validate(tok)


def test_idle_timeout_is_enforced_at_900_seconds():
    clk = type("C", (), {"t": 1_000_000.0})()
    reg = SessionRegistry(clock=lambda: clk.t)
    reg.create("alive", "admin", "csrf")
    reg.create("idle", "admin", "csrf")
    clk.t += 900
    assert reg.check("alive") is not None       # exactly 900 s: still inside window
    clk.t += 1                                   # 'idle' now 901 s since last seen
    assert reg.check("idle") is None            # idle timeout fired


def test_logout_revokes_only_selected_session():
    reg = SessionRegistry()
    reg.create("jA", "admin", "csrfA")
    reg.create("jB", "admin", "csrfB")
    reg.revoke("jA")
    assert reg.check("jA") is None
    assert reg.check("jB") is not None          # the other session survives


def test_missing_required_claim_is_rejected():
    # hand-craft a token missing jti/sub
    import jwt as pyjwt
    now = datetime.datetime.now(datetime.timezone.utc)
    tok = pyjwt.encode({"iss": ISSUER, "aud": AUDIENCE, "iat": now, "nbf": now,
                        "exp": now + datetime.timedelta(seconds=60)}, KEY, algorithm=ALGO)
    with pytest.raises(pyjwt.MissingRequiredClaimError):
        JwtPolicy(KEY).validate(tok)


def test_tampered_signature_is_rejected():
    # structurally valid token signed with the WRONG key -> signature mismatch
    now = datetime.datetime.now(datetime.timezone.utc)
    forged = jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": "admin", "jti": "j",
                         "iat": now, "nbf": now, "exp": now + datetime.timedelta(seconds=60)},
                        b"x" * 48, algorithm=ALGO)
    with pytest.raises(jwt.InvalidSignatureError):
        JwtPolicy(KEY).validate(forged)


def test_wrong_audience_is_rejected():
    import jwt as pyjwt
    now = datetime.datetime.now(datetime.timezone.utc)
    tok = pyjwt.encode({"iss": ISSUER, "aud": "someone-else", "sub": "a", "jti": "j",
                        "iat": now, "nbf": now, "exp": now + datetime.timedelta(seconds=60)},
                       KEY, algorithm=ALGO)
    with pytest.raises(pyjwt.InvalidAudienceError):
        JwtPolicy(KEY).validate(tok)


def test_wrong_key_length_fails_closed():
    with pytest.raises(WeakKeyError):
        JwtPolicy(b"short")                      # < 32 bytes -> refuse to operate
