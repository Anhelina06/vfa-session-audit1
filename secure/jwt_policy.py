# -*- coding: utf-8 -*-
"""
Secure JWT policy (fix for V-01, V-02, V-04).

A single place that issues and validates tokens so that one route can never
"only decode payload" while another verifies the signature. Compare with the
original app.py, where verify_jwt() enforced a signature but insecure_verify()
called jwt.decode(token, verify=False).

Controls:
  * HS256 only; algorithms is pinned, so alg=none and alg confusion are rejected.
  * Mandatory claims: iss, aud, iat, nbf, exp, sub, jti.
  * Fixed issuer and audience.
  * Absolute lifetime exp - iat == 3600 s (was 14400 s / 4 h).
  * Signing key comes from outside the source tree and must be >= 32 bytes,
    otherwise the policy fails closed (raises) instead of signing weakly.
"""
import datetime
import jwt  # PyJWT 2.x

ALGO = "HS256"
ISSUER = "vulnerable-flask-app"
AUDIENCE = "vfa-clients"
ABSOLUTE_TTL = 3600          # seconds; was 14400 in the original
MIN_KEY_BYTES = 32           # HS256 key floor
LEEWAY = 10                  # clock skew tolerance (seconds)
REQUIRED_CLAIMS = ["iss", "aud", "iat", "nbf", "exp", "sub", "jti"]


class WeakKeyError(ValueError):
    """Raised when the signing key is too short (fail-closed)."""


class JwtPolicy(object):
    def __init__(self, key, clock=None):
        if key is None or len(key) < MIN_KEY_BYTES:
            raise WeakKeyError(
                "signing key must be >= %d bytes (got %d)"
                % (MIN_KEY_BYTES, 0 if key is None else len(key))
            )
        self._key = key
        # clock() -> aware/naive UTC datetime; injectable so timeout tests do
        # not have to sleep for an hour.
        self._clock = clock or (lambda: datetime.datetime.now(datetime.timezone.utc))

    def issue(self, sub, jti):
        now = self._clock()
        payload = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": str(sub),
            "jti": str(jti),
            "iat": now,
            "nbf": now,
            "exp": now + datetime.timedelta(seconds=ABSOLUTE_TTL),
        }
        return jwt.encode(payload, self._key, algorithm=ALGO)

    def validate(self, token):
        """Return claims dict or raise jwt.PyJWTError. Signature, algorithm,
        issuer, audience, time window and required claims are all enforced."""
        return jwt.decode(
            token,
            self._key,
            algorithms=[ALGO],              # alg=none / RS->HS confusion rejected
            issuer=ISSUER,
            audience=AUDIENCE,
            leeway=LEEWAY,
            options={"require": REQUIRED_CLAIMS,
                     "verify_signature": True,
                     "verify_exp": True,
                     "verify_nbf": True,
                     "verify_iat": True,
                     "verify_aud": True,
                     "verify_iss": True},
        )
