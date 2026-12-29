"""JWT issuance and validation. Only PyJWT's UTC clock is used at runtime."""

import os
import time
from pathlib import Path
import jwt

ALGO = "HS256"
ISSUER = "vulnerable-flask-app"
AUDIENCE = "vfa-clients"
ABSOLUTE_TTL = 3600
LEEWAY = 0
REQUIRED = ("iss", "aud", "sub", "jti", "iat", "nbf", "exp")


def load_key():
    name = os.environ.get("JWT_KEY_FILE")
    if not name:
        raise RuntimeError("JWT_KEY_FILE is required")
    try:
        return Path(name).read_bytes()
    except OSError as error:
        raise RuntimeError("Cannot read JWT_KEY_FILE") from error


def approved_algorithm(value):
    if value != ALGO:
        raise jwt.InvalidAlgorithmError("Algorithm rejected")
    return ALGO


class JwtPolicy:
    def __init__(self, key):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("Signing key requires at least 32 bytes")
        self._key = key

    def issue(self, sub, jti):
        now = int(time.time())
        claims = dict(
            iss=ISSUER,
            aud=AUDIENCE,
            sub=str(sub),
            jti=jti,
            iat=now,
            nbf=now,
            exp=now + ABSOLUTE_TTL,
        )
        return jwt.encode(claims, self._key, algorithm=ALGO)

    def validate(self, token):
        # The header can only cause rejection. The allow-list is local.
        approved_algorithm(jwt.get_unverified_header(token).get("alg"))
        data = jwt.decode(
            token,
            self._key,
            algorithms=[ALGO],
            issuer=ISSUER,
            audience=AUDIENCE,
            leeway=LEEWAY,
            options={
                "require": list(REQUIRED),
                "strict_aud": True,
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_nbf": True,
            },
        )
        if (
            not data["sub"]
            or not data["jti"]
            or any(type(data[k]) is not int for k in ("exp", "nbf", "iat"))
            or data["exp"] - data["iat"] != ABSOLUTE_TTL
            or data["nbf"] != data["iat"]
        ):
            raise jwt.InvalidTokenError("Unexpected session claims")
        return data
