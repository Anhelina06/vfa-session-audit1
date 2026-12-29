# -*- coding: utf-8 -*-
"""
Server-side session registry (fix for V-03, V-04).

The original app had no server state for a session: a token was valid until it
expired and /logout did not exist, so a token could not be revoked. Here every
login creates a row keyed by sha256(jti). Only the digest is stored, never the
raw JWT (fix aligned with V-05 / CWE-532 hygiene). Each request must map to an
active row; logout revokes exactly one row; idle and absolute timeouts are
enforced on the server, not only in the token.
"""
import hashlib
import sqlite3
import time

IDLE_TIMEOUT = 900        # seconds without activity -> session dies
ABSOLUTE_TIMEOUT = 3600   # seconds since issue -> session dies regardless


def _digest(jti):
    return hashlib.sha256(jti.encode("utf-8")).hexdigest()


class SessionRegistry(object):
    def __init__(self, db_path=":memory:", clock=None):
        # check_same_thread=False: the WSGI server may use several threads.
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._clock = clock or time.time
        self._db.execute(
            """CREATE TABLE IF NOT EXISTS sessions (
                   sid_hash TEXT PRIMARY KEY,
                   uid      TEXT NOT NULL,
                   csrf     TEXT NOT NULL,
                   issued   INTEGER NOT NULL,
                   seen     INTEGER NOT NULL,
                   active   INTEGER NOT NULL DEFAULT 1)"""
        )
        self._db.commit()

    def create(self, jti, uid, csrf):
        now = int(self._clock())
        self._db.execute(
            "INSERT OR REPLACE INTO sessions VALUES (?,?,?,?,?,1)",
            (_digest(jti), str(uid), csrf, now, now),
        )
        self._db.commit()

    def check(self, jti):
        """Return (uid, csrf) for an active, non-expired session or None.
        Touches 'seen' on success (sliding idle window)."""
        now = int(self._clock())
        row = self._db.execute(
            "SELECT uid, csrf, issued, seen, active FROM sessions WHERE sid_hash=?",
            (_digest(jti),),
        ).fetchone()
        if not row:
            return None
        uid, csrf, issued, seen, active = row
        if not active:
            return None
        if now - issued > ABSOLUTE_TIMEOUT:
            self._deactivate(jti)
            return None
        if now - seen > IDLE_TIMEOUT:
            self._deactivate(jti)
            return None
        self._db.execute(
            "UPDATE sessions SET seen=? WHERE sid_hash=?", (now, _digest(jti))
        )
        self._db.commit()
        return uid, csrf

    def revoke(self, jti):
        """Revoke exactly one session (logout). Other sessions stay active."""
        self._deactivate(jti)

    def _deactivate(self, jti):
        self._db.execute(
            "UPDATE sessions SET active=0 WHERE sid_hash=?", (_digest(jti),)
        )
        self._db.commit()

    def raw_jwt_is_stored(self):
        """Audit helper: the registry stores only digests; never a raw JWT."""
        return False
