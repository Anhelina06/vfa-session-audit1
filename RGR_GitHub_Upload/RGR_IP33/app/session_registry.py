"""Session records and login limits in the same transaction as the User."""

import hashlib
import secrets
import time
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import delete, select, update, func
from .jwt_policy import ABSOLUTE_TTL

db = SQLAlchemy()
IDLE_TIMEOUT = 900
LOCK_THRESHOLD = 5
LOCK_WINDOW = 300


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ActiveSession(db.Model):
    __tablename__ = "sessions"
    sid_hash = db.Column(db.String(64), primary_key=True)
    uid = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    csrf_hash = db.Column(db.String(64), nullable=False)
    issued = db.Column(db.Integer, nullable=False)
    seen = db.Column(db.Integer, nullable=False)


class Failure(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    account = db.Column(db.String(64), nullable=False, index=True)
    stamp = db.Column(db.Integer, nullable=False, index=True)


def start(uid, policy):
    jti, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    token = policy.issue(uid, jti)
    now = policy.validate(token)["iat"]
    db.session.add(
        ActiveSession(
            sid_hash=digest(jti), uid=uid, csrf_hash=digest(csrf), issued=now, seen=now
        )
    )
    return token, csrf


def current(claims):
    row = db.session.get(ActiveSession, digest(claims["jti"]))
    if row is None or str(row.uid) != claims["sub"] or row.issued != claims["iat"]:
        return None
    now = int(time.time())
    if not (
        row.seen <= now < row.issued + ABSOLUTE_TTL and now - row.seen <= IDLE_TIMEOUT
    ):
        db.session.delete(row)
        db.session.commit()
        return None
    return row


def touch(row):
    now = int(time.time())
    result = db.session.execute(
        update(ActiveSession)
        .where(
            ActiveSession.sid_hash == row.sid_hash,
            ActiveSession.issued > now - ABSOLUTE_TTL,
            ActiveSession.seen >= now - IDLE_TIMEOUT,
            ActiveSession.seen <= now,
        )
        .values(seen=now)
    )
    db.session.commit()
    return result.rowcount == 1


def revoke_all(uid):
    db.session.execute(delete(ActiveSession).where(ActiveSession.uid == uid))


def cleanup():
    now = int(time.time())
    db.session.execute(delete(Failure).where(Failure.stamp <= now - LOCK_WINDOW))
    db.session.execute(
        delete(ActiveSession).where(
            (ActiveSession.issued <= now - ABSOLUTE_TTL)
            | (ActiveSession.seen < now - IDLE_TIMEOUT)
        )
    )


def locked(name):
    count = db.session.scalar(
        select(func.count())
        .select_from(Failure)
        .where(
            Failure.account == digest(name),
            Failure.stamp > int(time.time()) - LOCK_WINDOW,
        )
    )
    return count >= LOCK_THRESHOLD


def record_failure(name):
    db.session.add(Failure(account=digest(name), stamp=int(time.time())))


def reset_limit(name):
    db.session.execute(delete(Failure).where(Failure.account == digest(name)))
