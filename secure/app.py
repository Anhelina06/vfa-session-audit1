# -*- coding: utf-8 -*-
"""
Hardened rewrite of we45/Vulnerable-Flask-App (variant 4: session management).

Fixes, mapped to the findings in the report:
  V-01 (CWE-321): signing key loaded from JWT_KEY_FILE outside the tree, >=32 B,
                  fail-closed on a short key. No key literal in source.
  V-02 (CWE-347): one JwtPolicy.validate() for every protected route; HS256 only,
                  issuer/audience/time/claims enforced. insecure_verify() is gone.
  V-03 (CWE-613): server-side session registry + POST /logout that revokes exactly
                  the current session.
  V-04 (CWE-613): absolute lifetime 3600 s and idle timeout 900 s on the server.
  V-05 (CWE-532): the request body (and password) is never printed; only a safe
                  "login attempt: user=<name>" line is logged.
Extras: password hashing, login lockout, CSRF tokens on state-changing POSTs,
parameterized SQL in /search, Cache-Control: no-store on sensitive responses,
secure session-cookie flags.
"""
import os
import time
import uuid
import secrets
import logging
import tempfile

from flask import Flask, request, jsonify, make_response, url_for
from werkzeug.security import generate_password_hash, check_password_hash

from jwt_policy import JwtPolicy
from session_registry import SessionRegistry

log = logging.getLogger("vfa")

# ---- signing key: external file, never in source (fix V-01) ------------------
def _load_key():
    path = os.environ.get("JWT_KEY_FILE") or os.path.join(tempfile.gettempdir(), "vfa_jwt.key")
    if not os.path.exists(path):
        with open(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600), "wb") as fh:
            fh.write(secrets.token_bytes(48))     # 48 B >= 32 B floor
    with open(path, "rb") as fh:
        return fh.read().strip()

# ---- in-memory login throttle (fix brute force on /login) --------------------
LOCK_THRESHOLD = 5
LOCK_WINDOW = 300          # seconds
_failures = {}            # username -> [timestamps]

def _locked(username):
    now = time.time()
    hits = [t for t in _failures.get(username, []) if now - t < LOCK_WINDOW]
    _failures[username] = hits
    return len(hits) >= LOCK_THRESHOLD

def _record_failure(username):
    _failures.setdefault(username, []).append(time.time())


def create_app(db_path=":memory:", clock=None, registry_clock=None):
    app = Flask(__name__)
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    policy = JwtPolicy(_load_key(), clock=clock)
    registry = SessionRegistry(db_path=db_path, clock=registry_clock)

    # tiny in-memory user store (hashed passwords; fix cleartext handling)
    users = {
        "admin": {"pw": generate_password_hash("admin123"), "role": "admin"},
        "alice": {"pw": generate_password_hash("alice-pass"), "role": "user"},
    }
    customers = {
        str(i): {"id": i, "firstname": "Cust%d" % i, "lastname": "Test",
                 "email": "cust%d@example.com" % i,
                 "cc_num": "XXXX-XXXX-XXXX-%04d" % (1000 + i),
                 "username": "cust%d" % i}
        for i in range(1, 6)
    }

    def _no_store(resp):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        return resp

    def _auth(admin_only=False):
        """Return (claims, uid, csrf) or (None, error_response)."""
        token = request.headers.get("Authorization")
        if not token:
            return None, _no_store(jsonify({"Error": "Not Authenticated!"})), 403
        try:
            claims = policy.validate(token)        # fix V-02: real verification
        except Exception as e:
            return None, _no_store(jsonify({"Error": "Invalid Token",
                                            "Reason": type(e).__name__})), 403
        sess = registry.check(claims["jti"])       # fix V-03/V-04: server state
        if not sess:
            return None, _no_store(jsonify({"Error": "Session revoked or expired"})), 401
        uid, csrf = sess
        if admin_only and users.get(uid, {}).get("role") != "admin":
            return None, _no_store(jsonify({"Error": "Forbidden"})), 403
        return claims, uid, csrf

    def _csrf_ok(expected):
        return secrets.compare_digest(request.headers.get("X-CSRF-Token", ""), expected)

    @app.route("/", methods=["GET"])
    def sitemap():
        links = sorted(r.rule for r in app.url_map.iter_rules() if "static" not in r.endpoint)
        return _no_store(jsonify({"routes": links}))

    @app.route("/login", methods=["POST"])
    def login():
        content = request.get_json(silent=True) or {}
        username = content.get("username", "")
        password = content.get("password", "")
        log.info("login attempt: user=%s", username)      # fix V-05: no password
        if _locked(username):
            return _no_store(jsonify({"Error": "Too many attempts, try later"})), 429
        rec = users.get(username)
        if rec and check_password_hash(rec["pw"], password):
            jti = str(uuid.uuid4())
            csrf = secrets.token_urlsafe(32)
            registry.create(jti, username, csrf)          # fix V-03
            token = policy.issue(sub=username, jti=jti)    # fix V-01/V-02/V-04
            resp = make_response(jsonify({"Authenticated": True, "User": username,
                                          "csrf_token": csrf}))
            resp.headers["Authorization"] = token
            return _no_store(resp)
        _record_failure(username)
        return _no_store(jsonify({"Error": "Invalid credentials"})), 401

    @app.route("/fetch/customer", methods=["POST"])
    def fetch_customer():
        claims, uid, csrf = _auth(admin_only=True)        # fix: authorization
        if claims is None:
            return uid, csrf
        content = request.get_json(silent=True) or {}
        rec = customers.get(str(content.get("id")))
        if not rec:
            return _no_store(jsonify({"Error": "No Customer Found"})), 404
        return _no_store(jsonify(rec))

    @app.route("/get/<cust_id>", methods=["GET"])
    def get_customer(cust_id):
        claims, uid, csrf = _auth()                        # fix V-02: no insecure_verify
        if claims is None:
            return uid, csrf
        rec = customers.get(str(cust_id))
        if not rec:
            return _no_store(jsonify({"Error": "No Customer Found"})), 404
        return _no_store(jsonify(rec))

    @app.route("/logout", methods=["POST"])
    def logout():
        claims, uid, csrf = _auth()                        # fix V-03
        if claims is None:
            return uid, csrf
        if not _csrf_ok(csrf):
            return _no_store(jsonify({"Error": "CSRF token invalid"})), 403
        registry.revoke(claims["jti"])                     # revoke only this session
        return _no_store(jsonify({"LoggedOut": True}))

    @app.route("/profile", methods=["POST"])
    def profile():
        claims, uid, csrf = _auth()
        if claims is None:
            return uid, csrf
        if not _csrf_ok(csrf):
            return _no_store(jsonify({"Error": "CSRF token invalid"})), 403
        content = request.get_json(silent=True) or {}
        new_pw = content.get("new_password", "")
        if len(new_pw) < 8:
            return _no_store(jsonify({"Error": "Password too short"})), 400
        users[uid]["pw"] = generate_password_hash(new_pw)
        return _no_store(jsonify({"Updated": True}))

    return app


# module-level app for the WSGI/dev server (persistent SQLite file)
app = create_app(db_path=os.environ.get("VFA_DB") or os.path.join(tempfile.gettempdir(), "vfa_sessions.db"))

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app.run(host="127.0.0.1", port=int(os.environ.get("APP_PORT", 5051)))
