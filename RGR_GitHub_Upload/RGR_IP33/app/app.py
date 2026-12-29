"""Defensive port of app/app.py from we45 b6a4f97. Original URL rules retained."""

import os
import secrets
import time
import zipfile
import zlib
from pathlib import Path
from functools import wraps
from xml.etree.ElementTree import ParseError
import jwt
import yaml
from flask import (
    Blueprint,
    Flask,
    abort,
    current_app,
    g,
    jsonify,
    render_template,
    request,
    url_for,
)
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash
from . import session_registry as sessions
from .session_registry import db, digest
from .jwt_policy import JwtPolicy, load_key
from .uploads import read_docx, read_yaml

app = Blueprint("web", __name__, template_folder="templates")


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(256), nullable=False)
    is_admin = db.Column(db.Boolean, nullable=False, default=False)

    def __repr__(self):
        return "<User {0}>".format(self.username)


class Customer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(80))
    last_name = db.Column(db.String(80))
    email = db.Column(db.String(80))
    ccn = db.Column(db.String(4), nullable=True)
    username = db.Column(db.String(80), unique=True)
    password = db.Column(db.String(256))


def setup_users(username, password):
    """Explicit setup in a new database. No default credentials."""
    if db.session.scalar(select(User.id).limit(1)) is not None:
        raise RuntimeError("Database already initialized")
    db.session.add(
        User(username=username, is_admin=True, password=generate_password_hash(password))
    )
    for i in range(1, 6):
        db.session.add(
            Customer(
                first_name="Клієнт",
                last_name=str(i),
                username=f"customer{i}",
                email=f"user{i}@example.test",
            )
        )
    db.session.commit()


def create_app(db_path=None):
    policy = JwtPolicy(load_key())
    site = Flask(__name__, static_folder=None)
    path = db_path or os.environ.get("APP_DB", "instance/report.sqlite3")
    if str(path) != ":memory:":
        path = Path(path).resolve()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    site.config.update(
        SQLALCHEMY_DATABASE_URI="sqlite:///" + str(path),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=1024 * 1024,
        MAX_FORM_PARTS=8,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    db.init_app(site)
    site.extensions["jwt_policy"] = policy
    site.extensions["dummy_hash"] = generate_password_hash(secrets.token_hex(32))
    site.register_blueprint(app)
    with site.app_context():
        db.create_all()

    @site.errorhandler(HTTPException)
    def rejected(error):
        return jsonify(Error=error.name), error.code

    @site.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        return response

    return site


def field(name, minimum=1, maximum=80):
    data = request.get_json(silent=True)
    value = data.get(name) if isinstance(data, dict) else None
    if not isinstance(value, str) or not minimum <= len(value) <= maximum:
        abort(400)
    return value


def authorized(admin=False, csrf=False):
    def decorate(fn):
        @wraps(fn)
        def checked(*args, **kwargs):
            token = request.headers.get("Authorization", "").removeprefix("Bearer ")
            if not token or len(token) > 4096:
                abort(401)
            try:
                claims = current_app.extensions["jwt_policy"].validate(token)
            except jwt.InvalidTokenError:
                abort(401)
            db.session.execute(text("BEGIN IMMEDIATE"))
            row = sessions.current(claims)
            if row is None:
                abort(401)
            g.user = db.session.get(User, row.uid)
            if g.user is None:
                abort(401)
            if admin and not g.user.is_admin:
                abort(403)
            supplied = request.headers.get("X-CSRF-Token", "")
            if csrf and not secrets.compare_digest(row.csrf_hash, digest(supplied)):
                abort(403)
            g.session_row = row
            return fn(*args, **kwargs)

        return checked

    return decorate


def has_no_empty_params(rule):
    default = rule.defaults if rule.defaults is not None else ()
    arguments = rule.arguments if rule.arguments is not None else ()
    return len(default) >= len(arguments)


@app.route("/", methods=["GET"])
def sitemap():
    links = []
    for rule in current_app.url_map.iter_rules():
        if has_no_empty_params(rule):
            url = url_for(rule.endpoint, **(rule.defaults or {}))
            methods = sorted(rule.methods & {"GET", "POST"})
            links.append((url, rule.endpoint, ", ".join(methods)))
    return render_template("index.html", urls=links)


def insert(record):
    db.session.add(record)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        abort(409)
    return jsonify(Created=True), 200


@app.route("/register/user", methods=["POST"])
def reg_customer():
    username = field("username")
    password = field("password", 12, 256)
    return insert(User(username=username, password=generate_password_hash(password)))


@app.route("/register/customer", methods=["POST"])
@authorized(admin=True, csrf=True)
def reg_user():
    customer = Customer(
        username=field("username"),
        first_name=field("first_name"),
        last_name=field("last_name"),
        email=field("email"),
        password=generate_password_hash(field("password", 12, 256)),
        ccn=field("ccn", 4, 24)[-4:],
    )
    g.session_row.seen = int(time.time())
    return insert(customer)


@app.route("/login", methods=["POST"])
def login():
    username = field("username")
    password = field("password", 1, 256)
    db.session.execute(text("BEGIN IMMEDIATE"))
    sessions.cleanup()
    if sessions.locked(username):
        db.session.commit()
        return jsonify(Error="Login temporarily limited"), 429
    user = db.session.scalar(select(User).filter_by(username=username))
    target = user.password if user else current_app.extensions["dummy_hash"]
    valid = check_password_hash(target, password)
    if not user or not valid:
        sessions.record_failure(username)
        db.session.commit()
        current_app.logger.info("login_denied")
        abort(401)
    sessions.reset_limit(username)
    token, csrf = sessions.start(user.id, current_app.extensions["jwt_policy"])
    db.session.commit()
    current_app.logger.info("login_ok")
    resp = jsonify(Authenticated=True, User=username, csrf_token=csrf)
    resp.headers["Authorization"] = token
    return resp


def card(value):
    if (
        type(value) not in (str, int)
        or not str(value).isascii()
        or not str(value).isdigit()
    ):
        abort(400)
    if len(str(value)) > 9 or int(value) < 1:
        abort(400)
    item = db.session.get(Customer, int(value))
    if item is None:
        abort(404)
    result = dict(
        id=item.id,
        firstname=item.first_name,
        lastname=item.last_name,
        email=item.email,
        username=item.username,
    )
    if not sessions.touch(g.session_row):
        abort(401)
    return jsonify(result), 200


@app.route("/fetch/customer", methods=["POST"])
@authorized(admin=True)
def fetch_customer():
    data = request.get_json(silent=True)
    return card(data.get("id") if isinstance(data, dict) else None)


@app.route("/get/<cust_id>", methods=["GET"])
@authorized(admin=True)
def get_customer(cust_id):
    return card(cust_id)


@app.route("/search", methods=["POST"])
@authorized(admin=True)
def search_customer():
    search_term = field("search")
    stmt = select(Customer.first_name, Customer.last_name, Customer.username)
    rows = db.session.execute(stmt.where(Customer.username == search_term))
    results = [list(row) for row in rows]
    if not sessions.touch(g.session_row):
        abort(401)
    return jsonify(results), 200


@app.route("/xxe")
def index():
    return render_template("test.html")


def upload(reader):
    file = request.files.get("file")
    if file is None:
        abort(400)
    try:
        value = reader(file.read())
    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeError,
        zipfile.BadZipFile,
        RuntimeError,
        zlib.error,
        ParseError,
        yaml.YAMLError,
        EOFError,
    ):
        abort(400)
    return render_template("view.html", name=value)


@app.route("/xxe_uploader", methods=["GET", "POST"])
def hello():
    if request.method == "GET":
        return index()
    return upload(read_docx)


@app.route("/yaml")
def yaml_upload():
    return render_template("yaml_test.html")


@app.route("/yaml_hammer", methods=["POST"])
def yaml_hammer():
    return upload(read_yaml)


@app.route("/logout", methods=["POST"])
@authorized(csrf=True)
def logout():
    db.session.delete(g.session_row)
    db.session.commit()
    return jsonify(LoggedOut=True)


@app.route("/profile", methods=["POST"])
@authorized(csrf=True)
def profile():
    payload = request.get_json(silent=True)
    old = payload.get("old_password") if isinstance(payload, dict) else None
    if (
        not isinstance(old, str)
        or len(old) > 256
        or not check_password_hash(g.user.password, old)
    ):
        abort(403)
    new = field("new_password", 12, 256)
    if old == new:
        abort(400)
    g.user.password = generate_password_hash(new)
    sessions.revoke_all(g.user.id)
    db.session.commit()
    return jsonify(Updated=True)
