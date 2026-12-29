import secrets
import pytest
from app.app import create_app, setup_users, db, User
from werkzeug.security import generate_password_hash


@pytest.fixture(autouse=True)
def key_file(tmp_path, monkeypatch):
    path = tmp_path / "unit.key"
    path.write_bytes(secrets.token_bytes(48))
    monkeypatch.setenv("JWT_KEY_FILE", str(path))
    return path


@pytest.fixture
def site(tmp_path):
    instance = create_app(tmp_path / "site.db")
    instance.config["TESTING"] = True
    instance.credentials = {u: secrets.token_urlsafe(24) for u in ("owner", "member")}
    with instance.app_context():
        setup_users("owner", instance.credentials["owner"])
        db.session.add(
            User(
                username="member",
                password=generate_password_hash(instance.credentials["member"]),
            )
        )
        db.session.commit()
    yield instance
    with instance.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(site):
    return site.test_client()


def login(client, name="owner"):
    resp = client.post(
        "/login", json=dict(username=name, password=client.application.credentials[name])
    )
    assert resp.status_code == 200
    return {
        "Authorization": resp.headers["Authorization"],
        "X-CSRF-Token": resp.json["csrf_token"],
    }
