import secrets
from app.app import create_app, setup_users, db
from app.session_registry import Failure
from conftest import login
import pytest


def test_registered_account_persists(site, client, tmp_path):
    password = secrets.token_urlsafe(24)
    data = dict(username="new-user", password=password)
    assert client.post("/register/user", json=data).status_code == 200
    assert client.post("/register/user", json=data).status_code == 409
    other = create_app(tmp_path / "site.db")
    assert other.test_client().post("/login", json=data).status_code == 200
    with other.app_context():
        db.session.remove()
        db.engine.dispose()


def test_no_second_admin(site):
    with site.app_context():
        with pytest.raises(RuntimeError):
            setup_users("secondary", secrets.token_urlsafe(24))


def test_upload_requires_file(client):
    for path in ["/yaml_hammer", "/xxe_uploader"]:
        assert client.post(path).status_code == 400


def test_missing_registration_information(client):
    assert client.post("/register/user", json={}).status_code == 400


def test_profile_requires_distinct_password(client, site):
    p = site.credentials["owner"]
    assert (
        client.post(
            "/profile", headers=login(client), json={"old_password": p, "new_password": p}
        ).status_code
        == 400
    )


def test_generic_login_error_and_counter(client, site):
    name = "unregistered"
    response = client.post(
        "/login", json={"username": name, "password": secrets.token_urlsafe(24)}
    )
    assert response.status_code == 401 and "Authorization" not in response.headers
    assert name not in response.get_data(as_text=True)
    with site.app_context():
        assert Failure.query.count() == 1
