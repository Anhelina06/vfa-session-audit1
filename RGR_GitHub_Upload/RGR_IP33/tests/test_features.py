import io
import json
import secrets
import zipfile
from pathlib import Path
import jwt
import pytest
from freezegun import freeze_time
from app.app import User, Customer, create_app, db
from app.jwt_policy import approved_algorithm
from app.session_registry import record_failure, LOCK_THRESHOLD
from conftest import login


def test_algorithm_guard_rejects_none():
    assert approved_algorithm("HS256") == "HS256"
    with pytest.raises(jwt.InvalidAlgorithmError):
        approved_algorithm("none")


def test_limited_login_and_window_reset(client, site):
    # Prepare the counter in a test database. Use only correct local credentials.
    with freeze_time("2026-12-29T10:00:00Z") as clock:
        with site.app_context():
            for _ in range(LOCK_THRESHOLD):
                record_failure("owner")
            db.session.commit()
        clock.tick(299)
        resp = client.post(
            "/login", json={"username": "owner", "password": site.credentials["owner"]}
        )
        assert resp.status_code == 429 and "Authorization" not in resp.headers
        clock.tick(1)
        assert login(client)
        print("fixture=5, t=299 status=429, t=300 status=200")


def test_expiry_at_application_level(client):
    with freeze_time("2026-12-29T10:00:00Z") as clock:
        h = login(client)
        for dt in (800, 800, 800, 800, 399):
            clock.tick(dt)
            assert client.get("/get/1", headers=h).status_code == 200
        clock.tick(1)
        assert client.get("/get/1", headers=h).status_code == 401
        print("Active session: t=3599 status=200, t=3600 status=401")


def test_persistent_account_change(client, site, tmp_path):
    from werkzeug.security import check_password_hash

    h = login(client)
    new = secrets.token_urlsafe(24)
    response = client.post(
        "/profile",
        headers=h,
        json={"old_password": site.credentials["owner"], "new_password": new},
    )
    assert response.status_code == 200
    second = create_app(tmp_path / "site.db")
    with second.app_context():
        assert check_password_hash(db.session.get(User, 1).password, new)
        assert db.session.get(User, 1).password != new
        db.session.remove()
        db.engine.dispose()


def test_existing_routes_preserved(site):
    here = Path(__file__).resolve().parents[1]
    original = json.loads((here / "changes/routes.json").read_text())["original"]
    actual = {
        r.rule: sorted(r.methods & {"GET", "POST"}) for r in site.url_map.iter_rules()
    }
    assert all(actual[path] == methods for path, methods in original.items())
    assert set(actual) - set(original) == {"/logout", "/profile"}
    print(f"original={len(original)} preserved={len(original)} current={len(actual)}")


def test_yaml_document(client):
    r = client.post(
        "/yaml_hammer", data={"file": (io.BytesIO(b"title: report"), "input.yaml")}
    )
    assert r.status_code == 200 and b"report" in r.data


def test_docx_document(client):
    xml = (
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body><w:p><w:r><w:t>sample</w:t></w:r></w:p></w:body></w:document>"
    )
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("word/document.xml", xml)
    data.seek(0)
    r = client.post("/xxe_uploader", data={"file": (data, "example.docx")})
    assert r.status_code == 200 and b"sample" in r.data


def test_card_fields_and_search(client, site):
    h = login(client)
    record = dict(
        username="demo",
        password=secrets.token_urlsafe(24),
        first_name="Ira",
        last_name="Test",
        email="demo@example.test",
        ccn="00001111",
    )
    assert client.post("/register/customer", headers=h, json=record).status_code == 200
    assert client.post("/search", headers=h, json=dict(search="demo")).json == [
        ["Ira", "Test", "demo"]
    ]
    with site.app_context():
        obj = Customer.query.filter_by(username="demo").one()
        assert obj.ccn == "1111" and obj.password != record["password"]
    response = client.get("/get/6", headers=h)
    assert response.status_code == 200
    assert set(response.json) == {"id", "email", "username", "firstname", "lastname"}


def test_missing_customer(client):
    assert client.get("/get/1000", headers=login(client)).status_code == 404


def test_non_admin_search_denied(client):
    r = client.post(
        "/search", headers=login(client, "member"), json=dict(search="customer1")
    )
    assert r.status_code == 403
