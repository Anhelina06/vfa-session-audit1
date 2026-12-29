"""Benign functional checks. A private server is created per test, with no remote target."""

from http.client import HTTPConnection
import json
import secrets
from threading import Thread
import pytest
from werkzeug.serving import make_server


@pytest.fixture
def http(site):
    server = make_server("127.0.0.1", 0, site)
    thread = Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.03}, daemon=True
    )
    thread.start()
    print(f"Local server ready on {server.server_address[0]}:{server.server_port}")

    def request(method, path, body=None, headers=None):
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=8)
        try:
            fields = {"Content-Type": "application/json", **(headers or {})}
            conn.request(
                method, path, json.dumps(body) if body is not None else None, fields
            )
            r = conn.getresponse()
            data = r.read()
            print(
                method,
                path,
                r.status,
                r.reason,
                "bytes",
                len(data),
                "cache",
                r.getheader("Cache-Control"),
            )
            assert r.getheader("Cache-Control") == "no-store"
            assert r.status == 200
            if r.getheader("Content-Type").startswith("application/json"):
                return json.loads(data), r.getheader("Authorization")
            return data, None
        finally:
            conn.close()

    try:
        yield request
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


@pytest.fixture
def operator(http, site):
    data, token = http(
        "POST", "/login", dict(username="owner", password=site.credentials["owner"])
    )
    assert data["Authenticated"] and token
    return {"Authorization": token, "X-CSRF-Token": data["csrf_token"]}


def test_home(http):
    assert b"/search" in http("GET", "/")[0]


def test_forms(http):
    for page in ["/xxe", "/xxe_uploader", "/yaml"]:
        assert b"<form" in http("GET", page)[0]


def test_register(http):
    assert http(
        "POST",
        "/register/user",
        dict(username="demo", password=secrets.token_urlsafe(24)),
    )[0]["Created"]


def test_login(http, operator):
    assert operator["X-CSRF-Token"]


def test_two_customer_views(http, operator):
    one = http("GET", "/get/1", headers=operator)[0]
    two = http("POST", "/fetch/customer", {"id": 1}, operator)[0]
    assert one == two and one["id"] == 1


def test_search(http, operator):
    assert (
        http("POST", "/search", {"search": "customer2"}, operator)[0][0][2] == "customer2"
    )


def test_logout(http, operator):
    assert http("POST", "/logout", headers=operator)[0]["LoggedOut"]
