"""Check the local CLI in a temporary folder. No network service is started."""

import os
from pathlib import Path
import sys
import secrets
from tempfile import TemporaryDirectory
from unittest.mock import patch
from importlib.metadata import version
import platform
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.__main__ import main
from app.app import create_app, User, Customer, db

print("UTC", datetime.now(timezone.utc).isoformat())
print("Python", platform.python_version(), platform.system(), platform.machine())
for dist in (
    "Flask",
    "Werkzeug",
    "Flask-SQLAlchemy",
    "SQLAlchemy",
    "PyJWT",
    "PyYAML",
    "defusedxml",
    "freezegun",
    "pytest",
):
    print(dist, version(dist))
with TemporaryDirectory() as d:
    os.chdir(d)
    with patch.dict(
        os.environ,
        {
            "APP_DB": str(Path(d) / "store.sqlite"),
            "JWT_KEY_FILE": str(Path(d) / "unit.key"),
        },
    ), patch("sys.argv", ["app", "init"]), patch(
        "builtins.input", return_value="local"
    ), patch(
        "app.__main__.getpass", return_value=secrets.token_urlsafe(24)
    ):
        main()
        instance = create_app()
        with instance.app_context():
            assert User.query.count() == 1 and Customer.query.count() == 5
            print("Fresh SQLite database initialized and reopened: 1 account, 5 cards")
            for rule in sorted(instance.url_map.iter_rules(), key=lambda r: r.rule):
                print(",".join(sorted(rule.methods & {"GET", "POST"})), rule.rule)
            db.session.remove()
            db.engine.dispose()
print("OK: init, key-file generation and database reopen")
