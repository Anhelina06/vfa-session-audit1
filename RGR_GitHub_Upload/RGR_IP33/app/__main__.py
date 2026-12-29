import argparse
import os
import secrets
from getpass import getpass
from pathlib import Path
from .app import create_app, setup_users


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["init", "serve"])
    args = parser.parse_args()
    directory = Path("instance")
    directory.mkdir(exist_ok=True, mode=0o700)
    path = Path(os.environ.setdefault("JWT_KEY_FILE", str(directory / "jwt.key")))
    if args.action == "init":
        if not path.exists():
            with open(
                os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb"
            ) as f:
                f.write(secrets.token_bytes(48))
        name = input("Ім’я адміністратора: ").strip()
        secret = getpass("Новий пароль (12–256 символів): ")
        if not (1 <= len(name) <= 80 and 12 <= len(secret) <= 256):
            raise SystemExit("Некоректна довжина імені або пароля.")
        with create_app().app_context():
            setup_users(name, secret)
        print("Створено локальну базу і п’ять навчальних карток.")
    else:
        create_app().run(host="127.0.0.1", port=5051, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
