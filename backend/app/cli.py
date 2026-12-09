"""One-time setup commands.

    python -m app.cli create-admin     create the first admin (you type the password)
    python -m app.cli reset-demo       delete every alert

Run them from the backend folder, with the site's Python environment.
"""
import getpass
import sys

from sqlalchemy import delete, select

from .db import Base, SessionLocal, engine
from .models import ROLE_ADMIN, Alert, User
from .security import USERNAME_RE, hash_password, password_problem
from .services import log_activity

PROBLEMS = {
    "password_too_short": "The password needs at least 12 characters.",
    "password_too_long": "The password is too long (128 characters at most).",
    "password_same_as_username": "The password must not be the same as the username.",
}


def create_admin() -> int:
    Base.metadata.create_all(engine)
    username = input("Admin username: ").strip().lower()
    if not USERNAME_RE.fullmatch(username):
        print("Use 3 to 32 characters: small letters, numbers, dot, dash or underscore.")
        return 1
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.username == username)) is not None:
            print("That username already exists.")
            return 1
        password = getpass.getpass("Password (not shown while typing): ")
        problem = password_problem(password, username)
        if problem:
            print(PROBLEMS[problem])
            return 1
        if getpass.getpass("Password again: ") != password:
            print("The two passwords are not the same.")
            return 1
        db.add(User(username=username, role=ROLE_ADMIN, password_hash=hash_password(password)))
        log_activity(db, "user_created", "setup command", f"{username} as admin")
        db.commit()
    print(f"Admin '{username}' created. At first sign-in you will add an authenticator app.")
    return 0


def reset_demo() -> int:
    with SessionLocal() as db:
        removed = db.execute(delete(Alert)).rowcount
        log_activity(db, "demo_data_reset", "setup command", f"{removed} alerts removed")
        db.commit()
    print(f"{removed} alerts removed.")
    return 0


def main() -> int:
    commands = {"create-admin": create_admin, "reset-demo": reset_demo}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        print(__doc__)
        return 2
    return commands[sys.argv[1]]()


if __name__ == "__main__":
    sys.exit(main())
