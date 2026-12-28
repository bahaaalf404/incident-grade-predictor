"""Fills an empty database for the online demo: one account, an optional guest
account and the demo alerts.

Used only when DEMO_USER is set. The passwords come from the settings, never from the code.
"""
import json
import logging

from sqlalchemy import select

from .config import get_settings
from .db import SessionLocal
from .models import ROLES, User
from .security import USERNAME_RE, hash_password, password_problem
from .services import ingest_alert, log_activity

log = logging.getLogger(__name__)


def seed_demo() -> None:
    settings = get_settings()
    username = settings.demo_user.strip().lower()
    if not username:
        return
    if settings.demo_role not in ROLES:
        raise RuntimeError("DEMO_ROLE must be analyst or admin")
    accounts = [("DEMO", username, settings.demo_password, settings.demo_role)]
    # Guests are always analysts: they can grade alerts but cannot open the admin pages.
    guest = settings.demo_guest_user.strip().lower()
    if guest:
        accounts.append(("DEMO_GUEST", guest, settings.demo_guest_password, "analyst"))
    if guest == username:
        raise RuntimeError("DEMO_GUEST_USER must differ from DEMO_USER")
    for setting, name, password, _ in accounts:
        if not USERNAME_RE.fullmatch(name):
            raise RuntimeError(f"{setting}_USER is not a valid username")
        problem = password_problem(password, name)
        if problem:
            raise RuntimeError(f"{setting}_PASSWORD cannot be used: {problem}")

    with SessionLocal() as db:
        if db.scalar(select(User.id).limit(1)) is not None:
            return  # already filled
        for _, name, password, role in accounts:
            db.add(User(username=name, role=role, password_hash=hash_password(password)))
            log_activity(db, "user_created", "online demo", f"{name} as {role}")
        db.commit()
        count = 0
        if settings.demo_alerts_file:
            with open(settings.demo_alerts_file, encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        ingest_alert(db, json.loads(line), "demo-siem")
                        count += 1
    log.info("Online demo ready: accounts %s and %d alerts", [a[1] for a in accounts], count)
