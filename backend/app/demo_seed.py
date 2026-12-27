"""Fills an empty database for the online demo: one account and the demo alerts.

Used only when DEMO_USER is set. The password comes from DEMO_PASSWORD, never from the code.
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
    if not USERNAME_RE.fullmatch(username):
        raise RuntimeError("DEMO_USER is not a valid username")
    if settings.demo_role not in ROLES:
        raise RuntimeError("DEMO_ROLE must be analyst or admin")
    problem = password_problem(settings.demo_password, username)
    if problem:
        raise RuntimeError(f"DEMO_PASSWORD cannot be used: {problem}")

    with SessionLocal() as db:
        if db.scalar(select(User.id).limit(1)) is not None:
            return  # already filled
        # An analyst (the default) can grade alerts but cannot open the admin pages.
        db.add(User(username=username, role=settings.demo_role, password_hash=hash_password(settings.demo_password)))
        log_activity(db, "user_created", "online demo", f"{username} as {settings.demo_role}")
        db.commit()
        count = 0
        if settings.demo_alerts_file:
            with open(settings.demo_alerts_file, encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        ingest_alert(db, json.loads(line), "demo-siem")
                        count += 1
    log.info("Online demo ready: account '%s' and %d alerts", username, count)
