"""Shared actions: activity log and alert intake."""
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from .db import SessionLocal
from .models import ActivityLog, Alert
from .schemas import AlertIn
from .scoring import get_scorer


def log_activity(db: DbSession, action: str, username: str = "", detail: str = "", ip: str = "") -> None:
    """Add a line to the activity log. The caller commits."""
    db.add(ActivityLog(action=action, username=username[:64], detail=detail[:255], ip=ip[:64]))


def ingest_alert(db: DbSession, raw: dict, source_host: str = "") -> str:
    """Check, grade and store one incoming alert. Returns "accepted" or "duplicate".

    Raises ValueError if the alert does not have the expected fields.
    """
    try:
        alert_in = AlertIn.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        field = ".".join(str(part) for part in first.get("loc", ())) or "body"
        raise ValueError(f"invalid alert field: {field}") from None

    if db.scalar(select(Alert.id).where(Alert.external_id == alert_in.incident_id)) is not None:
        return "duplicate"

    payload = alert_in.model_dump(mode="json")
    scorer = get_scorer()
    result = scorer.score(payload)
    db.add(Alert(
        external_id=alert_in.incident_id,
        source_host=source_host[:255],
        category=alert_in.category,
        payload=payload,
        predicted_grade=result.grade,
        confidence=result.confidence,
        priority=result.priority,
        probabilities=result.probabilities,
        scorer_name=scorer.name[:64],
    ))
    try:
        db.commit()
    except IntegrityError:  # the same alert arrived twice at the same moment
        db.rollback()
        return "duplicate"
    return "accepted"


def ingest_from_listener(raw: dict, source_host: str) -> str:
    """Used by the syslog listener, which runs outside a web request."""
    with SessionLocal() as db:
        return ingest_alert(db, raw, source_host)
