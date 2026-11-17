"""The queue, alert details, verdicts, overview numbers and the model page."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from ..db import get_db, utcnow
from ..deps import client_ip, require_user
from ..models import GRADE_TP, GRADES, Alert, User
from ..schemas import VerdictIn
from ..scoring import get_scorer
from ..services import log_activity

router = APIRouter(prefix="/api", tags=["alerts"])


def _iso(value):
    return value.isoformat() + "Z" if value else None


def alert_out(alert: Alert, full: bool = False) -> dict:
    out = {
        "id": alert.id,
        "external_id": alert.external_id,
        "received_at": _iso(alert.received_at),
        "category": alert.category,
        "predicted_grade": alert.predicted_grade,
        "confidence": alert.confidence,
        "priority": alert.priority,
        "status": alert.status,
        "analyst_grade": alert.analyst_grade,
        "closed_by": alert.closed_by,
        "closed_at": _iso(alert.closed_at),
    }
    if full:
        out.update({
            "source_host": alert.source_host,
            "probabilities": alert.probabilities,
            "payload": alert.payload,
            "analyst_note": alert.analyst_note,
            "scorer_name": alert.scorer_name,
        })
    return out


@router.get("/alerts")
def list_alerts(status: Literal["open", "closed"] = "open",
                limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                user: User = Depends(require_user), db: DbSession = Depends(get_db)):
    """The queue: most likely real attack first, oldest first among equals."""
    query = select(Alert).where(Alert.status == status)
    if status == "open":
        query = query.order_by(Alert.priority.desc(), Alert.received_at.asc(), Alert.id.asc())
    else:
        query = query.order_by(Alert.closed_at.desc(), Alert.id.desc())
    total = db.scalar(select(func.count()).select_from(Alert).where(Alert.status == status))
    rows = db.scalars(query.limit(limit).offset(offset)).all()
    return {"total": total, "items": [alert_out(a) for a in rows]}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, user: User = Depends(require_user), db: DbSession = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "not_found")
    return alert_out(alert, full=True)


@router.post("/alerts/{alert_id}/verdict")
def record_verdict(alert_id: int, body: VerdictIn, request: Request,
                   user: User = Depends(require_user), db: DbSession = Depends(get_db)):
    """The analyst records their own verdict and the alert is closed."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "not_found")
    if alert.status == "closed":
        raise HTTPException(409, "already_closed")
    alert.analyst_grade = body.grade
    alert.analyst_note = body.note.strip()
    alert.status = "closed"
    alert.closed_by = user.username
    alert.closed_at = utcnow()
    log_activity(db, "alert_closed", user.username,
                 f"alert {alert.external_id}: analyst {body.grade}, model {alert.predicted_grade}",
                 client_ip(request))
    db.commit()
    return alert_out(alert, full=True)


@router.get("/overview")
def overview(user: User = Depends(require_user), db: DbSession = Depends(get_db)):
    def count(*conditions) -> int:
        return db.scalar(select(func.count()).select_from(Alert).where(*conditions)) or 0

    closed = count(Alert.status == "closed")
    agreed = count(Alert.status == "closed", Alert.analyst_grade == Alert.predicted_grade)
    real = count(Alert.status == "closed", Alert.analyst_grade == GRADE_TP)
    real_caught = count(Alert.status == "closed", Alert.analyst_grade == GRADE_TP,
                        Alert.predicted_grade == GRADE_TP)
    return {
        "total": count(),
        "open": count(Alert.status == "open"),
        "closed": closed,
        "by_predicted_grade": {g: count(Alert.predicted_grade == g) for g in GRADES},
        "by_analyst_grade": {g: count(Alert.analyst_grade == g) for g in GRADES},
        "agreed": agreed,
        "agreement_rate": round(agreed / closed, 4) if closed else None,
        "real_attacks_confirmed": real,
        "real_attacks_caught": real_caught,
        "real_attacks_missed": real - real_caught,
        "scorer_is_placeholder": bool(getattr(get_scorer(), "is_placeholder", False)),
    }


@router.get("/model")
def model_info(user: User = Depends(require_user)):
    return get_scorer().info()
