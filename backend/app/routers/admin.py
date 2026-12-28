"""Admin pages: users, test data, connector, activity log.

Every endpoint here depends on require_admin, so an analyst is refused by the server
even if they type the address by hand.
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session as DbSession

from ..db import get_db, utcnow
from ..deps import client_ip, require_admin
from ..models import GRADES, ROLE_ADMIN, ActivityLog, Alert, Session, User
from ..schemas import ResetDemoIn, ResetPasswordIn, UserCreateIn, UserUpdateIn
from ..security import USERNAME_RE, hash_password, password_problem
from ..services import add_test_alerts, log_activity

TEST_BATCH = 50  # incidents added by one click

router = APIRouter(prefix="/api/admin", tags=["admin"], dependencies=[Depends(require_admin)])


def _iso(value):
    return value.isoformat() + "Z" if value else None


def user_out(user: User) -> dict:
    return {
        "id": user.id, "username": user.username, "role": user.role,
        "is_active": user.is_active,
        "must_change_password": user.must_change_password,
        "locked": bool(user.locked_until and user.locked_until > utcnow()),
        "created_at": _iso(user.created_at), "last_login_at": _iso(user.last_login_at),
    }


def _other_active_admins(db: DbSession, user: User) -> int:
    return db.scalar(select(func.count()).select_from(User).where(
        User.role == ROLE_ADMIN, User.is_active.is_(True), User.id != user.id)) or 0


@router.get("/users")
def list_users(db: DbSession = Depends(get_db)):
    return [user_out(u) for u in db.scalars(select(User).order_by(User.username)).all()]


@router.post("/users", status_code=201)
def create_user(body: UserCreateIn, request: Request, admin: User = Depends(require_admin),
                db: DbSession = Depends(get_db)):
    username = body.username.strip().lower()
    if not USERNAME_RE.fullmatch(username):
        raise HTTPException(422, "username_invalid")
    problem = password_problem(body.password, username)
    if problem:
        raise HTTPException(422, problem)
    if db.scalar(select(User.id).where(User.username == username)) is not None:
        raise HTTPException(409, "username_taken")
    # The admin sets a temporary password; the user must replace it at first sign-in.
    user = User(username=username, role=body.role, password_hash=hash_password(body.password),
                must_change_password=True)
    db.add(user)
    log_activity(db, "user_created", admin.username, f"{username} as {body.role}", client_ip(request))
    db.commit()
    return user_out(user)


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserUpdateIn, request: Request,
                admin: User = Depends(require_admin), db: DbSession = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(404, "not_found")
    removing_admin = (body.role is not None and body.role != ROLE_ADMIN) or body.is_active is False
    if user.role == ROLE_ADMIN and user.is_active and removing_admin:
        if user.id == admin.id:
            raise HTTPException(409, "cannot_change_yourself")
        if _other_active_admins(db, user) == 0:
            raise HTTPException(409, "last_admin")
    if body.role is not None and body.role != user.role:
        log_activity(db, "role_changed", admin.username, f"{user.username}: {user.role} to {body.role}",
                     client_ip(request))
        user.role = body.role
        db.execute(delete(Session).where(Session.user_id == user.id))
    if body.is_active is not None and body.is_active != user.is_active:
        user.is_active = body.is_active
        if body.is_active:
            user.failed_attempts = 0
            user.locked_until = None
        else:
            db.execute(delete(Session).where(Session.user_id == user.id))
        log_activity(db, "user_enabled" if body.is_active else "user_disabled", admin.username,
                     user.username, client_ip(request))
    db.commit()
    return user_out(user)


@router.post("/users/{user_id}/reset-password")
def reset_password(user_id: int, body: ResetPasswordIn, request: Request,
                   admin: User = Depends(require_admin), db: DbSession = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(404, "not_found")
    problem = password_problem(body.new_password, user.username)
    if problem:
        raise HTTPException(422, problem)
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = True
    user.failed_attempts = 0
    user.locked_until = None
    detail = user.username
    if user.id != admin.id:
        db.execute(delete(Session).where(Session.user_id == user.id))
    log_activity(db, "password_reset", admin.username, detail, client_ip(request))
    db.commit()
    return user_out(user)


@router.get("/connector")
def connector_status(request: Request):
    server = getattr(request.app.state, "syslog", None)
    if server is None:
        return {"enabled": False}
    return {"enabled": True, **server.status()}


@router.post("/demo/reset")
def reset_demo(body: ResetDemoIn, request: Request, admin: User = Depends(require_admin),
               db: DbSession = Depends(get_db)):
    """Delete every alert so a demo can start from an empty queue. Users and the activity log stay."""
    if body.confirm != "RESET":
        raise HTTPException(422, "confirmation_required")
    removed = db.execute(delete(Alert)).rowcount
    log_activity(db, "demo_data_reset", admin.username, f"{removed} alerts removed", client_ip(request))
    db.commit()
    return {"removed": removed}


@router.post("/demo/add")
def add_test_data(request: Request, admin: User = Depends(require_admin), db: DbSession = Depends(get_db)):
    """Add 50 random incidents from the held-back test data. The model grades each one."""
    try:
        added = add_test_alerts(db, TEST_BATCH)
    except FileNotFoundError:
        raise HTTPException(409, "test_data_missing") from None
    if not added:
        raise HTTPException(409, "test_data_used_up")
    grades = dict(db.execute(select(Alert.predicted_grade, func.count()).where(Alert.external_id.in_(added))
                             .group_by(Alert.predicted_grade)).all())
    log_activity(db, "test_data_added", admin.username, f"{len(added)} test incidents added", client_ip(request))
    db.commit()
    return {"added": len(added), "by_predicted_grade": {grade: grades.get(grade, 0) for grade in GRADES}}


@router.get("/activity")
def activity(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
             db: DbSession = Depends(get_db)):
    total = db.scalar(select(func.count()).select_from(ActivityLog))
    rows = db.scalars(select(ActivityLog).order_by(ActivityLog.at.desc(), ActivityLog.id.desc())
                      .limit(limit).offset(offset)).all()
    return {"total": total, "items": [
        {"id": r.id, "at": _iso(r.at), "username": r.username, "action": r.action,
         "detail": r.detail, "ip": r.ip} for r in rows]}
