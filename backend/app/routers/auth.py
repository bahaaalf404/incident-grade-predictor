"""Sign-in: password, then authenticator code. Lockout after repeated wrong attempts."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session as DbSession

from ..config import get_settings
from ..db import get_db, utcnow
from ..deps import (clear_session_cookie, client_ip, create_session, get_session,
                    require_full, set_session_cookie)
from ..models import Session, User
from ..schemas import ChangePasswordIn, CodeIn, LoginIn
from ..security import (DUMMY_HASH, decrypt_secret, encrypt_secret, hash_password,
                        new_totp_secret, password_problem, totp_uri, verify_password, verify_totp)
from ..services import log_activity

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _count_failure(db: DbSession, user: User, ip: str, what: str) -> None:
    """Record a wrong password or code, and lock the account after too many."""
    settings = get_settings()
    user.failed_attempts += 1
    log_activity(db, what, user.username, ip=ip)
    if user.failed_attempts >= settings.lockout_attempts:
        user.failed_attempts = 0
        user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes)
        db.execute(delete(Session).where(Session.user_id == user.id))
        log_activity(db, "account_locked", user.username,
                     f"locked for {settings.lockout_minutes} minutes", ip)
    db.commit()


def _next_step(user: User) -> str:
    return "totp" if user.totp_enabled else "enroll"


def _finish_sign_in(db: DbSession, old: Session, response: Response, ip: str) -> dict:
    """Second step passed: replace the half-way session with a full one (new cookie value)."""
    user = old.user
    db.delete(old)
    session, token = create_session(db, user, "full")
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    log_activity(db, "signed_in", user.username, ip=ip)
    db.commit()
    set_session_cookie(response, token)
    return _me(session)


def _me(session: Session) -> dict:
    user = session.user
    return {
        "stage": session.stage,
        "next": None if session.stage == "full" else _next_step(user),
        "user": {"id": user.id, "username": user.username, "role": user.role},
        "must_change_password": user.must_change_password,
        "csrf": session.csrf_token,
        "idle_minutes": get_settings().session_idle_minutes,
    }


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: DbSession = Depends(get_db)):
    ip = client_ip(request)
    username = body.username.strip().lower()
    user = db.scalar(select(User).where(User.username == username))

    if user is None:
        verify_password(DUMMY_HASH, body.password)  # same work as for a real account
        log_activity(db, "sign_in_failed", username, "unknown username", ip)
        db.commit()
        raise HTTPException(401, "invalid_credentials")

    if user.locked_until and user.locked_until > utcnow():
        log_activity(db, "sign_in_blocked", user.username, "account is locked", ip)
        db.commit()
        raise HTTPException(423, "account_locked")

    if not verify_password(user.password_hash, body.password):
        _count_failure(db, user, ip, "sign_in_failed")
        raise HTTPException(401, "invalid_credentials")

    if not user.is_active:
        log_activity(db, "sign_in_blocked", user.username, "account is disabled", ip)
        db.commit()
        raise HTTPException(401, "invalid_credentials")

    session, token = create_session(db, user, "password")
    db.commit()
    set_session_cookie(response, token)
    return _me(session)


@router.get("/me")
def me(session: Session = Depends(get_session)):
    return _me(session)


@router.get("/totp/setup")
def totp_setup(session: Session = Depends(get_session), db: DbSession = Depends(get_db)):
    """First sign-in: give the user a secret to add to their authenticator app."""
    user = session.user
    if session.stage != "password" or user.totp_enabled:
        raise HTTPException(409, "authenticator_already_set")
    secret = decrypt_secret(user.totp_secret_enc) if user.totp_secret_enc else None
    if secret is None:
        secret = new_totp_secret()
        user.totp_secret_enc = encrypt_secret(secret)
        db.commit()
    return {"secret": secret, "uri": totp_uri(secret, user.username)}


def _check_code(db: DbSession, session: Session, code: str, ip: str) -> None:
    user = session.user
    secret = decrypt_secret(user.totp_secret_enc) if user.totp_secret_enc else None
    step = verify_totp(secret, code, user.totp_last_step) if secret else None
    if step is None:
        _count_failure(db, user, ip, "code_failed")
        raise HTTPException(401, "invalid_code")
    user.totp_last_step = step


@router.post("/totp/enable")
def totp_enable(body: CodeIn, request: Request, response: Response,
                session: Session = Depends(get_session), db: DbSession = Depends(get_db)):
    user = session.user
    if session.stage != "password" or user.totp_enabled:
        raise HTTPException(409, "authenticator_already_set")
    _check_code(db, session, body.code, client_ip(request))
    user.totp_enabled = True
    log_activity(db, "authenticator_added", user.username, ip=client_ip(request))
    return _finish_sign_in(db, session, response, client_ip(request))


@router.post("/totp/verify")
def totp_verify(body: CodeIn, request: Request, response: Response,
                session: Session = Depends(get_session), db: DbSession = Depends(get_db)):
    if session.stage != "password" or not session.user.totp_enabled:
        raise HTTPException(409, "not_expected")
    _check_code(db, session, body.code, client_ip(request))
    return _finish_sign_in(db, session, response, client_ip(request))


@router.post("/change-password")
def change_password(body: ChangePasswordIn, request: Request,
                    user: User = Depends(require_full), db: DbSession = Depends(get_db)):
    if not verify_password(user.password_hash, body.current_password):
        _count_failure(db, user, client_ip(request), "password_change_failed")
        raise HTTPException(401, "invalid_credentials")
    problem = password_problem(body.new_password, user.username)
    if problem:
        raise HTTPException(422, problem)
    if body.new_password == body.current_password:
        raise HTTPException(422, "password_not_changed")
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    # Sign out every other browser this user is signed in on.
    current = request.state.session
    db.execute(delete(Session).where(Session.user_id == user.id, Session.id != current.id))
    log_activity(db, "password_changed", user.username, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/logout")
def logout(request: Request, response: Response,
           session: Session = Depends(get_session), db: DbSession = Depends(get_db)):
    log_activity(db, "signed_out", session.user.username, ip=client_ip(request))
    db.delete(session)
    db.commit()
    clear_session_cookie(response)
    return {"ok": True}
