"""Sign-in with username and password. Lockout after repeated wrong attempts.

For a demo at home, one account can sign in without a password (AUTO_SIGN_IN_USER in .env).
"""
import ipaddress
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session as DbSession

from ..config import get_settings
from ..db import get_db, utcnow
from ..deps import (clear_session_cookie, client_ip, create_session, get_session,
                    require_full, set_session_cookie)
from ..models import Session, User
from ..schemas import ChangePasswordIn, LoginIn
from ..security import DUMMY_HASH, hash_password, password_problem, verify_password
from ..services import log_activity

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _count_failure(db: DbSession, user: User, ip: str, what: str) -> None:
    """Record a wrong password, and lock the account after too many."""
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


def _me(session: Session) -> dict:
    user = session.user
    return {
        "stage": session.stage,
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

    session, token = create_session(db, user, "full")
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    log_activity(db, "signed_in", user.username, ip=ip)
    db.commit()
    set_session_cookie(response, token)
    return _me(session)


def _is_local(ip: str) -> bool:
    """True for this computer and private (home or office) addresses, never for internet ones."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_loopback or address.is_private


# Added by tunnels and hosting services. With one of these, the address we see may be the
# service's own, not the visitor's, so it can't prove the visitor is on the local network.
FORWARDING_HEADERS = ("forwarded", "x-forwarded-for", "x-real-ip", "cf-connecting-ip")


def _auto_sign_in_allowed(request: Request) -> bool:
    if any(name in request.headers for name in FORWARDING_HEADERS):
        return False
    return bool(get_settings().auto_sign_in_user.strip()) and _is_local(client_ip(request))


@router.get("/options")
def options(request: Request):
    """Tells the sign-in page whether to offer sign-in without a password."""
    return {"auto_sign_in": _auto_sign_in_allowed(request)}


@router.post("/auto")
def auto_sign_in(request: Request, response: Response, db: DbSession = Depends(get_db)):
    """Sign in the demo account without a password. Off unless AUTO_SIGN_IN_USER is set."""
    username = get_settings().auto_sign_in_user.strip().lower()
    ip = client_ip(request)
    # The custom header stops other websites from calling this through the visitor's browser.
    if not _auto_sign_in_allowed(request) or request.headers.get("x-auto-sign-in") != "1":
        raise HTTPException(404, "not_found")
    user = db.scalar(select(User).where(User.username == username))
    if user is None or not user.is_active:
        raise HTTPException(404, "not_found")
    session, token = create_session(db, user, "full")
    user.last_login_at = utcnow()
    log_activity(db, "signed_in", user.username, "without a password", ip)
    db.commit()
    set_session_cookie(response, token)
    return _me(session)


@router.get("/me")
def me(session: Session = Depends(get_session)):
    return _me(session)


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
