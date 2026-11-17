"""Who is calling? Every protected endpoint goes through these checks on the server."""
from datetime import timedelta

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .config import get_settings
from .db import get_db, utcnow
from .models import ROLE_ADMIN, Session, User
from .security import new_token, same, token_hash

COOKIE_NAME = "igp_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def set_session_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        COOKIE_NAME, token,
        max_age=settings.session_max_hours * 3600,
        httponly=True,                   # scripts in the page cannot read it
        samesite="strict",               # not sent on requests coming from other sites
        secure=settings.cookie_secure,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="strict",
                           secure=get_settings().cookie_secure)


def create_session(db: DbSession, user: User, stage: str) -> tuple[Session, str]:
    """Create a session row and return it with the cookie value (which is not stored)."""
    token = new_token()
    now = utcnow()
    session = Session(
        token_hash=token_hash(token), user_id=user.id, stage=stage, csrf_token=new_token(),
        created_at=now, last_seen_at=now,
        expires_at=now + timedelta(hours=get_settings().session_max_hours),
    )
    db.add(session)
    return session, token


def get_session(request: Request, db: DbSession = Depends(get_db)) -> Session:
    """The session behind the cookie, at any stage. Also enforces expiry, inactivity and CSRF."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(401, "not_signed_in")
    session = db.scalar(select(Session).where(Session.token_hash == token_hash(token)))
    if session is None:
        raise HTTPException(401, "not_signed_in")

    now = utcnow()
    idle_limit = timedelta(minutes=get_settings().session_idle_minutes)
    if now >= session.expires_at or now - session.last_seen_at > idle_limit or not session.user.is_active:
        db.delete(session)
        db.commit()
        raise HTTPException(401, "session_expired")

    # Requests that change something must carry the session's CSRF token in a header.
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not sent or not same(sent, session.csrf_token):
            raise HTTPException(403, "csrf_failed")

    # Automatic page refreshes do not count as activity.
    if request.headers.get("x-background") != "1":
        session.last_seen_at = now
        db.commit()

    request.state.session = session
    return session


def require_full(session: Session = Depends(get_session)) -> User:
    """Password and authenticator step both done."""
    if session.stage != "full":
        raise HTTPException(401, "second_step_required")
    return session.user


def require_user(user: User = Depends(require_full)) -> User:
    """Signed in and not waiting to replace a temporary password."""
    if user.must_change_password:
        raise HTTPException(403, "password_change_required")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != ROLE_ADMIN:
        raise HTTPException(403, "admin_only")
    return user
