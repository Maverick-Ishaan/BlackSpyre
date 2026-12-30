"""Local-console authentication: HttpOnly SameSite=Strict cookie + CSRF + Bearer support."""

import hmac
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import Cookie, Header, HTTPException, Request, status

SESSION_COOKIE_NAME = "bs_session"
CSRF_HEADER_NAME = "x-csrf-token"


@dataclass(frozen=True)
class AuthSession:
    session_id: str
    actor: str
    csrf_token: str
    expires_at_utc: datetime


@dataclass
class _BootstrapEntry:
    code: str
    expires_at_utc: datetime
    consumed: bool = False


class ConsoleAuthManager:
    """In-memory server-side session manager bound to a per-install console token."""

    def __init__(self, *, console_token: str, session_ttl_hours: int = 8) -> None:
        if not console_token or len(console_token) < 8:
            raise ValueError("Console token must be at least 8 characters.")
        self._console_token = console_token
        self._ttl = timedelta(hours=max(1, session_ttl_hours))
        self._sessions: dict[str, AuthSession] = {}
        self._bootstrap: _BootstrapEntry | None = None
        self._lock = threading.Lock()

    def verify_token(self, presented: str) -> bool:
        return hmac.compare_digest(presented.strip(), self._console_token)

    def register_bootstrap_code(self, code: str, *, ttl_seconds: int = 60) -> datetime:
        """Register a single-use short-lived bootstrap code for localhost browser launch."""
        cleaned = code.strip()
        if len(cleaned) < 16:
            raise ValueError("Bootstrap code must be at least 16 characters.")
        expires = datetime.now(UTC) + timedelta(seconds=max(5, min(ttl_seconds, 300)))
        with self._lock:
            self._bootstrap = _BootstrapEntry(code=cleaned, expires_at_utc=expires, consumed=False)
        return expires

    def consume_bootstrap_code(self, presented: str) -> AuthSession | None:
        """Atomically verify, consume, and exchange a one-time bootstrap code for a session.

        Returns None on missing, mismatched, expired, or already-consumed codes.
        """
        cleaned = presented.strip()
        if not cleaned:
            return None
        now = datetime.now(UTC)
        with self._lock:
            entry = self._bootstrap
            if entry is None or entry.consumed:
                return None
            if entry.expires_at_utc <= now:
                self._bootstrap = None
                return None
            if not hmac.compare_digest(cleaned, entry.code):
                return None
            entry.consumed = True
            self._bootstrap = None
            self._purge_expired_locked(now)
            sess = AuthSession(
                session_id=secrets.token_urlsafe(32),
                actor="local-analyst",
                csrf_token=secrets.token_urlsafe(24),
                expires_at_utc=now + self._ttl,
            )
            self._sessions[sess.session_id] = sess
            return sess

    def create_session(self, *, actor: str = "local-analyst") -> AuthSession:
        now = datetime.now(UTC)
        sess = AuthSession(
            session_id=secrets.token_urlsafe(32),
            actor=actor,
            csrf_token=secrets.token_urlsafe(24),
            expires_at_utc=now + self._ttl,
        )
        with self._lock:
            self._purge_expired_locked(now)
            self._sessions[sess.session_id] = sess
        return sess

    def get_session(self, session_id: str | None) -> AuthSession | None:
        if not session_id:
            return None
        now = datetime.now(UTC)
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            if sess.expires_at_utc <= now:
                self._sessions.pop(session_id, None)
                return None
            return sess

    def revoke_session(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)

    def _purge_expired_locked(self, now: datetime) -> None:
        expired = [k for k, v in self._sessions.items() if v.expires_at_utc <= now]
        for k in expired:
            self._sessions.pop(k, None)


def authenticate_request(
    request: Request,
    auth_mgr: ConsoleAuthManager,
    *,
    require_csrf: bool = False,
    authorization: str | None = Header(default=None),
    bs_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> AuthSession:
    """Authenticate via Authorization Bearer token OR HttpOnly cookie (+ CSRF on mutations)."""
    if authorization and authorization.lower().startswith("bearer "):
        presented = authorization.split(" ", 1)[1].strip()
        if auth_mgr.verify_token(presented):
            return AuthSession(
                session_id="bearer",
                actor="bearer-client",
                csrf_token="",
                expires_at_utc=datetime.now(UTC) + timedelta(minutes=5),
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer credential.",
        )

    sess = auth_mgr.get_session(bs_session)
    if sess is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    if (
        require_csrf
        and request.method in {"POST", "PUT", "PATCH", "DELETE"}
        and (not x_csrf_token or not hmac.compare_digest(x_csrf_token, sess.csrf_token))
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or invalid CSRF token.",
        )
    return sess
