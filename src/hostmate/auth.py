from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import secrets
import sqlite3

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type

from .config import default_data_dir
from .runtime_permissions import harden_private_runtime_file


SESSION_COOKIE_NAME = "__Host-hostmate-session"
LOCAL_SESSION_COOKIE_NAME = "hostmate-local-session"
DEFAULT_SESSION_IDLE_TIMEOUT = timedelta(minutes=30)
DEFAULT_SESSION_ABSOLUTE_LIFETIME = timedelta(hours=12)
DEFAULT_LOGIN_FAILURE_WINDOW = timedelta(minutes=15)
DEFAULT_LOGIN_LOCKOUT = timedelta(minutes=15)
DEFAULT_LOGIN_MAX_FAILURES = 5
PRIVATE_SESSION_FILE_MODE = 0o660
PRIVATE_CREDENTIAL_FILE_MODE = 0o600
PRIVATE_LOGIN_ATTEMPT_FILE_MODE = 0o600
MIN_ADMIN_PASSWORD_LENGTH = 12
MAX_ADMIN_PASSWORD_LENGTH = 4096


@dataclass(frozen=True)
class AuthSession:
    session_id: str
    subject: str
    created_at: datetime
    last_seen_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime
    revoked_at: datetime | None = None

    def active_at(self, checked_at: datetime) -> bool:
        checked_at = _normalize_datetime(checked_at)
        return (
            self.revoked_at is None
            and checked_at < self.idle_expires_at
            and checked_at < self.absolute_expires_at
        )


@dataclass(frozen=True)
class CreatedSession:
    token: str
    record: AuthSession


@dataclass(frozen=True)
class CreatedCsrfToken:
    token: str
    session_id: str


@dataclass(frozen=True)
class ExpiredSession:
    record: AuthSession
    reason: str


@dataclass(frozen=True)
class PasswordCredential:
    subject: str
    password_hash: str
    updated_at: datetime


@dataclass(frozen=True)
class LoginThrottleState:
    subject: str
    source: str
    failure_count: int
    first_failed_at: datetime | None = None
    last_failed_at: datetime | None = None
    locked_until: datetime | None = None

    def limited_at(self, checked_at: datetime) -> bool:
        checked_at = _normalize_datetime(checked_at)
        return self.locked_until is not None and checked_at < self.locked_until


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _normalize_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _format_timestamp(value: datetime) -> str:
    return _normalize_datetime(value).isoformat()


def _parse_timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None
    return _normalize_datetime(datetime.fromisoformat(value))


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_cookie_name_for_scheme(scheme: str) -> str:
    return SESSION_COOKIE_NAME if scheme.lower() == "https" else LOCAL_SESSION_COOKIE_NAME


def build_password_hasher() -> PasswordHasher:
    return PasswordHasher(
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


def validate_admin_password(password: str) -> None:
    if not password:
        raise ValueError("Admin password is required.")
    if len(password) < MIN_ADMIN_PASSWORD_LENGTH:
        raise ValueError(f"Admin password must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters.")
    if len(password) > MAX_ADMIN_PASSWORD_LENGTH:
        raise ValueError(f"Admin password must be at most {MAX_ADMIN_PASSWORD_LENGTH} characters.")
    if password.strip() == "":
        raise ValueError("Admin password cannot be only whitespace.")
    if any(ord(character) < 32 or ord(character) == 127 for character in password):
        raise ValueError("Admin password cannot contain control characters.")


class SessionStore:
    def __init__(
        self,
        db_path: Path | None = None,
        *,
        idle_timeout: timedelta = DEFAULT_SESSION_IDLE_TIMEOUT,
        absolute_lifetime: timedelta = DEFAULT_SESSION_ABSOLUTE_LIFETIME,
    ) -> None:
        if idle_timeout <= timedelta(0):
            raise ValueError("idle_timeout must be positive")
        if absolute_lifetime <= timedelta(0):
            raise ValueError("absolute_lifetime must be positive")
        self.db_path = db_path or (default_data_dir() / "auth-sessions.sqlite3")
        self.idle_timeout = idle_timeout
        self.absolute_lifetime = absolute_lifetime
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    session_id TEXT PRIMARY KEY,
                    token_sha256 TEXT NOT NULL UNIQUE,
                    subject TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    idle_expires_at TEXT NOT NULL,
                    absolute_expires_at TEXT NOT NULL,
                    revoked_at TEXT
                )
                """
            )
            existing_columns = {row[1] for row in conn.execute("PRAGMA table_info(auth_sessions)").fetchall()}
            if "csrf_token_sha256" not in existing_columns:
                conn.execute("ALTER TABLE auth_sessions ADD COLUMN csrf_token_sha256 TEXT")
        self._harden_permissions()

    def _harden_permissions(self) -> None:
        for path in (
            self.db_path,
            self.db_path.with_name(f"{self.db_path.name}-wal"),
            self.db_path.with_name(f"{self.db_path.name}-shm"),
        ):
            harden_private_runtime_file(path, PRIVATE_SESSION_FILE_MODE)

    @staticmethod
    def _record_from_row(row: tuple[object, ...]) -> AuthSession:
        return AuthSession(
            session_id=str(row[0]),
            subject=str(row[1]),
            created_at=_parse_timestamp(str(row[2])) or _utc_now(),
            last_seen_at=_parse_timestamp(str(row[3])) or _utc_now(),
            idle_expires_at=_parse_timestamp(str(row[4])) or _utc_now(),
            absolute_expires_at=_parse_timestamp(str(row[5])) or _utc_now(),
            revoked_at=_parse_timestamp(row[6] if isinstance(row[6], str) else None),
        )

    def create_session(self, *, subject: str = "operator", now: datetime | None = None) -> CreatedSession:
        created_at = _normalize_datetime(now or _utc_now())
        absolute_expires_at = created_at + self.absolute_lifetime
        idle_expires_at = min(created_at + self.idle_timeout, absolute_expires_at)
        token = secrets.token_urlsafe(48)
        record = AuthSession(
            session_id=secrets.token_hex(16),
            subject=subject,
            created_at=created_at,
            last_seen_at=created_at,
            idle_expires_at=idle_expires_at,
            absolute_expires_at=absolute_expires_at,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_sessions (
                    session_id,
                    token_sha256,
                    subject,
                    created_at,
                    last_seen_at,
                    idle_expires_at,
                    absolute_expires_at,
                    revoked_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    record.session_id,
                    _token_digest(token),
                    record.subject,
                    _format_timestamp(record.created_at),
                    _format_timestamp(record.last_seen_at),
                    _format_timestamp(record.idle_expires_at),
                    _format_timestamp(record.absolute_expires_at),
                ),
            )
        self._harden_permissions()
        return CreatedSession(token=token, record=record)

    def validate_session(self, token: str | None, *, now: datetime | None = None) -> AuthSession | None:
        token = (token or "").strip()
        if not token:
            return None
        checked_at = _normalize_datetime(now or _utc_now())
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT session_id, subject, created_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at
                FROM auth_sessions
                WHERE token_sha256 = ?
                """,
                (_token_digest(token),),
            ).fetchone()
            if row is None:
                return None
            record = self._record_from_row(row)
            if not record.active_at(checked_at):
                return None
            refreshed_idle_expires_at = min(checked_at + self.idle_timeout, record.absolute_expires_at)
            conn.execute(
                """
                UPDATE auth_sessions
                SET last_seen_at = ?, idle_expires_at = ?
                WHERE session_id = ? AND revoked_at IS NULL
                """,
                (
                    _format_timestamp(checked_at),
                    _format_timestamp(refreshed_idle_expires_at),
                    record.session_id,
                ),
            )
        self._harden_permissions()
        return AuthSession(
            session_id=record.session_id,
            subject=record.subject,
            created_at=record.created_at,
            last_seen_at=checked_at,
            idle_expires_at=refreshed_idle_expires_at,
            absolute_expires_at=record.absolute_expires_at,
            revoked_at=None,
        )

    def expired_session_for_token(self, token: str | None, *, now: datetime | None = None) -> ExpiredSession | None:
        token = (token or "").strip()
        if not token:
            return None
        checked_at = _normalize_datetime(now or _utc_now())
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT session_id, subject, created_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at
                FROM auth_sessions
                WHERE token_sha256 = ?
                """,
                (_token_digest(token),),
            ).fetchone()
        if row is None:
            return None
        record = self._record_from_row(row)
        if record.revoked_at is not None or record.active_at(checked_at):
            return None
        if checked_at >= record.absolute_expires_at:
            return ExpiredSession(record=record, reason="absolute")
        if checked_at >= record.idle_expires_at:
            return ExpiredSession(record=record, reason="idle")
        return None

    def revoke_session(self, token: str | None, *, now: datetime | None = None) -> bool:
        token = (token or "").strip()
        if not token:
            return False
        revoked_at = _normalize_datetime(now or _utc_now())
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE auth_sessions
                SET revoked_at = ?
                WHERE token_sha256 = ? AND revoked_at IS NULL
                """,
                (_format_timestamp(revoked_at), _token_digest(token)),
            )
        self._harden_permissions()
        return cursor.rowcount > 0

    def issue_csrf_token(self, *, session_id: str) -> CreatedCsrfToken:
        token = secrets.token_urlsafe(32)
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE auth_sessions
                SET csrf_token_sha256 = ?
                WHERE session_id = ? AND revoked_at IS NULL
                """,
                (_token_digest(token), session_id),
            )
        if cursor.rowcount == 0:
            raise ValueError("Cannot issue CSRF token for missing or revoked session.")
        self._harden_permissions()
        return CreatedCsrfToken(token=token, session_id=session_id)

    def validate_csrf_token(self, *, session_id: str, token: str | None) -> bool:
        token = (token or "").strip()
        if not token:
            return False
        supplied_digest = _token_digest(token)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT csrf_token_sha256
                FROM auth_sessions
                WHERE session_id = ? AND revoked_at IS NULL
                """,
                (session_id,),
            ).fetchone()
        if row is None or row[0] is None:
            return False
        return secrets.compare_digest(str(row[0]), supplied_digest)

    def prune_expired(self, *, now: datetime | None = None) -> int:
        checked_at = _normalize_datetime(now or _utc_now())
        formatted_now = _format_timestamp(checked_at)
        with self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM auth_sessions
                WHERE revoked_at IS NOT NULL
                   OR idle_expires_at <= ?
                   OR absolute_expires_at <= ?
                """,
                (formatted_now, formatted_now),
            )
        self._harden_permissions()
        return cursor.rowcount


class CredentialStore:
    def __init__(
        self,
        db_path: Path | None = None,
        *,
        password_hasher: PasswordHasher | None = None,
    ) -> None:
        self.db_path = db_path or (default_data_dir() / "auth-credentials.sqlite3")
        self.password_hasher = password_hasher or build_password_hasher()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_credentials (
                    subject TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
        self._harden_permissions()

    def _harden_permissions(self) -> None:
        for path in (
            self.db_path,
            self.db_path.with_name(f"{self.db_path.name}-wal"),
            self.db_path.with_name(f"{self.db_path.name}-shm"),
        ):
            harden_private_runtime_file(path, PRIVATE_CREDENTIAL_FILE_MODE)

    @staticmethod
    def _credential_from_row(row: tuple[object, ...]) -> PasswordCredential:
        return PasswordCredential(
            subject=str(row[0]),
            password_hash=str(row[1]),
            updated_at=_parse_timestamp(str(row[2])) or _utc_now(),
        )

    def password_configured(self, *, subject: str = "operator") -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM auth_credentials WHERE subject = ?",
                (subject,),
            ).fetchone()
        return row is not None

    def get_credential(self, *, subject: str = "operator") -> PasswordCredential | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT subject, password_hash, updated_at FROM auth_credentials WHERE subject = ?",
                (subject,),
            ).fetchone()
        return self._credential_from_row(row) if row is not None else None

    def set_password(
        self,
        password: str,
        *,
        subject: str = "operator",
        now: datetime | None = None,
    ) -> PasswordCredential:
        validate_admin_password(password)
        updated_at = _normalize_datetime(now or _utc_now())
        password_hash = self.password_hasher.hash(password)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_credentials (subject, password_hash, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(subject) DO UPDATE SET
                    password_hash = excluded.password_hash,
                    updated_at = excluded.updated_at
                """,
                (subject, password_hash, _format_timestamp(updated_at)),
            )
        self._harden_permissions()
        return PasswordCredential(subject=subject, password_hash=password_hash, updated_at=updated_at)

    def verify_password(self, password: str, *, subject: str = "operator") -> bool:
        credential = self.get_credential(subject=subject)
        if credential is None:
            return False
        try:
            return bool(self.password_hasher.verify(credential.password_hash, password))
        except (InvalidHashError, VerificationError, VerifyMismatchError):
            return False


class LoginThrottleStore:
    def __init__(
        self,
        db_path: Path | None = None,
        *,
        failure_window: timedelta = DEFAULT_LOGIN_FAILURE_WINDOW,
        lockout: timedelta = DEFAULT_LOGIN_LOCKOUT,
        max_failures: int = DEFAULT_LOGIN_MAX_FAILURES,
    ) -> None:
        if failure_window <= timedelta(0):
            raise ValueError("failure_window must be positive")
        if lockout <= timedelta(0):
            raise ValueError("lockout must be positive")
        if max_failures < 1:
            raise ValueError("max_failures must be positive")
        self.db_path = db_path or (default_data_dir() / "auth-login-attempts.sqlite3")
        self.failure_window = failure_window
        self.lockout = lockout
        self.max_failures = max_failures
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS login_attempts (
                    subject TEXT NOT NULL,
                    source TEXT NOT NULL,
                    failure_count INTEGER NOT NULL,
                    first_failed_at TEXT NOT NULL,
                    last_failed_at TEXT NOT NULL,
                    locked_until TEXT,
                    PRIMARY KEY (subject, source)
                )
                """
            )
        self._harden_permissions()

    def _harden_permissions(self) -> None:
        for path in (
            self.db_path,
            self.db_path.with_name(f"{self.db_path.name}-wal"),
            self.db_path.with_name(f"{self.db_path.name}-shm"),
        ):
            harden_private_runtime_file(path, PRIVATE_LOGIN_ATTEMPT_FILE_MODE)

    @staticmethod
    def _state_from_row(row: tuple[object, ...]) -> LoginThrottleState:
        return LoginThrottleState(
            subject=str(row[0]),
            source=str(row[1]),
            failure_count=int(row[2]),
            first_failed_at=_parse_timestamp(str(row[3])),
            last_failed_at=_parse_timestamp(str(row[4])),
            locked_until=_parse_timestamp(row[5] if isinstance(row[5], str) else None),
        )

    def get_state(self, *, subject: str = "operator", source: str = "unknown") -> LoginThrottleState:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT subject, source, failure_count, first_failed_at, last_failed_at, locked_until
                FROM login_attempts
                WHERE subject = ? AND source = ?
                """,
                (subject, source),
            ).fetchone()
        if row is None:
            return LoginThrottleState(subject=subject, source=source, failure_count=0)
        return self._state_from_row(row)

    def limited(self, *, subject: str = "operator", source: str = "unknown", now: datetime | None = None) -> bool:
        return self.get_state(subject=subject, source=source).limited_at(now or _utc_now())

    def record_failure(
        self,
        *,
        subject: str = "operator",
        source: str = "unknown",
        now: datetime | None = None,
    ) -> LoginThrottleState:
        failed_at = _normalize_datetime(now or _utc_now())
        state = self.get_state(subject=subject, source=source)
        if state.first_failed_at is None or failed_at - state.first_failed_at > self.failure_window:
            failure_count = 1
            first_failed_at = failed_at
        else:
            failure_count = state.failure_count + 1
            first_failed_at = state.first_failed_at
        locked_until = failed_at + self.lockout if failure_count >= self.max_failures else None
        new_state = LoginThrottleState(
            subject=subject,
            source=source,
            failure_count=failure_count,
            first_failed_at=first_failed_at,
            last_failed_at=failed_at,
            locked_until=locked_until,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO login_attempts (
                    subject,
                    source,
                    failure_count,
                    first_failed_at,
                    last_failed_at,
                    locked_until
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(subject, source) DO UPDATE SET
                    failure_count = excluded.failure_count,
                    first_failed_at = excluded.first_failed_at,
                    last_failed_at = excluded.last_failed_at,
                    locked_until = excluded.locked_until
                """,
                (
                    new_state.subject,
                    new_state.source,
                    new_state.failure_count,
                    _format_timestamp(new_state.first_failed_at),
                    _format_timestamp(new_state.last_failed_at),
                    _format_timestamp(new_state.locked_until) if new_state.locked_until else None,
                ),
            )
        self._harden_permissions()
        return new_state

    def clear(self, *, subject: str = "operator", source: str = "unknown") -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM login_attempts WHERE subject = ? AND source = ?",
                (subject, source),
            )
        self._harden_permissions()
        return cursor.rowcount > 0
