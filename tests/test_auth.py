from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sqlite3

from argon2 import PasswordHasher
from argon2.low_level import Type

from hostmate.audit import AuditStore
from hostmate.auth import (
    PRIVATE_CREDENTIAL_FILE_MODE,
    PRIVATE_LOGIN_ATTEMPT_FILE_MODE,
    PRIVATE_SESSION_FILE_MODE,
    CredentialStore,
    LoginThrottleStore,
    SessionStore,
)
from hostmate.config import SettingsStore
from hostmate.models import HostMateSettings
from hostmate.service import HostMateServices


BASE_TIME = datetime(2026, 4, 28, 12, 0, tzinfo=timezone.utc)


def fast_password_hasher() -> PasswordHasher:
    return PasswordHasher(
        time_cost=1,
        memory_cost=8192,
        parallelism=1,
        hash_len=16,
        salt_len=16,
        type=Type.ID,
    )


def test_session_store_keeps_raw_session_token_out_of_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "auth-sessions.sqlite3"
    store = SessionStore(
        db_path,
        idle_timeout=timedelta(minutes=30),
        absolute_lifetime=timedelta(hours=12),
    )

    created = store.create_session(subject="operator", now=BASE_TIME)

    assert created.record.subject == "operator"
    assert len(created.token) >= 48
    assert created.token.encode("utf-8") not in db_path.read_bytes()
    with sqlite3.connect(db_path) as conn:
        stored_digest = conn.execute("SELECT token_sha256 FROM auth_sessions").fetchone()[0]
    assert stored_digest == hashlib.sha256(created.token.encode("utf-8")).hexdigest()


def test_session_validation_refreshes_idle_expiry(tmp_path: Path) -> None:
    store = SessionStore(
        tmp_path / "auth-sessions.sqlite3",
        idle_timeout=timedelta(minutes=10),
        absolute_lifetime=timedelta(hours=1),
    )
    created = store.create_session(now=BASE_TIME)

    validated = store.validate_session(created.token, now=BASE_TIME + timedelta(minutes=5))

    assert validated is not None
    assert validated.session_id == created.record.session_id
    assert validated.last_seen_at == BASE_TIME + timedelta(minutes=5)
    assert validated.idle_expires_at == BASE_TIME + timedelta(minutes=15)


def test_session_validation_rejects_idle_expired_session(tmp_path: Path) -> None:
    store = SessionStore(
        tmp_path / "auth-sessions.sqlite3",
        idle_timeout=timedelta(minutes=10),
        absolute_lifetime=timedelta(hours=1),
    )
    created = store.create_session(now=BASE_TIME)

    assert store.validate_session(created.token, now=BASE_TIME + timedelta(minutes=10)) is None


def test_session_store_identifies_idle_expired_session(tmp_path: Path) -> None:
    store = SessionStore(
        tmp_path / "auth-sessions.sqlite3",
        idle_timeout=timedelta(minutes=10),
        absolute_lifetime=timedelta(hours=1),
    )
    created = store.create_session(now=BASE_TIME)

    expired = store.expired_session_for_token(created.token, now=BASE_TIME + timedelta(minutes=10))

    assert expired is not None
    assert expired.record.session_id == created.record.session_id
    assert expired.reason == "idle"


def test_session_validation_never_extends_beyond_absolute_lifetime(tmp_path: Path) -> None:
    store = SessionStore(
        tmp_path / "auth-sessions.sqlite3",
        idle_timeout=timedelta(minutes=30),
        absolute_lifetime=timedelta(minutes=40),
    )
    created = store.create_session(now=BASE_TIME)

    validated = store.validate_session(created.token, now=BASE_TIME + timedelta(minutes=20))

    assert validated is not None
    assert validated.idle_expires_at == BASE_TIME + timedelta(minutes=40)
    assert store.validate_session(created.token, now=BASE_TIME + timedelta(minutes=40)) is None


def test_session_store_identifies_absolute_expired_session(tmp_path: Path) -> None:
    store = SessionStore(
        tmp_path / "auth-sessions.sqlite3",
        idle_timeout=timedelta(minutes=30),
        absolute_lifetime=timedelta(minutes=40),
    )
    created = store.create_session(now=BASE_TIME)
    assert store.validate_session(created.token, now=BASE_TIME + timedelta(minutes=20)) is not None

    expired = store.expired_session_for_token(created.token, now=BASE_TIME + timedelta(minutes=40))

    assert expired is not None
    assert expired.record.session_id == created.record.session_id
    assert expired.reason == "absolute"


def test_session_store_revokes_tokens(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "auth-sessions.sqlite3")
    created = store.create_session(now=BASE_TIME)

    assert store.validate_session(created.token, now=BASE_TIME + timedelta(minutes=1)) is not None
    assert store.revoke_session(created.token, now=BASE_TIME + timedelta(minutes=2)) is True
    assert store.validate_session(created.token, now=BASE_TIME + timedelta(minutes=3)) is None
    assert store.revoke_session(created.token, now=BASE_TIME + timedelta(minutes=4)) is False


def test_session_store_issues_session_bound_csrf_tokens_without_raw_storage(tmp_path: Path) -> None:
    db_path = tmp_path / "auth-sessions.sqlite3"
    store = SessionStore(db_path)
    created = store.create_session(now=BASE_TIME)

    csrf = store.issue_csrf_token(session_id=created.record.session_id)

    assert csrf.session_id == created.record.session_id
    assert csrf.token.encode("utf-8") not in db_path.read_bytes()
    assert store.validate_csrf_token(session_id=created.record.session_id, token=csrf.token) is True
    assert store.validate_csrf_token(session_id=created.record.session_id, token="wrong-token") is False
    assert store.validate_csrf_token(session_id="missing", token=csrf.token) is False


def test_session_store_reissued_csrf_token_invalidates_previous_token(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "auth-sessions.sqlite3")
    created = store.create_session(now=BASE_TIME)
    first = store.issue_csrf_token(session_id=created.record.session_id)
    second = store.issue_csrf_token(session_id=created.record.session_id)

    assert first.token != second.token
    assert store.validate_csrf_token(session_id=created.record.session_id, token=first.token) is False
    assert store.validate_csrf_token(session_id=created.record.session_id, token=second.token) is True


def test_session_store_refuses_csrf_token_for_revoked_session(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "auth-sessions.sqlite3")
    created = store.create_session(now=BASE_TIME)
    store.revoke_session(created.token, now=BASE_TIME + timedelta(minutes=1))

    try:
        store.issue_csrf_token(session_id=created.record.session_id)
    except ValueError as exc:
        assert "CSRF" in str(exc)
    else:
        raise AssertionError("Expected ValueError for revoked session")


def test_session_store_prunes_revoked_and_expired_sessions(tmp_path: Path) -> None:
    store = SessionStore(
        tmp_path / "auth-sessions.sqlite3",
        idle_timeout=timedelta(minutes=10),
        absolute_lifetime=timedelta(hours=1),
    )
    revoked = store.create_session(now=BASE_TIME)
    expired = store.create_session(now=BASE_TIME)
    active = store.create_session(now=BASE_TIME + timedelta(minutes=20))
    store.revoke_session(revoked.token, now=BASE_TIME + timedelta(minutes=1))

    removed = store.prune_expired(now=BASE_TIME + timedelta(minutes=20))

    assert removed == 2
    assert store.validate_session(revoked.token, now=BASE_TIME + timedelta(minutes=21)) is None
    assert store.validate_session(expired.token, now=BASE_TIME + timedelta(minutes=21)) is None
    assert store.validate_session(active.token, now=BASE_TIME + timedelta(minutes=21)) is not None


def test_session_store_uses_private_posix_permissions(tmp_path: Path, monkeypatch) -> None:
    from hostmate import runtime_permissions

    calls: list[tuple[Path, int]] = []
    monkeypatch.setattr(runtime_permissions.os, "chmod", lambda path, mode: calls.append((Path(path), mode)))

    db_path = tmp_path / "auth-sessions.sqlite3"
    SessionStore(db_path)

    assert (db_path, PRIVATE_SESSION_FILE_MODE) in calls


def test_credential_store_hashes_admin_password_with_argon2id(tmp_path: Path) -> None:
    db_path = tmp_path / "auth-credentials.sqlite3"
    store = CredentialStore(db_path, password_hasher=fast_password_hasher())

    credential = store.set_password("correct horse battery staple", now=BASE_TIME)

    assert credential.password_hash.startswith("$argon2id$")
    assert b"correct horse battery staple" not in db_path.read_bytes()
    with sqlite3.connect(db_path) as conn:
        stored_hash = conn.execute("SELECT password_hash FROM auth_credentials").fetchone()[0]
    assert stored_hash == credential.password_hash


def test_credential_store_verifies_and_rejects_admin_passwords(tmp_path: Path) -> None:
    store = CredentialStore(tmp_path / "auth-credentials.sqlite3", password_hasher=fast_password_hasher())
    store.set_password("correct horse battery staple", now=BASE_TIME)

    assert store.password_configured() is True
    assert store.verify_password("correct horse battery staple") is True
    assert store.verify_password("wrong horse battery staple") is False
    assert store.verify_password("", subject="missing") is False


def test_credential_store_rejects_weak_or_unsafe_admin_passwords(tmp_path: Path) -> None:
    store = CredentialStore(tmp_path / "auth-credentials.sqlite3", password_hasher=fast_password_hasher())

    for password in ("", "short", "            ", "valid passphrase\nwith newline"):
        try:
            store.set_password(password)
        except ValueError as exc:
            assert "password" in str(exc).lower()
        else:
            raise AssertionError(f"Expected ValueError for {password!r}")

    assert store.password_configured() is False


def test_credential_store_uses_private_posix_permissions(tmp_path: Path, monkeypatch) -> None:
    from hostmate import runtime_permissions

    calls: list[tuple[Path, int]] = []
    monkeypatch.setattr(runtime_permissions.os, "chmod", lambda path, mode: calls.append((Path(path), mode)))

    db_path = tmp_path / "auth-credentials.sqlite3"
    CredentialStore(db_path, password_hasher=fast_password_hasher())

    assert (db_path, PRIVATE_CREDENTIAL_FILE_MODE) in calls


def test_login_throttle_locks_after_repeated_failures_and_clears(tmp_path: Path) -> None:
    store = LoginThrottleStore(
        tmp_path / "auth-login-attempts.sqlite3",
        failure_window=timedelta(minutes=15),
        lockout=timedelta(minutes=30),
        max_failures=3,
    )

    first = store.record_failure(source="127.0.0.1", now=BASE_TIME)
    second = store.record_failure(source="127.0.0.1", now=BASE_TIME + timedelta(minutes=1))
    third = store.record_failure(source="127.0.0.1", now=BASE_TIME + timedelta(minutes=2))

    assert first.failure_count == 1
    assert second.failure_count == 2
    assert third.failure_count == 3
    assert third.locked_until == BASE_TIME + timedelta(minutes=32)
    assert store.limited(source="127.0.0.1", now=BASE_TIME + timedelta(minutes=3)) is True
    assert store.limited(source="127.0.0.1", now=BASE_TIME + timedelta(minutes=32)) is False
    assert store.clear(source="127.0.0.1") is True
    assert store.get_state(source="127.0.0.1").failure_count == 0


def test_login_throttle_resets_failure_window(tmp_path: Path) -> None:
    store = LoginThrottleStore(
        tmp_path / "auth-login-attempts.sqlite3",
        failure_window=timedelta(minutes=15),
        lockout=timedelta(minutes=30),
        max_failures=3,
    )

    store.record_failure(source="127.0.0.1", now=BASE_TIME)
    later = store.record_failure(source="127.0.0.1", now=BASE_TIME + timedelta(minutes=16))

    assert later.failure_count == 1
    assert later.first_failed_at == BASE_TIME + timedelta(minutes=16)
    assert later.locked_until is None


def test_login_throttle_is_scoped_by_source(tmp_path: Path) -> None:
    store = LoginThrottleStore(
        tmp_path / "auth-login-attempts.sqlite3",
        failure_window=timedelta(minutes=15),
        lockout=timedelta(minutes=30),
        max_failures=1,
    )

    locked = store.record_failure(source="127.0.0.1", now=BASE_TIME)

    assert locked.limited_at(BASE_TIME + timedelta(minutes=1)) is True
    assert store.limited(source="192.0.2.10", now=BASE_TIME + timedelta(minutes=1)) is False


def test_login_throttle_uses_private_posix_permissions(tmp_path: Path, monkeypatch) -> None:
    from hostmate import runtime_permissions

    calls: list[tuple[Path, int]] = []
    monkeypatch.setattr(runtime_permissions.os, "chmod", lambda path, mode: calls.append((Path(path), mode)))

    db_path = tmp_path / "auth-login-attempts.sqlite3"
    LoginThrottleStore(db_path)

    assert (db_path, PRIVATE_LOGIN_ATTEMPT_FILE_MODE) in calls


def test_hostmate_services_uses_audit_data_dir_for_lazy_session_store(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
    )

    session_store = services.auth_session_store()

    assert session_store.db_path == tmp_path / "auth-sessions.sqlite3"
    assert services.auth_session_store() is session_store


def test_hostmate_services_uses_audit_data_dir_for_lazy_credential_store(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
    )

    credential_store = services.auth_credential_store()

    assert credential_store.db_path == tmp_path / "auth-credentials.sqlite3"
    assert services.auth_credential_store() is credential_store


def test_hostmate_services_uses_audit_data_dir_for_lazy_login_throttle_store(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
    )

    throttle_store = services.auth_login_throttle_store()

    assert throttle_store.db_path == tmp_path / "auth-login-attempts.sqlite3"
    assert services.auth_login_throttle_store() is throttle_store


def test_hostmate_services_issues_and_audits_session_without_token_leak(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
        session_store=SessionStore(tmp_path / "auth-sessions.sqlite3"),
    )

    created = services.issue_auth_session(subject="operator", actor="test", now=BASE_TIME)
    latest = audit_store.latest("auth.session.created")

    assert services.validate_auth_session(created.token, now=BASE_TIME + timedelta(minutes=1)) is not None
    assert latest is not None
    assert latest.actor == "test"
    assert latest.payload["session_id"] == created.record.session_id
    assert latest.payload["subject"] == "operator"
    assert created.token not in latest.model_dump_json()


def test_hostmate_services_revokes_and_audits_session_without_token_leak(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
        session_store=SessionStore(tmp_path / "auth-sessions.sqlite3"),
    )
    created = services.issue_auth_session(subject="operator", actor="test", now=BASE_TIME)

    revoked = services.revoke_auth_session(created.token, actor="test", now=BASE_TIME + timedelta(minutes=2))
    latest = audit_store.latest("auth.session.revoked")

    assert revoked is True
    assert services.validate_auth_session(created.token, now=BASE_TIME + timedelta(minutes=3)) is None
    assert latest is not None
    assert latest.payload["session_id"] == created.record.session_id
    assert latest.payload["subject"] == "operator"
    assert created.token not in latest.model_dump_json()


def test_hostmate_services_audits_idle_expired_session_once_without_token_leak(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
        session_store=SessionStore(
            tmp_path / "auth-sessions.sqlite3",
            idle_timeout=timedelta(minutes=10),
            absolute_lifetime=timedelta(hours=1),
        ),
    )
    created = services.issue_auth_session(subject="operator", actor="test", now=BASE_TIME)

    assert services.validate_auth_session(created.token, now=BASE_TIME + timedelta(minutes=10)) is None
    assert services.validate_auth_session(created.token, now=BASE_TIME + timedelta(minutes=11)) is None

    expired_entries = [
        entry for entry in audit_store.list_recent(20) if entry.event_type == "auth.session.expired"
    ]
    assert len(expired_entries) == 1
    latest = expired_entries[0]
    assert latest.payload["session_id"] == created.record.session_id
    assert latest.payload["subject"] == "operator"
    assert latest.payload["reason"] == "idle"
    assert created.token not in latest.model_dump_json()


def test_hostmate_services_audits_absolute_expired_session_without_token_leak(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
        session_store=SessionStore(
            tmp_path / "auth-sessions.sqlite3",
            idle_timeout=timedelta(minutes=30),
            absolute_lifetime=timedelta(minutes=40),
        ),
    )
    created = services.issue_auth_session(subject="operator", actor="test", now=BASE_TIME)
    assert services.validate_auth_session(created.token, now=BASE_TIME + timedelta(minutes=20)) is not None

    assert services.validate_auth_session(created.token, now=BASE_TIME + timedelta(minutes=40)) is None

    latest = audit_store.latest("auth.session.expired")
    assert latest is not None
    assert latest.payload["session_id"] == created.record.session_id
    assert latest.payload["subject"] == "operator"
    assert latest.payload["reason"] == "absolute"
    assert created.token not in latest.model_dump_json()


def test_hostmate_services_issues_and_validates_csrf_tokens(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
        session_store=SessionStore(tmp_path / "auth-sessions.sqlite3"),
    )
    created = services.issue_auth_session(subject="operator", actor="test", now=BASE_TIME)

    csrf = services.issue_csrf_token(session_id=created.record.session_id)

    assert services.validate_csrf_token(session_id=created.record.session_id, token=csrf.token) is True
    assert services.validate_csrf_token(session_id=created.record.session_id, token="wrong-token") is False


def test_hostmate_services_sets_and_audits_admin_password_without_password_leak(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    password = "correct horse battery staple"
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
        credential_store=CredentialStore(tmp_path / "auth-credentials.sqlite3", password_hasher=fast_password_hasher()),
    )

    credential = services.set_admin_password(password, actor="test", now=BASE_TIME)
    latest = audit_store.latest("auth.password.updated")

    assert credential.password_hash.startswith("$argon2id$")
    assert services.admin_password_configured() is True
    assert services.verify_admin_password(password) is True
    assert services.verify_admin_password("wrong horse battery staple") is False
    assert latest is not None
    assert latest.actor == "test"
    assert latest.payload["hash_scheme"] == "argon2id"
    assert password not in latest.model_dump_json()
    assert credential.password_hash not in latest.model_dump_json()


def test_hostmate_services_records_failed_and_throttled_login_without_password_leak(tmp_path: Path) -> None:
    settings_store = SettingsStore(tmp_path / "config.yaml")
    settings_store.save(HostMateSettings())
    audit_store = AuditStore(tmp_path / "audit.sqlite3")
    services = HostMateServices(
        settings_store=settings_store,
        audit_store=audit_store,
        fact_collector=object(),
        login_throttle_store=LoginThrottleStore(
            tmp_path / "auth-login-attempts.sqlite3",
            failure_window=timedelta(minutes=15),
            lockout=timedelta(minutes=30),
            max_failures=1,
        ),
    )

    rejected = services.record_failed_login(source="127.0.0.1", actor="test", now=BASE_TIME)
    throttled = services.record_throttled_login(source="127.0.0.1", actor="test", now=BASE_TIME + timedelta(minutes=1))

    assert rejected.failure_count == 1
    assert throttled.failure_count == 1
    assert services.login_limited(source="127.0.0.1", now=BASE_TIME + timedelta(minutes=1)) is True
    latest = audit_store.latest("auth.login.throttled")
    assert latest is not None
    assert latest.payload["source"] == "127.0.0.1"
    assert latest.payload["failure_count"] == 1
