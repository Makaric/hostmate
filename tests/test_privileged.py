from types import SimpleNamespace
import stat

from hostmate import privileged as privileged_module


class FakePath:
    def __init__(self, *, exists: bool, mode: int) -> None:
        self._exists = exists
        self._mode = mode

    def exists(self) -> bool:
        return self._exists

    def stat(self):
        return SimpleNamespace(st_mode=self._mode)


def test_privileged_socket_requires_writable_socket(monkeypatch) -> None:
    path = FakePath(exists=True, mode=stat.S_IFSOCK | 0o660)
    monkeypatch.setattr(privileged_module.os, "name", "posix", raising=False)
    monkeypatch.setattr(privileged_module.os, "access", lambda candidate, mode: False, raising=False)
    assert privileged_module.privileged_socket_available(path) is False


def test_privileged_socket_accepts_writable_socket(monkeypatch) -> None:
    path = FakePath(exists=True, mode=stat.S_IFSOCK | 0o660)
    monkeypatch.setattr(privileged_module.os, "name", "posix", raising=False)
    monkeypatch.setattr(privileged_module.os, "access", lambda candidate, mode: True, raising=False)
    assert privileged_module.privileged_socket_available(path) is True


def test_privileged_socket_rejects_non_socket(monkeypatch) -> None:
    path = FakePath(exists=True, mode=stat.S_IFREG | 0o660)
    monkeypatch.setattr(privileged_module.os, "name", "posix", raising=False)
    monkeypatch.setattr(privileged_module.os, "access", lambda candidate, mode: True, raising=False)
    assert privileged_module.privileged_socket_available(path) is False


def test_validate_actor_accepts_safe_value() -> None:
    assert privileged_module.validate_actor("api-user_1") == "api-user_1"


def test_validate_actor_rejects_unsafe_value() -> None:
    try:
        privileged_module.validate_actor("api user;rm -rf /")
    except privileged_module.PrivilegedExecutionError as exc:
        assert "actor" in str(exc).lower()
    else:
        raise AssertionError("Expected PrivilegedExecutionError")
