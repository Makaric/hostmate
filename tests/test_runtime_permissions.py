from pathlib import Path

from hostmate import runtime_permissions


def test_harden_private_runtime_file_chowns_system_data_file_when_root(monkeypatch) -> None:
    chowns: list[tuple[Path, str, str]] = []
    chmods: list[tuple[Path, int]] = []
    path = Path("/var/lib/hostmate/audit.sqlite3")

    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(runtime_permissions.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        runtime_permissions.shutil,
        "chown",
        lambda target, user, group: chowns.append((Path(target), user, group)),
    )
    monkeypatch.setattr(runtime_permissions.os, "chmod", lambda target, mode: chmods.append((Path(target), mode)))

    runtime_permissions.harden_private_runtime_file(path, 0o660)

    assert chowns == [(path, "hostmate", "hostmate")]
    assert chmods == [(path, 0o660)]


def test_harden_private_runtime_file_does_not_chown_non_system_paths(monkeypatch, tmp_path: Path) -> None:
    chowns: list[Path] = []
    chmods: list[tuple[Path, int]] = []
    path = tmp_path / "audit.sqlite3"
    path.touch()

    monkeypatch.setattr(runtime_permissions.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(runtime_permissions.shutil, "chown", lambda target, user, group: chowns.append(Path(target)))
    monkeypatch.setattr(runtime_permissions.os, "chmod", lambda target, mode: chmods.append((Path(target), mode)))

    runtime_permissions.harden_private_runtime_file(path, 0o660)

    assert chowns == []
    assert chmods == [(path, 0o660)]
