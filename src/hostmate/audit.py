from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .config import default_data_dir
from .models import AuditEntry
from .runtime_permissions import harden_private_runtime_file


PRIVATE_AUDIT_FILE_MODE = 0o660


class AuditStore:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (default_data_dir() / "audit.sqlite3")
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
                CREATE TABLE IF NOT EXISTS audit_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action_id TEXT,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL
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
            harden_private_runtime_file(path, PRIVATE_AUDIT_FILE_MODE)

    def append(self, entry: AuditEntry) -> AuditEntry:
        payload = json.dumps(entry.payload, ensure_ascii=False)
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_entries (created_at, event_type, actor, action_id, summary, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.created_at.isoformat(),
                    entry.event_type,
                    entry.actor,
                    entry.action_id,
                    entry.summary,
                    payload,
                ),
            )
            entry.id = int(cursor.lastrowid)
        return entry

    def update_payload(self, entry: AuditEntry, payload: dict[str, object]) -> AuditEntry:
        if entry.id is None:
            raise ValueError("Cannot update an audit entry without a database id.")
        payload_json = json.dumps(payload, ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                "UPDATE audit_entries SET payload_json = ? WHERE id = ?",
                (payload_json, entry.id),
            )
        return entry.model_copy(update={"payload": payload})

    def _sidecar_size(self, suffix: str) -> int:
        path = self.db_path.with_name(f"{self.db_path.name}{suffix}")
        return path.stat().st_size if path.exists() else 0

    @staticmethod
    def _repeat_count(payload_json: str) -> int:
        try:
            payload = json.loads(payload_json)
        except json.JSONDecodeError:
            return 1
        try:
            return max(1, int(payload.get("repeat_count", 1)))
        except (AttributeError, TypeError, ValueError):
            return 1

    def stats(self) -> dict[str, object]:
        db_size = self.db_path.stat().st_size if self.db_path.exists() else 0
        wal_size = self._sidecar_size("-wal")
        shm_size = self._sidecar_size("-shm")
        with self._connect() as conn:
            entry_count, oldest_entry_at, newest_entry_at = conn.execute(
                "SELECT COUNT(*), MIN(created_at), MAX(created_at) FROM audit_entries"
            ).fetchone()
            event_rows = conn.execute(
                """
                SELECT event_type, COUNT(*)
                FROM audit_entries
                GROUP BY event_type
                ORDER BY COUNT(*) DESC, event_type ASC
                """
            ).fetchall()
            rejected_payload_rows = conn.execute(
                "SELECT payload_json FROM audit_entries WHERE event_type = 'action.rejected'"
            ).fetchall()
        rejected_row_count = len(rejected_payload_rows)
        rejected_attempt_total = sum(self._repeat_count(row[0]) for row in rejected_payload_rows)
        return {
            "db_path": str(self.db_path),
            "db_size_bytes": db_size,
            "wal_size_bytes": wal_size,
            "shm_size_bytes": shm_size,
            "total_storage_bytes": db_size + wal_size + shm_size,
            "entry_count": int(entry_count),
            "oldest_entry_at": oldest_entry_at,
            "newest_entry_at": newest_entry_at,
            "event_type_counts": [{"event_type": row[0], "count": int(row[1])} for row in event_rows],
            "rejected_attempt_rows": rejected_row_count,
            "rejected_attempt_total": rejected_attempt_total,
        }

    @staticmethod
    def _entry_from_row(row: tuple[object, ...]) -> AuditEntry:
        return AuditEntry(
            id=row[0],
            created_at=row[1],
            event_type=row[2],
            actor=row[3],
            action_id=row[4],
            summary=row[5],
            payload=json.loads(row[6]),
        )

    def list_recent(self, limit: int = 100) -> list[AuditEntry]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, event_type, actor, action_id, summary, payload_json
                FROM audit_entries
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._entry_from_row(row) for row in rows]

    def get(self, entry_id: int) -> AuditEntry | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, created_at, event_type, actor, action_id, summary, payload_json
                FROM audit_entries
                WHERE id = ?
                """,
                (entry_id,),
            ).fetchone()
        if row is None:
            return None
        return self._entry_from_row(row)

    def list_for_export(self, limit: int | None = None) -> list[AuditEntry]:
        if limit is not None and limit < 1:
            raise ValueError("audit export limit must be positive")
        query = """
            SELECT id, created_at, event_type, actor, action_id, summary, payload_json
            FROM audit_entries
        """
        params: tuple[object, ...] = ()
        if limit is None:
            query += " ORDER BY id ASC"
        else:
            query += " ORDER BY id DESC LIMIT ?"
            params = (limit,)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        entries = [self._entry_from_row(row) for row in rows]
        if limit is not None:
            entries.reverse()
        return entries

    @staticmethod
    def _export_timestamp() -> str:
        return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    @staticmethod
    def _unique_export_base(output_dir: Path, timestamp: str) -> Path:
        base = output_dir / f"{timestamp}-hostmate-audit-export"
        candidate = base
        suffix = 1
        while candidate.with_suffix(".jsonl").exists() or candidate.with_suffix(".manifest.json").exists():
            candidate = output_dir / f"{timestamp}-hostmate-audit-export-{suffix}"
            suffix += 1
        return candidate

    def export_jsonl(self, output_dir: Path, *, limit: int | None = None) -> dict[str, object]:
        output_dir.mkdir(parents=True, exist_ok=True)
        entries = self.list_for_export(limit=limit)
        base = self._unique_export_base(output_dir, self._export_timestamp())
        jsonl_path = base.with_suffix(".jsonl")
        manifest_path = base.with_suffix(".manifest.json")
        digest = hashlib.sha256()

        with jsonl_path.open("w", encoding="utf-8", newline="\n") as handle:
            for entry in entries:
                line = entry.model_dump_json()
                handle.write(line)
                handle.write("\n")
                digest.update(line.encode("utf-8"))
                digest.update(b"\n")

        manifest = {
            "format": "hostmate-audit-jsonl-v1",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "source_db": str(self.db_path),
            "jsonl_path": str(jsonl_path),
            "manifest_path": str(manifest_path),
            "entry_count": len(entries),
            "oldest_entry_at": entries[0].created_at.isoformat() if entries else None,
            "newest_entry_at": entries[-1].created_at.isoformat() if entries else None,
            "sha256": digest.hexdigest(),
            "limit": limit,
        }
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return manifest

    def latest(self, event_type: str | None = None) -> AuditEntry | None:
        query = """
            SELECT id, created_at, event_type, actor, action_id, summary, payload_json
            FROM audit_entries
        """
        params: tuple[object, ...] = ()
        if event_type:
            query += " WHERE event_type = ?"
            params = (event_type,)
        query += " ORDER BY id DESC LIMIT 1"
        with self._connect() as conn:
            row = conn.execute(query, params).fetchone()
        if row is None:
            return None
        return self._entry_from_row(row)
