import json
import os
import re
import sqlite3
import threading
import logging
from contextlib import closing
from pathlib import Path
from typing import Optional, Dict, Any, List


HOST_BACKUP_REASONS = (
    "incomplete", "repository_missing", "repository_locked", "wrong_password", "not_started", "failed",
)


class CommandLogger:
    """Recording layer for API and container activity into SQLite."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._ensure_database()

    def _ensure_database(self):
        directory = os.path.dirname(self.db_path)
        try:
            if directory:
                os.makedirs(directory, exist_ok=True)
            # Open existing databases without truncating their history, including on upgrade.
            fd = os.open(self.db_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            with closing(sqlite3.connect(self.db_path)) as conn, conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS command_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                        actor TEXT,
                        endpoint TEXT,
                        category TEXT,
                        action TEXT,
                        target TEXT,
                        details TEXT,
                        status TEXT,
                        request_id TEXT
                    )
                    """
                )
                columns = {column[1] for column in conn.execute("PRAGMA table_info(command_log)")}
                if "request_id" not in columns:
                    conn.execute("ALTER TABLE command_log ADD COLUMN request_id TEXT")
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS command_log_request_id ON command_log (request_id)"
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS command_log_tls_renewal_target ON command_log (target, id DESC)
                    WHERE category = 'api' AND action = 'tls_renew' AND target IS NOT NULL
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS command_log_tls_renewal_scheduled ON command_log (id DESC)
                    WHERE category = 'internal' AND action = 'tls_renew_scheduled'
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS command_log_system_upgrade ON command_log (id DESC)
                    WHERE category = 'api' AND action = 'system_upgrade'
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS command_log_routing_refresh ON command_log (id DESC)
                    WHERE category = 'internal' AND action = 'routing_refresh_scheduled'
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS command_log_host_backup ON command_log (id DESC)
                    WHERE category = 'internal' AND action = 'host_backup_scheduled'
                    """
                )
        except (OSError, sqlite3.Error) as exc:
            logging.error("Unable to initialize command log database: %s", exc)

    def tls_renewal_history(self, cert_name: str) -> Optional[List[Dict[str, Any]]]:
        """Return recent named renewal outcomes, or None if the register is unavailable."""
        try:
            uri = Path(self.db_path).absolute().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                rows = conn.execute(
                    """
                    SELECT strftime('%Y-%m-%dT%H:%M:%SZ', timestamp), status, details, request_id
                    FROM command_log
                    WHERE category = 'api' AND action = 'tls_renew' AND target = ?
                    ORDER BY id DESC LIMIT 10
                    """,
                    (cert_name,),
                ).fetchall()
        except sqlite3.Error as exc:
            logging.error("Unable to read TLS renewal history: %s", exc)
            return None

        history = []
        for timestamp, status, details, request_id in rows:
            try:
                metadata = json.loads(details or "{}")
            except ValueError:
                metadata = {}
            history.append({
                "timestamp": timestamp,
                "status": status,
                "dry_run": isinstance(metadata, dict) and metadata.get("dry_run") is True,
                "request_id": request_id,
            })
        return history

    def scheduled_tls_renewal(self) -> Dict[str, Any]:
        """Read the latest completed scheduler run without exposing command output."""
        try:
            uri = Path(self.db_path).absolute().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                row = conn.execute(
                    """
                    SELECT strftime('%Y-%m-%dT%H:%M:%SZ', timestamp), status, details, request_id
                    FROM command_log
                    WHERE category = 'internal' AND action = 'tls_renew_scheduled'
                    ORDER BY id DESC LIMIT 1
                    """
                ).fetchone()
        except sqlite3.Error as exc:
            logging.error("Unable to read scheduled TLS renewal: %s", exc)
            return {"status": "unavailable"}
        if row is None:
            return {"status": "never_run"}

        timestamp, status, details, run_id = row
        try:
            metadata = json.loads(details or "{}")
        except ValueError:
            metadata = {}
        steps = metadata.get("failed_steps") if isinstance(metadata, dict) else None
        return {
            "timestamp": timestamp,
            "status": status,
            "run_id": run_id,
            "failed_steps": [
                step for step in ("certbot", "nginx_config", "nginx_reload")
                if isinstance(steps, list) and step in steps
            ],
        }

    def scheduled_host_backup(self, max_age_hours: float = 0) -> Dict[str, Any]:
        """Report the latest scheduled host backup and whether the last good one is too old.

        The age is measured here so that a disabled timer or a dead job still becomes overdue.
        """
        query = """
            SELECT strftime('%Y-%m-%dT%H:%M:%SZ', timestamp), status, details, request_id,
                   strftime('%s', 'now') - strftime('%s', timestamp)
            FROM command_log
            WHERE category = 'internal' AND action = 'host_backup_scheduled' {}
            ORDER BY id DESC LIMIT 1
        """
        try:
            uri = Path(self.db_path).absolute().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                latest = conn.execute(query.format("")).fetchone()
                good = conn.execute(query.format("AND status = 'success'")).fetchone()
        except sqlite3.Error as exc:
            logging.error("Unable to read scheduled host backups: %s", exc)
            return {"status": "unavailable", "overdue": max_age_hours > 0, "max_age_hours": max_age_hours}
        report: Dict[str, Any] = {
            "status": latest[1] if latest else "never_run",
            "last_success_at": good[0] if good else None,
            "overdue": max_age_hours > 0 and (good is None or good[4] > max_age_hours * 3600),
            "max_age_hours": max_age_hours,
        }
        if latest:
            try:
                metadata = json.loads(latest[2] or "{}")
            except ValueError:
                metadata = {}
            if not isinstance(metadata, dict):
                metadata = {}
            steps = metadata.get("failed_steps")
            report.update(
                timestamp=latest[0], run_id=latest[3],
                failed_steps=[step for step in ("register_copy", "restic") if isinstance(steps, list) and step in steps],
            )
            if metadata.get("reason") in HOST_BACKUP_REASONS:
                report["reason"] = metadata["reason"]
            if re.fullmatch(r"[0-9a-f]{8,64}", str(metadata.get("snapshot_id"))):
                report["snapshot_id"] = metadata["snapshot_id"]
        return report

    def scheduled_routing_refresh(self) -> Dict[str, Any]:
        """Project only the aggregate outcome of the latest periodic routing check."""
        try:
            uri = Path(self.db_path).absolute().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                row = conn.execute(
                    """
                    SELECT strftime('%Y-%m-%dT%H:%M:%SZ', timestamp), status, details, request_id
                    FROM command_log
                    WHERE category = 'internal' AND action = 'routing_refresh_scheduled'
                    ORDER BY id DESC LIMIT 1
                    """
                ).fetchone()
        except sqlite3.Error as exc:
            logging.error("Unable to read scheduled routing refresh: %s", exc)
            return {"status": "unavailable"}
        if row is None:
            return {"status": "never_run"}
        timestamp, status, details, run_id = row
        if status == "running":
            return {"status": "pending", "timestamp": timestamp, "run_id": run_id}
        try:
            metadata = json.loads(details or "{}")
        except ValueError:
            metadata = {}
        if not isinstance(metadata, dict):
            metadata = {}
        failure = metadata.get("failure")
        return {
            "timestamp": timestamp,
            "status": status,
            "run_id": run_id,
            **{
                key: metadata[key] if type(metadata.get(key)) is int and metadata[key] >= 0 else 0
                for key in ("updated", "unavailable", "custom")
            },
            "failure": failure if failure in ("audit", "inventory", "nginx", "policy", "rollback") else None,
        }

    def system_upgrade_history(self) -> Optional[List[Dict[str, Any]]]:
        """Read recent upgrade outcomes, including preflights, from the existing audit register."""
        try:
            uri = Path(self.db_path).absolute().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                rows = conn.execute(
                    """
                    SELECT strftime('%Y-%m-%dT%H:%M:%SZ', timestamp), status, details, request_id
                    FROM command_log
                    WHERE category = 'api' AND action = 'system_upgrade' AND status IN ('success', 'error')
                    ORDER BY id DESC LIMIT 10
                    """
                ).fetchall()
        except sqlite3.Error as exc:
            logging.error("Unable to read system upgrade history: %s", exc)
            return None

        history = []
        for timestamp, status, details, request_id in rows:
            try:
                metadata = json.loads(details or "{}")
            except ValueError:
                metadata = {}
            if not isinstance(metadata, dict):
                metadata = {}
            options = {
                key: metadata[key] if isinstance(metadata.get(key), bool) else None
                for key in ("dry_run", "packages", "migrations")
            }
            history.append({
                "timestamp": timestamp,
                "status": status,
                **options,
                "request_id": request_id,
            })
        return history

    def log(
        self,
        actor: str,
        endpoint: str,
        category: str,
        action: str,
        target: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        status: str = "success",
        request_id: Optional[str] = None,
    ) -> bool:
        payload = json.dumps(details, default=str) if details is not None else None
        try:
            with self._lock:
                with closing(sqlite3.connect(self.db_path)) as conn, conn:
                    conn.execute(
                        """
                        INSERT INTO command_log (actor, endpoint, category, action, target, details, status, request_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (actor, endpoint, category, action, target, payload, status, request_id),
                    )
            return True
        except (OSError, sqlite3.Error) as exc:
            logging.error("Failed to persist audit log entry: %s", exc)
            return False
