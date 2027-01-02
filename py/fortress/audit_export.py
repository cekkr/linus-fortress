"""Copy the audit register to the systemd journal and check that a collector off this host confirmed it.

systemd-journal-upload sends the journal, including the operating system's audit events, and saves the position
of the last entry the collector accepted. Comparing that position with the last exported event shows what has
really left this host.
"""

import hashlib
import json
import logging
import os
import re
import socket
import sqlite3
import subprocess
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional

from fortress.audit import CommandLogger
from fortress.storage import json_store_lock, load_json_dict, save_json

AUDIT_EXPORT_DB = "/var/lib/fortress/audit_export.json"
UPLOAD_STATE = "/var/lib/systemd/journal-upload/state"
JOURNAL_SOCKET = "/run/systemd/journal/socket"
JOURNAL_DIRECTORY = "/var/log/journal"
UNIT = "fortress-audit-export.service"
IDENTIFIER = "fortress-audit"
BATCH_ROWS = 1000
# The register keeps every event, so the export can wait for the collector instead of filling the journal.
MAX_UNCONFIRMED = 20000
MAX_EVENT_BYTES = 1024 * 1024
SEND_BUFFER_BYTES = 2 * MAX_EVENT_BYTES
SO_SNDBUFFORCE = 32  # Linux. Not in Python's socket module.
FAILED_STEPS = ("audit_register", "journal", "journal_storage")
COLUMNS = ("id", "timestamp", "actor", "endpoint", "category", "action", "target", "details", "status", "request_id")


def _iso(timestamp: Optional[float]) -> Optional[str]:
    if not isinstance(timestamp, (int, float)):
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _digest(event: str) -> str:
    return hashlib.sha256(event.encode()).hexdigest()


def read_events(register: str, after: int, limit: int) -> List[Dict[str, Any]]:
    uri = Path(register).absolute().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        rows = conn.execute(
            f"SELECT {', '.join(COLUMNS)} FROM command_log WHERE id > ? ORDER BY id LIMIT ?", (after, limit),
        ).fetchall()
    return [dict(zip(COLUMNS, row)) for row in rows]


def _bounded(row: Dict[str, Any], event: str) -> str:
    """Replace the details of an oversized event, which the journal would refuse, by their size and hash."""
    if len(event) <= MAX_EVENT_BYTES:
        return event
    details = str(row["details"])
    return json.dumps({
        **row, "details": None, "details_omitted": {"characters": len(details), "sha256": _digest(details)},
    })


def parse_cursor(cursor: Any) -> Optional[Dict[str, Any]]:
    match = re.match(r"s=([0-9a-f]+);i=([0-9a-f]+);.*?\bt=([0-9a-f]+)", cursor if isinstance(cursor, str) else "")
    return {"source": match[1], "sequence": int(match[2], 16), "time": int(match[3], 16)} if match else None


def cursor_reached(position: Any, target: Any) -> bool:
    """Tell whether one journal position is at or after another."""
    at, wanted = parse_cursor(position), parse_cursor(target)
    if at is None or wanted is None:
        return False
    # Sequence numbers only compare within one source. journald starts a new one when its files are replaced.
    key = "sequence" if at["source"] == wanted["source"] else "time"
    return at[key] >= wanted[key]


class Journal:
    def __init__(
        self, socket_path: str = JOURNAL_SOCKET, directory: str = JOURNAL_DIRECTORY, upload_state: str = UPLOAD_STATE,
    ):
        self.socket_path = socket_path
        self.directory = directory
        self.upload_state = upload_state

    @staticmethod
    def encode(fields: Mapping[str, Any]) -> bytes:
        """Use the length-prefixed form for every field, so that no value can add a field of its own."""
        entry = bytearray()
        for name, value in fields.items():
            data = str(value).encode("utf-8", "replace")
            entry += name.encode() + b"\n" + len(data).to_bytes(8, "little") + data + b"\n"
        return bytes(entry)

    def send(self, entries: List[Mapping[str, Any]]) -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            # An entry must fit in one datagram. The usual memory file for large entries is not an option,
            # because SELinux does not let journald read one that comes from a service.
            try:
                sock.setsockopt(socket.SOL_SOCKET, SO_SNDBUFFORCE, SEND_BUFFER_BYTES)
            except OSError:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SEND_BUFFER_BYTES)
            sock.connect(self.socket_path)
            for fields in entries:
                sock.send(self.encode(fields))

    def find(self, **fields: Any) -> List[Dict[str, Any]]:
        """Return the cursor and event ID of matching entries that this user's processes wrote."""
        subprocess.run(["journalctl", "--sync"], check=True, capture_output=True, timeout=60)
        matches = [f"{name}={value}" for name, value in fields.items()]
        result = subprocess.run(
            ["journalctl", "--no-pager", "--quiet", "--output=json", "--output-fields=FORTRESS_EVENT_ID",
             f"SYSLOG_IDENTIFIER={IDENTIFIER}", f"_UID={os.geteuid()}", *matches],
            check=True, capture_output=True, text=True, timeout=120,
        )
        return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]

    def is_persistent(self) -> bool:
        try:
            machine = Path("/etc/machine-id").read_text().strip()
            return bool(machine) and os.path.isdir(os.path.join(self.directory, machine))
        except OSError:
            return False

    def uploaded_position(self) -> Optional[str]:
        try:
            content = Path(self.upload_state).read_text()
        except OSError:
            return None
        match = re.search(r"^LAST_CURSOR=(.+)$", content, re.MULTILINE)
        return match[1] if match else None


class AuditExporter:
    def __init__(
        self, logger: CommandLogger, path: str = AUDIT_EXPORT_DB, journal: Optional[Journal] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.logger = logger
        self.path = path
        self.journal = journal or Journal()
        self._clock = clock

    def _load(self) -> Dict[str, Any]:
        return {
            "register": uuid.uuid4().hex, "exported_id": 0, "exported_digest": None, "confirmed_id": 0,
            "confirmed_digest": None, "checkpoint": None, **load_json_dict(self.path, "audit export"),
        }

    def _fields(self, state: Dict[str, Any], batch_id: str, row: Dict[str, Any], event: str) -> Dict[str, Any]:
        failed = row["status"] not in ("success", "running")
        return {
            "MESSAGE": f"{row['action']} {row['status']}", "PRIORITY": 4 if failed else 6,
            "SYSLOG_IDENTIFIER": IDENTIFIER,
            "FORTRESS_REGISTER": state["register"], "FORTRESS_EVENT_ID": row["id"], "FORTRESS_EXPORT_BATCH": batch_id,
            "FORTRESS_ACTION": row["action"], "FORTRESS_STATUS": row["status"], "FORTRESS_ACTOR": row["actor"],
            "FORTRESS_REQUEST_ID": row["request_id"] or "", "FORTRESS_EVENT": event,
        }

    def _check_register(self, state: Dict[str, Any], now: float) -> None:
        """Start over under a new register ID if the last exported event is gone or different."""
        if state["exported_id"]:
            rows = read_events(self.logger.db_path, state["exported_id"] - 1, 1)
            if rows and rows[0]["id"] == state["exported_id"] \
                    and _digest(json.dumps(rows[0])) == state["exported_digest"]:
                return
            logging.error("The audit register no longer matches the events exported from it")
            state.update(register=uuid.uuid4().hex, register_changed_at=now)
            state.update(exported_id=0, confirmed_id=0, exported_digest=None, confirmed_digest=None, checkpoint=None)

    def _confirm(self, state: Dict[str, Any]) -> None:
        """Move the confirmed position forward once the collector has accepted the checkpoint."""
        checkpoint = state["checkpoint"]
        if not checkpoint or not cursor_reached(self.journal.uploaded_position(), checkpoint["cursor"]):
            return
        # journald removes its oldest entries first, so the rest are there if the first one is.
        first = {"FORTRESS_REGISTER": state["register"], "FORTRESS_EVENT_ID": state["confirmed_id"] + 1}
        if not self.journal.find(**first):
            logging.warning("The journal dropped audit events before they were sent. Exporting them again.")
            state.update(
                exported_id=state["confirmed_id"], exported_digest=state["confirmed_digest"], checkpoint=None,
            )
            return
        state.update(
            confirmed_id=checkpoint["id"], confirmed_digest=checkpoint["digest"],
            delivered_through=checkpoint["at"], checkpoint=None,
        )

    def _export(self, state: Dict[str, Any]) -> None:
        while state["exported_id"] - state["confirmed_id"] < MAX_UNCONFIRMED:
            read_at = self._clock()
            rows = read_events(self.logger.db_path, state["exported_id"], BATCH_ROWS)
            if not rows:
                if state["exported_id"] == state["confirmed_id"]:
                    state["delivered_through"] = read_at
                return
            if state["exported_id"] and rows[-1]["id"] - state["exported_id"] != len(rows):
                # IDs have no gaps unless someone deleted events.
                logging.error("Events are missing from the audit register")
                state["register_changed_at"] = read_at
            batch_id = uuid.uuid4().hex
            events = [json.dumps(row) for row in rows]
            self.journal.send([
                self._fields(state, batch_id, row, _bounded(row, event)) for row, event in zip(rows, events)
            ])
            # journald can drop entries under load, so look them up before moving on.
            written = self.journal.find(FORTRESS_REGISTER=state["register"], FORTRESS_EXPORT_BATCH=batch_id)
            if [entry.get("FORTRESS_EVENT_ID") for entry in written] != [str(row["id"]) for row in rows]:
                raise OSError("the journal did not keep every exported event")
            state.update(
                exported_id=rows[-1]["id"], exported_digest=_digest(events[-1]),
                exported_cursor=written[-1]["__CURSOR"], exported_at=read_at,
            )
            save_json(self.path, state)

    def run(self) -> int:
        run_id, failed = uuid.uuid4().hex, []
        with json_store_lock(self.path):
            state = self._load()
            previous = state.get("failed_steps")
            if not self.journal.is_persistent():
                logging.error("The journal is not stored on disk, so a restart loses events that were not sent")
                failed.append("journal_storage")
            try:
                self._check_register(state, self._clock())
                self._confirm(state)
                self._export(state)
            except sqlite3.Error as exc:
                logging.error("Could not read the audit register: %s", exc)
                failed.append("audit_register")
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                logging.error("Could not export to the journal: %s", exc)
                failed.append("journal")
            # Keep one checkpoint until it is confirmed. Moving it every run would never let a slow uploader reach it.
            if state["checkpoint"] is None and state["exported_id"] > state["confirmed_id"]:
                state["checkpoint"] = {
                    "id": state["exported_id"], "digest": state["exported_digest"],
                    "cursor": state["exported_cursor"], "at": state["exported_at"],
                }
            state.update(checked_at=self._clock(), run_id=run_id, failed_steps=failed)
            save_json(self.path, state)
        if failed != previous:
            # Record changes only. An entry per run would give every later run something to export.
            self.logger.log(
                "systemd", UNIT, "internal", "audit_export_scheduled", details={"failed_steps": failed},
                status="error" if failed else "success", request_id=run_id,
            )
        return int(bool(failed))


def audit_export_report(path: str, max_age_minutes: float = 0, now: Optional[float] = None) -> Dict[str, Any]:
    """Summarize the export. The age is measured here, so a stopped timer or uploader becomes overdue."""
    now = time.time() if now is None else now
    state = load_json_dict(path, "audit export")
    delivered, steps = state.get("delivered_through"), state.get("failed_steps")
    steps = [step for step in FAILED_STEPS if isinstance(steps, list) and step in steps]
    return {
        "status": "error" if steps else "success" if state.get("checked_at") else "never_run",
        "checked_at": _iso(state.get("checked_at")),
        "delivered_through": _iso(delivered),
        "unconfirmed": max(0, state.get("exported_id", 0) - state.get("confirmed_id", 0)),
        "overdue": max_age_minutes > 0 and (_iso(delivered) is None or now - delivered > max_age_minutes * 60),
        "max_age_minutes": max_age_minutes,
        "register_changed_at": _iso(state.get("register_changed_at")),
        "failed_steps": steps,
        "run_id": state.get("run_id"),
    }


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    register = os.environ.get("FORTRESS_COMMAND_LOG_DB", "/var/lib/fortress/command_log.db")
    return AuditExporter(CommandLogger(register)).run()


if __name__ == "__main__":
    raise SystemExit(main())
