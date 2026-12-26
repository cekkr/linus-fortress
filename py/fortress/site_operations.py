"""Durable progress records for site operations that replace live files or data.

Each site has at most one record. It is written before the guest changes and
removed once the operation has finished or its compensation has succeeded, so a
record whose site lock is free belongs to an API worker that did not finish.
"""

import contextlib
import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional

from .storage import json_store_lock_held, save_json

DOCUMENT_ROOT = "document_root"
DATABASE = "database"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def site_lock_path(sites_db: str, site_id: str) -> str:
    return os.path.join(f"{sites_db}.locks", hashlib.sha256(site_id.encode()).hexdigest())


def _record_path(sites_db: str, site_id: str) -> str:
    return os.path.join(f"{sites_db}.operations", f"{hashlib.sha256(site_id.encode()).hexdigest()}.json")


class SiteOperation:
    """Progress of one deploy or rollback. ``changed`` lists live data that may need recovery."""

    def __init__(self, path: str, record: Dict[str, Any]):
        self.path = path
        self.record = record

    @classmethod
    def create(cls, sites_db: str, site_id: str, **fields: Any) -> "SiteOperation":
        now = _now()
        return cls(_record_path(sites_db, site_id), {
            "operation_id": uuid.uuid4().hex, "site_id": site_id, **fields,
            "phase": "preparing", "changed": [], "started_at": now, "updated_at": now,
        })

    @classmethod
    def load(cls, sites_db: str, site_id: str) -> Optional["SiteOperation"]:
        path = _record_path(sites_db, site_id)
        record = _read(path)
        return None if record is None else cls(path, record)

    @property
    def staging(self) -> str:
        return self.record["staging_path"]

    def save(self) -> None:
        self.record["updated_at"] = _now()
        save_json(self.path, self.record)

    def changing(self, part: str, phase: str) -> None:
        """Persist that ``part`` may be modified. Callers must not touch it if this raises."""
        if part not in self.record["changed"]:
            self.record["changed"].append(part)
        self.record["phase"] = phase
        self.save()

    def note(self, phase: str, *, restored: Optional[str] = None) -> None:
        """Record progress without masking the outcome of the operation itself."""
        self.record["phase"] = phase
        if restored in self.record["changed"]:
            self.record["changed"].remove(restored)
        try:
            self.save()
        except OSError:
            logging.exception("Could not update the recovery record for a site operation")

    def settle(self) -> None:
        """Live data is final. A later interruption only leaves staging files behind."""
        self.record["changed"] = []
        self.note("cleanup")

    def finish(self) -> None:
        try:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.path)
        except OSError:
            logging.exception("Could not remove the recovery record for a site operation")


def _read(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path) as handle:
            record = json.load(handle)
    except FileNotFoundError:
        return None
    if not isinstance(record, dict) or not isinstance(record.get("changed"), list) or not record.get("staging_path"):
        raise ValueError("Invalid site recovery record")
    return record


def operation_state(sites_db: str, record: Dict[str, Any]) -> str:
    if json_store_lock_held(site_lock_path(sites_db, record["site_id"])):
        return "active"
    return "recovery_failed" if record.get("phase") == "recovery_failed" else "interrupted"


def describe_operation(sites_db: str, record: Dict[str, Any]) -> Dict[str, Any]:
    result = {key: record.get(key) for key in (
        "operation_id", "action", "phase", "changed", "container_name", "docroot", "backup_id",
        "staging_path", "request_id", "started_at", "updated_at",
    )}
    result["state"] = operation_state(sites_db, record)
    return result


def summarize_operation(sites_db: str, site_id: str) -> Optional[Dict[str, Any]]:
    """Public status for site listings. Keep guest paths out of this view."""
    try:
        operation = SiteOperation.load(sites_db, site_id)
    except (OSError, ValueError):
        return {"state": "unreadable"}
    if operation is None:
        return None
    return {
        "state": operation_state(sites_db, operation.record),
        **{key: operation.record.get(key) for key in ("operation_id", "action", "started_at")},
    }


def iter_operations(sites_db: str) -> Iterator[Dict[str, Any]]:
    directory = f"{sites_db}.operations"
    try:
        names: List[str] = sorted(os.listdir(directory))
    except FileNotFoundError:
        return
    for name in names:
        if name.endswith(".json") and not name.startswith("."):
            record = _read(os.path.join(directory, name))
            if record is not None:
                yield record
