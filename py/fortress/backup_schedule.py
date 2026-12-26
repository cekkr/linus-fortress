"""Run the off-host backup from systemd and record its result without API credentials."""

import logging
import os
import re
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path
from typing import List, Optional
from uuid import uuid4

from fortress.audit import CommandLogger

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "host-recovery.sh"
STATE_DIR = Path("/var/lib/fortress/host-backup")
RESTIC_FAILURES = {3: "incomplete", 10: "repository_missing", 11: "repository_locked", 12: "wrong_password"}
SNAPSHOT_PATTERN = re.compile(r"^snapshot ([0-9a-f]{8,64}) saved$", re.MULTILINE)


def copy_register(source: str, directory: Path) -> Path:
    """Copy the live SQLite register consistently. Reading the file while the API writes could tear it."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = directory / "command_log.db"
    fd, name = tempfile.mkstemp(prefix=".command_log.", dir=directory)
    os.close(fd)
    try:
        with closing(sqlite3.connect(Path(source).absolute().as_uri() + "?mode=ro", uri=True)) as live, \
                closing(sqlite3.connect(name)) as copy:
            live.backup(copy)
        os.replace(name, destination)
    except BaseException:
        os.unlink(name)
        raise
    return destination


def parse_extra_paths(value: Optional[str]) -> List[str]:
    paths = [path for path in (value or "").split(":") if path]
    if any(not path.startswith("/") for path in paths):
        raise ValueError("FORTRESS_HOST_BACKUP_PATHS must list absolute paths")
    return paths


def run_scheduled_backup(logger: CommandLogger, state_dir: Path = STATE_DIR, script: Path = SCRIPT) -> int:
    run_id = uuid4().hex
    details = {"failed_steps": []}
    try:
        copy_register(logger.db_path, state_dir)
    except (OSError, sqlite3.Error) as exc:
        # Still save the rest of the host. The run is reported as failed.
        logging.error("Could not copy the audit register: %s", exc)
        details["failed_steps"].append("register_copy")
    try:
        # Restic's messages go to the journal. The register gets only the outcome.
        result = subprocess.run(
            ["bash", str(script), "backup", *parse_extra_paths(os.environ.get("FORTRESS_HOST_BACKUP_PATHS"))],
            stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, errors="replace",
        )
    except (OSError, ValueError) as exc:
        logging.error("Could not start the host backup: %s", exc)
        details["failed_steps"].append("restic")
        details["reason"] = "not_started"
    else:
        snapshot = SNAPSHOT_PATTERN.search(result.stdout)
        if snapshot:
            details["snapshot_id"] = snapshot.group(1)
        if result.returncode:
            details["failed_steps"].append("restic")
            details["reason"] = RESTIC_FAILURES.get(result.returncode, "failed")
    failed = bool(details["failed_steps"])
    recorded = logger.log(
        "systemd", "fortress-host-backup.service", "internal", "host_backup_scheduled",
        details=details, status="error" if failed else "success", request_id=run_id,
    )
    if not recorded:
        logging.error("Could not record the host backup outcome (run %s)", run_id)
    if failed:
        logging.error("Host backup failed in %s (run %s)", ", ".join(details["failed_steps"]), run_id)
    elif recorded:
        logging.info("Host backup completed, snapshot %s (run %s)", details.get("snapshot_id", "unknown"), run_id)
    return int(failed or not recorded)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    raise SystemExit(run_scheduled_backup(CommandLogger(os.environ.get(
        "FORTRESS_COMMAND_LOG_DB", "/var/lib/fortress/command_log.db"
    ))))
