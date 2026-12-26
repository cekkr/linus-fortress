import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "py")))

from fortress import backup_schedule
from fortress.audit import HOST_BACKUP_REASONS, CommandLogger


class ScheduledBackupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.logger = CommandLogger(str(self.root / "audit.db"))
        self.script = self.root / "backup.sh"
        self.state = self.root / "host-backup"
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("FORTRESS_HOST_BACKUP_PATHS", None)

    def run_backup(self, body, expected, max_age=26):
        self.script.write_text(body)
        with self.assertLogs(level="INFO") as journal:
            self.assertEqual(backup_schedule.run_scheduled_backup(self.logger, self.state, self.script), expected)
        report = self.logger.scheduled_host_backup(max_age)
        self.assertIn(report["run_id"], journal.output[-1])
        return report

    def age_last_run(self, hours):
        with closing(sqlite3.connect(self.logger.db_path)) as conn, conn:
            conn.execute(
                "UPDATE command_log SET timestamp = datetime('now', ?) WHERE id = (SELECT MAX(id) FROM command_log)",
                (f"-{hours} hours",),
            )

    def test_success_records_snapshot_and_a_consistent_register_copy(self):
        self.logger.log("operator", "status", "api", "status")
        os.environ["FORTRESS_HOST_BACKUP_PATHS"] = "/srv/exports:/srv/shared files"
        report = self.run_backup(
            f'printf "%s\\n" "$@" > "{self.root}/args"\necho "repository opened"\necho "snapshot 4f3c2b1a saved"\n', 0,
        )
        self.assertEqual((self.root / "args").read_text().splitlines(), ["backup", "/srv/exports", "/srv/shared files"])
        self.assertEqual(
            (report["status"], report["snapshot_id"], report["overdue"], report["failed_steps"]),
            ("success", "4f3c2b1a", False, []),
        )
        copy = self.state / "command_log.db"
        self.assertEqual([path.name for path in self.state.iterdir()], [copy.name])
        self.assertEqual((copy.stat().st_mode & 0o777, self.state.stat().st_mode & 0o777), (0o600, 0o700))
        with closing(sqlite3.connect(copy)) as conn:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            self.assertEqual(conn.execute("SELECT action FROM command_log").fetchall(), [("status",)])

    def test_failure_keeps_the_last_success_and_hides_output(self):
        self.run_backup("echo 'snapshot 4f3c2b1a saved'", 0)
        for code, reason in ((3, "incomplete"), (1, "failed"), (11, "repository_locked"), (12, "wrong_password")):
            with self.subTest(code=code):
                report = self.run_backup(f"echo 'secret repository output'; exit {code}", 1)
                self.assertEqual((report["status"], report["reason"], report["overdue"]), ("error", reason, False))
                self.assertIsNotNone(report["last_success_at"])
        with closing(sqlite3.connect(self.logger.db_path)) as conn:
            self.assertNotIn("secret repository", str(conn.execute("SELECT * FROM command_log").fetchall()))
        self.assertLessEqual(set(backup_schedule.RESTIC_FAILURES.values()), set(HOST_BACKUP_REASONS))

    def test_age_comes_from_the_last_success_even_when_nothing_runs(self):
        self.assertTrue(self.logger.scheduled_host_backup(26)["overdue"])
        self.assertFalse(self.logger.scheduled_host_backup(0)["overdue"])
        self.run_backup("exit 0", 0)
        self.age_last_run(25)
        self.assertFalse(self.logger.scheduled_host_backup(26)["overdue"])
        self.age_last_run(27)
        self.assertTrue(self.logger.scheduled_host_backup(26)["overdue"])
        # A recent failure does not reset the age.
        self.assertTrue(self.run_backup("exit 1", 1)["overdue"])

    def test_register_copy_failure_still_backs_up_the_host_but_fails_the_run(self):
        self.state.write_text("not a directory")
        report = self.run_backup(f'touch "{self.root}/ran"\necho "snapshot 4f3c2b1a saved"', 1)
        self.assertTrue((self.root / "ran").exists())
        self.assertEqual((report["status"], report["failed_steps"], report["snapshot_id"]), ("error", ["register_copy"], "4f3c2b1a"))

    def test_relative_extra_path_never_starts_the_backup(self):
        os.environ["FORTRESS_HOST_BACKUP_PATHS"] = "/srv/exports:--exclude=/etc"
        report = self.run_backup(f'touch "{self.root}/ran"', 1)
        self.assertEqual((report["reason"], (self.root / "ran").exists()), ("not_started", False))

    def test_register_values_outside_the_contract_are_dropped(self):
        self.logger.log("systemd", "unit", "internal", "host_backup_scheduled", status="error", request_id="run", details={
            "failed_steps": ["restic", "private info"], "reason": "private info", "snapshot_id": "private info",
        })
        report = self.logger.scheduled_host_backup(26)
        self.assertEqual(report["failed_steps"], ["restic"])
        self.assertNotIn("private info", str(report))

    def test_unreadable_register_is_reported_as_overdue(self):
        Path(self.logger.db_path).unlink()
        with self.assertLogs(level="ERROR"):
            report = self.logger.scheduled_host_backup(26)
        self.assertEqual((report["status"], report["overdue"]), ("unavailable", True))


if __name__ == "__main__":
    unittest.main()
