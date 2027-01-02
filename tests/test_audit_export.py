import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "py")))

from fortress import audit_export
from fortress.audit import CommandLogger
from fortress.audit_export import AuditExporter, Journal, audit_export_report, cursor_reached


class FakeJournal(Journal):
    """Keeps entries in memory and acts as the uploader when a test calls ``upload``."""

    def __init__(self):
        super().__init__()
        self.entries, self.sequence, self.position = [], 0, None
        self.persistent, self.lose = True, 0

    def send(self, entries):
        for fields in entries:
            self.sequence += 1
            if self.lose:
                self.lose -= 1
                continue
            cursor = f"s=ab;i={self.sequence:x};b=cd;m=1;t={self.sequence:x};x=1"
            self.entries.append({"__CURSOR": cursor, **{name: str(value) for name, value in fields.items()}})

    def find(self, **fields):
        return [entry for entry in self.entries if all(entry[name] == str(value) for name, value in fields.items())]

    def is_persistent(self):
        return self.persistent

    def uploaded_position(self):
        return self.position

    def upload(self):
        self.position = self.entries[-1]["__CURSOR"]

    def events(self):
        return [json.loads(entry["FORTRESS_EVENT"]) for entry in self.entries]


class ExporterTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.logger = CommandLogger(str(self.root / "audit.db"))
        self.state = str(self.root / "audit_export.json")
        self.journal = FakeJournal()
        self.now = 1_800_000_000

    def record(self, *actions):
        for action in actions:
            self.logger.log("operator", "/x", "api", action, "web01", {"note": "line\nbreak"}, request_id="r1")

    def run_export(self, expected=0):
        self.now += 60
        exporter = AuditExporter(self.logger, self.state, self.journal, clock=lambda: self.now)
        self.assertEqual(exporter.run(), expected)
        return self.report()

    def report(self, max_age=0):
        return audit_export_report(self.state, max_age, now=self.now)

    def sql(self, statement):
        with closing(sqlite3.connect(self.logger.db_path)) as conn, conn:
            return conn.execute(statement).fetchall()

    def test_events_are_exported_once_and_confirmed_by_the_collector(self):
        self.record("first", "second")
        report = self.run_export()
        self.assertEqual((report["unconfirmed"], report["delivered_through"], report["status"]), (2, None, "success"))
        self.assertEqual([event["action"] for event in self.journal.events()], ["first", "second"])
        self.assertEqual(json.loads(self.journal.events()[0]["details"]), {"note": "line\nbreak"})
        self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o600)
        exported_at = self.now

        # Without an answer from the collector, nothing is confirmed.
        self.assertIsNone(self.run_export()["delivered_through"])
        self.journal.upload()
        report = self.run_export()
        self.assertEqual(report["delivered_through"], audit_export._iso(exported_at))
        self.journal.upload()
        report = self.run_export()
        self.assertEqual((report["unconfirmed"], report["delivered_through"]), (0, audit_export._iso(self.now)))
        # The register gets one entry for the first result, not one per run.
        self.assertEqual(
            [event["action"] for event in self.journal.events()], ["first", "second", "audit_export_scheduled"],
        )

    def test_a_steady_stream_still_gets_confirmed_by_a_slow_uploader(self):
        for index in range(4):
            self.record(f"event{index}")
            position = self.journal.entries[-1]["__CURSOR"] if self.journal.entries else None
            self.run_export()
            self.journal.position = position
        self.assertGreater(json.loads(Path(self.state).read_text())["confirmed_id"], 0)

    def test_age_is_measured_when_it_is_read(self):
        self.assertEqual((self.report()["status"], self.report()["overdue"]), ("never_run", False))
        self.assertTrue(self.report(15)["overdue"])
        # The first run finds an empty register and records its own result, which the second one exports.
        self.run_export()
        self.run_export()
        self.journal.upload()
        self.run_export()
        self.assertFalse(self.report(15)["overdue"])
        self.now += 16 * 60
        self.assertTrue(self.report(15)["overdue"])
        self.assertFalse(self.report(0)["overdue"])

    def test_events_the_journal_dropped_before_upload_are_exported_again(self):
        self.record("first", "second")
        self.run_export()
        self.journal.entries.clear()
        self.journal.send([{"SYSLOG_IDENTIFIER": "other", "FORTRESS_EVENT": "{}", "FORTRESS_EVENT_ID": "",
                            "FORTRESS_REGISTER": "", "FORTRESS_EXPORT_BATCH": ""}])
        self.journal.upload()
        with self.assertLogs(level="WARNING"):
            report = self.run_export()
        self.assertEqual([event.get("action") for event in self.journal.events()[1:3]], ["first", "second"])
        self.assertIsNone(report["delivered_through"])
        # Starting again from a confirmed position must not look like a changed register.
        self.journal.upload()
        self.run_export()
        self.record("third")
        self.run_export()
        self.journal.entries.clear()
        self.journal.send([{"FORTRESS_EVENT": "{}", "FORTRESS_EVENT_ID": "", "FORTRESS_REGISTER": "", "FORTRESS_EXPORT_BATCH": ""}])
        self.journal.upload()
        with self.assertLogs(level="WARNING"):
            self.run_export()
        self.record("fourth")
        self.assertIsNone(self.run_export()["register_changed_at"])
        self.assertIn("fourth", [event.get("action") for event in self.journal.events()])

    def test_an_entry_lost_by_the_journal_fails_the_run_and_is_sent_again(self):
        self.record("first", "second")
        self.journal.lose = 1
        with self.assertLogs(level="ERROR"):
            report = self.run_export(1)
        self.assertEqual((report["failed_steps"], report["unconfirmed"]), (["journal"], 0))
        self.assertEqual(self.run_export()["status"], "success")
        # The entry that did arrive is sent again with the same register and event ID.
        self.assertEqual(
            [event["action"] for event in self.journal.events()],
            ["second", "first", "second", "audit_export_scheduled"],
        )
        self.assertEqual(
            self.sql("SELECT status FROM command_log WHERE action = 'audit_export_scheduled' ORDER BY id"),
            [("error",), ("success",)],
        )

    def test_a_changed_or_truncated_register_is_reported_and_exported_under_a_new_id(self):
        for statement in (
            "UPDATE command_log SET actor = 'someone' WHERE id = (SELECT MAX(id) FROM command_log)",
            "DELETE FROM command_log WHERE id = (SELECT MAX(id) FROM command_log)",
        ):
            self.record("first", "second")
            self.run_export()
            before = self.run_export()
            register = json.loads(Path(self.state).read_text())["register"]
            self.sql(statement)
            with self.assertLogs(level="ERROR"):
                after = self.run_export()
            self.assertNotEqual(after["register_changed_at"], before["register_changed_at"])
            self.assertNotEqual(json.loads(Path(self.state).read_text())["register"], register)
            last_id = self.sql("SELECT MAX(id) FROM command_log")[0][0]
            self.assertEqual(self.journal.entries[-1]["FORTRESS_EVENT_ID"], str(last_id))

    def test_events_deleted_before_their_export_are_noticed(self):
        self.record("first")
        self.run_export()
        self.run_export()
        self.record("second", "third")
        self.sql("DELETE FROM command_log WHERE action = 'second'")
        with self.assertLogs(level="ERROR"):
            self.assertIsNotNone(self.run_export()["register_changed_at"])

    def test_export_waits_when_the_collector_is_far_behind(self):
        with mock.patch.multiple(audit_export, MAX_UNCONFIRMED=4, BATCH_ROWS=2):
            self.record(*(f"event{index}" for index in range(10)))
            self.assertEqual(self.run_export()["unconfirmed"], 4)
            self.assertEqual(self.run_export()["unconfirmed"], 4)
            self.journal.upload()
            self.run_export()
        self.assertEqual(len(self.journal.entries), 8)

    def test_an_oversized_event_keeps_a_hash_of_its_details(self):
        self.logger.log("operator", "/x", "api", "huge", details={"text": "x" * audit_export.MAX_EVENT_BYTES})
        self.run_export()
        self.record("next")
        self.assertIsNone(self.run_export()["register_changed_at"])
        event = self.journal.events()[0]
        details = self.sql("SELECT details FROM command_log WHERE action = 'huge'")[0][0]
        self.assertEqual((event["action"], event["details"]), ("huge", None))
        self.assertEqual(event["details_omitted"], {"characters": len(details), "sha256": audit_export._digest(details)})
        self.assertEqual(self.journal.events()[-1]["action"], "next")

    def test_storage_and_register_failures_are_named(self):
        self.journal.persistent = False
        with self.assertLogs(level="ERROR"):
            self.assertEqual(self.run_export(1)["failed_steps"], ["journal_storage"])
        self.assertEqual(len(self.journal.entries), 0)
        self.record("first")
        with mock.patch.object(audit_export, "read_events", side_effect=sqlite3.OperationalError("locked")), \
                self.assertLogs(level="ERROR"):
            self.assertEqual(self.run_export(1)["failed_steps"], ["audit_register", "journal_storage"])
        self.assertIsNone(self.report()["register_changed_at"])


class JournalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_values_cannot_add_fields(self):
        data = Journal.encode({"MESSAGE": "one\nFORTRESS_STATUS=success", "FORTRESS_STATUS": "error"})
        value = b"one\nFORTRESS_STATUS=success"
        self.assertEqual(
            data, b"MESSAGE\n" + len(value).to_bytes(8, "little") + value + b"\n"
            b"FORTRESS_STATUS\n" + (5).to_bytes(8, "little") + b"error\n",
        )

    def test_entries_reach_the_socket(self):
        path = str(self.root / "s")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
            server.bind(path)
            server.settimeout(5)
            Journal(path).send([{"MESSAGE": "small"}])
            self.assertEqual(server.recv(100), Journal.encode({"MESSAGE": "small"}))

    def test_lookup_uses_an_argument_list_and_only_trusts_its_own_user(self):
        done = subprocess.CompletedProcess([], 0, '{"__CURSOR":"s=1","FORTRESS_EVENT_ID":"7"}\n', "")
        with mock.patch.object(audit_export.subprocess, "run", return_value=done) as run:
            found = Journal().find(FORTRESS_EVENT_ID=7)
        self.assertEqual(found, [{"__CURSOR": "s=1", "FORTRESS_EVENT_ID": "7"}])
        self.assertEqual(run.call_args_list[0].args[0], ["journalctl", "--sync"])
        self.assertEqual(run.call_args.args[0][-3:], ["SYSLOG_IDENTIFIER=fortress-audit", f"_UID={os.geteuid()}", "FORTRESS_EVENT_ID=7"])

    def test_upload_position(self):
        state = self.root / "state"
        journal = Journal(upload_state=str(state))
        self.assertIsNone(journal.uploaded_position())
        state.write_text("# This is private data. Do not parse.\nLAST_CURSOR=s=ab;i=1f;b=1;m=1;t=5;x=2\n")
        self.assertEqual(journal.uploaded_position(), "s=ab;i=1f;b=1;m=1;t=5;x=2")

    def test_positions_compare_by_sequence_within_a_source_and_by_time_across_sources(self):
        target = "s=ab;i=a;b=1;m=1;t=64;x=1"
        for position, expected in (
            ("s=ab;i=a;b=1;m=1;t=1;x=1", True), ("s=ab;i=9;b=1;m=1;t=ff;x=1", False),
            ("s=cd;i=1;b=1;m=1;t=65;x=1", True), ("s=cd;i=ff;b=1;m=1;t=63;x=1", False),
            (None, False), ("nonsense", False),
        ):
            with self.subTest(position=position):
                self.assertIs(cursor_reached(position, target), expected)


if __name__ == "__main__":
    unittest.main()
