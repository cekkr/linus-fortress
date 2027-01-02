import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "py")))

from fortress import alert_schedule, alerts
from fortress.alerts import AlertStore, resource_signals
from fortress.audit import CommandLogger
from fortress.migrations import load_schema_registry, migrate_record

SCHEMAS = os.path.join(os.path.dirname(__file__), "..", "schemas")
DISK = {"type": "host_disk_high", "value": 95.0, "threshold": 90.0, "message": "Disk"}
MEMORY = {"type": "container_memory_high", "value": 91.0, "threshold": 85.0, "message": "Memory"}
SPIKE = {"type": "host_cpu_spike", "value_percent": 99.0, "message": "CPU"}


def snapshot(host=(), containers=None, anomalies=()):
    return {"alerts": {"host": list(host), "containers": containers or {}},
            "anomalies": {"host": list(anomalies), "containers": {}}}


class FakeWebhook:
    """Answers each delivery with the next outcome, then accepts everything."""

    def __init__(self, *outcomes):
        self.outcomes, self.sent = list(outcomes), []

    def deliver(self, event, delivery_id):
        self.sent.append((event["event"], delivery_id))
        outcome = self.outcomes.pop(0) if self.outcomes else "ok"
        return {"delivery_id": delivery_id, "delivered": outcome == "ok", "retryable": outcome == "down", "attempts": 1}


class AlertCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.now = 1_800_000_000.0
        self.store = AlertStore(str(self.root / "alerts.json"), clock=lambda: self.now)
        self.records = []

    def record(self, item, outcome, status):
        self.records.append((item["event"]["event"], status, outcome.get("dropped")))

    def check(self, *args, unknown=(), **kwargs):
        self.now += 60
        return self.store.observe(resource_signals(snapshot(*args, **kwargs)), actor="systemd", run_id="run", unknown=unknown)

    def pending(self):
        return json.loads(Path(self.store.path).read_text())["pending"]


class AlertStateTests(AlertCase):
    def test_an_alert_opens_and_clears_after_three_consecutive_checks(self):
        results = [self.check(host) for host in (
            [DISK], [DISK], [], [DISK], [DISK], [DISK], [DISK], [], [DISK], [], [], [], [],
        )]
        self.assertEqual([(number, names) for number, names in enumerate(results) if names], [
            (5, ["resource_alert.firing"]), (11, ["resource_alert.recovered"]),
        ])
        firing, recovered = (item["event"] for item in self.pending())
        self.assertEqual((firing["scope"], firing["type"], firing["value"], firing["threshold"]), ("host", "host_disk_high", 95.0, 90.0))
        self.assertEqual(firing["since"], recovered["since"])
        self.assertEqual((recovered["type"], recovered["threshold"]), ("host_disk_high", 90.0))
        self.assertFalse({"value", "message"} & set(recovered), "a recovery must not repeat the bad reading")
        self.assertEqual(firing["request_id"], "run")

    def test_containers_with_the_same_alert_are_tracked_separately(self):
        for _ in range(3):
            self.check(containers={"alpha": [MEMORY], "host": [MEMORY]})
        self.check(containers={"alpha": [MEMORY]})
        self.assertEqual([item["event"]["container_name"] for item in self.pending()], ["alpha", "host"])

    def test_unreadable_metrics_do_not_look_like_a_recovery(self):
        for _ in range(3):
            self.check([DISK], {"alpha": [MEMORY]})
        for _ in range(5):
            self.assertEqual(self.check([DISK], unknown=["resource_alert:container:"]), [])
        self.assertEqual([self.check([DISK]) for _ in range(3)], [[], [], ["resource_alert.recovered"]])

    def test_a_spike_is_reported_once_until_it_has_stayed_away(self):
        self.assertEqual(self.check(anomalies=[SPIKE]), ["resource_anomaly.detected"])
        for _ in range(14):
            self.assertEqual(self.check(), [])
        self.assertEqual(self.check(anomalies=[SPIKE]), [])
        for _ in range(15):
            self.assertEqual(self.check(), [])
        self.assertEqual(self.check(anomalies=[SPIKE]), ["resource_anomaly.detected"])

    def test_parallel_checks_open_an_alert_once(self):
        signals = resource_signals(snapshot(anomalies=[SPIKE]))
        threads = [threading.Thread(target=self.store.observe, args=(signals,), kwargs={"actor": "a", "run_id": "r"}) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(self.pending()), 1)

    def test_written_fields_are_known_to_the_migration_schema(self):
        self.check([DISK])
        migrated, actions = migrate_record(json.loads(Path(self.store.path).read_text()), load_schema_registry(SCHEMAS)["alerts"])
        self.assertNotIn("_legacy", migrated, actions)


class AlertQueueTests(AlertCase):
    def enqueue(self, name, subject="disk"):
        self.store.enqueue({"event": name}, subject, "operator", "request")

    def test_an_outage_keeps_the_event_and_its_id_across_restarts(self):
        self.enqueue("first")
        webhook = FakeWebhook("down", "down")
        self.assertFalse(self.store.deliver_pending(webhook, self.record))
        self.assertTrue(self.store.deliver_pending(webhook, self.record), "not due yet")
        self.assertEqual(len(webhook.sent), 1)
        self.assertEqual((self.store.summary()["pending"], self.store.summary()["retrying"]), (1, 1))

        self.now += 60
        restarted = AlertStore(self.store.path, clock=lambda: self.now)
        self.assertFalse(restarted.deliver_pending(webhook, self.record))
        self.now += 119
        self.assertTrue(restarted.deliver_pending(webhook, self.record))
        self.assertEqual(len(webhook.sent), 2)
        self.now += 1
        self.assertTrue(restarted.deliver_pending(webhook, self.record))
        self.assertEqual(len({delivery_id for _, delivery_id in webhook.sent}), 1)
        self.assertEqual([status for _, status, _ in self.records], ["error", "error", "success"])
        self.assertEqual(self.pending(), [])

    def test_one_stuck_event_delays_only_its_own_alert(self):
        for name, subject in (("disk firing", "disk"), ("disk recovered", "disk"), ("memory firing", "memory")):
            self.enqueue(name, subject)
        webhook = FakeWebhook("down")
        self.assertFalse(self.store.deliver_pending(webhook, self.record))
        self.assertTrue(self.store.deliver_pending(webhook, self.record))
        self.now += 60
        self.assertTrue(self.store.deliver_pending(webhook, self.record))
        self.assertEqual([name for name, _ in webhook.sent], ["disk firing", "memory firing", "disk firing", "disk recovered"])

    def test_rejected_events_are_not_kept(self):
        self.enqueue("first")
        self.enqueue("second")
        self.assertTrue(self.store.deliver_pending(FakeWebhook("rejected"), self.record))
        self.assertEqual(self.records, [("first", "error", None), ("second", "success", None)])

    def test_old_events_and_overflow_are_dropped_with_an_audit_record(self):
        self.enqueue("old")
        self.now += alerts.MAX_AGE_SECONDS + 1
        for number in range(4):
            self.enqueue(f"event {number}")
        webhook = FakeWebhook()
        with mock.patch.object(alerts, "MAX_PENDING", 3):
            self.store.deliver_pending(webhook, self.record)
        self.assertEqual([name for name, _ in webhook.sent], ["event 1", "event 2", "event 3"])
        self.assertEqual(self.records[:2], [("old", "error", "expired"), ("event 0", "error", "queue_full")])

    def test_an_event_queued_while_another_worker_delivers_is_sent_by_that_worker(self):
        self.enqueue("first")
        other = AlertStore(self.store.path, clock=lambda: self.now)
        test, idle = self, FakeWebhook()

        class Busy(FakeWebhook):
            def deliver(self, event, delivery_id):
                if event["event"] == "first":
                    test.enqueue("second", "memory")
                    test.assertTrue(other.deliver_pending(idle, test.record))
                return super().deliver(event, delivery_id)

        busy = Busy()
        self.store.deliver_pending(busy, self.record)
        self.assertEqual(([name for name, _ in busy.sent], idle.sent), (["first", "second"], []))


class AlertCheckTests(AlertCase):
    def setUp(self):
        super().setUp()
        self.logger = CommandLogger(str(self.root / "audit.db"))
        self.webhook = FakeWebhook()

    def run_check(self, sample, expected=0, **environ):
        gather = {"side_effect": sample} if isinstance(sample, Exception) else {"return_value": sample}
        self.now += 60
        with (
            mock.patch.object(alert_schedule, "gather_resource_snapshot", **gather) as collected,
            mock.patch.object(alert_schedule, "record_resource_snapshot", side_effect=lambda value, path: value),
            mock.patch.object(alert_schedule, "collect_host_metrics", return_value={
                "memory": {"used_percent": 10}, "disk": {"used_percent": 95}, "cpu": {},
            }),
        ):
            self.assertEqual(alert_schedule.run_alert_check(
                self.store, self.webhook, self.logger, export_path=str(self.root / "audit_export.json"), environ=environ,
            ), expected)
        return collected

    def test_alerts_are_sent_and_audited_under_the_run_that_raised_them(self):
        for _ in range(3):
            self.run_check(snapshot(containers={"alpha": [MEMORY]}))
        self.assertEqual([name for name, _ in self.webhook.sent], ["resource_alert.firing"])
        with closing(sqlite3.connect(self.logger.db_path)) as conn:
            rows = conn.execute("SELECT actor, endpoint, target, status, request_id, details FROM command_log").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][:4], ("systemd", alert_schedule.UNIT, "alpha", "success"))
        self.assertEqual(rows[0][4], self.store.summary()["last_check"]["run_id"])
        self.assertEqual(json.loads(rows[0][5])["type"], "container_memory_high")

    def test_late_audit_delivery_and_register_changes_are_reported(self):
        limit = {"FORTRESS_AUDIT_EXPORT_MAX_AGE_MINUTES": "15"}
        export = self.root / "audit_export.json"
        self.run_check(snapshot(), **limit)
        export.write_text(json.dumps({"delivered_through": time.time(), "register_changed_at": 1_800_000_000}))
        self.run_check(snapshot(), **limit)
        self.run_check(snapshot(), **limit)
        export.write_text(json.dumps({"delivered_through": time.time(), "register_changed_at": 1_800_000_100}))
        self.run_check(snapshot(), **limit)
        self.assertEqual(
            sorted(name for name, _ in self.webhook.sent),
            ["audit_export.overdue", "audit_export.recovered", "audit_register.changed", "audit_register.changed"],
        )

    def test_the_host_is_still_checked_while_lxd_is_down(self):
        with self.assertLogs(level="ERROR") as logs:
            for _ in range(3):
                self.run_check(HTTPException(500, "System Error: private detail"), expected=1)
        self.assertEqual([name for name, _ in self.webhook.sent], ["resource_alert.firing"])
        self.assertEqual(self.store.summary()["last_check"]["failed_steps"], ["containers"])
        self.assertNotIn("private detail", "\n".join(logs.output))

    def test_an_overdue_backup_is_reported_once_and_cleared_by_the_next_success(self):
        for _ in range(2):
            self.run_check(snapshot(), FORTRESS_HOST_BACKUP_MAX_AGE_HOURS="26")
        self.logger.log("systemd", "unit", "internal", "host_backup_scheduled")
        self.run_check(snapshot(), FORTRESS_HOST_BACKUP_MAX_AGE_HOURS="26")
        self.assertEqual([name for name, _ in self.webhook.sent], ["host_backup.overdue", "host_backup.recovered"])
        os.unlink(self.logger.db_path)
        with self.assertLogs(level="ERROR"):
            self.run_check(snapshot(), expected=1, FORTRESS_HOST_BACKUP_MAX_AGE_HOURS="26")
        self.assertEqual(len(self.webhook.sent), 2)

    def test_an_unavailable_webhook_fails_the_unit(self):
        self.webhook.outcomes = ["down"]
        with self.assertLogs(level="ERROR"):
            self.run_check(snapshot(anomalies=[SPIKE]), expected=1)
        self.run_check(snapshot())
        self.assertEqual(self.store.summary()["pending"], 0)

    def test_thresholds_come_from_the_environment_and_reject_nonsense(self):
        collected = self.run_check(snapshot(), FORTRESS_ALERT_HOST_DISK_PERCENT="80", FORTRESS_ALERT_CONTAINER_PROCESSES="1000")
        self.assertEqual(collected.call_args[0], ({"disk_percent": 80.0}, {"process_count": 1000.0}))
        for value in ("high", "-1", "0", "nan", "inf"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "FORTRESS_ALERT_HOST_DISK_PERCENT"):
                self.run_check(snapshot(), FORTRESS_ALERT_HOST_DISK_PERCENT=value)

    def test_the_timer_refuses_to_run_without_a_webhook(self):
        with mock.patch.dict(os.environ), self.assertLogs(level="ERROR") as logs:
            os.environ.pop("FORTRESS_ALERT_WEBHOOK_URL", None)
            self.assertEqual(alert_schedule.main(), 1)
        self.assertIn("FORTRESS_ALERT_WEBHOOK_URL", logs.output[0])


if __name__ == "__main__":
    unittest.main()
