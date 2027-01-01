import hashlib
import hmac
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from test_permissions_matrix import load_server_module

from fortress.recipes import recipe_health_transition
from fortress.webhooks import RETRY_DELAYS, AlertWebhook


class Receiver:
    def __init__(self, test, *statuses):
        self.requests, self.statuses = [], list(statuses)
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                receiver.requests.append((self.path, dict(self.headers.items()), body))
                self.send_response(receiver.statuses.pop(0) if receiver.statuses else 204)
                self.send_header("Location", "/redirected")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}/hook?key=url-credential"


class AlertWebhookTests(unittest.TestCase):
    def deliver(self, *statuses, secret="fixture-secret"):
        receiver, waits = Receiver(self, *statuses), []
        outcome = AlertWebhook(receiver.url, secret).deliver({"event": "test"}, sleep=waits.append)
        return receiver, outcome, waits

    def test_signed_delivery_can_be_verified_from_the_raw_request(self):
        receiver, outcome, waits = self.deliver(200)
        path, headers, body = receiver.requests[0]
        self.assertEqual(path, "/hook?key=url-credential")
        expected = hmac.new(b"fixture-secret", headers["X-Fortress-Timestamp"].encode() + b"." + body, hashlib.sha256)
        self.assertEqual(headers["X-Fortress-Signature"], f"sha256={expected.hexdigest()}")
        self.assertEqual(json.loads(body), {"event": "test", "delivery_id": outcome["delivery_id"]})
        self.assertEqual(headers["X-Fortress-Delivery"], outcome["delivery_id"])
        self.assertEqual((outcome["delivered"], outcome["attempts"], outcome["status_code"], waits), (True, 1, 200, []))

    def test_temporary_failures_retry_with_the_same_delivery_id(self):
        receiver, outcome, waits = self.deliver(503, 429, 200)
        self.assertEqual((outcome["delivered"], outcome["attempts"], waits), (True, 3, list(RETRY_DELAYS)))
        self.assertEqual(len({request[2] for request in receiver.requests}), 1)
        receiver, outcome, _ = self.deliver(500, 500, 500, 200)
        self.assertEqual((outcome["delivered"], outcome["attempts"], outcome["status_code"]), (False, 3, 500))
        self.assertEqual(len(receiver.requests), 3)

    def test_redirects_and_rejections_are_final(self):
        for status in (302, 308, 400, 401):
            with self.subTest(status=status):
                receiver, outcome, _ = self.deliver(status)
                self.assertEqual((outcome["delivered"], outcome["attempts"]), (False, 1))
                self.assertEqual([request[0] for request in receiver.requests], ["/hook?key=url-credential"])

    def test_unsafe_urls_are_never_contacted(self):
        with mock.patch("http.client.HTTPConnection") as plain, mock.patch("http.client.HTTPSConnection") as tls:
            for url in ("http://alerts.example.test/", "http://localhost/", "ftp://example.test/", "https://user@example.test/", "nonsense"):
                with self.subTest(url=url):
                    outcome = AlertWebhook(url).deliver({"event": "test"}, sleep=self.fail)
                    self.assertEqual((outcome["delivered"], outcome["attempts"], outcome["error_type"]), (False, 1, "ValueError"))
            plain.assert_not_called()
            tls.assert_not_called()

    def test_connection_errors_retry_without_exposing_the_endpoint(self):
        with mock.patch("http.client.HTTPSConnection") as connection:
            connection.return_value.request.side_effect = ConnectionRefusedError("alerts.example.test refused")
            outcome = AlertWebhook("https://alerts.example.test/token-in-path").deliver({"event": "test"}, sleep=lambda delay: None)
        self.assertEqual((outcome["attempts"], outcome["error_type"]), (3, "ConnectionRefusedError"))
        self.assertNotIn("example.test", json.dumps(outcome))

    def test_configuration_is_opt_in_and_hidden_from_representations(self):
        self.assertIsNone(AlertWebhook.from_env({"FORTRESS_ALERT_WEBHOOK_URL": " "}))
        webhook = AlertWebhook.from_env({"FORTRESS_ALERT_WEBHOOK_URL": "https://example.test/secret-path", "FORTRESS_ALERT_WEBHOOK_SECRET": "fixture-secret"})
        self.assertNotIn("secret", repr(webhook))


class RecipeHealthTransitionTests(unittest.TestCase):
    def test_reports_only_the_run_that_opens_or_clears_an_alert(self):
        history, events = [], []
        for number, (failed, passed) in enumerate([(1, 0), (1, 0), (0, 0), (2, 0), (1, 0), (0, 0), (0, 3), (0, 3), (1, 0)]):
            entry = {
                "id": f"run-{number}", "container_name": "alpha", "requested_recipe": "lamp",
                "timestamp": f"2026-12-26T00:00:{number:02}Z", "summary": {"passed": passed, "failed": failed},
            }
            event = recipe_health_transition(history, entry, 3)
            history.append(entry)
            history.append({**entry, "container_name": "beta", "summary": {"passed": 1, "failed": 0}})
            if event:
                events.append((event["event"], event["run_id"], event["failed_runs"]))
        self.assertEqual(events, [("recipe_health.failing", "run-3", 3), ("recipe_health.recovered", "run-6", 4)])
        self.assertIsNone(recipe_health_transition([], history[0], 0))


class RecipeWebhookRouteTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.receiver = Receiver(self)
        with mock.patch.dict(os.environ, {
            "FORTRESS_LOG_PATH": str(root / "fortress.log"), "FORTRESS_COMMAND_LOG_DB": str(root / "command_log.db"),
            "FORTRESS_RECIPE_HEALTH_ALERT_FAILURE_STREAK": "2", "FORTRESS_ALERT_WEBHOOK_URL": self.receiver.url,
            "FORTRESS_ALERT_WEBHOOK_SECRET": "fixture-secret",
        }):
            self.server, name = load_server_module(str(root))
        self.addCleanup(sys.modules.pop, name, None)
        self.root = root
        self.server.API_USERS_DB = str(root / "api_users.json")
        self.server.RECIPES_DB = str(root / "recipes.json")
        self.server.RECIPE_HEALTH_HISTORY_DB = str(root / "history.json")
        self.server.alert_store.path = str(root / "alerts.json")
        Path(self.server.API_USERS_DB).write_text(json.dumps({
            "operator": {"username": "operator", "permissions": ["recipes_apply"], "allowed_containers": ["alpha"]},
        }))
        Path(self.server.RECIPES_DB).write_text(json.dumps({"apache": {"name": "apache", "packages": [], "commands": ["true"]}}))

    def apply(self, client, failed):
        report = {"summary": {"passed": 0 if failed else 2, "failed": failed, "skipped": 0}, "recipes": ["apache"],
                  "checks": [{"name": "port", "status": "failed", "details": "private command output"}]}
        with (
            mock.patch.object(self.server, "exec_in_container"),
            mock.patch("fortress.containers.probe_container_services", return_value={}),
            mock.patch.object(self.server, "collect_lamp_health_targets", return_value={"detected": True}),
            mock.patch.object(self.server, "_collect_lamp_health_report", return_value=report),
        ):
            response = client.post("/recipes/apply", headers={"X-User-Token": "operator"}, json={
                "recipe_name": "apache", "container_name": "alpha",
            })
        self.assertEqual(response.status_code, 200, response.text)
        return response.headers["X-Fortress-Request-ID"]

    def audits(self):
        with sqlite3.connect(self.server.COMMAND_LOG_DB) as db:
            return db.execute("SELECT actor, target, status, request_id, details FROM command_log WHERE action = 'alert_webhook'").fetchall()

    def test_applies_send_one_failing_and_one_recovered_event(self):
        from fastapi.testclient import TestClient

        with TestClient(self.server.app) as client:
            request_ids = [self.apply(client, failed) for failed in (1, 1, 1, 0, 0)]
        events = [json.loads(body) for _, _, body in self.receiver.requests]
        self.assertEqual([event["event"] for event in events], ["recipe_health.failing", "recipe_health.recovered"])
        self.assertEqual([event["request_id"] for event in events], [request_ids[1], request_ids[3]])
        self.assertEqual((events[0]["container_name"], events[0]["recipe_name"], events[0]["failed_runs"]), ("alpha", "apache", 2))
        self.assertNotIn("private command output", json.dumps(events))
        rows = self.audits()
        self.assertEqual([row[1:4] for row in rows], [("alpha", "success", request_ids[1]), ("alpha", "success", request_ids[3])])
        self.assertNotIn("url-credential", json.dumps(rows))
        self.assertNotIn("fixture-secret", json.dumps(rows))

    def test_failed_delivery_is_audited_without_failing_the_apply(self):
        from fastapi.testclient import TestClient

        self.receiver.statuses = [410]
        with TestClient(self.server.app) as client, self.assertLogs(level="ERROR") as logs:
            self.apply(client, 1)
            self.apply(client, 1)
        self.assertEqual([row[2] for row in self.audits()], ["error"])
        self.assertIn('410', self.audits()[0][4])
        self.assertNotIn("url-credential", "\n".join(logs.output))

    def test_an_alert_left_by_an_outage_is_sent_after_the_api_restarts(self):
        from fastapi.testclient import TestClient

        self.receiver.statuses = [503] * 3
        with mock.patch("fortress.webhooks.RETRY_DELAYS", (0, 0)), mock.patch("fortress.alerts.RETRY_POLL_SECONDS", 3600):
            with TestClient(self.server.app) as client, self.assertLogs(level="ERROR"):
                request_id = [self.apply(client, 1), self.apply(client, 1)][-1]
            queue = Path(self.server.alert_store.path)
            self.assertEqual(queue.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("url-credential", queue.read_text())
            self.assertNotIn("fixture-secret", queue.read_text())

            # A new process starts with the same file and without the old retry thread.
            restarted = self.server.AlertStore(str(queue), clock=lambda: time.time() + 61)
            with mock.patch.object(self.server, "alert_store", restarted), TestClient(self.server.app):
                deadline = time.monotonic() + 10
                while restarted.summary()["pending"] and time.monotonic() < deadline:
                    time.sleep(0.02)
        self.assertEqual(restarted.summary()["pending"], 0)
        deliveries = [json.loads(body) for _, _, body in self.receiver.requests]
        self.assertEqual(len(deliveries), 4)
        self.assertEqual(len({delivery["delivery_id"] for delivery in deliveries}), 1)
        rows = self.audits()
        self.assertEqual([row[1:4] for row in rows], [("alpha", "error", request_id), ("alpha", "success", request_id)])
        self.assertTrue(json.loads(rows[0][4])["queued"])


if __name__ == "__main__":
    unittest.main()
