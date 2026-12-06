import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "py")))

from fortress import routing_schedule as schedule
from fortress.audit import CommandLogger
from fortress.routing import build_nginx_proxy_config


class ScheduledRoutingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.available = root / "available"
        self.enabled = root / "enabled"
        self.available.mkdir()
        self.enabled.mkdir()
        self.acme_dir = str(root / "acme")
        self.routes = root / "routes.json"
        self.records = {}
        self.logger = CommandLogger(str(root / "audit.sqlite"))
        self.inventory = self.patch_command("run_command")
        self.check = self.patch_command("test_nginx_config")
        self.reload = self.patch_command("reload_nginx")

    def patch_command(self, name):
        patcher = mock.patch.object(schedule, name)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def add_route(self, domain, address="10.10.0.2", container="web", *, enabled=True, custom=False):
        record = {
            "container_name": container, "container_port": 8080, "listen_port": 80,
            "domains": [f"www.{domain}"], "listen_address": "127.0.0.1",
        }
        self.records[domain] = record
        config = build_nginx_proxy_config(
            domain, record["listen_address"], 80, address, 8080,
            domains=record["domains"], acme_challenge_dir=self.acme_dir,
        )
        path = self.available / domain
        path.write_text(config + ("# Operator customization\n" if custom else ""))
        if enabled:
            (self.enabled / domain).symlink_to(path)
        self.routes.write_text(json.dumps(self.records))
        return path

    def set_addresses(self, **addresses):
        self.inventory.return_value = json.dumps([
            {"name": name, "state": {"network": {"eth0": {"addresses": [{"address": ip} for ip in ips]}}}}
            for name, ips in addresses.items()
        ])

    def refresh(self, networks="10.10.0.0/24"):
        return schedule.run_scheduled_refresh(
            self.routes, self.available, self.enabled, self.acme_dir, networks, self.logger,
        )

    def test_batch_checks_one_inventory_and_changes_only_eligible_configs(self):
        first = self.add_route("example.test")
        second = self.add_route("alias.test")
        disabled = self.add_route("disabled.test", enabled=False)
        custom = self.add_route("custom.test", custom=True)
        excluded = self.add_route("excluded.test", address="10.30.0.2")
        unchanged = {path: path.read_bytes() for path in (disabled, custom, excluded)}
        first.chmod(0o640)
        self.set_addresses(web_other=["10.10.0.99"], web=["10.20.0.8", "10.10.0.7"])

        self.assertEqual(self.refresh("10.10.0.0/24,10.20.0.0/28"), 0)
        self.inventory.assert_called_once_with(["lxc", "list", "--format", "json"])
        self.check.assert_called_once()
        self.reload.assert_called_once()
        for path in (first, second):
            self.assertIn("proxy_pass http://10.10.0.7:8080;", path.read_text())
            self.assertIn(f"server_name {path.name} www.{path.name};", path.read_text())
        self.assertEqual(first.stat().st_mode & 0o777, 0o640)
        for path, content in unchanged.items():
            self.assertEqual(path.read_bytes(), content)
        latest = self.logger.scheduled_routing_refresh()
        self.assertEqual((latest["status"], latest["updated"], latest["custom"]), ("success", 2, 1))

        # A reordered address list leaves a working address in place.
        self.set_addresses(web=["10.10.0.9", "10.10.0.7", "10.20.0.8"])
        self.assertEqual(self.refresh("10.10.0.0/24,10.20.0.0/28"), 0)
        self.check.assert_called_once()
        self.reload.assert_called_once()

    def test_out_of_network_and_missing_addresses_retain_current_config(self):
        first = self.add_route("example.test")
        second = self.add_route("another.test", container="other")
        previous = first.read_bytes(), second.read_bytes()
        self.set_addresses(web=["10.20.0.4", "127.0.0.1"], other_similar=["10.10.0.8"])
        with self.assertLogs(level="ERROR"):
            self.assertEqual(self.refresh("10.10.0.0/24,10.20.0.0/24"), 1)
        self.assertEqual((first.read_bytes(), second.read_bytes()), previous)
        self.assertEqual(self.logger.scheduled_routing_refresh()["unavailable"], 2)
        self.reload.assert_not_called()

    def test_invalid_policy_fails_before_reading_lxd_or_mutating(self):
        path = self.add_route("example.test")
        previous = path.read_bytes()
        for networks in ("", "10.10.0.2/24"):
            with self.assertLogs(level="ERROR"):
                self.assertEqual(self.refresh(networks), 1)
            self.assertEqual(self.logger.scheduled_routing_refresh()["failure"], "policy")
        self.inventory.assert_not_called()
        self.assertEqual(path.read_bytes(), previous)

    def test_nginx_rejection_restores_every_config_and_reports_failure(self):
        paths = [self.add_route(name) for name in ("example.test", "alias.test")]
        previous = [path.read_bytes() for path in paths]
        self.set_addresses(web=["10.10.0.7"])
        self.check.side_effect = [HTTPException(500, "private validation error"), None]
        with self.assertLogs(level="ERROR") as journal:
            self.assertEqual(self.refresh(), 1)
        self.assertEqual([path.read_bytes() for path in paths], previous)
        self.reload.assert_called_once()
        latest = self.logger.scheduled_routing_refresh()
        self.assertEqual((latest["status"], latest["updated"], latest["failure"]), ("error", 0, "nginx"))
        self.assertIn(latest["run_id"], journal.output[-1])
        self.assertNotIn("private validation error", str(latest) + str(journal.output))

    def test_pending_run_is_reloaded_even_when_the_address_is_current(self):
        self.add_route("example.test")
        self.set_addresses(web=["10.10.0.2"])
        self.logger.log("systemd", "fortress-routing-refresh.service", "internal", schedule.RUN_ACTION, status="running")
        self.assertEqual(self.refresh(), 0)
        self.reload.assert_called_once()
        self.assertEqual(self.logger.scheduled_routing_refresh()["updated"], 0)


if __name__ == "__main__":
    unittest.main()
