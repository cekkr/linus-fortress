import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from fastapi import HTTPException
from fastapi.testclient import TestClient

from test_permissions_matrix import load_server_module

from fortress import containers as container_ops
from fortress.api import containers as container_api
from fortress.image_index import PublicImageIndex


class ContainerRouteTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        temp_dir = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.audit_db = temp_dir / "audit.db"
        stack.enter_context(mock.patch.dict(os.environ, {
            "FORTRESS_LOG_PATH": str(temp_dir / "fortress.log"),
            "FORTRESS_COMMAND_LOG_DB": str(self.audit_db),
        }))
        previous_audit = container_ops._AUDIT_CALLBACK
        self.addCleanup(container_ops.configure_audit, previous_audit)
        server, module_name = load_server_module(str(temp_dir))
        self.server = server
        self.addCleanup(sys.modules.pop, module_name, None)
        server.API_USERS_DB = str(temp_dir / "api_users.json")
        server.CONTAINER_ACCOUNT_LOCKS_DIR = str(temp_dir / "account-locks")
        self.shares = temp_dir / "shares"
        server.SHARED_STORAGE_DIR = str(self.shares)
        server.save_api_users({
            "token-operator": {"permissions": ["manage_containers"], "allowed_containers": ["web"]},
            "token-links": {"permissions": ["connectivity"], "allowed_containers": ["web", "db"]},
            "token-links-scoped": {"permissions": ["connectivity"], "allowed_containers": ["web"]},
            "token-access": {"permissions": ["access_control"], "allowed_containers": ["web"]},
            "token-proxy-reader": {"permissions": ["read_status", "connectivity_read"], "allowed_containers": ["web"]},
            "token-proxy-unrestricted": {"permissions": ["connectivity_read"]},
            "token-mount-reader": {"permissions": ["read_status", "shared_mount_read"], "allowed_containers": ["web"]},
            "token-mount-manager": {"permissions": ["read_status", "connectivity"]},
            "token-mount-trusted": {"permissions": ["connectivity", "shared_mount_host_path"]},
            "token-account-manager": {"permissions": ["user_management"], "allowed_containers": ["web"]},
            "token-account-reader": {"permissions": ["user_inventory_read"], "allowed_containers": ["web"]},
            "token-reserved-containers": {"permissions": ["manage_containers"], "allowed_containers": ["users", "groups"]},
        })
        self.client = stack.enter_context(TestClient(server.app))
        self.run_command = stack.enter_context(mock.patch.object(container_ops, "run_command", return_value=""))

    def request(self, method, path, token="token-operator", **kwargs):
        return self.client.request(method, path, headers={"X-User-Token": token}, **kwargs)

    def audit_rows(self, action):
        with sqlite3.connect(self.audit_db) as db:
            return db.execute("SELECT status, details FROM command_log WHERE action = ? ORDER BY id", (action,)).fetchall()

    def test_public_image_lookup_is_authorized_redacted_and_verified_by_lxd(self):
        def lxd(argv):
            if argv[:3] == ["lxc", "remote", "list"]:
                return '["images"]'
            if argv[:4] == ["lxc", "image", "list", "images:"]:
                if argv[4] == "--format":
                    return "[]"
                alias = argv[4]
                if alias.startswith("debian/"):
                    alias += "-other"
                return json.dumps([{"aliases": [{"name": alias}], "type": "container"}])
            raise AssertionError(argv)

        self.run_command.side_effect = lxd
        path = "/containers/images/popular"
        index = PublicImageIndex()
        index.url = "https://example.test/?access=private-fixture"
        products = ("ubuntu:resolute:amd64:cloud", "debian:trixie:amd64:cloud")
        with (
            mock.patch.object(container_ops, "PUBLIC_IMAGE_INDEX", index),
            mock.patch("fortress.image_index.fetch_products", return_value=products) as fetch,
            mock.patch.object(container_api, "load_json", return_value={"popular": ["ubuntu:lts"]}),
        ):
            self.assertEqual(self.request("GET", path, "token-links").status_code, 403)
            self.assertEqual(self.request("GET", path, "missing").status_code, 401)
            fetch.assert_not_called()
            self.run_command.assert_not_called()
            response = self.request("GET", path)
            fetch.assert_called_once()
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertFalse(payload["can_manage_presets"])
        self.assertEqual(payload["public_index"]["state"], "fresh")
        self.assertEqual(payload["public_index"]["product_count"], 2)
        self.assertNotIn("private-fixture", response.text)
        images = {item["resolved_name"]: item for item in payload["images"]}
        self.assertTrue(images["images:ubuntu/resolute/cloud"]["available"])
        self.assertFalse(images["images:debian/trixie/cloud"]["available"])
        with sqlite3.connect(self.audit_db) as db:
            row = db.execute(
                "SELECT details FROM command_log WHERE action = 'container_images_list' AND request_id = ?",
                (response.headers["X-Fortress-Request-ID"],),
            ).fetchone()
        self.assertEqual(json.loads(row[0]), {"count": 2, "public_index": "fresh"})

    def test_lifecycle_requires_permission_and_scope_and_audits_failures(self):
        for token, name in [("token-links", "web"), ("token-operator", "db")]:
            response = self.request("POST", "/containers/start", token, json={"container_name": name})
            self.assertEqual(response.status_code, 403)
        self.run_command.assert_not_called()

        for action, extra_args in [("start", []), ("stop", ["--force"]), ("restart", ["--force"])]:
            with self.subTest(action=action):
                response = self.request("POST", f"/containers/{action}", json={"container_name": "web", "force": True})
                self.assertEqual(response.status_code, 200, response.text)
                self.run_command.assert_called_with(["lxc", action, "web", *extra_args])
        self.assertEqual(self.run_command.call_count, 3)

        self.run_command.side_effect = HTTPException(500, "LXD unavailable")
        response = self.request("POST", "/containers/restart", json={"container_name": "web"})
        self.assertEqual(response.status_code, 500)
        self.assertEqual([status for status, _ in self.audit_rows("containers_restart")], ["success", "error"])

    def test_snapshot_and_log_routes_preserve_response_shape(self):
        snapshot = {"container_name": "web", "snapshot_name": "checkpoint", "stateful": True}
        self.assertEqual(self.request("GET", "/containers/db/snapshots").status_code, 403)
        self.assertEqual(self.request("POST", "/containers/snapshot", json=snapshot).status_code, 200)
        self.run_command.assert_called_with(["lxc", "snapshot", "web", "checkpoint", "--stateful"])

        self.run_command.return_value = '[{"name": "checkpoint", "stateful": true}]'
        self.assertEqual(self.request("GET", "/containers/web/snapshots").json(), {"snapshots": ["checkpoint"]})
        self.run_command.assert_called_with(["lxc", "query", "/1.0/instances/web/snapshots?recursion=1"])
        self.run_command.return_value = "[]"
        self.assertEqual(self.request("GET", "/containers/web/snapshots").json(), {"snapshots": []})
        self.run_command.return_value = "{}"
        self.assertEqual(self.request("GET", "/containers/web/snapshots").status_code, 500)

        self.assertEqual(self.request("POST", "/containers/snapshots/restore", json=snapshot).status_code, 200)
        self.run_command.assert_called_with(["lxc", "restore", "web", "checkpoint", "--stateful"])
        self.assertEqual(self.request("DELETE", "/containers/web/snapshots/checkpoint").status_code, 200)
        self.run_command.assert_called_with(["lxc", "delete", "web/checkpoint"])
        self.run_command.return_value = "container logs"
        self.assertEqual(self.request("GET", "/containers/web/logs").json(), {"logs": "container logs"})
        self.run_command.assert_called_with(["lxc", "info", "web", "--show-log"])

    def test_exec_passes_options_and_omits_environment_and_stderr_from_audit(self):
        payload = {
            "container_name": "web",
            "command": ["echo", "hello world"],
            "user": "1000",
            "workdir": "/srv/www",
            "environment": {"APP_TOKEN": "placeholder-secret"},
        }
        self.assertEqual(self.request("POST", "/containers/exec", "token-links", json=payload).status_code, 403)
        self.run_command.assert_not_called()
        self.run_command.return_value = "hello world"
        self.assertEqual(self.request("POST", "/containers/exec", json=payload).json(), {"output": "hello world"})
        self.run_command.assert_called_once_with([
            "lxc", "exec", "web", "--env", "APP_TOKEN=placeholder-secret", "--cwd", "/srv/www",
            "--user", "1000", "--", "echo", "hello world",
        ])
        self.run_command.side_effect = HTTPException(500, "command failed: placeholder-secret")
        self.assertEqual(self.request("POST", "/containers/exec", json=payload).status_code, 500)
        rows = self.audit_rows("containers_exec")
        self.assertEqual([status for status, _ in rows], ["success", "error"])
        self.assertNotIn("placeholder-secret", str(rows + self.audit_rows("exec:echo")))

    def test_proxy_inventory_requires_read_permission_and_scope_and_filters_configuration(self):
        path = "/containers/web/proxies"
        token = "token-proxy-reader"
        self.assertEqual(self.request("GET", path, "token-links").status_code, 403)
        self.assertEqual(self.request("GET", "/containers/db/proxies", token).status_code, 403)
        self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.request(
            "GET", "/containers/web%3Fproject%3Dother/proxies", "token-proxy-unrestricted",
        ).status_code, 400)
        self.run_command.assert_not_called()
        local = {
            "root": {"type": "disk", "source": "/private/host"},
            "web": {"type": "proxy", "listen": "tcp:[::1]:8080", "connect": "tcp:127.0.0.1:80", "uid": "1000"},
        }
        expanded = {**local, "socket": {
            "type": "proxy", "bind": "instance", "listen": "unix:@abstract", "connect": "unix:/private/host/socket",
        }}
        self.run_command.return_value = json.dumps({
            "type": "container", "devices": local, "expanded_devices": expanded, "config": {"user.data": "private"},
        })
        response = self.request("GET", path, token)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.run_command.assert_called_once_with(["lxc", "query", "/1.0/instances/web"])
        self.assertEqual(response.json(), {"devices": [
            {"name": "socket", "source": "profile", "bind": "instance", "listen": "unix", "connect": "unix"},
            {"name": "web", "source": "instance", "bind": "host", "listen": "tcp:[::1]:8080", "connect": "tcp:127.0.0.1:80"},
        ]})
        with sqlite3.connect(self.audit_db) as db:
            row = db.execute(
                "SELECT target, details FROM command_log WHERE action = ? AND request_id = ?",
                ("containers_proxy_inventory", response.headers["X-Fortress-Request-ID"]),
            ).fetchone()
        self.assertEqual(row[0], "web")
        self.assertEqual(json.loads(row[1]), {"count": 2})

        self.run_command.return_value = "[]"
        with mock.patch.object(self.server, "run_command", return_value="[]"):
            self.assertTrue(self.request("GET", "/status", token).json()["credential"]["can_read_proxy_inventory"])
        self.assertEqual(self.request("GET", path, token).status_code, 502)
        self.run_command.return_value = '{"type":"container","devices":{}}'
        self.assertEqual(self.request("GET", path, token).json(), {"devices": []})
        self.run_command.return_value = '{"type":"virtual-machine","devices":{}}'
        self.assertEqual(self.request("GET", path, token).status_code, 404)
        self.run_command.side_effect = HTTPException(500, "private LXD configuration error")
        self.assertEqual(self.request("GET", path, token).json(), {"detail": "Could not read the LXD instance configuration"})

    def test_shared_mount_inventory_and_permissions(self):
        create = "/containers/connect/share"
        payload = {"share_name": "code", "containers": ["web"]}
        reader, manager = "token-mount-reader", "token-mount-manager"
        self.assertEqual(self.request("GET", "/containers/web/mounts", manager).status_code, 403)
        self.assertEqual(self.request("GET", "/containers/db/mounts", reader).status_code, 403)
        self.assertEqual(self.request("POST", create, "token-links", json=payload).status_code, 403)
        self.assertEqual(self.request("POST", create, manager, json={**payload, "source_path": "/host/project"}).status_code, 403)
        self.assertEqual(self.request("POST", create + "/remove", manager, json={**payload, "allow_host_path": True}).status_code, 403)
        self.run_command.assert_not_called()
        self.assertFalse(self.shares.exists())

        managed = {"type": "disk", "path": "/srv/code", "source": str(self.shares / "code")}
        disks = {
            "code-web": managed,
            "custom-web": {"type": "disk", "path": "/mnt/custom", "source": "/host/project"},
            "pool-web": {**managed, "source": str(self.shares / "pool"), "pool": "default"},
        }
        self.run_command.return_value = json.dumps({
            "type": "container", "devices": disks, "expanded_devices": {
                **disks, "inherited-web": {**managed, "source": str(self.shares / "inherited")},
            },
        })
        response = self.request("GET", "/containers/web/mounts", reader)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.json(), {"container": "web", "mounts": [
            {"share_name": "code", "device_name": "code-web", "mount_path": "/srv/code"},
        ]})
        self.assertEqual(self.request("POST", create + "/remove", manager, json={
            **payload, "share_name": "custom",
        }).status_code, 404)
        self.assertEqual(self.request("POST", create + "/remove", "token-mount-trusted", json={
            **payload, "share_name": "custom", "allow_host_path": True,
        }).status_code, 200)
        self.run_command.assert_called_with(["lxc", "config", "device", "remove", "web", "custom-web"])
        with mock.patch.object(self.server, "run_command", return_value="[]"):
            reader_access = self.request("GET", "/status", reader).json()["credential"]
            manager_access = self.request("GET", "/status", manager).json()["credential"]
        self.assertTrue(reader_access["can_read_shared_mounts"])
        self.assertFalse(reader_access["can_manage_shared_mounts"])
        self.assertFalse(manager_access["can_read_shared_mounts"])
        self.assertTrue(manager_access["can_manage_shared_mounts"])

    def test_shared_mount_preflights_targets_and_rejects_unsafe_paths(self):
        path = "/containers/connect/share"
        token = "token-mount-manager"
        payload = {"share_name": "code", "containers": ["web", "db"], "mount_path": "/mnt/code"}
        for invalid in (
            {"share_name": "../code"}, {"containers": []}, {"containers": ["web", "web"]},
            {"containers": ["remote:web"]}, {"mount_path": "/"}, {"mount_path": "/mnt/../etc"},
        ):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.request("POST", path, token, json={**payload, **invalid}).status_code, 400)
        self.run_command.assert_not_called()
        self.run_command.side_effect = [
            '{"type":"container","devices":{}}',
            '{"type":"container","devices":{},"expanded_devices":{"from-profile":{"type":"disk","path":"/mnt/code"}}}',
        ]
        self.assertEqual(self.request("POST", path, token, json=payload).status_code, 409)
        self.assertFalse(self.shares.exists())
        self.assertTrue(all(call.args[0][1] == "query" for call in self.run_command.call_args_list))

        self.shares.mkdir()
        (self.shares / "code").symlink_to(self.shares.parent, target_is_directory=True)
        self.run_command.side_effect = None
        self.run_command.return_value = '{"type":"container","devices":{}}'
        self.assertEqual(self.request("POST", path, token, json=payload).status_code, 409)

    def test_shared_mount_changes_roll_back_and_detach_preserves_data(self):
        path = "/containers/connect/share"
        token = "token-mount-manager"
        payload = {"share_name": "code", "containers": ["web", "db"], "mount_path": "/mnt/code"}
        empty = '{"type":"container","devices":{}}'
        failure = HTTPException(500, "private host path from LXD")
        self.run_command.side_effect = [empty, empty, "", failure, ""]
        response = self.request("POST", path, token, json=payload)
        self.assertEqual(response.status_code, 500, response.text)
        self.assertNotIn("private host path", response.text)
        self.run_command.assert_called_with(["lxc", "config", "device", "remove", "web", "code-web"])
        self.assertFalse((self.shares / "code").exists())

        self.run_command.side_effect = [empty, empty, "", ""]
        response = self.request("POST", path, token, json=payload)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["attachments"], [
            {"container": "web", "device_name": "code-web"}, {"container": "db", "device_name": "code-db"},
        ])
        marker = self.shares / "code" / "marker"
        marker.write_text("shared data", encoding="utf-8")
        disk = {"type": "disk", "path": "/mnt/code", "source": str(marker.parent), "readonly": "true"}
        web, db = (json.dumps({"type": "container", "devices": {f"code-{name}": disk}}) for name in ("web", "db"))
        self.run_command.side_effect = [web, db, "", failure, ""]
        response = self.request("POST", path + "/remove", token, json=payload)
        self.assertEqual(response.status_code, 500, response.text)
        self.run_command.assert_called_with([
            "lxc", "config", "device", "add", "--", "web", "code-web", "disk",
            "path=/mnt/code", f"source={marker.parent}", "readonly=true",
        ])
        self.run_command.side_effect = [web, db, "", ""]
        self.assertEqual(self.request("POST", path + "/remove", token, json=payload).status_code, 200)
        self.assertEqual(marker.read_text(encoding="utf-8"), "shared data")
        for action in ("containers_connect_share", "containers_disconnect_share"):
            rows = self.audit_rows(action)
            self.assertEqual([status for status, _ in rows], ["error", "success"])
            self.assertNotIn("private host path", str(rows))
            self.assertNotIn(str(marker.parent), str(rows))

    def test_account_inventory_is_read_only_scoped_and_omits_password_fields(self):
        path = "/containers/web/accounts"
        reader = "token-account-reader"
        self.assertEqual(self.request("GET", path, "token-account-manager").status_code, 403)
        self.assertEqual(self.request("GET", "/containers/db/accounts", reader).status_code, 403)
        self.assertEqual(self.request("DELETE", "/container/groups", reader, json={
            "container_name": "web", "group_name": "staff",
        }).status_code, 403)
        self.run_command.assert_not_called()
        self.run_command.side_effect = [
            "root:x:0:0:root:/root:/bin/sh\nalice:legacy-hash:1000:100:Full Name:/private/home:/bin/bash\n"
            "malformed:x:bad:100:unused:/tmp:/bin/false",
            "staff:legacy-group-hash:100:alice\nstaff:x:100:bob,alice\nroot:x:0:\n",
        ]
        response = self.request("GET", path, reader)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.json(), {
            "users": [{"name": "alice", "uid": 1000, "gid": 100}, {"name": "root", "uid": 0, "gid": 0}],
            "groups": [{"name": "root", "gid": 0, "members": []}, {"name": "staff", "gid": 100, "members": ["alice", "bob"]}],
        })
        self.assertEqual(self.run_command.call_args_list, [
            mock.call(["lxc", "exec", "web", "--", "cat", "/etc/passwd"]),
            mock.call(["lxc", "exec", "web", "--", "cat", "/etc/group"]),
        ])
        self.assertEqual(json.loads(self.audit_rows("container_accounts_inventory")[0][1]), {"users": 2, "groups": 2})

    def test_account_mutations_validate_names_and_keep_passwords_out_of_arguments_and_audit(self):
        manager = "token-account-manager"
        password = "fixture-secret : with spaces"
        payload = {"container_name": "web", "username": "alice", "groups": ["staff"], "password": password}
        self.assertEqual(self.request("POST", "/container/users/create", manager, json={
            **payload, "container_name": "db",
        }).status_code, 403)
        for invalid in ({"username": "--root"}, {"groups": ["staff,admin"]}, {"password": "bad\npassword"}):
            self.assertEqual(self.request("POST", "/container/users/create", manager, json={
                **payload, **invalid,
            }).status_code, 400)
        self.run_command.assert_not_called()

        created = self.request("POST", "/container/users/create", manager, json=payload)
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(self.run_command.call_args_list, [
            mock.call(["lxc", "exec", "web", "--", "useradd", "-m", "-G", "staff", "--", "alice"]),
            mock.call(["lxc", "exec", "-T", "web", "--", "chpasswd"], input_text=f"alice:{password}\n"),
        ])
        self.assertEqual(self.request("POST", "/container/users/groups", manager, json={
            "container_name": "web", "username": "alice", "groups": [],
        }).status_code, 200)
        self.run_command.assert_called_with(["lxc", "exec", "web", "--", "usermod", "-G", "", "--", "alice"])
        self.assertEqual(self.request("DELETE", "/container/groups", manager, json={
            "container_name": "web", "group_name": "staff",
        }).status_code, 200)
        self.run_command.assert_called_with(["lxc", "exec", "web", "--", "groupdel", "--", "staff"])
        self.assertEqual(self.request("DELETE", "/container/users", manager, json={
            "container_name": "web", "username": "alice",
        }).status_code, 200)
        self.run_command.assert_called_with(["lxc", "exec", "web", "--", "userdel", "--", "alice"])

        self.run_command.side_effect = HTTPException(500, f"upstream error mentioned {password}")
        changed = self.request("POST", "/container/users/password", manager, json={
            "container_name": "web", "username": "alice", "password": password,
        })
        self.assertEqual(changed.json(), {"detail": "Could not set the container user password"})
        with sqlite3.connect(self.audit_db) as db:
            self.assertNotIn(password, str(db.execute("SELECT details FROM command_log").fetchall()))
        self.assertEqual(self.audit_rows("container_user_password")[0][0], "error")

    def test_account_paths_are_distinct_from_container_deletion(self):
        manager = "token-reserved-containers"
        for name in ("users", "groups"):
            self.assertEqual(self.request("DELETE", f"/container/{name}", manager, json={
                "container_name": name, "username": "alice", "group_name": "staff",
            }).status_code, 403)
        self.run_command.assert_not_called()
        for name in ("users", "groups"):
            self.assertEqual(self.request("DELETE", f"/containers/{name}", manager).status_code, 200)
            self.run_command.assert_called_with(["lxc", "delete", name, "--force"])
        self.assertEqual(self.request("DELETE", "/container/web").status_code, 200)
        self.run_command.assert_called_with(["lxc", "delete", "web", "--force"])

    def test_password_setup_failure_rolls_back_the_new_user_without_deleting_home(self):
        payload = {"container_name": "web", "username": "alice", "password": "fixture-password"}
        for rollback, expected in (("", "removed_user"), (HTTPException(500, "userdel failed"), "failed")):
            with self.subTest(expected=expected):
                self.run_command.side_effect = ["", HTTPException(500, "password setup failed"), rollback]
                response = self.request("POST", "/container/users/create", "token-account-manager", json=payload)
                self.assertEqual(response.status_code, 500)
                self.run_command.assert_called_with(["lxc", "exec", "web", "--", "userdel", "--", "alice"])
                status, details = self.audit_rows("container_user_create")[-1]
                self.assertEqual(status, "error")
                self.assertEqual(json.loads(details)["account_rollback"], expected)

    def test_connectivity_checks_both_ends_before_applying_proxy(self):
        payload = {"source_container": "web", "target_container": "db", "listen_port": 15432, "target_port": 5432}
        self.assertEqual(self.request("POST", "/containers/connect/tcp", "token-links-scoped", json=payload).status_code, 403)
        self.assertEqual(self.request("POST", "/containers/connect/tcp", "token-operator", json=payload).status_code, 403)
        self.run_command.assert_not_called()
        self.run_command.side_effect = ['[{"state":{"network":{"eth0":{"addresses":[{"address":"192.0.2.15"}]}}}}]', ""]
        response = self.request("POST", "/containers/connect/tcp", "token-links", json=payload)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["device_name"], "link-db-15432")
        self.run_command.assert_called_with([
            "lxc", "config", "device", "add", "web", "link-db-15432", "proxy", "listen=tcp:0.0.0.0:15432",
            "connect=tcp:192.0.2.15:5432",
        ])
        removal = {"container_name": "web", "device_name": "link-db-15432"}
        response = self.request("POST", "/containers/connect/tcp/remove", "token-access", json=removal)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.run_command.call_count, 2)

        self.run_command.side_effect = None
        response = self.request("POST", "/containers/connect/tcp/remove", "token-links", json=removal)
        self.assertEqual(response.status_code, 200, response.text)
        self.run_command.assert_called_with(["lxc", "config", "device", "remove", "web", "link-db-15432"])

    def test_access_gate_uses_scoped_permission_and_same_device_to_close(self):
        payload = {"container_name": "web", "service": "ftp", "host_port": 2121}
        for action in ("open", "close"):
            path = f"/access/external/{action}"
            self.assertEqual(self.request("POST", path, json=payload).status_code, 403)
            self.assertEqual(
                self.request("POST", path, "token-access", json={**payload, "container_name": "db"}).status_code,
                403,
            )
        self.run_command.assert_not_called()

        opened = self.request(
            "POST", "/access/external/open", "token-access", json={**payload, "bind_address": "127.0.0.1"},
        )
        self.assertEqual(opened.status_code, 200, opened.text)
        self.assertEqual(opened.json()["device_name"], "ftp-2121")
        self.run_command.assert_called_with([
            "lxc", "config", "device", "add", "web", "ftp-2121", "proxy",
            "listen=tcp:127.0.0.1:2121", "connect=tcp:127.0.0.1:21",
        ])
        closed = self.request("POST", "/access/external/close", "token-access", json=payload)
        self.assertEqual(closed.status_code, 200, closed.text)
        self.run_command.assert_called_with(["lxc", "config", "device", "remove", "web", "ftp-2121"])
        with sqlite3.connect(self.audit_db) as db:
            for action, response in (("open", opened), ("close", closed)):
                rows = db.execute(
                    "SELECT status FROM command_log WHERE action = ? AND request_id = ?",
                    (f"external_access_{action}", response.headers["X-Fortress-Request-ID"]),
                ).fetchall()
                self.assertEqual(rows, [("success",)])

    def test_exposure_rolls_back_devices_and_applied_firewall_rules(self):
        def apply_rule(port, protocol, source, allow):
            if allow and source == "192.0.2.0/24":
                raise HTTPException(500, "firewall unavailable")

        with mock.patch.object(container_api, "apply_firewall_rule", side_effect=apply_rule) as firewall:
            response = self.request("POST", "/containers/expose", "token-links", json={
                "container_name": "web",
                "exposures": [{
                    "host_ports": [8080], "target_address": "192.0.2.15", "open_firewall": True,
                    "allow_sources": ["198.51.100.0/24", "192.0.2.0/24"],
                }],
            })
        self.assertEqual(response.status_code, 500)
        self.assertEqual(self.run_command.call_count, 2)
        self.run_command.assert_called_with(["lxc", "config", "device", "remove", "web", "expose-tcp-8080"])
        self.assertEqual(firewall.call_args_list, [
            mock.call(8080, "tcp", "198.51.100.0/24", allow=True),
            mock.call(8080, "tcp", "192.0.2.0/24", allow=True),
            mock.call(8080, "tcp", "198.51.100.0/24", allow=False),
        ])
        self.assertEqual(self.audit_rows("containers_expose")[0][0], "error")
