import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from test_permissions_matrix import load_server_module

from fortress.storage import json_store_lock_held


class SiteRecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.docroot = self.root / "site files"
        self.docroot.mkdir(mode=0o751)
        (self.docroot / "index.html").write_text("old release")
        (self.docroot / ".env").write_text("old settings")
        (self.docroot / ".env").chmod(0o600)
        (self.docroot / "link").symlink_to("index.html")
        self.archive = self.root / "new-release.tar.gz"
        release = self.root / "new.html"
        release.write_text("new release")
        with tarfile.open(self.archive, "w:gz") as tar:
            tar.add(release, arcname="new.html")

        with mock.patch.dict(os.environ, {
            "FORTRESS_LOG_PATH": str(self.root / "fortress.log"),
            "FORTRESS_COMMAND_LOG_DB": str(self.root / "command_log.db"),
        }):
            self.server, name = load_server_module(str(self.root))
        self.addCleanup(sys.modules.pop, name, None)
        self.server.API_USERS_DB = str(self.root / "api_users.json")
        Path(self.server.API_USERS_DB).write_text(json.dumps({
            "scoped": {"permissions": ["sites_manage"], "allowed_containers": ["alpha"]},
            "scoped-local": {"permissions": ["sites_manage", "sites_deploy_local"], "allowed_containers": ["alpha"]},
            "global": {"permissions": ["sites_manage"]},
            "local-importer": {"permissions": ["sites_manage", "sites_deploy_local"]},
        }))
        self.server.SITES_DB = str(self.root / "sites.json")
        self.server.ROUTING_DB = str(self.root / "routes.json")
        Path(self.server.SITES_DB).write_text(json.dumps({
            "app": {
                "name": "app", "container_name": "alpha", "docroot": str(self.docroot),
                "database": {"name": "app", "username": "operator"},
            },
        }))
        self.server.SITE_BACKUP_DIR = str(self.root / "backups")
        Path(self.server.SITE_BACKUP_DIR).mkdir()

        container = mock.patch.object(self.server, "exec_in_container", side_effect=self.exec_container)
        self.exec_mock = container.start()
        self.addCleanup(container.stop)
        transport = mock.patch.object(self.server, "run_command", side_effect=self.push)
        self.push_mock = transport.start()
        self.addCleanup(transport.stop)

    def guest_path(self, path):
        prefix = "/var/tmp/fortress-site-"
        if path.startswith(prefix):
            return str(self.root / f"fortress-site-{path[len(prefix):]}")
        return path

    def exec_container(self, container, command, **kwargs):
        self.assertEqual(container, "alpha")
        argv = [self.guest_path(arg) for arg in command]
        if argv[0] == "curl":
            shutil.copyfile(self.archive, argv[3])
            return ""
        if argv[:2] == ["sh", "-c"] and argv[2].startswith("systemctl restart "):
            if "httpd" in argv[2]:
                return ""
            self.assertNotIn("|| true", argv[2])
            raise HTTPException(500, "Restart command failed")
        result = subprocess.run(argv, cwd=self.root, capture_output=True, text=True, timeout=10)
        if result.returncode:
            raise HTTPException(500, result.stderr.strip() or "Guest command failed")
        return result.stdout.strip()

    def push(self, command, input_text=None):
        self.assertEqual(command[:3], ["lxc", "file", "push"])
        self.assertTrue(command[-1].startswith("alpha/"))
        target = self.guest_path(command[-1][len("alpha"):])
        if input_text is not None:
            self.assertEqual(command[3:-1], ["--mode=0600", "--", "-"])
            Path(target).write_text(input_text)
            Path(target).chmod(0o600)
        else:
            shutil.copyfile(command[-2], target)
        return ""

    def transfer(self, command, input_text=None):
        if command[:3] == ["lxc", "file", "pull"]:
            shutil.copyfile(self.guest_path(command[3][len("alpha"):]), command[4])
            return ""
        return self.push(command, input_text)

    def deploy(self, token="scoped", **changes):
        payload = {"source_type": "archive", "source": "https://example.test/archive", "restart_services": False}
        payload.update(changes)
        return self.server.deploy_site("app", self.server.SiteDeployRequest(**payload), x_api_key=None, x_user_token=token)

    def assert_previous_release(self):
        self.assertCountEqual([file.name for file in self.docroot.iterdir()], ["index.html", ".env", "link"])
        self.assertEqual((self.docroot / "index.html").read_text(), "old release")
        self.assertEqual((self.docroot / ".env").read_text(), "old settings")
        self.assertEqual((self.docroot / ".env").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.docroot.stat().st_mode & 0o777, 0o751)
        self.assertEqual(os.readlink(self.docroot / "link"), "index.html")

    def assert_audit(self, action, status):
        with sqlite3.connect(self.server.COMMAND_LOG_DB) as db:
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM command_log WHERE action = ? AND target = 'app' AND status = ?",
                (action, status),
            ).fetchone())

    def test_failed_post_deploy_restores_complete_previous_tree(self):
        with self.assertRaises(HTTPException):
            self.deploy(post_deploy_commands=["exit 1"])
        self.assert_previous_release()
        self.assertEqual(list(self.root.glob("fortress-site-*")), [])
        self.assert_audit("site_docroot_restored", "success")
        self.assert_audit("sites_deploy", "error")

    def test_first_deploy_failure_removes_new_docroot(self):
        shutil.rmtree(self.docroot)
        with self.assertRaises(HTTPException):
            self.deploy(post_deploy_commands=["exit 1"])
        self.assertFalse(self.docroot.exists())
        self.assertEqual(list(self.root.glob("fortress-site-*")), [])

    def test_successful_deploy_keeps_existing_dotfiles_and_removes_checkpoint(self):
        self.assertEqual(self.deploy()["message"], "Site deployed")
        self.assertCountEqual([file.name for file in self.docroot.iterdir()], ["new.html", ".env"])
        self.assertEqual((self.docroot / "new.html").read_text(), "new release")
        self.assertEqual(list(self.root.glob("fortress-site-*")), [])

    def test_invalid_archive_restores_the_previous_tree(self):
        self.archive.write_bytes(b"not a gzip archive")
        with self.assertRaises(HTTPException):
            self.deploy()
        self.assert_previous_release()
        self.assert_audit("site_docroot_restored", "success")

    def test_failed_recursive_host_copy_restores_the_previous_tree(self):
        def fail_after_copy(command):
            self.assertEqual(command[:5], ["lxc", "file", "push", "-r", "--"])
            self.assertEqual(command[-1], f"alpha{self.docroot}")
            (self.docroot / "partial.html").write_text("partial copy")
            raise HTTPException(500, "File transfer failed")

        self.push_mock.side_effect = fail_after_copy
        with self.assertRaises(HTTPException):
            self.deploy(token="local-importer", source_type="local", source=str(self.root))
        self.assert_previous_release()

    def test_symlink_docroot_leaves_its_target_untouched(self):
        target = self.root / "actual tree"
        self.docroot.rename(target)
        self.docroot.symlink_to(target, target_is_directory=True)
        with self.assertRaises(HTTPException):
            self.deploy()
        self.assertEqual(self.docroot.resolve(), target)
        self.assert_previous_release()
        self.assertEqual(list(self.root.glob("fortress-site-*")), [])

    def test_unsafe_legacy_docroot_is_rejected_before_any_guest_command(self):
        site_path = Path(self.server.SITES_DB)
        sites = json.loads(site_path.read_text())
        for docroot in ("/", "/srv/..", "relative/path"):
            sites["app"]["docroot"] = docroot
            site_path.write_text(json.dumps(sites))
            with self.subTest(docroot=docroot), self.assertRaises(HTTPException) as caught:
                self.deploy()
            self.assertEqual(caught.exception.status_code, 400)
        self.exec_mock.assert_not_called()

    def test_create_rejects_invalid_root_and_audits_before_provisioning(self):
        payload = self.server.SiteCreateRequest(
            name="invalid", container_name="alpha", docroot="/", primary_domain="invalid.example.test",
        )
        with self.assertRaises(HTTPException) as caught:
            self.server.create_site(payload, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.status_code, 400)
        self.exec_mock.assert_not_called()
        with sqlite3.connect(self.server.COMMAND_LOG_DB) as db:
            self.assertEqual(db.execute(
                "SELECT target, status FROM command_log WHERE action = 'sites_create'"
            ).fetchall(), [("invalid", "error")])

    def test_site_routing_defaults_apply_to_null_fields_from_the_site_model(self):
        site = self.server.create_site_record(self.server.SiteCreateRequest(
            name="app", container_name="alpha", docroot=str(self.docroot), primary_domain="app.example.test",
            routing={"container_port": 8080}, tls={"cert_path": "/cert.pem", "key_path": "/key.pem"},
        ), {})
        locked = []
        with (
            mock.patch.object(self.server, "load_routes", return_value={}),
            mock.patch.object(self.server, "_read_nginx_config", return_value=None),
            mock.patch.object(self.server, "_apply_nginx_route") as route,
            mock.patch.object(self.server, "update_routes"),
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(self.server, "ROUTING_DB", os.path.join(directory, "routes.json")),
        ):
            # Route changes and the scheduled refresh must wait while a site rewrites its nginx configuration.
            route.side_effect = lambda *args, **kwargs: locked.append(json_store_lock_held(self.server.ROUTING_DB))
            self.server._apply_site_routing(site)
        self.assertEqual(locked, [True])
        self.assertEqual(route.call_args.args[2], {
            "container_name": "alpha", "container_port": 8080, "container_interface": "eth0",
            "listen_address": "0.0.0.0", "listen_port": 80,
            "tls": {
                "mode": "manual", "cert_path": "/cert.pem", "key_path": "/key.pem", "chain_path": None,
                "listen_port": 443, "redirect_http": True,
            },
        })

    def test_restart_failure_tries_fallbacks_and_restores_previous_files(self):
        with self.assertRaises(HTTPException) as caught:
            self.deploy(restart_services=True)
        self.assertEqual(caught.exception.detail["restarted"], ["httpd"])
        self.assertEqual(caught.exception.detail["failed"], ["php-fpm"])
        self.assert_previous_release()
        restart = self.server.restart_site_services(
            "app", self.server.SiteServiceActionRequest(), x_api_key=None, x_user_token="scoped",
        )
        self.assertEqual(restart["failed"], ["php-fpm"])
        self.assert_audit("sites_restart", "error")

    def test_failed_compensation_keeps_the_checkpoint(self):
        def fail_recovery(container, command, **kwargs):
            if command[:2] == ["sh", "-ec"] and 'rmdir -- "$root"' in command[2]:
                raise HTTPException(500, "Injected restore failure")
            return self.exec_container(container, command, **kwargs)

        self.exec_mock.side_effect = fail_recovery
        with self.assertRaises(HTTPException) as caught:
            self.deploy(post_deploy_commands=["exit 1"])
        checkpoint = Path(self.guest_path(caught.exception.detail["staging_path"])) / "previous-docroot"
        self.assertEqual((checkpoint / ".env").read_text(), "old settings")
        self.assertEqual(checkpoint.parent.stat().st_mode & 0o777, 0o700)
        self.assert_audit("site_docroot_restore_failed", "error")

    def database_backup(self):
        backup_id = "app-with-db"
        backup = Path(self.server.SITE_BACKUP_DIR)
        dump = self.root / "dump.sql"
        dump.write_text("example sql")
        with tarfile.open(backup / f"{backup_id}.tar.gz", "w:gz") as tar:
            tar.add(dump, arcname=f"{backup_id}.sql")
            tar.add(self.root / "new.html", arcname="new.html")
        (backup / f"{backup_id}.json").write_text(json.dumps({
            "site_id": "app", "container_name": "alpha", "include_database": True,
        }))

        return self.server.SiteRollbackRequest(backup_id=backup_id, restart_services=False)

    def test_rollback_plan_is_read_only_scoped_and_checks_the_reviewed_destination(self):
        payload = self.database_backup()
        plan = self.server.plan_site_rollback(
            "app", payload.backup_id, False, x_api_key=None, x_user_token="scoped",
        )
        self.assertEqual(plan["container_name"], "alpha")
        self.assertEqual(plan["docroot"], str(self.docroot))
        self.assertTrue(plan["includes_database"])
        self.assertFalse(plan["restart_services"])
        self.assertGreater(plan["archive_bytes"], 0)
        self.assertNotIn("database", plan)
        self.assertEqual(len(plan["revision"]), 64)
        self.assert_audit("sites_rollback_plan", "success")

        with self.assertRaises(HTTPException) as caught:
            self.server.plan_site_rollback("app", payload.backup_id, False, x_api_key=None, x_user_token="missing")
        self.assertEqual(caught.exception.status_code, 401)

        site_path = Path(self.server.SITES_DB)
        sites = json.loads(site_path.read_text())
        sites["app"]["container_name"] = "beta"
        site_path.write_text(json.dumps(sites))
        with self.assertRaises(HTTPException) as caught:
            self.server.plan_site_rollback("app", payload.backup_id, False, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.status_code, 403)

        sites["app"]["container_name"] = "alpha"
        sites["app"]["docroot"] = str(self.root / "different target")
        site_path.write_text(json.dumps(sites))
        payload.plan_revision = plan["revision"]
        with self.assertRaises(HTTPException) as caught:
            self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.status_code, 409)
        self.assertIn("plan changed", caught.exception.detail)
        self.exec_mock.assert_not_called()
        self.push_mock.assert_not_called()
        self.assert_previous_release()

    def rename(self, name="blog", **changes):
        return self.server.update_site(
            "app", self.server.SiteUpdateRequest(name=name, **changes), x_api_key=None, x_user_token="scoped",
        )

    def backup_owners(self):
        return {
            file.stem: json.loads(file.read_text())["site_id"]
            for file in Path(self.server.SITE_BACKUP_DIR).glob("[!.]*.json")
        }

    def write_backup_owner(self, backup_id, **meta):
        (Path(self.server.SITE_BACKUP_DIR) / f"{backup_id}.json").write_text(json.dumps({"backup_id": backup_id, **meta}))

    def test_rename_carries_the_id_and_backups_to_a_working_rollback(self):
        user = {"x_api_key": None, "x_user_token": "scoped"}
        with mock.patch.object(self.server, "run_command", side_effect=self.transfer):
            backup_id = self.server.backup_site("app", self.server.SiteBackupRequest(include_database=False), **user)["backup_id"]
        self.write_backup_owner("other-site", site_id="other", container_name="alpha")
        self.write_backup_owner("other-container", site_id="app", container_name="beta")
        self.write_backup_owner("legacy", site_id="app")
        meta_path = Path(self.server.SITE_BACKUP_DIR) / f"{backup_id}.json"
        before = json.loads(meta_path.read_text())

        site = self.rename()["site"]
        self.assertEqual((site["id"], site["name"]), ("blog", "blog"))
        self.assertEqual(list(json.loads(Path(self.server.SITES_DB).read_text())), ["blog"])
        self.assertEqual(self.backup_owners(), {
            backup_id: "blog", "legacy": "blog", "other-site": "other", "other-container": "app",
        })
        self.assertEqual(json.loads(meta_path.read_text()), {**before, "site_id": "blog"})
        self.assertEqual(meta_path.stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(self.server.COMMAND_LOG_DB) as db:
            details = json.loads(db.execute(
                "SELECT details FROM command_log WHERE action = 'sites_update' AND target = 'blog' AND status = 'success'",
            ).fetchone()[0])
        self.assertEqual((details["renamed_from"], details["backups_moved"]), ("app", 2))

        with mock.patch.object(self.server, "authorize", return_value={"allowed_containers": ["alpha"]}):
            listed = self.server.list_site_backups("blog", **user)["backups"]
        self.assertCountEqual([item["backup_id"] for item in listed], [backup_id, "legacy"])
        (self.docroot / "index.html").write_text("later release")
        plan = self.server.plan_site_rollback("blog", backup_id, False, **user)
        self.server.rollback_site("blog", self.server.SiteRollbackRequest(
            backup_id=backup_id, plan_revision=plan["revision"], restart_services=False,
        ), **user)
        self.assert_previous_release()

        # A new site that takes the old name starts without the renamed site's backups.
        sites = json.loads(Path(self.server.SITES_DB).read_text())
        sites["app"] = {**sites["blog"], "id": "app", "name": "app"}
        Path(self.server.SITES_DB).write_text(json.dumps(sites))
        self.assert_status(404, self.server.plan_site_rollback, "app", backup_id, False, **user)

    def test_rename_keeps_a_database_backup_usable(self):
        payload = self.database_backup()
        self.rename()
        plan = self.server.plan_site_rollback(
            "blog", payload.backup_id, False, x_api_key=None, x_user_token="scoped",
        )
        self.assertTrue(plan["includes_database"])

    def test_failed_rename_returns_backups_to_the_old_name(self):
        for name in ("one", "two"):
            self.write_backup_owner(name, site_id="app", container_name="alpha")
        save_json, store = self.server.save_json, Path(self.server.SITES_DB).read_text()

        def fail_second(path, payload, **kwargs):
            if path.endswith("two.json") and payload["site_id"] == "blog":
                raise OSError("disk full")
            return save_json(path, payload, **kwargs)

        failures = {
            "metadata write": mock.patch.object(self.server, "save_json", side_effect=fail_second),
            "routing": mock.patch.object(self.server, "_apply_site_routing", side_effect=HTTPException(500, "nginx failed")),
            "site store": mock.patch.object(self.server, "save_sites", side_effect=OSError("disk full")),
        }
        for step, failure in failures.items():
            changes = {"primary_domain": "blog.example.test"} if step == "routing" else {}
            with self.subTest(step=step), failure as failed:
                with self.assertRaises((HTTPException, OSError)):
                    self.rename(**changes)
                failed.assert_called()
            self.assertEqual(self.backup_owners(), {"one": "app", "two": "app"})
            self.assertEqual(Path(self.server.SITES_DB).read_text(), store)
        self.assert_audit("sites_update", "error")

    def test_repeated_rename_finishes_after_an_interruption(self):
        # A killed worker can leave some metadata moved while the site keeps its old name.
        self.write_backup_owner("moved", site_id="blog", container_name="alpha")
        self.write_backup_owner("remaining", site_id="app", container_name="alpha")
        self.rename()
        self.assertEqual(self.backup_owners(), {"moved": "blog", "remaining": "blog"})

    def test_rename_to_an_existing_site_leaves_backups_alone(self):
        sites = json.loads(Path(self.server.SITES_DB).read_text())
        sites["blog"] = {"name": "blog", "container_name": "alpha", "docroot": "/srv/blog"}
        Path(self.server.SITES_DB).write_text(json.dumps(sites))
        self.write_backup_owner("one", site_id="app", container_name="alpha")
        self.assert_status(409, self.rename)
        self.assertEqual(self.backup_owners(), {"one": "app"})

    def php_site(self, **runtime):
        """Record PHP settings for the site and write its files the way an update does."""
        self.php = self.root / "php files"
        for version in ("8.2", "8.3"):
            (self.php / version / "ini").mkdir(parents=True)
            (self.php / version / "pool").mkdir()
        for name, kind in (("_resolve_php_ini_dir", "ini"), ("_resolve_php_fpm_pool_dir", "pool")):
            patch = mock.patch.object(
                self.server, name, side_effect=lambda container, version, kind=kind: str(self.php / (version or "8.2") / kind),
            )
            patch.start()
            self.addCleanup(patch.stop)
        runtime = runtime or {"php_ini_overrides": {"memory_limit": "256M"}, "fpm_pool": {"name": "www", "max_children": 9}}
        runtime = {"php_version": "8.2", **runtime}
        sites = json.loads(Path(self.server.SITES_DB).read_text())
        sites["app"]["runtime"] = runtime
        Path(self.server.SITES_DB).write_text(json.dumps(sites))
        if runtime.get("php_ini_overrides"):
            self.server._apply_php_ini_overrides("alpha", "app", runtime)
        if runtime.get("fpm_pool"):
            self.server._apply_php_fpm_pool_tuning("alpha", "app", runtime)
        self.exec_mock.reset_mock()

    def php_files(self):
        return {str(file.relative_to(self.php)): file.read_text() for file in self.php.rglob("*") if file.is_file()}

    def test_rename_moves_php_settings_files(self):
        self.php_site()
        ini = self.php / "8.2/ini/99-fortress-app.ini"
        ini.chmod(0o640)
        before = self.php_files()
        self.assertEqual(len(before), 2)
        self.rename()
        self.assertEqual(self.php_files(), {
            "8.2/ini/99-fortress-blog.ini": before["8.2/ini/99-fortress-app.ini"],
            "8.2/pool/zz-fortress-blog.conf": before["8.2/pool/zz-fortress-app.conf"],
        })
        self.assertEqual((self.php / "8.2/ini/99-fortress-blog.ini").stat().st_mode & 0o777, 0o640)
        with sqlite3.connect(self.server.COMMAND_LOG_DB) as db:
            details = json.loads(db.execute(
                "SELECT details FROM command_log WHERE action = 'sites_update' AND target = 'blog' AND status = 'success'",
            ).fetchone()[0])
        self.assertEqual(len(details["php_files_moved"]), 2)

    def test_rename_without_php_settings_runs_no_guest_commands(self):
        self.rename()
        self.exec_mock.assert_not_called()

    def test_rename_with_new_php_settings_leaves_one_file(self):
        self.php_site()
        self.rename(runtime={"php_ini_overrides": {"memory_limit": "512M"}, "fpm_pool": None})
        files = self.php_files()
        self.assertEqual(list(files), ["8.2/ini/99-fortress-blog.ini"])
        self.assertIn("memory_limit = 512M", files["8.2/ini/99-fortress-blog.ini"])

    def test_failed_rename_restores_php_settings_files(self):
        self.php_site()
        # Left by a deleted site that once had the new name.
        (self.php / "8.2/ini/99-fortress-blog.ini").write_text("leftover")
        before, store = self.php_files(), Path(self.server.SITES_DB).read_text()
        new_settings = {"runtime": {"php_version": "8.3", "php_ini_overrides": {"memory_limit": "1M"}, "fpm_pool": {"max_children": 1}}}

        def fail_pool_move(container, command, **kwargs):
            if command[2:3] == [self.server._MOVE_SITE_PHP_FILE] and command[4].endswith(".conf"):
                raise HTTPException(500, "guest failed")
            return self.exec_container(container, command, **kwargs)

        def lose_pool_reply(container, command, **kwargs):
            result = self.exec_container(container, command, **kwargs)
            if command[2:3] == [self.server._MOVE_SITE_PHP_FILE] and command[4].endswith(".conf"):
                raise HTTPException(500, "connection lost")
            return result

        for step, changes, target, effect in (
            ("second move", {}, "exec_in_container", fail_pool_move),
            ("lost reply", {}, "exec_in_container", lose_pool_reply),
            ("site store", {}, "save_sites", OSError("disk full")),
            ("site store after new settings", new_settings, "save_sites", OSError("disk full")),
        ):
            with self.subTest(step=step), mock.patch.object(self.server, target, side_effect=effect) as failed:
                with self.assertRaises((HTTPException, OSError)):
                    self.rename(**changes)
                failed.assert_called()
            self.assertEqual(self.php_files(), before)
            self.assertEqual(Path(self.server.SITES_DB).read_text(), store)

    def test_failed_rename_restarts_php_with_the_restored_settings(self):
        self.php_site()
        before, seen = self.php_files(), []
        with mock.patch.object(self.server, "save_sites", side_effect=OSError("disk full")), mock.patch.object(
            self.server, "_restart_site_services", side_effect=lambda *args: seen.append(self.php_files()) or {},
        ), self.assertRaises(OSError):
            self.rename(runtime={"php_ini_overrides": {"memory_limit": "1M"}})
        self.assertEqual(len(seen), 2)
        self.assertIn("8.2/ini/99-fortress-blog.ini", seen[0])
        self.assertEqual(seen[1], before)

    def test_failed_rename_removes_settings_it_added(self):
        self.php_site(php_ini_overrides={})
        with mock.patch.object(self.server, "save_sites", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.rename(runtime={"php_ini_overrides": {"memory_limit": "1M"}})
        self.assertEqual(self.php_files(), {})

    def test_repeated_rename_finishes_an_interrupted_php_file_move(self):
        self.php_site()
        before = self.php_files()
        ini = self.php / "8.2/ini"
        # Killed before the copy to the new name finished.
        (ini / "99-fortress-app.ini").rename(ini / "99-fortress-app.ini.to-99-fortress-blog.ini.saved")
        (ini / "99-fortress-blog.ini").write_text("partial")
        self.rename()
        self.assertEqual(self.php_files(), {
            "8.2/ini/99-fortress-blog.ini": before["8.2/ini/99-fortress-app.ini"],
            "8.2/pool/zz-fortress-blog.conf": before["8.2/pool/zz-fortress-app.conf"],
        })

    def test_renaming_back_and_forth_collects_files_left_by_older_versions(self):
        self.php_site()
        before = self.php_files()
        sites = json.loads(Path(self.server.SITES_DB).read_text())
        Path(self.server.SITES_DB).write_text(json.dumps({"blog": {**sites["app"], "name": "blog", "id": "app"}}))
        user = {"x_api_key": None, "x_user_token": "scoped"}
        self.server.update_site("blog", self.server.SiteUpdateRequest(name="app"), **user)
        self.assertEqual(self.php_files(), before)
        self.rename()
        self.assertEqual(sorted(self.php_files()), ["8.2/ini/99-fortress-blog.ini", "8.2/pool/zz-fortress-blog.conf"])

    def test_rename_stops_when_the_php_directory_is_unavailable(self):
        self.php_site()
        self.write_backup_owner("one", site_id="app", container_name="alpha")
        before = self.php_files()
        with mock.patch.object(self.server, "_resolve_php_ini_dir", return_value=None):
            self.assert_status(409, self.rename)
        self.assertEqual((self.php_files(), self.backup_owners()), (before, {"one": "app"}))

    def test_plan_rejects_an_empty_backup_without_guest_commands(self):
        payload = self.database_backup()
        archive = Path(self.server.SITE_BACKUP_DIR) / f"{payload.backup_id}.tar.gz"
        archive.write_bytes(b"")
        with self.assertRaises(HTTPException) as caught:
            self.server.plan_site_rollback("app", payload.backup_id, False, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.status_code, 409)
        self.assert_audit("sites_rollback_plan", "error")
        self.exec_mock.assert_not_called()
        self.push_mock.assert_not_called()

    def replace_with_backed_up_files(self, container, archive, docroot, **kwargs):
        # The shell checkpoint is exercised against real files. Stub the archive
        # extraction with a DB member exclusion, which requires GNU tar.
        self.assertEqual(kwargs["dump_name"], "app-with-db.sql")
        Path(docroot, "new.html").write_text("restored files")

    def test_db_failure_during_rollback_restores_database_and_document_root(self):
        payload = self.database_backup()
        payload.plan_revision = self.server.plan_site_rollback(
            "app", payload.backup_id, False, x_api_key=None, x_user_token="scoped",
        )["revision"]

        def import_dump(container, database, path, *, checkpoint=False):
            if not checkpoint:
                self.assertTrue(path.endswith("/restore-database.sql"))
                self.assertEqual(Path(self.guest_path(path)).read_text(), "example sql")
                raise HTTPException(500, "DB import failed")
            self.assertTrue(path.endswith("/previous-database.sql"))

        with (
            mock.patch.object(self.server, "_extract_site_archive", side_effect=self.replace_with_backed_up_files),
            mock.patch.object(self.server, "_checkpoint_site_db") as checkpoint,
            mock.patch.object(self.server, "_restore_site_db", side_effect=import_dump) as restore,
            self.assertRaises(HTTPException) as caught,
        ):
            self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.detail, "DB import failed")
        checkpoint.assert_called_once()
        self.assertEqual(restore.call_count, 2)
        self.assert_previous_release()
        self.assertEqual(list(self.root.glob("fortress-site-*")), [])
        self.assert_audit("site_database_restored", "success")
        self.assert_audit("site_docroot_restored", "success")
        self.assert_audit("sites_rollback", "error")

    def test_failed_restart_recovers_database_after_successful_import(self):
        payload = self.database_backup()
        payload.restart_services = True
        with (
            mock.patch.object(self.server, "_extract_site_archive", side_effect=self.replace_with_backed_up_files),
            mock.patch.object(self.server, "_checkpoint_site_db"),
            mock.patch.object(self.server, "_restore_site_db") as restore,
            self.assertRaises(HTTPException) as caught,
        ):
            self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.detail["message"], "Site service restart failed")
        self.assertEqual(restore.call_count, 2)
        self.assertTrue(restore.call_args.kwargs["checkpoint"])
        self.assert_previous_release()
        self.assert_audit("site_database_restored", "success")

    def test_failed_database_recovery_retains_dump_and_attempts_file_recovery(self):
        payload = self.database_backup()

        def export_checkpoint(container, database, path):
            Path(self.guest_path(path)).write_text("previous database")

        with (
            mock.patch.object(self.server, "_extract_site_archive", side_effect=self.replace_with_backed_up_files),
            mock.patch.object(self.server, "_checkpoint_site_db", side_effect=export_checkpoint),
            mock.patch.object(self.server, "_restore_site_db", side_effect=HTTPException(500, "DB unavailable")),
            self.assertRaises(HTTPException) as caught,
        ):
            self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped")
        checkpoint = Path(self.guest_path(caught.exception.detail["database_checkpoint"]))
        self.assertEqual(checkpoint.read_text(), "previous database")
        self.assertEqual(checkpoint.parent.stat().st_mode & 0o777, 0o700)
        self.assert_previous_release()
        self.assert_audit("site_database_restore_failed", "error")
        self.assert_audit("site_docroot_restored", "success")

    def test_checkpoint_failure_prevents_file_or_database_replacement(self):
        payload = self.database_backup()
        with (
            mock.patch.object(self.server, "_checkpoint_site_db", side_effect=HTTPException(500, "DB unavailable")),
            mock.patch.object(self.server, "_extract_site_archive") as extract,
            mock.patch.object(self.server, "_restore_site_db") as restore,
            self.assertRaises(HTTPException),
        ):
            self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped")
        extract.assert_not_called()
        restore.assert_not_called()
        self.assert_previous_release()
        self.assertEqual(list(self.root.glob("fortress-site-*")), [])

    def test_database_backup_refuses_a_changed_binding_before_transfer(self):
        payload = self.database_backup()
        meta = Path(self.server.SITE_BACKUP_DIR) / "app-with-db.json"
        metadata = json.loads(meta.read_text())
        metadata["database_name"] = "other"
        meta.write_text(json.dumps(metadata))
        with self.assertRaises(HTTPException) as caught:
            self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.status_code, 409)
        self.exec_mock.assert_not_called()
        self.push_mock.assert_not_called()

    def test_rollback_refuses_a_database_shared_by_another_site(self):
        payload = self.database_backup()
        site_path = Path(self.server.SITES_DB)
        sites = json.loads(site_path.read_text())
        sites["other"] = {"container_name": "alpha", "database": {"name": "APP", "username": "other-user"}}
        site_path.write_text(json.dumps(sites))
        with self.assertRaises(HTTPException) as caught:
            self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped")
        self.assertEqual(caught.exception.status_code, 409)
        self.exec_mock.assert_not_called()
        self.push_mock.assert_not_called()

    def test_import_uses_site_account_and_omits_client_errors(self):
        database = {"name": "app", "username": "operator", "password": "fixture-password"}
        self.exec_mock.side_effect = ["", HTTPException(500, "fixture-password in client stderr"), ""]
        with self.assertRaises(HTTPException) as caught:
            self.server._restore_site_db("alpha", database, str(self.root / "example.sql"))
        self.assertEqual(caught.exception.detail, "Could not import the site database")
        client_call = self.exec_mock.call_args_list[1]
        command = client_call.args[1]
        self.assertIn("--user=operator", command)
        self.assertIn("--database=app", command)
        self.assertIn("--binary-mode", command)
        self.assertIn("--local-infile=0", command)
        self.assertNotIn("fixture-password", " ".join(command))
        self.assertFalse(client_call.kwargs["audit_arguments"])
        self.assertEqual(self.exec_mock.call_args.args[1], ["rm", "-f", "--", str(self.root / "database-client.input")])

    def test_database_client_passes_secrets_and_provisioning_sql_over_stdin(self):
        client = self.root / "database-client"
        client.write_text('#!/bin/sh\ntest ! -e database-client.input || exit 1\nprintf "%s|" "$MYSQL_PWD"\ncat\n')
        client.chmod(0o700)
        output = self.server._run_site_db_client(
            "alpha", {"username": "root", "password": "fixture-root-password\n"},
            str(client), [], staging=str(self.root), error="Client failed",
            sql="provisioning SQL with fixture-user-password\n",
        )
        self.assertEqual(output, "fixture-root-password\n|provisioning SQL with fixture-user-password")
        argv = " ".join(self.exec_mock.call_args.args[1])
        self.assertNotIn("fixture-root-password", argv)
        self.assertNotIn("fixture-user-password", argv)
        self.assertFalse((self.root / "database-client.input").exists())

    def test_missing_database_gets_a_checkpoint_recording_its_absence(self):
        database = {"name": "app", "username": "operator"}
        checkpoint = self.root / "previous-database.sql"
        with mock.patch.object(self.server, "_run_site_db_client", side_effect=[
            "GRANT ALL PRIVILEGES ON `app`.* TO 'operator'@'localhost'", "0",
        ]):
            self.server._checkpoint_site_db("alpha", database, str(checkpoint))
        self.assertEqual(checkpoint.read_text(), "DROP DATABASE IF EXISTS `app`;\n")
        self.assertEqual(checkpoint.stat().st_mode & 0o777, 0o600)

    def test_checkpoint_requires_database_wide_grant_before_dumping(self):
        database = {"name": "app", "username": "operator"}
        with (
            mock.patch.object(self.server, "_run_site_db_client", return_value="GRANT SELECT ON `app`.* TO 'operator'@'localhost'") as client,
            self.assertRaises(HTTPException) as caught,
        ):
            self.server._checkpoint_site_db("alpha", database, "/tmp/previous-database.sql")
        self.assertEqual(caught.exception.status_code, 409)
        client.assert_called_once()
        self.exec_mock.assert_not_called()

    def test_site_provisioning_quotes_account_values_and_honors_the_requested_actions(self):
        database = {"name": "app_db", "username": "site'o", "password": r"test's\directory"}
        ddl = self.server.build_database_provisioning_sql(database, create_database=False, create_user=True)
        self.assertNotIn("CREATE DATABASE", ddl)
        self.assertIn("SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'", ddl)
        self.assertIn(r"'site''o'@'%' IDENTIFIED BY 'test''s\directory'", ddl)
        self.assertIn(r"ON `app\_db`.*", ddl)
        ddl = self.server.build_database_provisioning_sql({"name": "app_db"}, create_database=True, create_user=False)
        self.assertEqual(ddl, "CREATE DATABASE IF NOT EXISTS `app_db`")

    def test_host_source_permission_and_scope_are_checked_before_access(self):
        for token in ("scoped", "scoped-local", "global"):
            for source_type in ("local", "archive"):
                with self.subTest(token=token, source_type=source_type), self.assertRaises(HTTPException) as caught:
                    self.deploy(token=token, source_type=source_type, source=str(self.archive))
                self.assertEqual(caught.exception.status_code, 403)
        self.exec_mock.assert_not_called()
        self.push_mock.assert_not_called()
        result = self.deploy(token="local-importer", source=str(self.archive))
        self.assertEqual(result["message"], "Site deployed")
        self.assertEqual(self.push_mock.call_args.args[0][:4], ["lxc", "file", "push", "--"])

    def run_killed(self, call, dies_at):
        """Run ``call`` in a child process that dies without cleanup at a guest command."""
        def exec_or_die(container, command, **kwargs):
            if dies_at(command):
                os._exit(9)
            return self.exec_container(container, command, **kwargs)

        pid = os.fork()
        if pid == 0:
            try:
                # Apple's SQLite is not usable after fork, and the parent owns the register.
                self.server.command_logger = mock.Mock()
                self.exec_mock.side_effect = exec_or_die
                call()
            finally:
                os._exit(1)
        self.assertEqual(os.WEXITSTATUS(os.waitpid(pid, 0)[1]), 9)

    def recovery(self, token="scoped"):
        return self.server.get_site_recovery("app", x_api_key=None, x_user_token=token)["recovery"]

    def resolve(self, operation_id, action="restore", token="scoped", restart_services=False):
        return self.server.resolve_site_recovery("app", self.server.SiteRecoveryRequest(
            operation_id=operation_id, action=action, restart_services=restart_services,
        ), x_api_key=None, x_user_token=token)

    def assert_status(self, status, call, *args, **kwargs):
        with self.assertRaises(HTTPException) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.status_code, status, caught.exception.detail)
        return caught.exception.detail

    def kill_deploy(self):
        self.run_killed(lambda: self.deploy(post_deploy_commands=["die here"]), lambda command: command[-1] == "die here")
        self.assertEqual((self.docroot / "new.html").read_text(), "new release")

    def test_killed_deploy_is_reported_blocks_changes_and_can_be_restored(self):
        self.kill_deploy()
        recovery = self.recovery()
        self.assertEqual(
            (recovery["state"], recovery["action"], recovery["phase"], recovery["changed"]),
            ("interrupted", "deploy", "replacing_files", ["document_root"]),
        )
        checkpoint = Path(self.guest_path(recovery["staging_path"]))
        self.assertEqual((checkpoint / "previous-docroot" / "index.html").read_text(), "old release")
        records = list(Path(f"{self.server.SITES_DB}.operations").glob("*.json"))
        self.assertEqual([record.stat().st_mode & 0o777 for record in records], [0o600])

        user = {"x_api_key": None, "x_user_token": "scoped"}
        backup = self.database_backup()
        detail = self.assert_status(409, self.deploy)
        self.assertEqual(detail["operation_id"], recovery["operation_id"])
        self.assert_status(409, self.server.rollback_site, "app", backup, **user)
        self.assert_status(409, self.server.plan_site_rollback, "app", backup.backup_id, **user)
        self.assert_status(409, self.server.backup_site, "app", self.server.SiteBackupRequest(), **user)
        self.assert_status(409, self.server.update_site, "app", self.server.SiteUpdateRequest(database={"name": "other"}), **user)
        self.assert_status(409, self.server.delete_site, "app", **user)

        self.assert_status(409, self.resolve, "0" * 32)
        result = self.resolve(recovery["operation_id"])
        self.assertEqual((result["restored"], result["staging_removed"]), (["document_root"], True))
        self.assert_previous_release()
        self.assertFalse(checkpoint.exists())
        self.assertIsNone(self.recovery())
        self.assert_audit("sites_recovery", "success")
        self.assert_status(404, self.resolve, recovery["operation_id"])
        self.assertEqual(self.deploy()["message"], "Site deployed")
        self.assertIsNone(self.recovery())

    def test_discard_keeps_the_live_files_and_removes_the_checkpoint(self):
        self.kill_deploy()
        result = self.resolve(self.recovery()["operation_id"], action="discard")
        self.assertEqual((result["restored"], result["staging_removed"]), ([], True))
        self.assertEqual((self.docroot / "new.html").read_text(), "new release")
        self.assertEqual(list(self.root.glob("fortress-site-*")), [])
        self.assertIsNone(self.recovery())

    def test_discard_releases_the_site_when_its_container_is_unavailable(self):
        self.kill_deploy()
        recovery = self.recovery()
        self.exec_mock.side_effect = HTTPException(500, "Container is gone")
        self.assert_status(500, self.resolve, recovery["operation_id"])
        self.assertEqual(self.recovery()["operation_id"], recovery["operation_id"])
        result = self.resolve(recovery["operation_id"], action="discard")
        self.assertEqual((result["staging_removed"], result["staging_path"]), (False, recovery["staging_path"]))
        self.assertIsNone(self.recovery())

    def test_kill_before_replacement_leaves_live_files_out_of_the_recovery(self):
        self.run_killed(self.deploy, lambda command: command[0] == "curl")
        recovery = self.recovery()
        self.assertEqual((recovery["phase"], recovery["changed"]), ("preparing", []))
        self.assertEqual(self.resolve(recovery["operation_id"])["restored"], [])
        self.assert_previous_release()

    def test_missing_checkpoint_never_clears_the_live_files(self):
        self.kill_deploy()
        recovery = self.recovery()
        shutil.rmtree(Path(self.guest_path(recovery["staging_path"])) / "previous-docroot")
        detail = self.assert_status(500, self.resolve, recovery["operation_id"])
        self.assertEqual(detail["remaining"], ["document_root"])
        self.assertEqual((self.docroot / "new.html").read_text(), "new release")
        self.assertEqual(self.recovery()["state"], "recovery_failed")
        self.assert_audit("site_docroot_restore_failed", "error")

    def test_recovery_refuses_to_race_a_command_left_running_in_the_guest(self):
        self.kill_deploy()
        operation_id = self.recovery()["operation_id"]

        def busy(container, command, **kwargs):
            if "fortress-site-check" in command:
                return "busy"
            return self.exec_container(container, command, **kwargs)

        self.exec_mock.side_effect = busy
        for action in ("restore", "discard"):
            self.assertIn("still running", self.assert_status(409, self.resolve, operation_id, action=action))
        self.assertEqual((self.docroot / "new.html").read_text(), "new release")
        self.assertEqual(self.recovery()["state"], "interrupted")

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "requires Linux procfs")
    def test_leftover_guest_command_is_found_by_argument_or_open_file(self):
        self.kill_deploy()
        recovery = self.recovery()
        staging = Path(self.guest_path(recovery["staging_path"]))
        open_file = staging / "import.sql"
        open_file.write_text("example")
        with open_file.open() as stdin:
            commands = [
                subprocess.Popen(["sleep", "60"], stdin=stdin),
                subprocess.Popen(["sh", "-c", "sleep 60; :", "guest", str(staging)], start_new_session=True),
            ]
        for command in commands:
            with self.subTest(command=command.args):
                self.assertIn("still running", self.assert_status(409, self.resolve, recovery["operation_id"]))
            if command.args[0] == "sh":
                os.killpg(command.pid, 9)
            command.kill()
            command.wait()
            commands = commands[1:]
        self.assertEqual(self.resolve(recovery["operation_id"])["restored"], ["document_root"])
        self.assert_previous_release()

    def test_running_operation_is_active_and_visible_in_site_listings(self):
        seen = []

        def observe(container, command, **kwargs):
            if command[-1] == "observe":
                seen.append(self.recovery())
                seen.append(self.server.summarize_operation(self.server.SITES_DB, "app"))
                return ""
            return self.exec_container(container, command, **kwargs)

        self.exec_mock.side_effect = observe
        self.deploy(post_deploy_commands=["observe"])
        self.assertEqual([item["state"] for item in seen], ["active", "active"])
        self.assertNotIn("staging_path", seen[1])
        self.assertIsNone(self.recovery())

        self.kill_deploy()
        users = json.loads(Path(self.server.API_USERS_DB).read_text())
        users["reader"] = {"permissions": ["sites_read"], "allowed_containers": ["alpha"]}
        users["other"] = {"permissions": ["sites_manage"], "allowed_containers": ["beta"]}
        Path(self.server.API_USERS_DB).write_text(json.dumps(users))
        site = self.server.list_sites(x_api_key=None, x_user_token="reader")["sites"][0]
        self.assertEqual((site["pending_recovery"]["state"], site["pending_recovery"]["action"]), ("interrupted", "deploy"))
        operation_id = site["pending_recovery"]["operation_id"]
        for token in ("reader", "other"):
            self.assert_status(403, self.recovery, token=token)
            self.assert_status(403, self.resolve, operation_id, token=token)

    def test_failed_compensation_can_be_replayed_after_the_cause_is_fixed(self):
        def fail_recovery(container, command, **kwargs):
            if command[:2] == ["sh", "-ec"] and 'rmdir -- "$root"' in command[2]:
                raise HTTPException(500, "Injected restore failure")
            return self.exec_container(container, command, **kwargs)

        self.exec_mock.side_effect = fail_recovery
        self.assert_status(500, self.deploy, post_deploy_commands=["exit 1"])
        recovery = self.recovery()
        self.assertEqual((recovery["state"], recovery["changed"]), ("recovery_failed", ["document_root"]))
        self.exec_mock.side_effect = self.exec_container
        self.resolve(recovery["operation_id"])
        self.assert_previous_release()

    def kill_rollback_during_import(self):
        payload = self.database_backup()

        def import_dump(container, database, path, *, checkpoint=False):
            os._exit(9)

        with (
            mock.patch.object(self.server, "_extract_site_archive", side_effect=self.replace_with_backed_up_files),
            mock.patch.object(self.server, "_checkpoint_site_db"),
            mock.patch.object(self.server, "_restore_site_db", side_effect=import_dump),
        ):
            self.run_killed(
                lambda: self.server.rollback_site("app", payload, x_api_key=None, x_user_token="scoped"), lambda command: False,
            )
        self.assertEqual((self.docroot / "new.html").read_text(), "restored files")

    def test_killed_rollback_recovers_database_and_files_independently(self):
        self.kill_rollback_during_import()
        recovery = self.recovery()
        self.assertEqual(
            (recovery["action"], recovery["phase"], recovery["changed"], recovery["backup_id"]),
            ("rollback", "importing_database", ["document_root", "database"], "app-with-db"),
        )
        with mock.patch.object(self.server, "_restore_site_db", side_effect=HTTPException(500, "DB unavailable")):
            detail = self.assert_status(500, self.resolve, recovery["operation_id"])
        self.assertEqual((detail["restored"], detail["remaining"]), (["document_root"], ["database"]))
        self.assert_previous_release()
        with mock.patch.object(self.server, "_restore_site_db") as restore:
            result = self.resolve(recovery["operation_id"])
        self.assertEqual(result["restored"], ["database"])
        self.assertEqual(restore.call_args.args[2], f"{recovery['staging_path']}/previous-database.sql")
        self.assertTrue(restore.call_args.kwargs["checkpoint"])
        self.assert_audit("site_database_restore_failed", "error")
        self.assert_audit("site_database_restored", "success")

    def test_unfinished_rollback_reserves_its_database_from_other_sites(self):
        self.kill_rollback_during_import()
        user = {"x_api_key": None, "x_user_token": "scoped"}
        site_path = Path(self.server.SITES_DB)
        sites = json.loads(site_path.read_text())
        sites["other"] = {"name": "other", "container_name": "alpha", "docroot": "/srv/other", "primary_domain": "other.example.test"}
        site_path.write_text(json.dumps(sites))
        before = site_path.read_text()
        binding = {"name": "APP", "username": "other-user"}
        create = self.server.SiteCreateRequest(
            name="third", container_name="alpha", docroot="/srv/third", primary_domain="third.example.test", database=binding,
        )
        self.exec_mock.reset_mock()
        self.assert_status(409, self.server.create_site, create, **user)
        self.assert_status(409, self.server.update_site, "other", self.server.SiteUpdateRequest(database=binding), **user)
        self.exec_mock.assert_not_called()
        self.assertEqual(site_path.read_text(), before)
        self.resolve(self.recovery()["operation_id"], action="discard")
        self.server.update_site("other", self.server.SiteUpdateRequest(database=binding), **user)

    def test_rollback_rechecks_a_binding_claimed_after_its_plan(self):
        payload = self.database_backup()
        check_plan = self.server._plan_site_rollback

        def claim_after_check(sites, record, site_id, backup_id):
            plan = check_plan(sites, record, site_id, backup_id)
            sites = dict(sites, other={"container_name": "alpha", "database": {"name": "app", "username": "other-user"}})
            Path(self.server.SITES_DB).write_text(json.dumps(sites))
            return plan

        with mock.patch.object(self.server, "_plan_site_rollback", side_effect=claim_after_check):
            self.assert_status(409, self.server.rollback_site, "app", payload, x_api_key=None, x_user_token="scoped")
        self.exec_mock.assert_not_called()
        self.assertIsNone(self.recovery())

    def test_unreadable_record_stops_changes_without_touching_the_guest(self):
        self.kill_deploy()
        record = next(Path(f"{self.server.SITES_DB}.operations").glob("*.json"))
        record.write_text("{")
        self.exec_mock.reset_mock()
        self.assert_status(500, self.deploy)
        self.exec_mock.assert_not_called()
        self.assertEqual(self.server.summarize_operation(self.server.SITES_DB, "app"), {"state": "unreadable"})
