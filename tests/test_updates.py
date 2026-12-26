import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from test_permissions_matrix import load_server_module

from fortress.updates import UpdatePolicy, UpdateRefused, main, pull_update

RESTART_SCRIPT = Path(__file__).resolve().parents[1] / "restart.sh"
UPDATES_MODULE = Path(__file__).resolve().parents[1] / "py" / "fortress" / "updates.py"


@unittest.skipUnless(shutil.which("git") and shutil.which("ssh-keygen"), "requires git and ssh-keygen")
class SignedUpdateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        # Isolate the tests from the developer's git configuration and signing keys.
        env = mock.patch.dict(os.environ, {
            "HOME": str(self.root), "GIT_CONFIG_GLOBAL": str(self.root / "gitconfig"), "GIT_CONFIG_NOSYSTEM": "1",
        })
        env.start()
        self.addCleanup(env.stop)
        self.git(self.root, "config", "--global", "user.name", "Release Operator")
        self.git(self.root, "config", "--global", "user.email", "release@example.test")
        self.git(self.root, "config", "--global", "init.defaultBranch", "main")
        for name in ("trusted", "other"):
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(self.root / name)],
                check=True, stdin=subprocess.DEVNULL,
            )
        self.signers = self.root / "allowed_signers"
        self.signers.write_text(f"release@example.test namespaces=\"git\" {(self.root / 'trusted.pub').read_text()}")
        self.signers.chmod(0o644)
        self.upstream = self.root / "upstream"
        self.git(self.root, "init", "-q", str(self.upstream))
        self.first = self.commit("first")
        self.checkout = self.root / "checkout"
        self.git(self.root, "clone", "-q", str(self.upstream), str(self.checkout))
        self.policy = UpdatePolicy("main", str(self.signers))

    def git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, text, key=None):
        (self.upstream / "version").write_text(text)
        self.git(self.upstream, "add", "version")
        signing = ["-c", "gpg.format=ssh", "-c", f"user.signingKey={self.root / key}"] if key else []
        self.git(self.upstream, *signing, "commit", "-q", "-m", text, *(["-S"] if key else []))
        return self.git(self.upstream, "rev-parse", "HEAD")

    def installed(self):
        return self.git(self.checkout, "rev-parse", "HEAD")

    def assert_refused(self, text, policy=None):
        before = self.installed()
        with self.assertRaisesRegex(UpdateRefused, text):
            pull_update(str(self.checkout), policy or self.policy)
        self.assertEqual(self.installed(), before)
        self.assertEqual(self.git(self.checkout, "status", "--porcelain"), "")

    def test_signed_tip_covers_unsigned_history_and_reports_its_signer(self):
        self.commit("unsigned but covered by the next signature")
        release = self.commit("release", key="trusted")
        result = pull_update(str(self.checkout), self.policy)
        self.assertEqual(self.installed(), release)
        self.assertEqual((self.checkout / "version").read_text(), "release")
        self.assertEqual((result["verified"]["commit"], result["verified"]["signer"]), (release, "release@example.test"))
        self.assertTrue(result["verified"]["key_fingerprint"].startswith("SHA256:"))
        self.assertEqual(result["policy"], {"branch": "main", "signature_required": True})
        again = pull_update(str(self.checkout), self.policy)
        self.assertEqual((again["stdout"], again["verified"]), ("Already up to date.", None))

    def test_unsigned_and_unlisted_signatures_are_refused_without_changing_files(self):
        self.commit("signed ancestor", key="trusted")
        self.commit("unsigned tip")
        self.assert_refused("not signed by a trusted update signer")
        self.commit("other signer", key="other")
        self.assert_refused("not signed by a trusted update signer")

    def test_tampered_commit_keeps_its_signature_but_is_refused(self):
        signed = self.commit("release", key="trusted")
        raw = self.git(self.upstream, "cat-file", "commit", signed)
        forged = subprocess.run(
            ["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=self.upstream, check=True,
            input=f"{raw.replace('Release Operator', 'Somebody Else')}\n", capture_output=True, text=True,
        ).stdout.strip()
        self.git(self.upstream, "reset", "-q", "--hard", forged)
        self.assert_refused("not signed by a trusted update signer")

    def test_repository_settings_cannot_replace_the_verifier_or_signers(self):
        unlisted = self.root / "attacker_signers"
        unlisted.write_text(f"release@example.test {(self.root / 'other.pub').read_text()}")
        accept = self.root / "accept"
        accept.write_text("#!/bin/sh\necho 'Good \"git\" signature for release@example.test with ED25519 key SHA256:x'\n")
        accept.chmod(0o755)
        self.git(self.checkout, "config", "gpg.ssh.allowedSignersFile", str(unlisted))
        self.git(self.checkout, "config", "gpg.ssh.program", str(accept))
        self.commit("other signer", key="other")
        self.assert_refused("not signed by a trusted update signer")

    def test_openpgp_signature_is_never_accepted(self):
        accept = self.root / "gpg"
        accept.write_text(
            "#!/bin/sh\nfor arg; do case $arg in --verify) "
            "printf '\\n[GNUPG:] GOODSIG 0123456789ABCDEF Release\\n[GNUPG:] TRUST_ULTIMATE 0 pgp\\n'; exit 0;; esac; done\n"
            "printf '\\n[GNUPG:] SIG_CREATED \\n' >&2\n"
            "printf -- '-----BEGIN PGP SIGNATURE-----\\n\\nfixture\\n-----END PGP SIGNATURE-----\\n'\n"
        )
        accept.chmod(0o755)
        (self.upstream / "version").write_text("pgp")
        self.git(self.upstream, "-c", f"gpg.program={accept}", "commit", "-q", "-a", "-S", "-m", "pgp")
        self.git(self.checkout, "config", "gpg.program", str(accept))
        self.git(self.checkout, "fetch", "-q")
        # The fixture would pass git's own check, so the refusal comes from the policy.
        self.git(self.checkout, "verify-commit", "origin/main")
        self.assert_refused("not signed by a trusted update signer")

    def test_branch_pin_ignores_the_configured_upstream_and_refuses_other_checkouts(self):
        self.git(self.upstream, "branch", "testing")
        release = self.commit("release", key="trusted")
        self.git(self.checkout, "config", "branch.main.merge", "refs/heads/testing")
        pull_update(str(self.checkout), UpdatePolicy("main"))
        self.assertEqual(self.installed(), release)
        self.git(self.checkout, "checkout", "-q", "-b", "local")
        self.assert_refused("Checkout is on local, but updates are pinned to main")
        self.git(self.checkout, "checkout", "-q", "--detach")
        self.assert_refused("not on a branch")
        self.assert_refused("not a valid branch name", UpdatePolicy("--upload-pack=touch"))

    def test_signers_only_policy_follows_the_configured_upstream(self):
        self.git(self.upstream, "checkout", "-q", "-b", "stable")
        release = self.commit("stable release", key="trusted")
        self.git(self.checkout, "config", "branch.main.merge", "refs/heads/stable")
        pull_update(str(self.checkout), UpdatePolicy(signers_file=str(self.signers)))
        self.assertEqual(self.installed(), release)

    def test_rewritten_or_older_history_is_refused(self):
        release = self.commit("release", key="trusted")
        pull_update(str(self.checkout), self.policy)
        self.git(self.upstream, "reset", "-q", "--hard", self.first)
        self.assertEqual(pull_update(str(self.checkout), self.policy)["stdout"], "Already up to date.")
        self.assertEqual(self.installed(), release)
        self.commit("rewritten", key="trusted")
        self.assert_refused("does not fast-forward")

    def test_unsafe_signers_file_fails_closed(self):
        self.commit("release", key="trusted")
        inside = self.checkout / ".git" / "signers"
        shutil.copy(self.signers, inside)
        link = self.root / "link"
        link.symlink_to(inside)
        empty = self.root / "empty"
        empty.touch()
        for path, reason in (
            ("allowed_signers", "absolute path"), (str(inside), "outside the Fortress checkout"),
            (str(link), "outside the Fortress checkout"), (str(self.root / "missing"), "could not be read"),
            (str(empty), "non-empty"),
        ):
            with self.subTest(path=path):
                self.assert_refused(reason, UpdatePolicy("main", path))
        self.signers.chmod(0o666)
        self.assert_refused("writable only by its owner")

    def test_default_policy_keeps_the_plain_fast_forward_pull(self):
        release = self.commit("unsigned")
        self.assertFalse(UpdatePolicy.from_env({"FORTRESS_UPDATE_BRANCH": " "}).enforced)
        result = pull_update(str(self.checkout), UpdatePolicy())
        self.assertEqual((self.installed(), result["verified"]), (release, None))

    def test_command_reports_refusal_and_success(self):
        with mock.patch.dict(os.environ, {
            "FORTRESS_UPDATE_BRANCH": "main", "FORTRESS_UPDATE_SIGNERS_FILE": str(self.signers),
        }), mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            self.commit("unsigned")
            self.assertEqual(main(["--repo", str(self.checkout)]), 1)
            self.commit("release", key="trusted")
            self.assertEqual(main(["--repo", str(self.checkout)]), 0)

    def test_restart_script_applies_the_same_policy(self):
        shutil.copy(RESTART_SCRIPT, self.upstream / "restart.sh")
        (self.upstream / "py" / "fortress").mkdir(parents=True)
        (self.upstream / "py" / "fortress" / "__init__.py").touch()
        shutil.copy(UPDATES_MODULE, self.upstream / "py" / "fortress" / "updates.py")
        (self.upstream / ".gitignore").write_text("__pycache__/\n")
        self.git(self.upstream, "add", "-A")
        installed = self.commit("installable", key="trusted")
        self.git(self.checkout, "pull", "-q", "--ff-only")
        env_file = self.root / "fortress.env"
        env_file.write_text(f"FORTRESS_UPDATE_BRANCH=main\nFORTRESS_UPDATE_SIGNERS_FILE={self.signers}\n")
        # Stop after the update step. This test must not look for or signal real services.
        script = (self.checkout / "restart.sh").read_text().replace('\nmain "$@"', '\nparse_args "$@"; load_env; pull_changes')
        self.assertIn("load_env; pull_changes", script)
        runner = self.checkout / ".git" / "restart-test.sh"
        runner.write_text(script.replace('ROOT_DIR="$(cd', f'ROOT_DIR="{self.checkout}" # $(cd', 1).replace("# $(cd", "#", 1))

        def restart():
            return subprocess.run(["bash", str(runner), "--env", str(env_file)], capture_output=True, text=True)

        self.commit("unsigned")
        refused = restart()
        self.assertIn("not signed by a trusted update signer", refused.stderr)
        self.assertIn("continuing with the installed version", refused.stderr)
        self.assertEqual(self.installed(), installed)
        release = self.commit("release", key="trusted")
        self.assertIn("Signed by release@example.test", restart().stdout)
        self.assertEqual(self.installed(), release)

    def test_api_refuses_an_untrusted_update_restores_local_changes_and_audits_it(self):
        with mock.patch.dict(os.environ, {
            "FORTRESS_LOG_PATH": str(self.root / "fortress.log"),
            "FORTRESS_COMMAND_LOG_DB": str(self.root / "command_log.db"),
            "FORTRESS_UPDATE_BRANCH": "main", "FORTRESS_UPDATE_SIGNERS_FILE": str(self.signers),
        }):
            server, name = load_server_module(str(self.root))
        self.addCleanup(sys.modules.pop, name, None)
        server.API_USERS_DB = str(self.root / "api_users.json")
        Path(server.API_USERS_DB).write_text(json.dumps({"operator": {"permissions": ["migration_admin"]}}))
        server.BASE_DIR = str(self.checkout)
        server.RESTART_SCRIPT_PATH = str(RESTART_SCRIPT)
        (self.checkout / "version").write_text("local edit")
        self.commit("unsigned")

        def update():
            tasks = server.BackgroundTasks()
            payload = server.SystemUpdateReloadRequest(apply_migrations=False)
            return server.system_update_reload(payload, tasks, x_api_key=None, x_user_token="operator"), tasks

        with self.assertRaises(HTTPException) as caught:
            update()
        self.assertEqual(caught.exception.status_code, 409)
        self.assertIn("not signed by a trusted update signer", caught.exception.detail)
        self.assertEqual(self.installed(), self.first)
        self.assertEqual((self.checkout / "version").read_text(), "local edit")
        self.assertEqual(self.git(self.checkout, "stash", "list"), "")

        self.git(self.checkout, "checkout", "-q", "--", "version")
        release = self.commit("release", key="trusted")
        response, tasks = update()
        self.assertEqual((response["after_commit"], response["verified"]["signer"]), (release, "release@example.test"))
        self.assertTrue(response["reload"]["scheduled"])
        self.assertEqual(len(tasks.tasks), 1)
        with sqlite3.connect(server.COMMAND_LOG_DB) as db:
            rows = db.execute("SELECT status, details FROM command_log WHERE action = 'system_update_reload' ORDER BY id").fetchall()
        self.assertEqual([row[0] for row in rows], ["error", "success"])
        self.assertIn("not signed", rows[0][1])
        self.assertIn(release, rows[1][1])


if __name__ == "__main__":
    unittest.main()
