import base64
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parents[1]
OLD_PASSPHRASE = "integration-old-passphrase"
NEW_PASSPHRASE = "integration-new-passphrase"
SECRETS = {"api_key": "integration-master-key", "backup_password": "integration-backup-password"}


def legacy_encrypt(raw, public_key):
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return base64.b64encode(public_key.encrypt(raw.encode(), oaep)).decode()


class CliCredentialTests(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.home = Path(tmpdir.name) / "home"
        env = mock.patch.dict(os.environ, {"FORTRESS_HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        for name in ("FORTRESS_PASSPHRASE", "FORTRESS_API_KEY", "FORTRESS_USER_TOKEN"):
            os.environ.pop(name, None)
        self.cli = self.load()
        with contextlib.redirect_stdout(io.StringIO()):
            self.cli.generate_rsa_keypair(2048, OLD_PASSPHRASE)
        public_key = self.cli.load_public_key()
        # The layout written before stored values carried a scheme.
        self.cli.save_config({
            "server_url": "https://fortress.example.com:8443",
            "stored": {name: legacy_encrypt(value, public_key) for name, value in SECRETS.items()},
            "keys": {"bits": 2048}, "preferences": {"auth_mode": "api-key"},
        })

    def load(self):
        spec = importlib.util.spec_from_file_location("fortress_cli_credentials_test", str(ROOT / "fortress-cli.py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(module)
        return module

    def run_cli(self, *argv, passphrase=OLD_PASSPHRASE):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.cli.main(["--passphrase", passphrase, "credentials", *argv])
        return code, out.getvalue(), err.getvalue()

    def rotate(self):
        return self.run_cli("rotate", "--key-bits", "2048", "--new-passphrase", NEW_PASSPHRASE)

    def secrets(self, passphrase):
        with contextlib.redirect_stderr(io.StringIO()):
            context = self.cli.CredentialContext(self.cli.load_config())
            return {name: context.get_secret(name, passphrase) for name in SECRETS}

    def assert_settled(self):
        self.assertFalse(list(self.home.glob("*.pending")))
        self.assertFalse([path for path in self.home.glob(".*") if path.name != ".lock"])
        for path in self.home.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path.name)

    def test_legacy_credentials_still_work_and_suggest_an_upgrade(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            context = self.cli.CredentialContext(self.cli.load_config())
            self.assertEqual({name: context.get_secret(name, OLD_PASSPHRASE) for name in SECRETS}, SECRETS)
        self.assertEqual(err.getvalue().count("credentials upgrade"), 1)

    def test_status_needs_no_passphrase_and_prints_no_stored_values(self):
        with mock.patch.object(self.cli, "load_private_key", side_effect=AssertionError("unlocked")):
            code, out, _ = self.run_cli("status")
        report = json.loads(out)
        self.assertEqual((code, report["stored"], report["upgrade_available"]), (0, dict.fromkeys(SECRETS, 1), True))
        for value in self.cli.load_config()["stored"].values():
            self.assertNotIn(value, out)

    def test_upgrade_keeps_keys_and_secrets(self):
        before = self.cli.PRIVATE_KEY_PATH.read_bytes()
        code, out, _ = self.run_cli("upgrade")
        self.assertEqual((code, json.loads(out)["upgrade_available"]), (0, False))
        self.assertEqual(self.cli.PRIVATE_KEY_PATH.read_bytes(), before)
        self.assertEqual(self.secrets(OLD_PASSPHRASE), SECRETS)
        self.assertEqual(self.cli.load_config()["server_url"], "https://fortress.example.com:8443")
        self.assert_settled()

    def test_wrong_passphrase_changes_nothing(self):
        before = {path: path.read_bytes() for path in self.home.glob("*") if path.suffix in {".json", ".pem"}}
        for command in (["upgrade"], ["rotate", "--key-bits", "2048", "--new-passphrase", NEW_PASSPHRASE]):
            code, _, err = self.run_cli(*command, passphrase="integration-wrong-passphrase")
            self.assertEqual(code, 2)
            self.assertIn("wrong passphrase", err)
        self.assertEqual({path: path.read_bytes() for path in before}, before)
        self.assert_settled()

    def test_rotate_replaces_key_and_passphrase(self):
        old = self.cli.load_public_key()
        code, out, _ = self.rotate()
        self.assertEqual(code, 0)
        self.assertNotEqual(json.loads(out)["key_fingerprint"], self.cli.cli_credentials.fingerprint(old))
        self.assertEqual(self.secrets(NEW_PASSPHRASE), SECRETS)
        with self.assertRaises(self.cli.FortressCLIError):
            self.cli.load_private_key(OLD_PASSPHRASE)
        self.assert_settled()

    def test_interruption_at_any_write_leaves_usable_credentials(self):
        real_replace = os.replace
        # Two pending keys, the config that commits, then the two keys moving into place.
        for stop_at in range(1, 6):
            with self.subTest(stop_at=stop_at):
                self.doCleanups()
                self.setUp()
                calls = 0

                def replace(source, target):
                    nonlocal calls
                    calls += 1
                    if calls == stop_at:
                        raise KeyboardInterrupt
                    return real_replace(source, target)

                with mock.patch.object(self.cli.os, "replace", side_effect=replace), self.assertRaises(KeyboardInterrupt):
                    self.rotate()
                expected = OLD_PASSPHRASE if stop_at <= 3 else NEW_PASSPHRASE
                self.assertEqual(self.secrets(expected), SECRETS)
                self.assert_settled()

    def test_values_are_bound_to_their_field_and_authenticated(self):
        self.run_cli("upgrade")
        config = self.cli.load_config()
        private_key = self.cli.load_private_key(OLD_PASSPHRASE)
        moved = {"api_key": config["stored"]["backup_password"]}
        altered = {"api_key": {**config["stored"]["api_key"], "ciphertext": base64.b64encode(b"\0" * 40).decode()}}
        for stored in (moved, altered, {"api_key": {"scheme": 2}}, {"api_key": 7}):
            with self.subTest(stored=stored), self.assertRaisesRegex(self.cli.FortressCLIError, "cannot be decrypted"):
                self.cli.decrypt_stored(stored, "api_key", private_key)
        with self.assertRaisesRegex(self.cli.FortressCLIError, "newer fortress-cli"):
            self.cli.decrypt_stored({"api_key": {"scheme": 3}}, "api_key", private_key)

    def test_long_values_fit_and_small_keys_are_refused(self):
        private_key = self.cli.load_private_key(OLD_PASSPHRASE)
        value = "x" * 5000
        stored = {"api_key": self.cli.cli_credentials.encrypt(value, private_key.public_key(), "api_key")}
        self.assertEqual(self.cli.decrypt_stored(stored, "api_key", private_key), value)
        code, _, err = self.run_cli("rotate", "--key-bits", "1024", "--new-passphrase", NEW_PASSPHRASE)
        self.assertEqual((code, "at least 2048" in err), (2, True))
        self.assertEqual(self.secrets(OLD_PASSPHRASE), SECRETS)


if __name__ == "__main__":
    unittest.main()
