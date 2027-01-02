import base64
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


CLI_PATH = Path(__file__).resolve().parents[1] / "fortress-cli.py"


def load_cli_module():
    module_name = f"fortress_cli_terminal_test_{os.getpid()}"
    spec = importlib.util.spec_from_file_location(module_name, str(CLI_PATH))
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module, module_name


class CliTerminalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module, self.module_name = load_cli_module()
        self.parser = self.module.build_parser()

    def tearDown(self) -> None:
        sys.modules.pop(self.module_name, None)

    def test_sites_recovery_reads_or_resolves_the_named_operation(self) -> None:
        cases = [
            ([], ("GET", "/sites/team%2Fapp/recovery"), {}),
            (["--restore", "op-1", "--no-restart"], ("POST", "/sites/team%2Fapp/recovery"),
             {"json_body": {"operation_id": "op-1", "action": "restore", "restart_services": False}}),
            (["--discard", "op-1"], ("POST", "/sites/team%2Fapp/recovery"),
             {"json_body": {"operation_id": "op-1", "action": "discard", "restart_services": True}}),
        ]
        for options, call, body in cases:
            args = self.parser.parse_args(["sites", "recovery", "team/app", *options])
            client = mock.Mock()
            client.request.return_value = {}
            with (
                self.subTest(options=options),
                mock.patch.object(self.module, "load_config", return_value={"server_url": "https://fortress.local:8443"}),
                mock.patch.object(self.module, "FortressClient", return_value=client),
                mock.patch("builtins.print"),
            ):
                args.func(args)
                client.request.assert_called_once_with(*call, auth_override=None, **body)
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            self.parser.parse_args(["sites", "recovery", "app", "--restore", "a", "--discard", "a"])

    def test_recordings_are_listed_printed_without_control_codes_and_saved(self) -> None:
        cast = '{"version": 2}\n[0.5, "o", "$ l\x1b]0;evil\\u0007s\\b\\u001b[Ks\\r\\n"]\n[0.9, "r", "90x30"]\n[1, "o", "end"]\n'
        cast = cast.replace("\x1b", "\\u001b")
        client = mock.Mock()
        client.request.return_value = {"recordings": []}

        def download(endpoint, destination, auth_override):
            self.assertEqual(endpoint, "/terminal/recordings/a%2Fb/cast")
            destination.write_text(cast)
            return destination

        client.stream_download.side_effect = download
        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / "saved.cast"
            printed = []
            for options in (["recordings", "--container", "alpha"], ["recording", "a/b"], ["recording", "a/b", "--output", str(saved)]):
                args = self.parser.parse_args(["terminal", *options])
                with (
                    mock.patch.object(self.module, "load_config", return_value={}),
                    mock.patch.object(self.module, "FortressClient", return_value=client),
                    mock.patch("builtins.print", side_effect=lambda text: printed.append(text)),
                ):
                    args.func(args)
            self.assertEqual(saved.read_text(), cast)
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        client.request.assert_called_once_with(
            "GET", "/terminal/recordings", params={"limit": 50, "container_name": "alpha"}, auth_override=None,
        )
        self.assertEqual(printed[1:3], ["     0.500  $ ls", "     1.000  end"])

    def test_terminal_open_builds_payload(self) -> None:
        args = self.parser.parse_args(
            [
                "terminal",
                "open",
                "--target",
                "container",
                "--container",
                "alpha",
                "--requested-os-user",
                "deploy",
                "--shell",
                "/bin/sh",
                "--cols",
                "132",
                "--rows",
                "41",
            ]
        )
        mock_client = mock.Mock()
        mock_client.request.return_value = {"session": {"session_id": "s-1"}}
        with (
            mock.patch.object(self.module, "load_config", return_value={"server_url": "https://fortress.local:8443"}),
            mock.patch.object(self.module, "FortressClient", return_value=mock_client),
            mock.patch("builtins.print"),
        ):
            args.func(args)

        mock_client.request.assert_called_once_with(
            "POST",
            "/terminal/sessions",
            json_body={
                "target": "container",
                "container_name": "alpha",
                "requested_os_user": "deploy",
                "shell": "/bin/sh",
                "cols": 132,
                "rows": 41,
            },
            auth_override=None,
        )

    def test_terminal_write_utf8_encodes_to_base64(self) -> None:
        args = self.parser.parse_args(["terminal", "write", "sess-1", "echo hello"])
        mock_client = mock.Mock()
        mock_client.request.return_value = {"session_id": "sess-1", "written": 10}
        with (
            mock.patch.object(self.module, "load_config", return_value={"server_url": "https://fortress.local:8443"}),
            mock.patch.object(self.module, "FortressClient", return_value=mock_client),
            mock.patch("builtins.print"),
        ):
            args.func(args)

        expected = base64.b64encode("echo hello".encode("utf-8")).decode("ascii")
        mock_client.request.assert_called_once_with(
            "POST",
            "/terminal/sessions/sess-1/input",
            json_body={"data_b64": expected},
            auth_override=None,
        )

    def test_terminal_write_invalid_base64_rejected(self) -> None:
        args = self.parser.parse_args(["terminal", "write", "sess-1", "@@@", "--base64"])
        mock_client = mock.Mock()
        with (
            mock.patch.object(self.module, "load_config", return_value={"server_url": "https://fortress.local:8443"}),
            mock.patch.object(self.module, "FortressClient", return_value=mock_client),
        ):
            with self.assertRaises(self.module.FortressCLIError):
                args.func(args)
        mock_client.request.assert_not_called()

    def test_terminal_resize_requires_dimensions_without_json(self) -> None:
        args = self.parser.parse_args(["terminal", "resize", "sess-1"])
        mock_client = mock.Mock()
        with (
            mock.patch.object(self.module, "load_config", return_value={"server_url": "https://fortress.local:8443"}),
            mock.patch.object(self.module, "FortressClient", return_value=mock_client),
        ):
            with self.assertRaises(self.module.FortressCLIError):
                args.func(args)
        mock_client.request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
