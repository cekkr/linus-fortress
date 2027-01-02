import fcntl
import json
import os
import pty
import pwd
import select
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

import requests
import uvicorn
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.sync.client import connect

from test_permissions_matrix import load_server_module

from fortress import terminal_stream

ROOT = Path(__file__).resolve().parents[1]


class TerminalStreamTests(unittest.TestCase):
    """Runs a real shell on a PTY as the current user, behind a real server."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        with mock.patch.dict(os.environ, {
            "FORTRESS_LOG_PATH": str(root / "fortress.log"), "FORTRESS_COMMAND_LOG_DB": str(root / "command_log.db"),
        }):
            self.server, name = load_server_module(str(root))
        self.addCleanup(sys.modules.pop, name, None)
        self.server.API_USERS_DB = str(root / "api_users.json")
        self.server.terminal_recordings.directory = str(root / "recordings")
        policy = {"os_user": pwd.getpwuid(os.geteuid()).pw_name, "allow_root": True, "default_shell": "/bin/sh"}
        self.users = {
            "owner": {"permissions": ["terminal_host"], "terminal_host": policy},
            "recorded": {"permissions": ["terminal_host"], "terminal_host": {**policy, "record_sessions": True}},
            "other": {"permissions": ["terminal_host"], "terminal_host": policy},
            "reader": {"permissions": ["read_status"]},
        }
        self.save_users()
        self.api = uvicorn.Server(uvicorn.Config(
            self.server.app, host="127.0.0.1", port=0, log_config=None, log_level="critical",
            ws_max_size=self.server.terminal_manager.write_limit_bytes, ws_per_message_deflate=False,
        ))
        thread = threading.Thread(target=self.api.run, daemon=True)
        thread.start()
        self.wait(lambda: self.api.started)
        self.address = "127.0.0.1:%d" % self.api.servers[0].sockets[0].getsockname()[1]
        self.addCleanup(thread.join, 20)
        self.addCleanup(setattr, self.api, "should_exit", True)
        patcher = mock.patch.object(terminal_stream, "RECHECK_SECONDS", 0.2)
        patcher.start()
        self.addCleanup(patcher.stop)

    def save_users(self):
        Path(self.server.API_USERS_DB).write_text(json.dumps({
            name: {"username": name, "allowed_containers": None, **record} for name, record in self.users.items()
        }))

    def wait(self, condition):
        deadline = time.time() + 20
        while not condition():
            self.assertLess(time.time(), deadline, "timed out")
            time.sleep(0.02)

    def http(self, method, path, token="owner", **options):
        headers = {"X-User-Token": token} if token else {}
        return requests.request(method, f"http://{self.address}{path}", headers=headers, timeout=20, **options)

    def open(self, token="owner"):
        response = self.http("POST", "/terminal/sessions", token, json={"cwd": "/"})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["session"]

    def connect(self, session_id, token="owner"):
        headers = {"X-User-Token": token} if token else {}
        return connect(
            f"ws://{self.address}/terminal/sessions/{session_id}/stream",
            additional_headers=headers, max_size=None, compression=None,
        )

    def until(self, socket, text, output=b""):
        deadline = time.time() + 20
        while text not in output:
            self.assertLess(time.time(), deadline, output[-500:])
            output += socket.recv(timeout=20)
        return output

    def assert_contains(self, body, output):
        """Like assertIn, but a failure shows only the place that differs."""
        if sys.platform == "darwin":
            # The macOS kernel can repeat the carriage return it adds when its terminal buffer is full.
            output = output.replace(b"\r\r\n", b"\r\n")
        start = max(0, output.find(body[:200]))
        matching = len(os.path.commonprefix([body, output[start:]]))
        self.assertEqual(matching, len(body), output[start + matching - 60:start + matching + 60])

    def closed(self, socket):
        with self.assertRaises(ConnectionClosed) as closed:
            while True:
                socket.recv(timeout=20)
        return closed.exception.rcvd

    def audits(self, action):
        with closing(sqlite3.connect(self.server.COMMAND_LOG_DB)) as db:
            rows = db.execute("SELECT actor, endpoint, status, details FROM command_log WHERE action = ?", (action,)).fetchall()
        return [(*row[:3], json.loads(row[3])) for row in rows]

    def test_input_output_resize_and_exit(self):
        session = self.open()
        with self.connect(session["session_id"]) as socket:
            socket.send(json.dumps({"type": "resize", "cols": 101, "rows": 33}))
            socket.send(b"stty size; echo mark$((40+2))\r")
            self.assertIn(b"33 101", self.until(socket, b"mark42"))
            # Nothing is printed for longer than the idle wait and the access check.
            time.sleep(0.8)
            socket.send("printf 'caf\u00e9-%s' $((1+1)); exit 7\r".encode())
            self.until(socket, "caf\u00e9-2".encode())
            message = b""
            while isinstance(message, bytes):
                message = socket.recv(timeout=20)
            self.assertEqual(json.loads(message), {"type": "exit", "exit_code": 7})
            self.assertEqual(self.closed(socket).code, 1000)
        self.wait(lambda: self.audits("terminal_session_stream"))
        stream, = self.audits("terminal_session_stream")
        self.assertEqual(stream[:3], ("owner", "terminal_session_stream", "success"))
        self.assertEqual(stream[3]["end_reason"], "exited")
        handshake, = [row for row in self.audits("http_request") if row[3]["method"] == "WEBSOCKET"]
        self.assertEqual((handshake[0], handshake[1], handshake[3]["status_code"]),
                         ("owner", "/terminal/sessions/{session_id}/stream", 101))

    def test_large_output_arrives_complete_and_in_order(self):
        for token in ("owner", "recorded"):
            with self.subTest(token=token):
                session = self.open(token)
                with self.connect(session["session_id"], token) as socket:
                    socket.send(b"stty -echo; i=0; while [ $i -lt 20000 ]; do echo $i; i=$((i+1)); done; echo fin$((1+1))\r")
                    output = self.until(socket, b"fin2")
                body = b"\r\n".join(str(number).encode() for number in range(20000))
                self.assert_contains(body, output)
        recording = self.server.terminal_recordings.cast_path(session["recording_id"]).read_text()
        self.http("DELETE", f"/terminal/sessions/{session['session_id']}", "recorded")
        text = "".join(json.loads(line)[2] for line in recording.splitlines()[1:])
        self.assert_contains(body, text.encode())

    def test_a_large_paste_is_written_completely(self):
        session = self.open()
        with self.connect(session["session_id"]) as socket:
            socket.send(b"stty raw -echo; echo ready$((1+1)); head -c 60000 | wc -c; stty sane\r")
            output = self.until(socket, b"ready2")
            socket.send(b"x" * 60000)
            self.assertIn(b"60000", self.until(socket, b"60000", output.split(b"ready2")[-1]))

    def test_the_handshake_is_refused_like_an_http_request(self):
        session_id = self.open()["session_id"]
        for token, target, status in (
            (None, session_id, 401), ("unknown", session_id, 401), ("other", session_id, 404), ("reader", session_id, 404),
            ("owner", "missing", 404), ("owner", session_id, 403),
        ):
            if status == 403:
                self.users["owner"]["permissions"] = []
                self.save_users()
            with self.subTest(token=token, target=target), self.assertRaises(InvalidStatus) as denied:
                with self.connect(target, token):
                    pass
            response = denied.exception.response
            http = self.http("GET", f"/terminal/sessions/{target}/output", token)
            self.assertEqual((response.status_code, json.loads(response.body)), (status, http.json()))
            self.assertEqual("WWW-Authenticate" in response.headers, status == 401)
            self.assertIn("X-Fortress-Request-ID", response.headers)
        statuses = [row[3]["status_code"] for row in self.audits("http_request") if row[3]["method"] == "WEBSOCKET"]
        self.assertEqual(statuses, [401, 401, 404, 404, 404, 403])
        with self.assertRaises(InvalidStatus), connect(f"ws://{self.address}/no-such-stream"):
            pass
        self.assertEqual(self.audits("http_request")[-1][1:3], ("<unmatched>", "error"))

    def test_a_revoked_token_ends_the_stream(self):
        session_id = self.open()["session_id"]
        for change, code in (({"expires_at": "2020-01-01T00:00:00Z"}, 4401), ({"permissions": []}, 4403)):
            with self.subTest(code=code):
                original = self.users["owner"]
                with self.connect(session_id) as socket:
                    self.users["owner"] = {**original, **change}
                    self.save_users()
                    self.assertEqual(self.closed(socket).code, code)
                self.users["owner"] = original
                self.save_users()
        self.wait(lambda: len(self.audits("terminal_session_stream")) == 2)
        self.assertEqual([row[2] for row in self.audits("terminal_session_stream")], ["error", "error"])

    def test_input_is_not_written_after_access_is_lost(self):
        session_id = self.open()["session_id"]
        with mock.patch.object(terminal_stream, "RECHECK_SECONDS", 3600), self.connect(session_id) as socket:
            self.users["owner"] = {**self.users["owner"], "permissions": []}
            self.save_users()
            written = self.server.terminal_manager._sessions[session_id].input_bytes
            socket.send(b"echo no\r")
            self.assertEqual(self.closed(socket).code, 4403)
            self.assertEqual(self.server.terminal_manager._sessions[session_id].input_bytes, written)

    def test_a_new_connection_replaces_the_old_one_and_polling_still_works(self):
        session_id = self.open()["session_id"]
        with self.connect(session_id) as first:
            with self.connect(session_id) as second:
                self.assertEqual(self.closed(first).code, 4409)
                second.send(b"echo second$((1+1))\r")
                self.until(second, b"second2")
        # Leaving keeps the session open for a client that reconnects or polls.
        response = self.http("GET", f"/terminal/sessions/{session_id}/output")
        self.assertEqual((response.status_code, response.json()["running"]), (200, True))
        with self.connect(session_id) as socket:
            self.http("DELETE", f"/terminal/sessions/{session_id}")
            self.assertEqual(self.closed(socket).code, 4404)

    def test_control_keys_and_resizes_reach_the_running_command(self):
        # As in an API started with nohup in the background.
        for number in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT):
            self.addCleanup(signal.signal, number, signal.signal(number, signal.SIG_IGN))
        session_id = self.open()["session_id"]
        with self.connect(session_id) as socket:
            socket.send(b"trap 'echo resized-$((1+1))' WINCH; echo ready-$((1+1))\r")
            self.until(socket, b"ready-2")
            socket.send(b"sleep 60\r")
            time.sleep(0.5)
            started = time.time()
            socket.send(b"\x03")
            socket.send(b"echo after-$((1+1))\r")
            self.until(socket, b"after-2")
            self.assertLess(time.time() - started, 15)
            socket.send(json.dumps({"type": "resize", "cols": 91, "rows": 29}))
            time.sleep(0.3)
            socket.send(b"\r")
            self.until(socket, b"resized-2")

    def test_the_cli_attaches_detaches_and_reports_the_exit(self):
        session_id = self.open()["session_id"]
        script = (
            "import importlib.util, sys; spec = importlib.util.spec_from_file_location('cli', sys.argv[1]);"
            "cli = importlib.util.module_from_spec(spec); sys.modules['cli'] = cli; spec.loader.exec_module(cli);"
            "client = cli.FortressClient({'server_url': sys.argv[2]});"
            "\ntry: cli.attach_terminal(client, sys.argv[3])\nexcept cli.FortressCLIError as exc: print('CLI error:', exc)"
        )

        def attach(steps, token="owner", size=(31, 97)):
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", *size, 0, 0))
            before = termios.tcgetattr(slave)
            process = subprocess.Popen(
                [sys.executable, "-W", "ignore", "-c", script, str(ROOT / "fortress-cli.py"), f"http://{self.address}", session_id],
                stdin=slave, stdout=slave, stderr=slave,
                env={**os.environ, "FORTRESS_USER_TOKEN": token, "FORTRESS_API_KEY": "", "NO_PROXY": "*"},
            )
            output = b""
            for expected, typed in [*steps, (None, b"")]:
                deadline = time.time() + 20
                while (expected is not None and expected not in output) or (expected is None and process.poll() is None):
                    self.assertLess(time.time(), deadline, output[-800:])
                    if select.select([master], [], [], 0.1)[0]:
                        output += os.read(master, 4096)
                os.write(master, typed)
            while select.select([master], [], [], 0.1)[0]:
                output += os.read(master, 4096)
            modes = termios.ICANON | termios.ECHO | termios.ISIG
            self.assertEqual(termios.tcgetattr(slave)[3] & modes, before[3] & modes)
            os.close(master)
            os.close(slave)
            return output

        output = attach([(b"Ctrl-] to detach", b"stty size; echo cli$((1+1))\r"), (b"cli2", b"\x1d")])
        self.assertIn(b"31 97", output)
        self.assertIn(b"Detached.", output)
        output = attach([(b"Ctrl-] to detach", b"exit 5\r")], size=(0, 0))
        self.assertIn(b"The shell exited with code 5.", output)
        self.assertIn(b"CLI error: HTTP 404: Terminal session not found", attach([], token="other"))

    def test_unsupported_messages_end_the_stream(self):
        session_id = self.open()["session_id"]
        for message in ("not json", "[]", '{"type": "resize", "cols": "80", "rows": 24}', '{"type": "other", "cols": 80, "rows": 24}'):
            with self.subTest(message=message), self.connect(session_id) as socket:
                socket.send(message)
                self.assertEqual(self.closed(socket).code, 4400)


if __name__ == "__main__":
    unittest.main()
