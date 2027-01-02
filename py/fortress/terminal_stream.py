"""Carry one terminal session over a WebSocket.

Binary messages are terminal bytes in both directions. Text messages are JSON: the client sends
{"type": "resize", "cols": N, "rows": N} and the server sends {"type": "exit", "exit_code": N} before it closes.
"""

import asyncio
import contextlib
import json
import os
import time
from typing import Any, Callable, Dict, Tuple

from fastapi import HTTPException, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool

from fortress.terminal import TerminalSessionManager

RECHECK_SECONDS = 2
IDLE_WAIT_SECONDS = 0.5
INPUT_RETRY_SECONDS = 0.05
INPUT_GIVE_UP_SECONDS = 10
# Errors close the socket with this number plus the HTTP status, for example 4403.
CLOSE_CODE_BASE = 4000


class TerminalStream:
    """``check`` authorizes the caller as an HTTP request would and returns the owner ID and admin flag."""

    def __init__(
        self, websocket: WebSocket, manager: TerminalSessionManager, session_id: str,
        check: Callable[[], Tuple[str, bool]], access: Tuple[str, bool],
    ):
        self._socket, self._manager, self._session_id = websocket, manager, session_id
        self._check, self._access = check, access
        self._checked_at = time.monotonic()
        self._loop = asyncio.get_running_loop()
        self._wake = asyncio.Event()
        self._readable = False

    def _notify(self) -> None:
        """Called from other threads when there may be something to read, or when the stream must end."""
        with contextlib.suppress(RuntimeError):  # The event loop is closed.
            self._loop.call_soon_threadsafe(self._wake.set)

    async def _call(self, method: Callable[..., Any], *args: Any, **options: Any) -> Any:
        owner_id, allow_any = self._access
        return await run_in_threadpool(method, self._session_id, owner_id, *args, allow_any=allow_any, **options)

    async def _authorize(self) -> None:
        # A token can expire, lose a permission, or be deleted while the socket is open.
        self._access = await run_in_threadpool(self._check)
        self._checked_at = time.monotonic()

    async def _wait(self, fd: int) -> None:
        """Wait for output. The time limit covers a shell that exits without printing and repeated access checks."""
        def on_readable() -> None:
            self._loop.remove_reader(fd)
            self._readable = True
            self._wake.set()

        # A descriptor that was readable but held nothing has hung up, and would report itself ready forever.
        hung_up, self._readable = self._readable, False
        if not hung_up:
            self._loop.add_reader(fd, on_readable)
        try:
            await asyncio.wait_for(self._wake.wait(), IDLE_WAIT_SECONDS)
        except asyncio.TimeoutError:
            pass
        finally:
            self._loop.remove_reader(fd)

    async def _send_output(self, fd: int) -> str:
        while True:
            if time.monotonic() - self._checked_at >= RECHECK_SECONDS:
                await self._authorize()
            self._wake.clear()
            result = await self._call(self._manager.read, stream=self._notify)
            if result["output"]:
                self._readable = False
                await self._socket.send_bytes(result["output"])
            elif not result["running"]:
                await self._socket.send_text(json.dumps({"type": "exit", "exit_code": result["exit_code"]}))
                return "exited"
            else:
                await self._wait(fd)

    async def _write(self, data: bytes) -> None:
        """Write all of it. A paste can be larger than what the PTY accepts at once."""
        deadline = time.monotonic() + INPUT_GIVE_UP_SECONDS
        while data:
            try:
                written = (await self._call(self._manager.write, data))["written"]
            except HTTPException as exc:
                if exc.status_code == 409:
                    return  # The shell has exited. The output side reports it.
                if exc.status_code != 503 or time.monotonic() > deadline:
                    raise
                written = 0
            data = data[written:]
            if data:
                await asyncio.sleep(INPUT_RETRY_SECONDS)

    async def _receive_input(self) -> str:
        while True:
            message = await self._socket.receive()
            if message["type"] == "websocket.disconnect":
                return "client_disconnected"
            await self._authorize()
            if message.get("bytes") is not None:
                await self._write(message["bytes"])
                continue
            try:
                control = json.loads(message["text"])
                cols, rows = control["cols"], control["rows"]
                valid = control["type"] == "resize" and type(cols) is int and type(rows) is int
            except (ValueError, KeyError, TypeError):
                valid = False
            if not valid:
                raise HTTPException(status_code=400, detail="Unsupported terminal stream message")
            await self._call(self._manager.resize, cols, rows)

    async def run(self) -> Dict[str, Any]:
        """Relay until either side ends. The session itself stays open, so the client can come back to it."""
        started = time.monotonic()
        status, reason, tasks = 200, "", []
        try:
            fd = await self._call(self._manager.attach_stream, self._notify)
            tasks = [asyncio.ensure_future(self._send_output(fd)), asyncio.ensure_future(self._receive_input())]
            tasks[0].add_done_callback(lambda _: os.close(fd))
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            reason = next(task for task in tasks if task in done).result()
        except WebSocketDisconnect:
            reason = "client_disconnected"
        except HTTPException as exc:
            status, reason = exc.status_code, str(exc.detail)
        finally:
            for task in tasks:
                task.cancel()
            self._manager.detach_stream(self._session_id, self._notify)
            await asyncio.gather(*tasks, return_exceptions=True)
        if reason != "client_disconnected":
            # The reason in a close frame holds at most 123 bytes.
            text = reason.encode()[:120].decode(errors="ignore")
            with contextlib.suppress(RuntimeError, WebSocketDisconnect):
                await self._socket.close(1000 if status == 200 else CLOSE_CODE_BASE + status, text)
        return {
            "end_reason": reason, "duration_seconds": round(time.monotonic() - started, 1),
            **({} if status == 200 else {"status_code": status}),
        }
