"""Record terminal output as redacted asciicast files and flag suspicious command lines.

Only output is recorded. Passwords typed at a prompt that hides them therefore never reach a recording, while
typed commands do, because the shell echoes them.
"""

import codecs
import hashlib
import json
import logging
import os
import re
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple

from fortress.storage import _atomic_write_json

RECORDINGS_DIR = "/var/lib/fortress/terminal-recordings"
RECORDING_ID = re.compile(r"[0-9a-f]{32}")
MAX_LINE_CHARS = 16384
MAX_KEY_LINES = 200
ENTER_SECONDS = 5
MIN_FREE_BYTES = 256 * 1024 * 1024
REDACTED = "[redacted]"

_SECRET = r"(?:pass(?:word|wd|phrase)|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key)"
_VALUE = r"(?:\"[^\"]*\"?|'[^']*'?|[^\s\"';&|]+)"
# A shell user controls these lines, so every repeat is bounded. Otherwise a long line could stall all sessions.
_REDACTIONS = (
    # NAME=value, "name": "value", and name: value
    re.compile(rf"(?i)({_SECRET}[\w.-]{{0,64}}[\"']?\s{{0,8}}[=:]\s{{0,8}})(?:(?:bearer|basic)\s+)?{_VALUE}"),
    re.compile(rf"(?i)(--?[\w-]{{0,40}}{_SECRET}[\w-]{{0,40}}\s{{1,8}})(?!-){_VALUE}"),
    re.compile(r"(?i)(x-api-key:\s{0,8}|x-user-token:\s{0,8}|authorization:\s{0,8}(?:\w{1,16}\s{1,8})?|\bbearer\s{1,8})[^\s\"']+"),
    re.compile(r"(?i)(identified\s{1,8}by\s{1,8})(?:\"[^\"]*\"?|'[^']*'?)"),
    re.compile(r"(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^|;&]{0,200}?\s-p)[^\s\"';&|]+"),
    re.compile(r"(\bsshpass\s{1,8}-p\s{0,8})" + _VALUE),
    re.compile(r"(\bcurl\b[^|;&]{0,200}?\s(?:-u|--user)[\s=]{0,8}[^\s:]{1,128}:)[^\s\"']+"),
    re.compile(r"(://[^\s:/@]{0,128}:)[^\s@/]{1,256}(?=@)"),
    re.compile(r"()\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"()\b(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-|sk-)[\w-]{16,}"),
    re.compile(r"()\$(?:1|5|6|2[aby]|y|gy|argon2\w{0,2})\$[\w./$=,+-]{12,}"),
)
_KEY_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_KEY_BODY = re.compile(r"\s*(?:[A-Za-z0-9+/=]*|[A-Z][\w-]+: .*|-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)\s*")

_SHELL = r"\b(?:(?:ba|z|da|k)?sh|python3?|perl)\b"
_FETCH = r"\b(?:curl|wget)\b"


def _sequence(*parts: str) -> Tuple["re.Pattern[str]", ...]:
    return tuple(re.compile(part) for part in parts)


# Each rule lists alternatives, and each alternative lists parts that must follow one another. Searching them in turn
# takes linear time, unlike one pattern with several wildcards.
# The rule name is all an alert says about the command, because the command itself could hold a secret.
SUSPICIOUS = {
    "reverse_shell": (
        _sequence(r"/dev/(?:tcp|udp)/"),
        _sequence(r"\b(?:nc|ncat|netcat)\b", r"\s(?:-\w{0,8}[ec]\b|--(?:sh-)?exec\b)"),
        _sequence(r"\bsocat\b", r"\b(?i:exec|system):"),
    ),
    "download_and_run": (
        _sequence(_FETCH, r"\|\s{0,8}(?:sudo\s{1,8}(?:-\S{1,16}\s{1,8}){0,4})?(?:/\S{0,64}/)?" + _SHELL),
        _sequence(_SHELL, r"<\(|\$\(|`", _FETCH),
    ),
    "log_tampering": (
        _sequence(r"\bhistory\s{1,8}-\w{0,4}c"),
        _sequence(r"\bunset\s{1,8}HISTFILE\b|\bHISTFILE=(?:/dev/null)?(?:[\s;]|$)"),
        _sequence(r"\bjournalctl\b", r"--vacuum"),
        _sequence(r"\bauditctl\b", r"\s-(?:D\b|e\s{0,8}0)"),
        _sequence(r"\b(?:rm|shred|truncate|unlink)\b", r"/var/log\b|command_log\.db|terminal-recordings|_history\b"),
        _sequence(r"\bsystemctl\b", r"\b(?:stop|disable|mask|kill)\b", r"auditd|journal|rsyslog|fortress-(?:audit|alert)"),
        _sequence(r"\bstty\b", r"\s-echo\b"),
    ),
    "protection_disabled": (
        _sequence(r"\bsetenforce\s{1,8}(?:0|[Pp]ermissive)\b"),
        _sequence(r"\bufw\s{1,8}(?:--force\s{1,8})?(?:disable|reset)\b"),
        _sequence(r"\bip6?tables\b", r"\s(?:-F|--flush)\b"),
        _sequence(r"\bnft\s{1,8}flush\b"),
        _sequence(r"\bsystemctl\b", r"\b(?:stop|disable|mask)\b", r"firewalld|ufw|nftables|fail2ban"),
    ),
    "account_change": (
        _sequence(r"\b(?:useradd|adduser|visudo)\b"),
        _sequence(r"\busermod\b", r"\b(?:sudo|wheel|root|lxd|docker)\b"),
        _sequence(r">|\b(?:tee|cp|mv|sed)\b", r"authorized_keys|/etc/sudoers|/etc/passwd"),
    ),
    "credential_access": (
        _sequence(r"/etc/g?shadow\b"),
        _sequence(r"/etc/fortress/\S{0,128}\.(?:env|key)\b"),
        _sequence(r"/var/lib/fortress/(?:api_users|hosts|sites)\.json"),
        _sequence(r"\.ssh/id_\w{1,32}(?![\w.]*\.pub)"),
    ),
}


class RecordingStopped(Exception):
    """The recording cannot continue. ``reason`` says why."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


_ESCAPES = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[([0-9;?]*)([ -/]*[@-~])|\x1b[PX^_][^\x1b]*\x1b\\|\x1b[ -/]*[0-~]")


def strip_escapes(text: str) -> str:
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", _ESCAPES.sub("", text))


def render_line(text: str) -> str:
    """Return the line as it looks after the edits that readline draws with control codes."""
    if not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text.rstrip("\r\n")):
        return text.rstrip("\r\n")
    # Readline wraps a long line by printing a space and a carriage return.
    text = re.sub(r" \r(?!\n|\x1b\[K)", "", text)
    line: List[str] = []
    cursor = index = 0
    while index < len(text) and len(line) <= MAX_LINE_CHARS:
        escape = _ESCAPES.match(text, index)
        if escape:
            index = escape.end()
            count = int(escape[1]) if escape[1] and escape[1].isdigit() else 0
            if escape[2] == "K" and count == 0:
                del line[cursor:]
            elif escape[2] == "C":
                cursor += max(1, count)
            elif escape[2] == "D":
                cursor = max(0, cursor - max(1, count))
            elif escape[2] == "P":
                del line[cursor:cursor + max(1, count)]
            elif escape[2] == "@":
                line[cursor:cursor] = " " * max(1, min(count, 1000))
            cursor = min(cursor, MAX_LINE_CHARS)
            continue
        char = text[index]
        index += 1
        if char == "\b":
            cursor = max(0, cursor - 1)
        elif char == "\r":
            cursor = 0
        elif char >= " " or char == "\t":
            line += " " * (cursor - len(line))
            line[cursor:cursor + 1] = char
            cursor += 1
    return "".join(line)


def redact(text: str) -> str:
    for pattern in _REDACTIONS:
        text = pattern.sub(lambda match: match[1] + REDACTED, text)
    return text


def suspicious_rules(command: str) -> List[str]:
    def found(parts: Tuple["re.Pattern[str]", ...]) -> bool:
        position = 0
        for part in parts:
            match = part.search(command, position)
            if match is None:
                return False
            position = match.end()
        return True

    return [name for name, alternatives in SUSPICIOUS.items() if any(found(parts) for parts in alternatives)]


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Recording:
    """One session in asciicast v2 format, next to a JSON file that describes it."""

    def __init__(
        self, directory: Path, details: Mapping[str, Any], cols: int, rows: int, max_bytes: int,
        on_alert: Callable[[Dict[str, Any], str], None], on_close: Callable[[Dict[str, Any]], None],
        clock: Callable[[], float] = time.time,
    ):
        self._clock = clock
        self._started = clock()
        self._max_bytes = max_bytes
        self._on_alert, self._on_close = on_alert, on_close
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._line: List[Tuple[float, str]] = []
        self._line_chars = 0
        self._enters: List[float] = []
        self._key_lines = 0
        self._last_event = 0.0
        self._hash = hashlib.sha256()
        self.closed = False
        identifier = uuid.uuid4().hex
        self.path = directory / f"{identifier}.cast"
        self._details_path = directory / f"{identifier}.json"
        self.details: Dict[str, Any] = {
            "id": identifier, **details, "started_at": _iso(self._started), "ended_at": None, "duration_seconds": None,
            "bytes": 0, "sha256": None, "redactions": 0, "alerts": [], "end_reason": None,
        }
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._file = os.fdopen(fd, "wb")
        try:
            self._write({"version": 2, "width": cols, "height": rows, "timestamp": int(self._started)})
            self._file.flush()
            self._save_details()
        except BaseException:
            self.discard()
            raise

    def _save_details(self) -> None:
        _atomic_write_json(str(self._details_path), self.details, 2, 0o600)

    def _write(self, value: Any) -> None:
        data = json.dumps(value).encode() + b"\n"
        self._file.write(data)
        self._hash.update(data)
        self.details["bytes"] += len(data)

    def _event(self, at: float, kind: str, data: str) -> None:
        # A resize can be written before the unfinished line that preceded it. Times must not go backwards.
        self._last_event = max(self._last_event, round(at - self._started, 3))
        self._write([self._last_event, kind, data])

    def _emit(self, complete: bool) -> None:
        """Write the buffered line, unchanged if it holds no secret and as redacted plain text if it does."""
        pieces, self._line, self._line_chars = self._line, [], 0
        if not pieces:
            return
        raw = "".join(text for _, text in pieces)
        shown = render_line(raw) if complete else strip_escapes(raw)
        if complete:
            self._check_command(shown)
        begins = _KEY_BEGIN.search(shown)
        if self._key_lines and not begins:
            self._key_lines -= 1
            # Anything that cannot be part of a key ends it, so a fake header cannot hide what follows.
            if _KEY_BODY.fullmatch(shown):
                if "-----END" in shown:
                    self._key_lines = 0
                return
            self._key_lines = 0
        if begins:
            self._key_lines = 0 if "-----END" in shown else MAX_KEY_LINES
            clean = shown[:begins.start()] + "[redacted private key]"
        else:
            clean, plain = redact(shown), strip_escapes(raw).rstrip("\n")
            # Edits can also hide a secret that the line no longer shows but the raw output still contains.
            if clean == shown and (plain == shown or redact(plain) == plain):
                for at, text in pieces:
                    self._event(at, "o", text)
                return
        self.details["redactions"] += 1
        self._event(pieces[-1][0], "o", f"{clean}\r\n" if complete else clean)

    def _check_command(self, line: str) -> None:
        now = self._clock()
        self._enters = [at for at in self._enters if now - at < ENTER_SECONDS]
        if not self._enters:
            return
        self._enters.pop(0)
        for rule in suspicious_rules(line):
            # One alert per rule and session. The recording shows the rest.
            if rule not in self.details["alerts"]:
                self.details["alerts"].append(rule)
                self._on_alert(dict(self.details), rule)

    def _feed(self, text: str) -> None:
        now = self._clock()
        for part in re.findall(r"[^\n]*\n|[^\n]+", text):
            self._line.append((now, part))
            self._line_chars += len(part)
            if part.endswith("\n"):
                self._emit(True)
            elif self._line_chars >= MAX_LINE_CHARS:
                self._emit(False)

    def output(self, data: bytes) -> None:
        """Add terminal output. Raises RecordingStopped if it cannot be saved."""
        try:
            self._feed(self._decoder.decode(data))
            self._file.flush()
        except OSError as exc:
            logging.error("Could not write terminal recording %s: %s", self.details["id"], exc.strerror)
            raise RecordingStopped("recording_failed")
        if self.details["bytes"] > self._max_bytes:
            raise RecordingStopped("recording_limit")

    def entered(self, data: bytes) -> None:
        """Note how many lines the user submitted, so that only echoed commands are checked."""
        self._enters += [self._clock()] * min(data.count(b"\r") + data.count(b"\n"), 100)

    def resize(self, cols: int, rows: int) -> None:
        try:
            self._event(self._clock(), "r", f"{cols}x{rows}")
        except OSError:
            raise RecordingStopped("recording_failed")

    def close(self, reason: str) -> None:
        if self.closed:
            return
        self.closed = True
        ended = self._clock()
        try:
            self._feed(self._decoder.decode(b"", final=True))
            self._emit(True)
            self._file.flush()
            os.fsync(self._file.fileno())
        except OSError as exc:
            logging.error("Could not finish terminal recording %s: %s", self.details["id"], exc.strerror)
            reason = "recording_failed"
        finally:
            try:
                self._file.close()
            except OSError:
                pass
        self.details.update(
            ended_at=_iso(ended), duration_seconds=round(ended - self._started, 1),
            sha256=self._hash.hexdigest(), end_reason=reason,
        )
        try:
            self._save_details()
        except OSError as exc:
            logging.error("Could not describe terminal recording %s: %s", self.details["id"], exc.strerror)
        self._on_close(dict(self.details))

    def discard(self) -> None:
        """Remove the recording of a session that never started."""
        self.closed = True
        self._file.close()
        for path in (self.path, self._details_path):
            path.unlink(missing_ok=True)


class RecordingStore:
    def __init__(
        self, directory: str = RECORDINGS_DIR, *, retention_days: int = 30, max_bytes: int = 64 * 1024 * 1024,
        clock: Callable[[], float] = time.time,
    ):
        self.directory = directory
        self.retention_days = retention_days
        self.max_bytes = max_bytes
        self._clock = clock

    def start(
        self, details: Mapping[str, Any], cols: int, rows: int, *,
        on_alert: Callable[[Dict[str, Any], str], None], on_close: Callable[[Dict[str, Any]], None],
    ) -> Recording:
        directory = Path(self.directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if shutil.disk_usage(directory).free < MIN_FREE_BYTES:
            raise OSError("not enough free disk space for a terminal recording")
        return Recording(directory, details, cols, rows, self.max_bytes, on_alert, on_close, self._clock)

    def _read(self, path: Path, active: FrozenSet[str]) -> Optional[Dict[str, Any]]:
        try:
            details = json.loads(path.read_text())
        except (OSError, ValueError):
            return None
        if not isinstance(details, dict) or details.get("id") != path.stem or not RECORDING_ID.fullmatch(path.stem):
            return None
        # A recording without an end belongs to a live session, or to an API process that died.
        status = "complete" if details.get("ended_at") else "recording" if path.stem in active else "interrupted"
        return {**details, "status": status}

    def list(self, active: FrozenSet[str] = frozenset()) -> List[Dict[str, Any]]:
        found = (self._read(path, active) for path in Path(self.directory).glob("*.json"))
        return sorted((item for item in found if item), key=lambda item: (item["started_at"], item["id"]), reverse=True)

    def get(self, recording_id: str, active: FrozenSet[str] = frozenset()) -> Optional[Dict[str, Any]]:
        if not RECORDING_ID.fullmatch(recording_id):
            return None
        return self._read(Path(self.directory) / f"{recording_id}.json", active)

    def cast_path(self, recording_id: str) -> Path:
        return Path(self.directory) / f"{recording_id}.cast"

    def prune(self, active: FrozenSet[str] = frozenset()) -> List[Dict[str, Any]]:
        """Delete recordings that are older than the retention period and return what was deleted."""
        if self.retention_days <= 0:
            return []
        cutoff = _iso(self._clock() - self.retention_days * 86400)
        removed = []
        for item in self.list(active):
            if item["status"] != "recording" and (item["ended_at"] or item["started_at"]) < cutoff:
                self.cast_path(item["id"]).unlink(missing_ok=True)
                (Path(self.directory) / f"{item['id']}.json").unlink(missing_ok=True)
                removed.append(item)
        return removed
