"""Alert state and a durable webhook queue, shared by the API workers and the alert timer."""

import contextlib
import fcntl
import logging
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence

from fortress.storage import ensure_parent_dir, load_json_dict, update_json
from fortress.webhooks import AlertWebhook

ALERTS_DB = "/var/lib/fortress/alerts.json"
MAX_PENDING = 500
MAX_AGE_SECONDS = 3 * 86400
RETRY_BASE_SECONDS = 60
RETRY_MAX_SECONDS = 3600
RETRY_POLL_SECONDS = 60


class Rule(NamedTuple):
    opened: str
    cleared: Optional[str]
    opens_after: int
    clears_after: int


# Counts are consecutive checks. A single busy minute should not page anyone, and a value that hovers around its
# threshold should not send a message per minute. An anomaly is a spike, so it is reported once and then muted
# until it has stayed away for a while.
RULES = {
    "resource_alert": Rule("resource_alert.firing", "resource_alert.recovered", 3, 3),
    "resource_anomaly": Rule("resource_anomaly.detected", None, 1, 15),
    "host_backup": Rule("host_backup.overdue", "host_backup.recovered", 1, 1),
    "audit_export": Rule("audit_export.overdue", "audit_export.recovered", 1, 1),
    "audit_register": Rule("audit_register.changed", None, 1, 1),
}

# A recovery names the alert it clears. The last bad reading and its message no longer apply.
RECOVERY_FIELDS = ("scope", "container_name", "type", "threshold", "max_age_hours", "max_age_minutes")

Record = Callable[[Dict[str, Any], Dict[str, Any], str], None]


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize(store: Any) -> Dict[str, Any]:
    store = store if isinstance(store, dict) else {}
    for key, kind in (("active", dict), ("pending", list)):
        if not isinstance(store.get(key), kind):
            store[key] = kind()
    return store


def resource_signals(snapshot: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Index the alerts and anomalies of a monitoring snapshot by kind, place and type."""
    signals: Dict[str, Dict[str, Any]] = {}
    for kind, section in (("resource_alert", "alerts"), ("resource_anomaly", "anomalies")):
        report = snapshot.get(section) or {}
        for entry in report.get("host") or []:
            signals[f"{kind}:host:{entry['type']}"] = {"scope": "host", **entry}
        for name, entries in (report.get("containers") or {}).items():
            for entry in entries:
                signals[f"{kind}:container:{name}:{entry['type']}"] = {
                    "scope": "container", "container_name": name, **entry,
                }
    return signals


class AlertStore:
    def __init__(self, path: str, clock: Callable[[], float] = time.time):
        self.path = path
        self._clock = clock
        self._retry_guard = threading.Lock()
        self._retrying = False

    def _load(self) -> Dict[str, Any]:
        return _normalize(load_json_dict(self.path, "alerts"))

    def _update(self, mutate: Callable[[Dict[str, Any]], None]) -> None:
        def apply(store: Any) -> Dict[str, Any]:
            store = _normalize(store)
            mutate(store)
            return store

        update_json(self.path, {}, apply, label="alerts", mode=0o600)

    def _append(
        self, store: Dict[str, Any], event: Dict[str, Any], subject: str, actor: str, request_id: Optional[str],
    ) -> None:
        store["pending"].append({
            "delivery_id": uuid.uuid4().hex, "subject": subject, "actor": actor, "request_id": request_id,
            "event": {**event, "request_id": request_id}, "attempts": 0,
            "queued_at": self._clock(), "next_attempt_at": 0,
        })

    def enqueue(self, event: Dict[str, Any], subject: str, actor: str, request_id: Optional[str]) -> None:
        self._update(lambda store: self._append(store, event, subject, actor, request_id))

    def observe(
        self, signals: Dict[str, Dict[str, Any]], *, actor: str, run_id: str,
        unknown: Sequence[str] = (), failed_steps: Sequence[str] = (),
    ) -> List[str]:
        """Compare one check with the saved state and queue an event for each alert it opens or clears.

        ``unknown`` lists key prefixes that could not be measured. Their state is left alone, because a metric
        that cannot be read has not recovered. State and queue are saved together, so a crash loses neither.
        """
        now = self._clock()
        queued: List[str] = []

        def mutate(store: Dict[str, Any]) -> None:
            active = store["active"]
            for key in sorted({*active, *signals}):
                rule = RULES.get(key.split(":", 1)[0])
                if rule is None:
                    active.pop(key, None)
                    continue
                if key.startswith(tuple(unknown)):
                    continue
                signal = signals.get(key)
                entry = active.setdefault(key, {"open": False, "seen": 0, "missed": 0, "since": _iso(now)})
                if signal is not None:
                    entry.update(seen=entry["seen"] + 1, missed=0, signal=signal)
                    if entry["open"] or entry["seen"] < rule.opens_after:
                        continue
                    entry["open"] = True
                    name, details = rule.opened, signal
                else:
                    entry["missed"] += 1
                    if entry["open"] and entry["missed"] < rule.clears_after:
                        continue
                    del active[key]
                    if not entry["open"] or rule.cleared is None:
                        continue
                    name = rule.cleared
                    details = {field: entry["signal"][field] for field in RECOVERY_FIELDS if field in entry["signal"]}
                event = {"event": name, **details, "since": entry["since"], "occurred_at": _iso(now)}
                self._append(store, event, key, actor, run_id)
                queued.append(name)
            store["last_check"] = {"at": _iso(now), "run_id": run_id, "failed_steps": list(failed_steps)}

        self._update(mutate)
        return queued

    def summary(self) -> Dict[str, Any]:
        store = self._load()
        pending, check = store["pending"], store.get("last_check")
        return {
            "pending": len(pending),
            "retrying": sum(1 for item in pending if item["attempts"]),
            "oldest_pending_at": _iso(min(item["queued_at"] for item in pending)) if pending else None,
            "last_check": check if isinstance(check, dict) else None,
        }

    @contextlib.contextmanager
    def _delivery_lock(self) -> Iterator[bool]:
        """Let one process deliver at a time without holding the store lock during network calls."""
        ensure_parent_dir(self.path)
        directory, name = os.path.split(os.path.abspath(self.path))
        fd = os.open(os.path.join(directory, f".{name}.delivery.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
            else:
                yield True
        finally:
            os.close(fd)

    def _next_due(self) -> Optional[Dict[str, Any]]:
        now, waiting = self._clock(), set()
        for item in self._load()["pending"]:
            # Keep the events of one alert in order. A recovery must not overtake the alert it clears.
            if item["subject"] not in waiting and item["next_attempt_at"] <= now:
                return item
            waiting.add(item["subject"])
        return None

    def _discard(self, record: Record) -> None:
        """Drop events that are too old, and the oldest ones when the queue is too long."""
        dropped: List[Any] = []
        cutoff = self._clock() - MAX_AGE_SECONDS

        def mutate(store: Dict[str, Any]) -> None:
            pending = store["pending"]
            excess = len(pending) - MAX_PENDING
            dropped.extend(
                (item, "expired" if item["queued_at"] < cutoff else "queue_full")
                for index, item in enumerate(pending) if item["queued_at"] < cutoff or index < excess
            )
            gone = {item["delivery_id"] for item, _ in dropped}
            store["pending"] = [item for item in pending if item["delivery_id"] not in gone]

        pending = self._load()["pending"]
        if len(pending) > MAX_PENDING or any(item["queued_at"] < cutoff for item in pending):
            self._update(mutate)
        for item, reason in dropped:
            record(item, {"delivery_id": item["delivery_id"], "attempts": item["attempts"], "dropped": reason}, "error")

    def _settle(self, item: Dict[str, Any], keep: bool) -> None:
        def mutate(store: Dict[str, Any]) -> None:
            if not keep:
                store["pending"] = [entry for entry in store["pending"] if entry["delivery_id"] != item["delivery_id"]]
                return
            for entry in store["pending"]:
                if entry["delivery_id"] == item["delivery_id"]:
                    delay = min(RETRY_BASE_SECONDS * 2 ** entry["attempts"], RETRY_MAX_SECONDS)
                    entry["attempts"] += 1
                    entry["next_attempt_at"] = self._clock() + delay

        self._update(mutate)

    def deliver_pending(self, webhook: AlertWebhook, record: Record) -> bool:
        """Send due events. Returns False if the endpoint was unavailable and the rest should wait."""
        # Another process may queue an event while this one finishes, and then find the lock taken.
        # Looking again after the lock is released picks that event up.
        while self._next_due():
            with self._delivery_lock() as owned:
                if not owned:
                    return True
                self._discard(record)
                while True:
                    item = self._next_due()
                    if item is None:
                        break
                    outcome = webhook.deliver(item["event"], item["delivery_id"])
                    delivered, retry = outcome.pop("delivered"), outcome.pop("retryable")
                    # A crash before this line repeats the delivery with the same ID.
                    self._settle(item, keep=retry)
                    record(item, {**outcome, "queued": retry}, "success" if delivered else "error")
                    if retry:
                        return False
        return True

    def retry_in_background(self, webhook: AlertWebhook, record: Record) -> Optional[threading.Thread]:
        """Keep trying from a daemon thread until the queue is empty."""
        with self._retry_guard:
            if self._retrying or not self._load()["pending"]:
                return None
            self._retrying = True

        def run() -> None:
            while True:
                try:
                    self.deliver_pending(webhook, record)
                except OSError as exc:
                    logging.error("Could not process the alert queue: %s", exc)
                with self._retry_guard:
                    if not self._load()["pending"]:
                        self._retrying = False
                        return
                time.sleep(RETRY_POLL_SECONDS)

        thread = threading.Thread(target=run, name="alert-webhook", daemon=True)
        thread.start()
        return thread


def audit_delivery(logger: Any, endpoint: str) -> Record:
    """Record delivery outcomes under the request or run that raised the alert."""
    def record(item: Dict[str, Any], outcome: Dict[str, Any], status: str) -> None:
        event = item["event"]
        details = {"event": event["event"], **outcome}
        for source, name in (("recipe_name", "recipe"), ("type", "type")):
            if event.get(source):
                details[name] = event[source]
        logger.log(
            item["actor"], endpoint, "internal", "alert_webhook",
            event.get("container_name") or "host", details, status, item["request_id"],
        )
        if status != "success":
            logging.error("Alert webhook delivery %s failed", item["delivery_id"])
    return record
