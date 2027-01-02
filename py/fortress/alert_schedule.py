"""Check host and container resources from systemd and send alerts without API credentials."""

import logging
import math
import os
from typing import Any, Dict, List, Mapping, Tuple
from uuid import uuid4

from fastapi import HTTPException

from fortress.alerts import ALERTS_DB, AlertStore, audit_delivery, resource_signals
from fortress.audit import CommandLogger
from fortress.audit_export import AUDIT_EXPORT_DB, audit_export_report
from fortress.monitoring import (
    DEFAULT_HOST_THRESHOLDS, collect_host_metrics, evaluate_host_alerts, gather_resource_snapshot,
    merge_thresholds, record_resource_snapshot,
)
from fortress.webhooks import AlertWebhook

HISTORY_DB = "/var/lib/fortress/monitoring_history.json"
UNIT = "fortress-alert-check.service"
HOST_THRESHOLD_ENV = {
    "memory_percent": "FORTRESS_ALERT_HOST_MEMORY_PERCENT",
    "disk_percent": "FORTRESS_ALERT_HOST_DISK_PERCENT",
    "load_per_cpu": "FORTRESS_ALERT_HOST_LOAD_PER_CPU",
}
CONTAINER_THRESHOLD_ENV = {
    "memory_percent": "FORTRESS_ALERT_CONTAINER_MEMORY_PERCENT",
    "disk_percent": "FORTRESS_ALERT_CONTAINER_DISK_PERCENT",
    "process_count": "FORTRESS_ALERT_CONTAINER_PROCESSES",
}


def read_thresholds(names: Mapping[str, str], environ: Mapping[str, str]) -> Dict[str, float]:
    thresholds = {}
    for key, name in names.items():
        raw = environ.get(name, "").strip()
        if not raw:
            continue
        try:
            value = float(raw)
        except ValueError:
            value = math.nan
        if not (math.isfinite(value) and value > 0):
            raise ValueError(f"{name} must be a positive number")
        thresholds[key] = value
    return thresholds


def _collect(host: Dict[str, float], containers: Dict[str, float], history_path: str) -> Tuple[Dict[str, Any], bool]:
    try:
        snapshot = gather_resource_snapshot(host, containers)
    except (HTTPException, OSError, AttributeError, KeyError, TypeError, ValueError) as exc:
        # Keep watching the host while LXD is down. The sample is not saved, because a sample without
        # containers would distort their baselines.
        logging.error("Could not read container metrics: %s", type(exc).__name__)
        metrics = collect_host_metrics()
        alerts = evaluate_host_alerts(metrics, merge_thresholds(DEFAULT_HOST_THRESHOLDS, host))
        return {"alerts": {"host": alerts}}, False
    return record_resource_snapshot(snapshot, history_path), True


def run_alert_check(
    store: AlertStore, webhook: AlertWebhook, logger: CommandLogger, *,
    history_path: str = HISTORY_DB, export_path: str = AUDIT_EXPORT_DB, environ: Mapping[str, str] = os.environ,
) -> int:
    run_id = uuid4().hex
    failed: List[str] = []
    unknown: List[str] = []
    snapshot, has_containers = _collect(
        read_thresholds(HOST_THRESHOLD_ENV, environ), read_thresholds(CONTAINER_THRESHOLD_ENV, environ), history_path,
    )
    if not has_containers:
        failed.append("containers")
        unknown += ["resource_alert:container:", "resource_anomaly:"]
    signals = resource_signals(snapshot)

    max_age = max(0, int(environ.get("FORTRESS_HOST_BACKUP_MAX_AGE_HOURS", "0") or "0"))
    backup = logger.scheduled_host_backup(max_age)
    if backup["status"] == "unavailable":
        failed.append("audit_register")
        unknown.append("host_backup:")
    elif backup["overdue"]:
        signals["host_backup:host"] = {
            "scope": "host", "max_age_hours": max_age, "last_success_at": backup["last_success_at"],
        }

    max_minutes = max(0, int(environ.get("FORTRESS_AUDIT_EXPORT_MAX_AGE_MINUTES", "0") or "0"))
    export = audit_export_report(export_path, max_minutes)
    if export["overdue"]:
        signals["audit_export:host"] = {
            "scope": "host", "max_age_minutes": max_minutes, "delivered_through": export["delivered_through"],
        }
    if export["register_changed_at"]:
        # Each change has its own key, so a second one is reported too.
        signals[f"audit_register:host:{export['register_changed_at']}"] = {
            "scope": "host", "changed_at": export["register_changed_at"],
        }

    queued = store.observe(signals, actor="systemd", run_id=run_id, unknown=unknown, failed_steps=failed)
    for name in queued:
        logging.info("Queued %s (run %s)", name, run_id)
    if not store.deliver_pending(webhook, audit_delivery(logger, UNIT)):
        failed.append("webhook")
    if failed:
        logging.error("Alert check incomplete: %s (run %s)", ", ".join(failed), run_id)
    return int(bool(failed))


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    webhook = AlertWebhook.from_env()
    if webhook is None:
        logging.error("Set FORTRESS_ALERT_WEBHOOK_URL before enabling the alert timer")
        return 1
    logger = CommandLogger(os.environ.get("FORTRESS_COMMAND_LOG_DB", "/var/lib/fortress/command_log.db"))
    try:
        return run_alert_check(AlertStore(ALERTS_DB), webhook, logger)
    except (OSError, ValueError) as exc:
        logging.error("Alert check failed: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
