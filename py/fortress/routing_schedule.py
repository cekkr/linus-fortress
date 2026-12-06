"""Refresh generated nginx upstreams with the API's routing lock."""

import ipaddress
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from uuid import uuid4

from fastapi import HTTPException

from fortress.routing import build_nginx_proxy_config, reload_nginx, test_nginx_config, validate_domain
from fortress.storage import json_store_lock
from fortress.system import command_audit, run_command


RUN_ACTION = "routing_refresh_scheduled"
UPSTREAM = re.compile(r"^        proxy_pass http://(\[[0-9a-fA-F:.]+\]|[0-9.]+):\d+;$", re.MULTILINE)


def _render(domain, record, host, acme_dir):
    return build_nginx_proxy_config(
        domain=domain,
        domains=record.get("domains"),
        listen_address=record.get("listen_address", "0.0.0.0"),
        listen_port=record.get("listen_port", 80),
        upstream_host=host,
        upstream_port=record.get("container_port", 80),
        tls=record.get("tls"),
        acme_challenge_dir=acme_dir,
    )


def _current_address(instances, record, version):
    instance = instances.get(record["container_name"], {})
    network = (instance.get("state") or {}).get("network") or {}
    interface = network.get(record.get("container_interface", "eth0")) or {}
    for member in interface.get("addresses", []):
        try:
            address = ipaddress.ip_address(member["address"])
        except (KeyError, TypeError, ValueError):
            continue
        if (
            address.version == version
            and getattr(address, "scope_id", None) is None
            and not (address.is_link_local or address.is_loopback or address.is_multicast or address.is_unspecified)
        ):
            yield address


def _replace_config(path, content):
    stat = path.stat()
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=".fortress-", delete=False) as file:
        temporary = Path(file.name)
        try:
            # Keep the existing owner and access mode when publishing the replacement.
            created = os.fstat(file.fileno())
            if (stat.st_uid, stat.st_gid) != (created.st_uid, created.st_gid):
                os.fchown(file.fileno(), stat.st_uid, stat.st_gid)
            os.fchmod(file.fileno(), stat.st_mode & 0o777)
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def _apply_updates(updates, retry_reload, result):
    changed = []
    try:
        for path, previous, desired in updates:
            _replace_config(path, desired)
            changed.append((path, previous))
        if changed or retry_reload:
            test_nginx_config()
            reload_nginx()
    except (HTTPException, OSError):
        result["failure"] = "nginx"
        for path, previous in reversed(changed):
            try:
                _replace_config(path, previous)
            except OSError:
                result["failure"] = "rollback"
        if changed:
            try:
                test_nginx_config()
                reload_nginx()
            except (HTTPException, OSError):
                result["failure"] = "rollback"
        return
    result["updated"] = len(changed)


def _plan_updates(routes, available, enabled, acme_dir, networks, result):
    updates = []
    instances = None
    for domain, record in routes.items():
        validate_domain(domain)
        path = available / domain
        link = enabled / domain
        if not link.exists():
            continue
        if not link.is_symlink() or path.is_symlink() or not path.is_file() or link.resolve() != path.resolve():
            result["custom"] += 1
            continue
        with path.open(newline="") as config:
            previous = config.read()
        match = UPSTREAM.search(previous)
        if not match or _render(domain, record, match[1], acme_dir) != previous:
            result["custom"] += 1
            continue
        old = ipaddress.ip_address(match[1].strip("[]"))
        eligible_networks = [network for network in networks if old in network]
        if not eligible_networks:
            continue
        if instances is None:
            entries = json.loads(run_command(["lxc", "list", "--format", "json"]))
            instances = {entry["name"]: entry for entry in entries}
        addresses = [
            address for address in _current_address(instances, record, old.version)
            if any(address in network for network in eligible_networks)
        ]
        if old in addresses:
            continue
        if not addresses:
            result["unavailable"] += 1
            continue
        address = addresses[0]
        host = f"[{address}]" if address.version == 6 else str(address)
        updates.append((path, previous, _render(domain, record, host, acme_dir)))
    return updates


def run_scheduled_refresh(routes_path, available, enabled, acme_dir, allowed_networks, logger):
    run_id = uuid4().hex

    def log(category, action, **fields):
        return logger.log("systemd", "fortress-routing-refresh.service", category, action, request_id=run_id, **fields)

    result = {"updated": 0, "unavailable": 0, "custom": 0, "failure": None}
    context = command_audit.set(log)
    recorded = False
    failed = True
    try:
        with json_store_lock(routes_path):
            latest = logger.scheduled_routing_refresh()
            retry_reload = latest["status"] == "pending" or latest.get("failure") in {"nginx", "rollback"}
            try:
                networks = tuple(ipaddress.ip_network(entry.strip()) for entry in allowed_networks.split(","))
            except ValueError:
                result["failure"] = "policy"
            else:
                try:
                    try:
                        routes = json.loads(Path(routes_path).read_text())
                    except FileNotFoundError:
                        routes = {}
                    updates = _plan_updates(routes, Path(available), Path(enabled), acme_dir, networks, result)
                except (HTTPException, OSError, AttributeError, KeyError, TypeError, ValueError):
                    result["failure"] = "inventory"
                    updates = []
                if updates or retry_reload:
                    if log("internal", RUN_ACTION, status="running"):
                        _apply_updates(updates, retry_reload, result)
                    else:
                        result["failure"] = "audit"
            failed = bool(result["failure"] or result["unavailable"])
            recorded = log("internal", RUN_ACTION, status="error" if failed else "success", details=result)
    except OSError:
        recorded = log("internal", RUN_ACTION, status="error", details={**result, "failure": "inventory"})
    finally:
        command_audit.reset(context)

    if failed or not recorded:
        logging.error("Scheduled routing refresh failed (run %s)", run_id)
    else:
        logging.info("Scheduled routing refresh completed (run %s, %d updated)", run_id, result["updated"])
    return int(failed or not recorded)


if __name__ == "__main__":
    from server import ACME_CHALLENGE_DIR, NGINX_CONFIG_DIR, NGINX_ENABLED_DIR, ROUTING_DB, command_logger

    logging.basicConfig(level=logging.INFO)
    raise SystemExit(run_scheduled_refresh(
        ROUTING_DB, NGINX_CONFIG_DIR, NGINX_ENABLED_DIR, ACME_CHALLENGE_DIR,
        os.environ.get("FORTRESS_ROUTING_REFRESH_NETWORKS", ""), command_logger,
    ))
