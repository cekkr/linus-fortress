import json
import os
import re
import shutil
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple

from fastapi import HTTPException

from fortress.storage import json_store_lock, save_json
from fortress.system import run_command

NFT_DDOS_TABLE_FAMILY = "inet"
NFT_DDOS_TABLE = "fortress"
NFT_DDOS_CHAIN = "input"
NFT_DDOS_CHAIN_SPEC = "{ type filter hook input priority -10 ; policy accept ; }"


def detect_firewall_backend() -> str:
    if shutil.which("ufw"):
        return "ufw"
    if shutil.which("firewall-cmd"):
        return "firewalld"
    raise HTTPException(status_code=500, detail="No supported firewall backend detected (ufw or firewalld)")

def _iptables_available() -> bool:
    return shutil.which("iptables") is not None

def _nft_available() -> bool:
    return shutil.which("nft") is not None

def _available_connlimit_backends() -> Iterator[str]:
    if _iptables_available():
        yield "iptables"
    if _nft_available():
        yield "nftables"

def detect_connlimit_backend() -> Optional[str]:
    return next(_available_connlimit_backends(), None)

def _connlimit_rule_args(protocol: str, port: int, limit: int) -> List[str]:
    return [
        "-p",
        protocol,
        "--dport",
        str(port),
        "-m",
        "connlimit",
        "--connlimit-above",
        str(limit),
        "--connlimit-saddr",
        "--connlimit-mask",
        "32",
        "-j",
        "REJECT",
        "--reject-with",
        "tcp-reset",
    ]

def _connlimit_allowlist_rule_args(protocol: str, port: int, source: str) -> List[str]:
    return [
        "-p",
        protocol,
        "-s",
        source,
        "--dport",
        str(port),
        "-j",
        "ACCEPT",
    ]

def _iptables_rule_exists(rule_args: List[str]) -> bool:
    try:
        run_command(["iptables", "-C", "INPUT"] + rule_args)
        return True
    except HTTPException:
        return False

def _apply_connlimit_rule(port: int, limit: int, allowlist: Optional[List[str]] = None) -> None:
    rule_args = _connlimit_rule_args("tcp", port, limit)
    if not _iptables_rule_exists(rule_args):
        run_command(["iptables", "-I", "INPUT"] + rule_args)
    for source in reversed(allowlist or []):
        allow_args = _connlimit_allowlist_rule_args("tcp", port, source)
        if _iptables_rule_exists(allow_args):
            continue
        run_command(["iptables", "-I", "INPUT"] + allow_args)

def _remove_connlimit_rule(port: int, limit: int, allowlist: Optional[List[str]] = None) -> None:
    for source in allowlist or []:
        allow_args = _connlimit_allowlist_rule_args("tcp", port, source)
        if not _iptables_rule_exists(allow_args):
            continue
        run_command(["iptables", "-D", "INPUT"] + allow_args)
    rule_args = _connlimit_rule_args("tcp", port, limit)
    if not _iptables_rule_exists(rule_args):
        return
    run_command(["iptables", "-D", "INPUT"] + rule_args)

def _sanitize_nft_tag(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", value)

def _build_nft_rule_tag(kind: str, port: int, limit: Optional[int] = None, source: Optional[str] = None) -> str:
    parts = ["fortress", "ddos", kind, str(port)]
    if limit is not None:
        parts.append(str(limit))
    if source:
        parts.append(_sanitize_nft_tag(source))
    return "-".join(parts)

def _nft_chain_output() -> str:
    return run_command(["nft", "-a", "list", "chain", NFT_DDOS_TABLE_FAMILY, NFT_DDOS_TABLE, NFT_DDOS_CHAIN])

def _parse_nft_rule_handles(output: str) -> Dict[str, List[str]]:
    handles: Dict[str, List[str]] = {}
    pattern = re.compile(r'comment "([^"]+)".*# handle (\d+)')
    for line in output.splitlines():
        match = pattern.search(line)
        if match:
            tag, handle = match.groups()
            handles.setdefault(tag, []).append(handle)
    return handles

def _nft_find_rule_handles(rule_tag: str) -> List[str]:
    try:
        return _parse_nft_rule_handles(_nft_chain_output()).get(rule_tag, [])
    except HTTPException:
        return []

def _nft_rule_exists(rule_tag: str) -> bool:
    return bool(_nft_find_rule_handles(rule_tag))

def _nft_delete_rule_by_tag(rule_tag: str) -> None:
    handles = _nft_find_rule_handles(rule_tag)
    for handle in sorted(handles, key=int, reverse=True):
        run_command(["nft", "delete", "rule", NFT_DDOS_TABLE_FAMILY, NFT_DDOS_TABLE, NFT_DDOS_CHAIN, "handle", handle])

def _ensure_nft_ddos_chain() -> None:
    try:
        run_command(["nft", "list", "table", NFT_DDOS_TABLE_FAMILY, NFT_DDOS_TABLE])
    except HTTPException:
        run_command(["nft", "add", "table", NFT_DDOS_TABLE_FAMILY, NFT_DDOS_TABLE])
    try:
        run_command(["nft", "list", "chain", NFT_DDOS_TABLE_FAMILY, NFT_DDOS_TABLE, NFT_DDOS_CHAIN])
    except HTTPException:
        run_command(["nft", "add", "chain", NFT_DDOS_TABLE_FAMILY, NFT_DDOS_TABLE, NFT_DDOS_CHAIN, NFT_DDOS_CHAIN_SPEC])

def _apply_nft_connlimit_rule(port: int, limit: int, allowlist: Optional[List[str]] = None) -> None:
    _ensure_nft_ddos_chain()
    for source in allowlist or []:
        allow_tag = _build_nft_rule_tag("allow", port, source=source)
        if _nft_rule_exists(allow_tag):
            continue
        run_command(
            [
                "nft",
                "add",
                "rule",
                NFT_DDOS_TABLE_FAMILY,
                NFT_DDOS_TABLE,
                NFT_DDOS_CHAIN,
                "tcp",
                "dport",
                str(port),
                "ip",
                "saddr",
                source,
                "accept",
                "comment",
                allow_tag,
            ]
        )
    conn_tag = _build_nft_rule_tag("connlimit", port, limit=limit)
    _nft_delete_rule_by_tag(conn_tag)
    run_command(
        [
            "nft",
            "add",
            "rule",
            NFT_DDOS_TABLE_FAMILY,
            NFT_DDOS_TABLE,
            NFT_DDOS_CHAIN,
            "tcp",
            "dport",
            str(port),
            "ct",
            "state",
            "new",
            "ct",
            "count",
            "over",
            str(limit),
            "reject",
            "with",
            "tcp",
            "reset",
            "comment",
            conn_tag,
        ]
    )

def _remove_nft_connlimit_rule(port: int, limit: int, allowlist: Optional[List[str]] = None) -> None:
    for source in allowlist or []:
        allow_tag = _build_nft_rule_tag("allow", port, source=source)
        _nft_delete_rule_by_tag(allow_tag)
    conn_tag = _build_nft_rule_tag("connlimit", port, limit=limit)
    _nft_delete_rule_by_tag(conn_tag)


def _build_firewalld_rich_rule(source: Optional[str], protocol: str, port: int, allow: bool, limit: Optional[str] = None) -> str:
    action = "accept" if allow else "drop"
    if source:
        base = f'rule family="ipv4" source address="{source}" port protocol="{protocol}" port="{port}" {action}'
    else:
        base = f'rule family="ipv4" port protocol="{protocol}" port="{port}" {action}'
    if limit:
        return f'{base} limit value="{limit}"'
    return base


def apply_firewall_rule(port: int, protocol: str, source: Optional[str], allow: bool) -> None:
    backend = detect_firewall_backend()
    if backend == "ufw":
        action_word = "allow" if allow else "deny"
        if source:
            base_cmd = ["ufw", action_word, "from", source, "to", "any", "port", str(port), "proto", protocol]
        else:
            base_cmd = ["ufw", action_word, f"{port}/{protocol}"]
        if not allow:
            if source:
                base_cmd = ["ufw", "--force", "delete", "allow", "from", source, "to", "any", "port", str(port), "proto", protocol]
            else:
                base_cmd = ["ufw", "--force", "delete", "allow", f"{port}/{protocol}"]
        run_command(base_cmd)
        run_command(["ufw", "reload"])
        return

    if backend == "firewalld":
        if source:
            rich_rule = _build_firewalld_rich_rule(source, protocol, port, allow)
            flag = "--add-rich-rule" if allow else "--remove-rich-rule"
            run_command(["firewall-cmd", "--permanent", flag, rich_rule])
        else:
            flag = "--add-port" if allow else "--remove-port"
            run_command(["firewall-cmd", "--permanent", flag, f"{port}/{protocol}"])
        run_command(["firewall-cmd", "--reload"])
        return

    raise HTTPException(status_code=500, detail=f"Unsupported firewall backend {backend}")


def _parse_ufw_status(output: str) -> Tuple[bool, Dict[str, str]]:
    active = False
    defaults: Dict[str, str] = {}
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Status:"):
            active = "active" in line.lower()
        if line.startswith("Default:"):
            parts = line.replace("Default:", "").split(",")
            for part in parts:
                chunk = part.strip()
                if "incoming" in chunk:
                    defaults["inbound"] = chunk.split()[0]
                if "outgoing" in chunk:
                    defaults["outbound"] = chunk.split()[0]
    return active, defaults


def _parse_ufw_rules(output: str) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    started = False
    for line in output.splitlines():
        if not line.strip():
            continue
        if line.startswith("To"):
            started = True
            continue
        if line.startswith("--"):
            continue
        if not started:
            continue
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) < 2:
            continue
        to_field = parts[0]
        action_field = parts[1]
        source = parts[2] if len(parts) > 2 else None
        if "(v6)" in to_field or (source and "(v6)" in source):
            continue
        if to_field.lower().startswith("anywhere"):
            continue
        protocol = "tcp"
        port_str = to_field
        if "/" in to_field:
            port_str, protocol = to_field.split("/", 1)
        try:
            port = int(port_str)
        except ValueError:
            continue
        action_tokens = action_field.split()
        action = action_tokens[0].lower()
        direction = "in"
        if len(action_tokens) > 1:
            direction = action_tokens[1].lower()
        rules.append(
            {
                "port": port,
                "protocol": protocol.lower(),
                "source": None if source and source.lower().startswith("anywhere") else source,
                "action": "allow" if action == "allow" else "deny",
                "direction": direction,
            }
        )
    return rules


def _parse_firewalld_ports(output: str) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for item in output.split():
        if "/" not in item:
            continue
        port_str, protocol = item.split("/", 1)
        try:
            port = int(port_str)
        except ValueError:
            continue
        rules.append(
            {
                "port": port,
                "protocol": protocol.lower(),
                "source": None,
                "action": "allow",
                "direction": "in",
            }
        )
    return rules


def _parse_firewalld_rich_rules(output: str) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("rule"):
            continue
        source_match = re.search(r'source address="([^"]+)"', line)
        # firewalld versions differ in attribute order (`port protocol=".." port=".."` vs
        # `port port=".." protocol=".."`); ignore forward-port/source-port elements.
        port_element = re.search(r'(?<![\w-])port((?:\s+[\w-]+="[^"]*")+)', line)
        action = "allow" if "accept" in line else "deny" if "drop" in line or "reject" in line else None
        if not port_element or not action:
            continue
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', port_element.group(1)))
        protocol = (attrs.get("protocol") or "").lower()
        try:
            port = int(attrs.get("port", ""))
        except ValueError:
            continue
        if not protocol:
            continue
        rules.append(
            {
                "port": port,
                "protocol": protocol,
                "source": source_match.group(1) if source_match else None,
                "action": action,
                "direction": "in",
            }
        )
    return rules


def get_firewall_status() -> Dict[str, Any]:
    backend = detect_firewall_backend()
    rules = list_firewall_rules()
    if backend == "ufw":
        output = run_command(["ufw", "status", "verbose"])
        active, defaults = _parse_ufw_status(output)
        return {
            "backend": backend,
            "active": active,
            "default_inbound": defaults.get("inbound"),
            "default_outbound": defaults.get("outbound"),
            "rules_count": len(rules),
            "last_updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    state = run_command(["firewall-cmd", "--state"])
    active = "running" in state.lower()
    return {
        "backend": backend,
        "active": active,
        "default_inbound": "unknown",
        "default_outbound": "unknown",
        "rules_count": len(rules),
        "last_updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def list_firewall_rules() -> List[Dict[str, Any]]:
    backend = detect_firewall_backend()
    if backend == "ufw":
        output = run_command(["ufw", "status", "verbose"])
        return _parse_ufw_rules(output)
    ports = run_command(["firewall-cmd", "--list-ports"])
    rules = _parse_firewalld_ports(ports)
    rich_rules = run_command(["firewall-cmd", "--list-rich-rules"])
    rules.extend(_parse_firewalld_rich_rules(rich_rules))
    return rules


def _build_rule_key(rule: Dict[str, Any]) -> str:
    return ":".join(
        [
            rule.get("action", "allow"),
            rule.get("direction", "in"),
            str(rule.get("port")),
            rule.get("protocol", "tcp"),
            rule.get("source") or "any",
        ]
    )


def _apply_single_rule(rule: Dict[str, Any], allow: bool) -> None:
    backend = detect_firewall_backend()
    port = int(rule["port"])
    protocol = rule.get("protocol", "tcp")
    source = rule.get("source")
    action = rule.get("action", "allow")
    direction = rule.get("direction", "in")
    if backend == "ufw":
        action_word = "allow" if action == "allow" else "deny"
        if direction == "out":
            base_cmd = ["ufw", action_word, "out", f"{port}/{protocol}"]
        elif source:
            base_cmd = ["ufw", action_word, "from", source, "to", "any", "port", str(port), "proto", protocol]
        else:
            base_cmd = ["ufw", action_word, f"{port}/{protocol}"]
        if not allow:
            if direction == "out":
                base_cmd = ["ufw", "--force", "delete", action_word, "out", f"{port}/{protocol}"]
            elif source:
                base_cmd = ["ufw", "--force", "delete", action_word, "from", source, "to", "any", "port", str(port), "proto", protocol]
            else:
                base_cmd = ["ufw", "--force", "delete", action_word, f"{port}/{protocol}"]
        run_command(base_cmd)
        run_command(["ufw", "reload"])
        return
    allow_rule = action == "allow"
    if allow:
        if source or action != "allow":
            rich_rule = _build_firewalld_rich_rule(source, protocol, port, allow_rule)
            run_command(["firewall-cmd", "--permanent", "--add-rich-rule", rich_rule])
        else:
            run_command(["firewall-cmd", "--permanent", "--add-port", f"{port}/{protocol}"])
    else:
        if source or action != "allow":
            rich_rule = _build_firewalld_rich_rule(source, protocol, port, allow_rule)
            run_command(["firewall-cmd", "--permanent", "--remove-rich-rule", rich_rule])
        else:
            run_command(["firewall-cmd", "--permanent", "--remove-port", f"{port}/{protocol}"])
    run_command(["firewall-cmd", "--reload"])


def _build_rollback_id() -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    return f"fw-{stamp}"


def apply_firewall_rules(
    rules: List[Dict[str, Any]],
    mode: str,
    dry_run: bool,
    rollback_dir: str,
) -> Dict[str, Any]:
    existing = list_firewall_rules()
    existing_keys = {_build_rule_key(rule) for rule in existing}
    desired_keys = {_build_rule_key(rule) for rule in rules}
    to_add = [rule for rule in rules if _build_rule_key(rule) not in existing_keys]
    to_remove: List[Dict[str, Any]] = []
    if mode == "replace":
        to_remove = [rule for rule in existing if _build_rule_key(rule) not in desired_keys]
    changes: List[Dict[str, Any]] = []
    if not dry_run:
        planned = [("add", rule) for rule in to_add] + [("remove", rule) for rule in to_remove]
        for action, rule in planned:
            try:
                _apply_single_rule(rule, allow=(action == "add"))
            except Exception as exc:
                revert_errors = _revert_firewall_changes(changes)
                detail = {
                    "message": "Firewall rule apply failed; previously applied changes were reverted",
                    "failed_action": action,
                    "failed_rule": rule,
                    "error": getattr(exc, "detail", None) or str(exc),
                    "reverted": len(changes) - len(revert_errors),
                    "revert_errors": revert_errors,
                }
                raise HTTPException(status_code=500, detail=detail) from exc
            changes.append({"action": action, "rule": rule})
    rollback_id = None
    if changes and not dry_run:
        rollback_id = _build_rollback_id()
        path = os.path.join(rollback_dir, f"{rollback_id}.json")
        save_json(path, {"rollback_id": rollback_id, "changes": changes, "created_at": time.time()})
    return {
        "applied": len(to_add) + len(to_remove),
        "skipped": len(rules) - len(to_add),
        "rollback_id": rollback_id,
        "dry_run": dry_run,
    }


def _revert_firewall_changes(changes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Undo applied changes in reverse order; returns per-change errors (best effort)."""
    errors: List[Dict[str, Any]] = []
    for change in reversed(changes):
        rule = change.get("rule")
        if not rule:
            continue
        try:
            _apply_single_rule(rule, allow=(change.get("action") != "add"))
        except Exception as exc:  # keep reverting the rest
            errors.append({"action": change.get("action"), "rule": rule, "error": getattr(exc, "detail", None) or str(exc)})
    return errors


def rollback_firewall_rules(rollback_path: str, dry_run: bool) -> None:
    if not os.path.exists(rollback_path):
        raise HTTPException(status_code=404, detail="Rollback id not found")
    with open(rollback_path, "r") as fh:
        payload = json.load(fh)
    for change in payload.get("changes", []):
        rule = change.get("rule")
        if not rule:
            continue
        if dry_run:
            continue
        if change.get("action") == "add":
            _apply_single_rule(rule, allow=False)
        elif change.get("action") == "remove":
            _apply_single_rule(rule, allow=True)


def get_ddos_policy(policy_path: str) -> Dict[str, Any]:
    if not os.path.exists(policy_path):
        return {"enabled": False, "profile": "baseline"}
    with open(policy_path, "r") as fh:
        return json.load(fh)


def _inspect_iptables_rule(rule: Dict[str, Any]) -> str:
    if rule["kind"] == "allow":
        args = _connlimit_allowlist_rule_args("tcp", rule["port"], rule["source"])
    else:
        args = _connlimit_rule_args("tcp", rule["port"], rule["limit"])
    try:
        run_command(["iptables", "-C", "INPUT"] + args)
    except HTTPException as exc:
        if "does a matching rule exist in that chain?" in str(exc.detail):
            return "missing"
        return "unknown"
    except OSError:
        return "unknown"
    return "present"


def _inspect_nft_connlimit_rules(rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    try:
        handles_by_tag = _parse_nft_rule_handles(_nft_chain_output())
        absent_status = "missing"
    except (HTTPException, OSError) as exc:
        handles_by_tag = {}
        absent_status = (
            "missing"
            if isinstance(exc, HTTPException) and "No such file or directory" in str(exc.detail)
            else "unknown"
        )
    results = []
    for rule in rules:
        tag = _build_nft_rule_tag(rule["kind"], rule["port"], limit=rule.get("limit"), source=rule.get("source"))
        handles = [int(handle) for handle in handles_by_tag.get(tag, [])]
        results.append({**rule, "status": "present" if handles else absent_status, "handles": handles})
    return results


def inspect_connlimit_policy(policy: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    available = list(_available_connlimit_backends())
    report = {"preferred_backend": available[0] if available else None, "backends": []}
    if policy is None:
        return {**report, "status": "policy_unreadable"}
    if not policy.get("enabled"):
        return {**report, "status": "disabled"}
    if not policy.get("conn_limit"):
        return {**report, "status": "not_configured"}
    if policy.get("protocol", "tcp") != "tcp":
        return {**report, "status": "unsupported_protocol"}
    if not available:
        return {**report, "status": "unavailable"}

    rules = []
    for port in dict.fromkeys(int(port) for port in (policy.get("ports") or [80, 443])):
        for source in dict.fromkeys(policy.get("allowlist") or []):
            rules.append({"kind": "allow", "port": port, "source": source})
        rules.append({"kind": "connlimit", "port": port, "limit": int(policy["conn_limit"])})

    backends = []
    if "iptables" in available:
        backends.append({
            "name": "iptables",
            "rules": [{**rule, "status": _inspect_iptables_rule(rule)} for rule in rules],
        })
    if "nftables" in available:
        backends.append({"name": "nftables", "rules": _inspect_nft_connlimit_rules(rules)})
    return {**report, "status": "configured", "backends": backends}


def update_ddos_policy(policy: Dict[str, Any], policy_path: str) -> Dict[str, Any]:
    with json_store_lock(policy_path):
        stored = {**policy}
        legacy = get_ddos_policy(policy_path).get("_legacy")
        if isinstance(legacy, dict):
            stored["_legacy"] = legacy
        save_json(policy_path, stored)
    return policy


def apply_ddos_policy(policy: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    backend = detect_firewall_backend()
    warnings: List[str] = []
    effective_rules: List[str] = []
    if not policy.get("enabled"):
        return effective_rules, warnings
    ports = policy.get("ports") or [80, 443]
    protocol = policy.get("protocol", "tcp")
    allowlist = policy.get("allowlist") or []
    denylist = policy.get("denylist") or []
    rate = policy.get("rate_limit_per_sec")
    burst = policy.get("burst")
    limit_value = None
    if rate:
        limit_value = f"{rate}/s"
        if burst:
            limit_value = f"{rate}/s"
    for source in allowlist:
        for port in ports:
            _apply_single_rule(
                {"port": port, "protocol": protocol, "source": source, "action": "allow", "direction": "in"},
                allow=True,
            )
            effective_rules.append(f"allow {source} {port}/{protocol}")
    for source in denylist:
        for port in ports:
            _apply_single_rule(
                {"port": port, "protocol": protocol, "source": source, "action": "deny", "direction": "in"},
                allow=True,
            )
            effective_rules.append(f"deny {source} {port}/{protocol}")
    if rate:
        if backend == "ufw":
            for port in ports:
                run_command(["ufw", "limit", f"{port}/{protocol}"])
                run_command(["ufw", "reload"])
                effective_rules.append(f"limit {port}/{protocol}")
        elif backend == "firewalld":
            for port in ports:
                rich_rule = _build_firewalld_rich_rule(None, protocol, port, allow=True, limit=limit_value)
                run_command(["firewall-cmd", "--permanent", "--add-rich-rule", rich_rule])
                run_command(["firewall-cmd", "--reload"])
                effective_rules.append(f"limit {port}/{protocol} {limit_value}")
    conn_limit = policy.get("conn_limit")
    if conn_limit:
        if protocol != "tcp":
            warnings.append("conn_limit only supported for tcp")
        else:
            conn_backend = detect_connlimit_backend()
            if conn_backend is None:
                warnings.append("conn_limit requires iptables or nftables")
            elif conn_backend == "iptables":
                for port in ports:
                    _apply_connlimit_rule(int(port), int(conn_limit), allowlist=allowlist)
                    effective_rules.append(f"connlimit {port}/{protocol} {conn_limit} via iptables")
            else:
                for port in ports:
                    _apply_nft_connlimit_rule(int(port), int(conn_limit), allowlist=allowlist)
                    effective_rules.append(f"connlimit {port}/{protocol} {conn_limit} via nftables")
    return effective_rules, warnings


def remove_ddos_policy(policy: Dict[str, Any]) -> List[str]:
    if not policy.get("enabled"):
        return []
    removed: List[str] = []
    ports = policy.get("ports") or [80, 443]
    protocol = policy.get("protocol", "tcp")
    allowlist = policy.get("allowlist") or []
    denylist = policy.get("denylist") or []
    rate = policy.get("rate_limit_per_sec")
    for source in allowlist:
        for port in ports:
            _apply_single_rule(
                {"port": port, "protocol": protocol, "source": source, "action": "allow", "direction": "in"},
                allow=False,
            )
            removed.append(f"allow {source} {port}/{protocol}")
    for source in denylist:
        for port in ports:
            _apply_single_rule(
                {"port": port, "protocol": protocol, "source": source, "action": "deny", "direction": "in"},
                allow=False,
            )
            removed.append(f"deny {source} {port}/{protocol}")
    if rate:
        backend = detect_firewall_backend()
        for port in ports:
            if backend == "ufw":
                run_command(["ufw", "--force", "delete", "limit", f"{port}/{protocol}"])
                run_command(["ufw", "reload"])
                removed.append(f"limit {port}/{protocol}")
            elif backend == "firewalld":
                limit_value = f"{rate}/s"
                rich_rule = _build_firewalld_rich_rule(None, protocol, port, allow=True, limit=limit_value)
                run_command(["firewall-cmd", "--permanent", "--remove-rich-rule", rich_rule])
                run_command(["firewall-cmd", "--reload"])
                removed.append(f"limit {port}/{protocol} {limit_value}")
    conn_limit = policy.get("conn_limit")
    if conn_limit and protocol == "tcp":
        if _iptables_available():
            for port in ports:
                _remove_connlimit_rule(int(port), int(conn_limit), allowlist=allowlist)
                removed.append(f"connlimit {port}/{protocol} {conn_limit} via iptables")
        if _nft_available():
            for port in ports:
                _remove_nft_connlimit_rule(int(port), int(conn_limit), allowlist=allowlist)
                removed.append(f"connlimit {port}/{protocol} {conn_limit} via nftables")
    return removed
