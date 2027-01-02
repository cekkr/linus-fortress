import base64
import contextlib
import errno
import os
import posixpath
import re
import shlex
import shutil
import secrets
import tempfile
import sys
import logging
import subprocess
import hashlib
import json
import copy
import functools
import binascii
import stat
import uuid
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Literal, Set, Union, Any, Tuple

import uvicorn
from fastapi import FastAPI, HTTPException, Header, BackgroundTasks, Query, Response, UploadFile, WebSocket
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from fortress import api_tokens
from fortress.auth import (
    DEFAULT_API_SECRET,
    enforce_container_scope,
    enforce_container_scopes,
    format_expiry,
    is_token_expired,
    mask_token,
    parse_expiry,
    require_permission,
    resolve_master_key,
    verify_token,
)
from fortress.audit import CommandLogger
from fortress.audit_export import AUDIT_EXPORT_DB, audit_export_report
from fortress.backups import (
    DEFAULT_BACKUP_PASSWORD,
    InvalidBackup,
    backup_output,
    decrypt_backup,
    encrypt_backup,
)
from fortress.api.containers import build_container_router
from fortress.containers import (
    CONTAINER_NAME_PATTERN,
    SENSITIVE_KEYWORDS,
    configure_audit,
    detect_package_manager,
    exec_in_container,
    get_container_ip,
    list_installed_packages,
    run_package_command,
    update_package_index,
    validate_port,
)
from fortress.firewall import (
    apply_ddos_policy,
    apply_firewall_rule,
    apply_firewall_rules,
    detect_connlimit_backend,
    get_ddos_policy,
    get_firewall_status,
    inspect_connlimit_policy,
    list_firewall_rules,
    remove_ddos_policy,
    rollback_firewall_rules,
    update_ddos_policy,
)
from fortress.recipes import (
    RecipeDefinition,
    RecipeUpdate,
    RecipeApplyRequest,
    RecipeExportRequest,
    RecipeImportRequest,
    build_recipe_export_bundle,
    create_recipe_record,
    collect_lamp_health_targets,
    extract_recipe_bundle,
    load_recipes,
    normalize_recipe_record,
    parse_recipe_key_ids,
    save_recipes,
    prepare_import_recipe_record,
    recipe_health_failure_alerts,
    recipe_health_transition,
    resolve_recipe_plan,
    verify_recipe_bundle,
    update_recipe_record,
    build_recipe_execution,
    validate_recipe_name,
    normalize_parameters,
)
from fortress.migrations import MigrationEngine, MigrationRollbackConflict, load_ledger_entries
from fortress.sites import (
    SiteCreateRequest,
    SiteUpdateRequest,
    SiteDeployRequest,
    SiteBackupRequest,
    SiteRecoveryRequest,
    SiteRollbackRequest,
    SiteServiceActionRequest,
    build_database_provisioning_sql,
    build_site_backup_id,
    build_site_summary,
    build_service_names,
    create_site_record,
    delete_site_record,
    extract_service_targets,
    load_sites,
    local_site_database_name,
    sanitize_site_record,
    save_sites,
    update_site_record,
    validate_site_name,
)
from fortress.site_operations import (
    DATABASE,
    DOCUMENT_ROOT,
    SiteOperation,
    describe_operation,
    iter_operations,
    site_lock_path,
    summarize_operation,
)
from fortress.system import command_audit, run_command
from fortress.updates import UpdatePolicy, UpdateRefused, pull_update
from fortress.alerts import ALERTS_DB, AlertStore, audit_delivery
from fortress.webhooks import AlertWebhook
from fortress.routing import (
    build_nginx_proxy_config,
    ensure_nginx_site,
    domains_conflict,
    find_domain_conflicts,
    reload_nginx,
    remove_nginx_site,
    test_nginx_config,
    normalize_domains,
    validate_domain,
    validate_tls_paths,
    write_nginx_config,
)
from fortress.tls import (
    build_certificate_paths,
    ensure_acme_challenge_dir,
    DnsChallenge,
    default_certificate_name,
    issue_letsencrypt_certificate,
    renew_letsencrypt,
)
from fortress.monitoring import (
    DEFAULT_ANOMALY_THRESHOLDS,
    DEFAULT_BASELINE_SAMPLES,
    DEFAULT_CONTAINER_THRESHOLDS,
    DEFAULT_HISTORY_LIMIT,
    DEFAULT_HOST_THRESHOLDS,
    gather_resource_snapshot,
    record_resource_snapshot,
    scope_resource_snapshot,
)
from fortress.storage import json_store_lock, load_json, load_json_dict, save_json, update_json
from fortress.vms import (
    VMCreateRequest,
    VMUpdateRequest,
    VMStartRequest,
    VMStopRequest,
    VMSnapshotRequest,
    VMProvisionRequest,
    VMProbeRequest,
    load_vms,
    save_vms,
    build_vm_summary,
    check_vm_configuration,
    sanitize_vm_record,
    create_vm,
    update_vm,
    delete_vm,
    start_vm as start_vm_record,
    stop_vm as stop_vm_record,
    vm_status,
    create_snapshot,
    restore_snapshot,
    delete_snapshot,
    list_snapshots,
    provision_vm,
    probe_vm,
)
from fortress.hosts import (
    HostCreateRequest,
    HostUpdateRequest,
    HostProvisionRequest,
    HostProbeRequest,
    load_hosts,
    save_hosts,
    build_host_summary,
    sanitize_host_record,
    create_host,
    update_host,
    delete_host,
    provision_host,
    probe_host,
)
from fortress.terminal import TerminalSessionManager, normalize_unix_username
from fortress.terminal_recording import Recording, RecordingStore
from fortress.terminal_stream import TerminalStream


def _parse_signing_key_list(value: Optional[str]) -> List[str]:
    if value is None:
        return []
    normalized: List[str] = []
    seen: set[str] = set()
    for chunk in value.split(","):
        key = chunk.strip()
        if not key or key in seen:
            continue
        normalized.append(key)
        seen.add(key)
    return normalized


# --- CONFIGURATION ---
# In production, load these from environment variables
API_SECRET_KEY = os.environ.get("FORTRESS_API_KEY", os.environ.get("API_SECRET_KEY", DEFAULT_API_SECRET))
BACKUP_ENCRYPTION_PASSWORD = os.environ.get("FORTRESS_BACKUP_PASSWORD", DEFAULT_BACKUP_PASSWORD)
HOST_INTERFACE = os.environ.get("FORTRESS_HOST_INTERFACE", "0.0.0.0")
HOST_PORT = int(os.environ.get("FORTRESS_HOST_PORT", "8443"))
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RESTART_SCRIPT_PATH = os.path.join(BASE_DIR, "restart.sh")
UPDATE_RELOAD_LOG_PATH = os.environ.get("FORTRESS_UPDATE_RELOAD_LOG", os.path.join(BASE_DIR, ".update-reload.log"))
UPDATE_POLICY = UpdatePolicy.from_env()
ALERT_WEBHOOK = AlertWebhook.from_env()
BACKUP_DIR = "/var/lib/fortress/backups"
RESTORE_MAX_BYTES = max(0, int(os.environ.get("FORTRESS_RESTORE_MAX_BYTES", "0") or "0"))
NGINX_CONFIG_DIR = "/etc/nginx/sites-available"
NGINX_ENABLED_DIR = "/etc/nginx/sites-enabled"
API_USERS_DB = "/var/lib/fortress/api_users.json"
RECIPES_DB = "/var/lib/fortress/recipes.json"
SHARED_STORAGE_DIR = "/var/lib/fortress/shares"
CONTAINER_ACCOUNT_LOCKS_DIR = "/var/lib/fortress/account-locks"
COMMAND_LOG_DB = os.environ.get("FORTRESS_COMMAND_LOG_DB", "/var/lib/fortress/command_log.db")
VMS_DB = "/var/lib/fortress/vms.json"
HOSTS_DB = "/var/lib/fortress/hosts.json"
ROUTING_DB = "/var/lib/fortress/routes.json"
MONITORING_HISTORY_DB = "/var/lib/fortress/monitoring_history.json"
SITES_DB = "/var/lib/fortress/sites.json"
SITE_BACKUP_DIR = "/var/lib/fortress/site_backups"
RECIPE_HEALTH_HISTORY_DB = "/var/lib/fortress/recipe_health_history.json"
MIGRATIONS_DIR = "/var/lib/fortress/migrations"
SCHEMA_DIR = os.environ.get("FORTRESS_SCHEMA_DIR", os.path.join(BASE_DIR, "schemas"))
ACME_CHALLENGE_DIR = os.environ.get("FORTRESS_ACME_CHALLENGE_DIR", "/var/lib/fortress/acme-challenges")
ACME_DNS_CHALLENGE = DnsChallenge.from_env()
FIREWALL_STATE_DIR = "/var/lib/fortress/firewall"
FIREWALL_ROLLBACK_DIR = os.path.join(FIREWALL_STATE_DIR, "rollbacks")
FIREWALL_DDOS_POLICY_PATH = os.path.join(FIREWALL_STATE_DIR, "ddos_policy.json")
POPULAR_IMAGES_DB = "/var/lib/fortress/container_images.json"
RECIPE_HEALTH_HISTORY_MAX = max(1, int(os.environ.get("FORTRESS_RECIPE_HEALTH_HISTORY_MAX", "500")))
RECIPE_HEALTH_ALERT_FAILURE_STREAK = max(0, int(os.environ.get("FORTRESS_RECIPE_HEALTH_ALERT_FAILURE_STREAK", "0") or "0"))
HOST_BACKUP_MAX_AGE_HOURS = max(0, int(os.environ.get("FORTRESS_HOST_BACKUP_MAX_AGE_HOURS", "0") or "0"))
AUDIT_EXPORT_MAX_AGE_MINUTES = max(0, int(os.environ.get("FORTRESS_AUDIT_EXPORT_MAX_AGE_MINUTES", "0") or "0"))
TERMINAL_RECORDING_ALL = os.environ.get("FORTRESS_TERMINAL_RECORDING", "0").strip().lower() in ("1", "true", "yes", "on")
RECIPE_BUNDLE_SIGNING_KEY = os.environ.get("FORTRESS_RECIPE_BUNDLE_SIGNING_KEY")
RECIPE_BUNDLE_SIGNING_KEYS = _parse_signing_key_list(os.environ.get("FORTRESS_RECIPE_BUNDLE_SIGNING_KEYS"))

# Logging setup
LOG_PATH = os.environ.get("FORTRESS_LOG_PATH", "/var/log/fortress.log")
LOG_FORMAT = "%(asctime)s %(levelname)s: %(message)s"
try:
    logging.basicConfig(filename=LOG_PATH, level=logging.INFO, format=LOG_FORMAT)
except OSError:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format=LOG_FORMAT)
    logging.warning("Unable to write log file %s; falling back to stderr logging", LOG_PATH)

MASTER_API_KEY = resolve_master_key(API_SECRET_KEY, DEFAULT_API_SECRET)
if MASTER_API_KEY is None:
    logging.warning("Master API key disabled or defaulted; only delegated tokens accepted.")
if RECIPE_BUNDLE_SIGNING_KEY is not None:
    RECIPE_BUNDLE_SIGNING_KEY = RECIPE_BUNDLE_SIGNING_KEY.strip() or None
if RECIPE_BUNDLE_SIGNING_KEY:
    RECIPE_BUNDLE_SIGNING_KEYS = [RECIPE_BUNDLE_SIGNING_KEY] + [
        key for key in RECIPE_BUNDLE_SIGNING_KEYS if key != RECIPE_BUNDLE_SIGNING_KEY
    ]
elif RECIPE_BUNDLE_SIGNING_KEYS:
    RECIPE_BUNDLE_SIGNING_KEY = RECIPE_BUNDLE_SIGNING_KEYS[0]
RECIPE_BUNDLE_SIGNING_KEY_IDS = parse_recipe_key_ids(
    os.environ.get("FORTRESS_RECIPE_BUNDLE_SIGNING_KEY_IDS"), RECIPE_BUNDLE_SIGNING_KEYS,
)

@contextlib.asynccontextmanager
async def _lifespan(_: FastAPI):
    # Alerts that were waiting when the API stopped are still in the queue.
    if ALERT_WEBHOOK:
        alert_store.retry_in_background(ALERT_WEBHOOK, audit_delivery(command_logger, "alert_webhook_task"))
    yield
    # Shells do not survive the API. Close them here so that their recordings are complete.
    terminal_manager.shutdown()


app = FastAPI(title="VPS Fortress Manager", lifespan=_lifespan)
REQUEST_CONTEXT = ContextVar("REQUEST_CONTEXT", default=None)
command_logger = CommandLogger(COMMAND_LOG_DB)
alert_store = AlertStore(ALERTS_DB)
terminal_manager = TerminalSessionManager()
terminal_recordings = RecordingStore(
    retention_days=max(0, int(os.environ.get("FORTRESS_TERMINAL_RECORDING_RETENTION_DAYS", "30") or "30")),
    max_bytes=max(65536, int(os.environ.get("FORTRESS_TERMINAL_RECORDING_MAX_BYTES", "0") or "0") or 64 * 1024 * 1024),
)
MIGRATION_ENGINE = MigrationEngine(
    SCHEMA_DIR,
    MIGRATIONS_DIR,
    {
        "api_users": API_USERS_DB,
        "recipes": RECIPES_DB,
        "hosts": HOSTS_DB,
        "vms": VMS_DB,
        "routes": ROUTING_DB,
        "sites": SITES_DB,
        "monitoring_history": MONITORING_HISTORY_DB,
        "container_images": POPULAR_IMAGES_DB,
        "recipe_health_history": RECIPE_HEALTH_HISTORY_DB,
        "firewall_ddos_policy": FIREWALL_DDOS_POLICY_PATH,
        "alerts": ALERTS_DB,
        "audit_export": AUDIT_EXPORT_DB,
    },
)

# --- SECURITY UTILS ---

def get_request_context() -> Dict[str, str]:
    return REQUEST_CONTEXT.get() or {}

def audit_event(category: str, action: str, target: Optional[str] = None, details: Optional[Dict[str, Any]] = None, status: str = "success"):
    ctx = get_request_context()
    actor = ctx.get("actor", "system")
    endpoint = ctx.get("endpoint", "internal")
    command_logger.log(actor, endpoint, category, action, target, details, status, ctx.get("request_id"))

def audit_api(action: str, target: Optional[str] = None, details: Optional[Dict[str, Any]] = None, status: str = "success"):
    audit_event("api", action, target, details, status)

def audit_internal(action: str, target: Optional[str] = None, details: Optional[Dict[str, Any]] = None, status: str = "success"):
    audit_event("internal", action, target, details, status)

configure_audit(audit_event)


class RequestAuditMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex
        context = {"actor": "anonymous", "request_id": request_id}
        context_token = REQUEST_CONTEXT.set(context)
        command_token = command_audit.set(audit_event)
        recorded = False

        async def record(status_code):
            # Use the route template only. Paths, headers and bodies can contain secrets.
            endpoint = getattr(scope.get("route"), "path", None) or "<unmatched>"
            await run_in_threadpool(
                command_logger.log, context["actor"], endpoint, "request", "http_request",
                None, {"method": scope.get("method", "WEBSOCKET"), "status_code": status_code},
                "error" if status_code >= 400 else "success", request_id,
            )

        async def send_with_audit(message):
            nonlocal recorded
            # A WebSocket is accepted, refused with an HTTP response, or closed before either, which sends a 403.
            status_code = {
                "http.response.start": message.get("status"), "websocket.http.response.start": message.get("status"),
                "websocket.accept": 101, "websocket.close": 403,
            }.get(message["type"])
            if status_code and not recorded:
                await record(status_code)
                recorded = True
            if status_code and message["type"] != "websocket.close":
                message["headers"] = [
                    *message.get("headers", []), (b"x-fortress-request-id", request_id.encode("ascii")),
                ]
            await send(message)

        try:
            await self.app(scope, receive, send_with_audit)
        finally:
            try:
                if not recorded:
                    await record(500)
            finally:
                command_audit.reset(command_token)
                REQUEST_CONTEXT.reset(context_token)


app.add_middleware(RequestAuditMiddleware)


def sanitize_payload(payload: Dict[str, Any], sensitive_keys: Optional[List[str]] = None) -> Dict[str, Any]:
    if not payload:
        return {}
    sensitive = set(sensitive_keys or [])
    redacted = {}
    for key, value in payload.items():
        redacted[key] = "***" if key in sensitive else value
    return redacted

def sanitize_payload_fuzzy(payload: Dict[str, Any], sensitive_keywords: Optional[set[str]] = None) -> Dict[str, Any]:
    if not payload:
        return {}
    keywords = set(sensitive_keywords or [])
    redacted = {}
    for key, value in payload.items():
        if any(keyword in key.lower() for keyword in keywords):
            redacted[key] = "***"
        else:
            redacted[key] = value
    return redacted

def authorize(endpoint: str, required_permission: Optional[str], x_api_key: Optional[str], x_user_token: Optional[str], containers: Optional[Union[str, List[str]]] = None):
    auth_context = verify_token(
        x_api_key,
        x_user_token,
        master_key=MASTER_API_KEY,
        load_users=load_api_users,
    )
    context = REQUEST_CONTEXT.get()
    if context is None:
        REQUEST_CONTEXT.set({"actor": auth_context["actor"], "endpoint": endpoint})
    else:
        # A sync route runs in a worker thread. Mutate the request-local context so
        # the ASGI middleware also sees the verified actor when the route returns.
        context.update(actor=auth_context["actor"], endpoint=endpoint)
    require_permission(auth_context["permissions"], required_permission)
    if containers:
        if isinstance(containers, str):
            enforce_container_scope(auth_context, containers)
        else:
            enforce_container_scopes(auth_context, containers)
    return auth_context


def has_permission(auth_context: Dict[str, Any], permission: str) -> bool:
    permissions = auth_context.get("permissions") or []
    return "*" in permissions or permission in permissions

TERMINAL_HOST_PERMISSION = "terminal_host"
TERMINAL_CONTAINER_PERMISSION = "terminal_container"
TERMINAL_ROOT_PERMISSION = "terminal_root"
TERMINAL_IMPERSONATE_PERMISSION = "terminal_impersonate"
TERMINAL_RECORDING_PERMISSION = "terminal_recording_read"


def _normalize_shell_allowlist(values: Any) -> Optional[List[str]]:
    if not isinstance(values, list):
        return None
    shells: List[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            continue
        shell = value.strip()
        if not shell or shell in seen:
            continue
        shells.append(shell)
        seen.add(shell)
    return shells or None


def _resolve_terminal_policy(auth_context: Dict[str, Any], target: str) -> Dict[str, Any]:
    if auth_context.get("is_master"):
        return {
            "os_user": "",
            "allow_user_override": True,
            "allow_root": True,
            "allowed_shells": None,
            "default_shell": "/bin/bash",
            "record_sessions": False,
        }
    record = auth_context.get("user_record") if isinstance(auth_context.get("user_record"), dict) else {}
    key = "terminal_container" if target == "container" else "terminal_host"
    raw = record.get(key) if isinstance(record.get(key), dict) else {}
    legacy_os_user = record.get("container_os_user") if target == "container" else record.get("os_user")
    os_user = normalize_unix_username(raw.get("os_user")) or normalize_unix_username(legacy_os_user)
    default_shell = raw.get("default_shell") if isinstance(raw.get("default_shell"), str) else ""
    default_shell = default_shell.strip() or "/bin/bash"
    return {
        "os_user": os_user,
        "allow_user_override": bool(raw.get("allow_user_override", False)),
        "allow_root": bool(raw.get("allow_root", False)),
        "allowed_shells": _normalize_shell_allowlist(raw.get("allowed_shells")),
        "default_shell": default_shell,
        "record_sessions": bool(raw.get("record_sessions", False)),
    }


def _resolve_terminal_os_user(
    auth_context: Dict[str, Any],
    *,
    target: str,
    requested_os_user: Optional[str],
    policy: Dict[str, Any],
) -> str:
    requested = normalize_unix_username(requested_os_user)
    if requested_os_user and not requested:
        raise HTTPException(status_code=400, detail="requested_os_user must be a valid unix username")

    if auth_context.get("is_master"):
        return requested or "root"

    mapped = policy.get("os_user") or normalize_unix_username(auth_context.get("actor"))
    if not mapped:
        raise HTTPException(
            status_code=403,
            detail=(
                "No terminal OS user mapping is configured for this token. "
                "Set terminal_host.os_user/terminal_container.os_user in /api-users."
            ),
        )
    if requested and requested != mapped:
        allow_override = policy.get("allow_user_override") or has_permission(auth_context, TERMINAL_IMPERSONATE_PERMISSION)
        if not allow_override:
            raise HTTPException(status_code=403, detail="requested_os_user override is not allowed for this token")
        mapped = requested

    if mapped == "root":
        allow_root = policy.get("allow_root") or has_permission(auth_context, TERMINAL_ROOT_PERMISSION)
        if not allow_root:
            raise HTTPException(status_code=403, detail="root terminal sessions require terminal_root permission or policy")
    return mapped


def _require_terminal_permission(auth_context: Dict[str, Any], target: str, container_name: Optional[str] = None) -> None:
    if target == "host":
        if not has_permission(auth_context, TERMINAL_HOST_PERMISSION):
            raise HTTPException(status_code=403, detail=f"{TERMINAL_HOST_PERMISSION} permission required")
        return

    if target != "container":
        raise HTTPException(status_code=400, detail=f"Unsupported terminal target: {target}")
    if not (has_permission(auth_context, TERMINAL_CONTAINER_PERMISSION) or has_permission(auth_context, "manage_containers")):
        raise HTTPException(status_code=403, detail=f"{TERMINAL_CONTAINER_PERMISSION} permission required")
    if container_name:
        enforce_container_scope(auth_context, container_name)


def _terminal_owner_id(auth_context: Dict[str, Any]) -> str:
    candidate = auth_context.get("subject_id") or auth_context.get("actor")
    return str(candidate or "anonymous")


def _terminal_admin_access(auth_context: Dict[str, Any]) -> bool:
    return bool(auth_context.get("is_master")) or has_permission(auth_context, "*")


def _serialize_terminal_policy(policy: Optional["TerminalAccessPolicy"], field_name: str) -> Optional[Dict[str, Any]]:
    if policy is None:
        return None
    payload = policy.dict(exclude_none=True)
    if "os_user" in payload:
        normalized = normalize_unix_username(payload.get("os_user"))
        if not normalized:
            raise HTTPException(status_code=400, detail=f"{field_name}.os_user must be a valid unix username")
        payload["os_user"] = normalized
    if "allowed_shells" in payload:
        payload["allowed_shells"] = _normalize_shell_allowlist(payload.get("allowed_shells")) or []
    if "default_shell" in payload and isinstance(payload.get("default_shell"), str):
        payload["default_shell"] = payload["default_shell"].strip()
    return payload


def _authorize_terminal_session_access(
    endpoint: str,
    session_id: str,
    x_api_key: Optional[str],
    x_user_token: Optional[str],
) -> tuple[Dict[str, Any], str, bool, Dict[str, Any]]:
    auth_context = authorize(endpoint, None, x_api_key, x_user_token)
    owner_id = _terminal_owner_id(auth_context)
    allow_any = _terminal_admin_access(auth_context)
    metadata = terminal_manager.describe(session_id, owner_id, allow_any=allow_any)
    _require_terminal_permission(auth_context, metadata.get("target"), metadata.get("container_name"))
    return auth_context, owner_id, allow_any, metadata


def load_api_users() -> Dict[str, Dict]:
    return load_json_dict(
        API_USERS_DB,
        label="API user",
        error_message="Failed to load API user database, falling back to empty set.",
    )

def save_api_users(users: Dict[str, Dict]):
    save_json(API_USERS_DB, users)

def update_api_users(mutate) -> None:
    api_tokens.update_api_users(API_USERS_DB, mutate)

def update_routes(mutate) -> Dict[str, Dict[str, Any]]:
    """Locked read-modify-write of routes.json; use for the final persist after host changes succeed."""
    def _apply(current):
        if not isinstance(current, dict):
            current = {}
        mutate(current)  # in-place; return value ignored so dict.pop() results can't replace the store
        return current
    return update_json(ROUTING_DB, {}, _apply, label="routing")

def _holds_store_lock(path_getter):
    """Run a sync route under ``json_store_lock(path_getter())`` so its load -> mutate -> save sequence
    cannot interleave with another writer (the lock is re-entrant, so inner ``save_json`` calls are fine).
    ``path_getter`` is evaluated per call because tests rewire the module path globals after import."""
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            with json_store_lock(path_getter()):
                return func(*args, **kwargs)
        return wrapper
    return decorator

def load_routes() -> Dict[str, Dict[str, Any]]:
    return load_json_dict(
        ROUTING_DB,
        label="routing",
        error_message="Failed to load routing store, falling back to empty set.",
    )

def save_routes(routes: Dict[str, Dict[str, Any]]):
    save_json(ROUTING_DB, routes)

def ensure_packages_list(packages: List[str]):
    if not packages:
        raise HTTPException(status_code=400, detail="Package list cannot be empty")

# --- DATA MODELS ---

class DomainRouteTLS(BaseModel):
    mode: Literal["manual", "letsencrypt"] = "manual"
    cert_path: Optional[str] = None
    key_path: Optional[str] = None
    chain_path: Optional[str] = None
    listen_port: int = 443
    redirect_http: bool = True
    email: Optional[str] = None
    staging: bool = False
    cert_name: Optional[str] = None
    challenge: Literal["http-01", "dns-01"] = "http-01"

class DomainRoute(BaseModel):
    domain: str
    domains: Optional[List[str]] = None
    container_name: str
    container_port: int = 80
    container_interface: str = "eth0"
    listen_address: str = "0.0.0.0"
    listen_port: int = 80
    tls: Optional[DomainRouteTLS] = None

class TerminalAccessPolicy(BaseModel):
    os_user: Optional[str] = None
    allow_user_override: bool = False
    allow_root: bool = False
    allowed_shells: Optional[List[str]] = None
    default_shell: Optional[str] = None
    record_sessions: bool = False

MAX_API_TOKEN_TTL_SECONDS = 10 * 365 * 24 * 3600

class APIUserCreate(BaseModel):
    username: str
    permissions: List[str] = []
    allowed_containers: Optional[List[str]] = None
    terminal_host: Optional[TerminalAccessPolicy] = None
    terminal_container: Optional[TerminalAccessPolicy] = None
    expires_at: Optional[datetime] = None
    ttl_seconds: Optional[int] = Field(default=None, gt=0, le=MAX_API_TOKEN_TTL_SECONDS)

class APIUserUpdate(BaseModel):
    permissions: Optional[List[str]] = None
    allowed_containers: Optional[List[str]] = None
    terminal_host: Optional[TerminalAccessPolicy] = None
    terminal_container: Optional[TerminalAccessPolicy] = None
    expires_at: Optional[datetime] = None
    ttl_seconds: Optional[int] = Field(default=None, gt=0, le=MAX_API_TOKEN_TTL_SECONDS)

class TerminalSessionCreateRequest(BaseModel):
    target: Literal["host", "container"] = "host"
    container_name: Optional[str] = None
    requested_os_user: Optional[str] = None
    shell: Optional[str] = None
    cols: int = 120
    rows: int = 32
    cwd: Optional[str] = None

class TerminalSessionInputRequest(BaseModel):
    data_b64: str

class TerminalSessionResizeRequest(BaseModel):
    cols: int
    rows: int

class FirewallRule(BaseModel):
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    source: Optional[str] = None

class FirewallRulesDiffRequest(BaseModel):
    baseline: List[Dict[str, Any]] = Field(default_factory=list)

class FirewallRuleEntry(BaseModel):
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    source: Optional[str] = None
    action: Literal["allow", "deny"] = "allow"
    direction: Literal["in", "out"] = "in"
    description: Optional[str] = None

class FirewallRulesApplyRequest(BaseModel):
    rules: List[FirewallRuleEntry]
    mode: Literal["merge", "replace"] = "merge"
    dry_run: bool = False
    comment: Optional[str] = None

class FirewallRollbackRequest(BaseModel):
    rollback_id: str
    dry_run: bool = False

class DdosPolicyRequest(BaseModel):
    enabled: bool = False
    profile: Optional[str] = None
    rate_limit_per_sec: Optional[int] = None
    burst: Optional[int] = None
    conn_limit: Optional[int] = None
    ban_minutes: Optional[int] = None
    allowlist: List[str] = []
    denylist: List[str] = []
    log_only: bool = False
    ports: Optional[List[int]] = None
    protocol: Optional[Literal["tcp", "udp"]] = "tcp"
    dry_run: bool = False

class SystemUpgradeRequest(BaseModel):
    update_packages: bool = True
    full_upgrade: bool = False
    apply_migrations: bool = True
    dry_run: bool = False

class SystemUpdateReloadRequest(BaseModel):
    apply_migrations: bool = True
    restart_mode: Literal["auto", "service", "screen", "process"] = "auto"
    auto_stash: bool = True

class TLSRenewRequest(BaseModel):
    domain: Optional[str] = None
    cert_name: Optional[str] = None
    dry_run: bool = False

class RecipeSeedRequest(BaseModel):
    bundle: str
    overwrite: bool = False

class MigrationPlanRequest(BaseModel):
    stores: Optional[List[str]] = None
    dry_run: bool = True

class MigrationApplyRequest(BaseModel):
    stores: Optional[List[str]] = None
    dry_run: bool = False
    backup: bool = True

class MigrationRollbackRequest(BaseModel):
    patch_id: str
    dry_run: bool = False

class PackageInstallRequest(BaseModel):
    packages: List[str]
    container_name: Optional[str] = None
    update_index: bool = True

class PackageRemoveRequest(BaseModel):
    packages: List[str]
    container_name: Optional[str] = None

class PackageUpdateRequest(BaseModel):
    container_name: Optional[str] = None
    full_upgrade: bool = False


def _command_for_display(command: List[str]) -> str:
    return " ".join(shlex.quote(part) for part in command)


def _run_local_checked(
    command: List[str],
    cwd: Optional[str] = None,
    allow_return_codes: Optional[List[int]] = None,
) -> subprocess.CompletedProcess:
    allowed = set(allow_return_codes or [0])
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(f"Command not found: {command[0]}") from exc

    if result.returncode not in allowed:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        detail = stderr or stdout or f"exit code {result.returncode}"
        rendered = _command_for_display(command)
        raise RuntimeError(f"Command failed ({rendered}): {detail}")
    return result


def _git_head_commit(repo_path: str) -> str:
    result = _run_local_checked(["git", "rev-parse", "HEAD"], cwd=repo_path)
    return (result.stdout or "").strip()


def _git_has_uncommitted_changes(repo_path: str) -> bool:
    for command in (["git", "diff", "--quiet"], ["git", "diff", "--cached", "--quiet"]):
        result = _run_local_checked(command, cwd=repo_path, allow_return_codes=[0, 1])
        if result.returncode == 1:
            return True
    return False


def _git_has_local_changes(repo_path: str) -> bool:
    result = _run_local_checked(["git", "status", "--porcelain"], cwd=repo_path)
    return bool((result.stdout or "").strip())


def _restore_stashed_changes(repo_path: str) -> Dict[str, Any]:
    pop_result = _run_local_checked(
        ["git", "stash", "pop"],
        cwd=repo_path,
        allow_return_codes=[0, 1],
    )
    restored = pop_result.returncode == 0
    return {
        "restored": restored,
        "restore_conflict": not restored,
        "pop_stdout": (pop_result.stdout or "").strip(),
        "pop_stderr": (pop_result.stderr or "").strip(),
    }


def _launch_restart_script(restart_mode: str) -> None:
    if not os.path.isfile(RESTART_SCRIPT_PATH):
        raise RuntimeError(f"Restart script not found: {RESTART_SCRIPT_PATH}")

    command = ["bash", RESTART_SCRIPT_PATH, "--no-pull", "--mode", restart_mode]
    stream_target: Any = subprocess.DEVNULL
    log_handle = None

    if UPDATE_RELOAD_LOG_PATH:
        try:
            log_parent = os.path.dirname(UPDATE_RELOAD_LOG_PATH)
            if log_parent:
                os.makedirs(log_parent, exist_ok=True)
            log_handle = open(UPDATE_RELOAD_LOG_PATH, "a", encoding="utf-8")
            stream_target = log_handle
        except OSError as exc:
            logging.warning("Unable to open update-reload log %s: %s", UPDATE_RELOAD_LOG_PATH, exc)

    try:
        subprocess.Popen(
            command,
            cwd=BASE_DIR,
            stdin=subprocess.DEVNULL,
            stdout=stream_target,
            stderr=stream_target,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        rendered = _command_for_display(command)
        raise RuntimeError(f"Failed to start restart command ({rendered}): {exc}") from exc
    finally:
        if log_handle:
            log_handle.close()


def _run_system_update_reload(payload: SystemUpdateReloadRequest, background_tasks: BackgroundTasks) -> Dict[str, Any]:
    repo_path = BASE_DIR
    if not os.path.isdir(os.path.join(repo_path, ".git")):
        raise HTTPException(status_code=500, detail=f"Fortress source is not a git repository: {repo_path}")

    stash_result: Dict[str, Any] = {
        "auto_stash": bool(payload.auto_stash),
        "used": False,
        "label": None,
        "restored": True,
        "restore_conflict": False,
    }

    if payload.auto_stash:
        if _git_has_local_changes(repo_path):
            stash_label = f"fortress-update-reload-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
            stash_push_result = _run_local_checked(
                ["git", "stash", "push", "--include-untracked", "--message", stash_label],
                cwd=repo_path,
            )
            stash_stdout = (stash_push_result.stdout or "").strip()
            stash_stderr = (stash_push_result.stderr or "").strip()
            stash_created = "No local changes to save" not in f"{stash_stdout}\n{stash_stderr}"
            stash_result.update(
                {
                    "used": stash_created,
                    "label": stash_label if stash_created else None,
                    "push_stdout": stash_stdout,
                    "push_stderr": stash_stderr,
                }
            )
    elif _git_has_uncommitted_changes(repo_path):
        raise HTTPException(
            status_code=409,
            detail="Working tree has uncommitted changes; commit or stash before update-reload",
        )

    try:
        before_commit = _git_head_commit(repo_path)
        pull_result = pull_update(repo_path, UPDATE_POLICY)
        after_commit = _git_head_commit(repo_path)
        updated = before_commit != after_commit

        migrations_result: Dict[str, Any] = {"skipped": True, "reason": "no_updates"}
        if updated:
            if payload.apply_migrations:
                migration_status = MIGRATION_ENGINE.status()
                if migration_status.get("pending"):
                    migrations_result = MIGRATION_ENGINE.apply()
                else:
                    migrations_result = {"skipped": True, "reason": "no_pending"}
            else:
                migrations_result = {"skipped": True, "reason": "disabled"}
    except Exception as exc:
        if stash_result["used"]:
            restored = _restore_stashed_changes(repo_path)
            stash_result.update(restored)
            if restored.get("restore_conflict"):
                raise RuntimeError(
                    f"{exc}; auto-stashed changes could not be restored cleanly (git stash pop reported conflicts)"
                ) from exc
        raise

    if stash_result["used"]:
        stash_result.update(_restore_stashed_changes(repo_path))

    reload_result: Dict[str, Any] = {"scheduled": False, "mode": payload.restart_mode}
    if updated:
        if stash_result.get("restore_conflict"):
            reload_result = {
                "scheduled": False,
                "mode": payload.restart_mode,
                "reason": "stash_restore_conflict",
            }
        else:
            if not os.path.isfile(RESTART_SCRIPT_PATH):
                raise RuntimeError(f"Restart script not found: {RESTART_SCRIPT_PATH}")
            background_tasks.add_task(_launch_restart_script, payload.restart_mode)
            reload_result = {"scheduled": True, "mode": payload.restart_mode}

    message = "Update pulled; migrations handled and reload scheduled." if updated else "Already up to date."
    if stash_result.get("restore_conflict"):
        message = (
            "Update pulled, but local changes could not be restored cleanly after auto-stash; "
            "resolve conflicts and apply the stash manually."
        )

    return {
        "message": message,
        "updated": updated,
        "before_commit": before_commit,
        "after_commit": after_commit,
        "git": {
            "command": ["git", "fetch"] if UPDATE_POLICY.enforced else ["git", "pull", "--ff-only"],
            "stdout": pull_result["stdout"],
            "stderr": pull_result["stderr"],
        },
        "policy": pull_result["policy"],
        "verified": pull_result["verified"],
        "migrations": migrations_result,
        "reload": reload_result,
        "stash": stash_result,
    }
# --- CORE LOGIC ---

app.include_router(
    build_container_router(
        authorize,
        audit_api,
        sanitize_payload,
        lambda: SHARED_STORAGE_DIR,
        POPULAR_IMAGES_DB,
        lambda: CONTAINER_ACCOUNT_LOCKS_DIR,
    )
)

def _filter_status_containers(raw: Any, auth_context: Dict[str, Any]) -> Any:
    """Restrict `lxc list` JSON to the token's allowed_containers (empty/null scope = unrestricted).

    Keeps the response shape (a JSON string). If the output cannot be parsed, a scoped token gets "[]"
    rather than unfiltered data.
    """
    allowed = auth_context.get("allowed_containers")
    if not allowed:
        return raw
    try:
        entries = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return "[]"
    if not isinstance(entries, list):
        return "[]"
    filtered = [entry for entry in entries if isinstance(entry, dict) and entry.get("name") in allowed]
    return json.dumps(filtered)


@app.get("/status", dependencies=[])
def system_status(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("status", "read_status", x_api_key, x_user_token)
    # Check RAM, Disk, and Load
    ram = run_command(["free", "-h"])
    disk = run_command(["df", "-h"])
    containers = _filter_status_containers(run_command(["lxc", "list", "--format", "json"]), auth_context)
    audit_api("status", details={
        "ram_head": ram.splitlines()[0] if ram else "",
        "disk_head": disk.splitlines()[0] if disk else "",
        "scoped": bool(auth_context.get("allowed_containers")),
    })
    user = auth_context["user_record"]
    package_inventory = "none"
    if has_permission(auth_context, "package_read"):
        package_inventory = "containers" if auth_context.get("allowed_containers") else "host_and_containers"
    return {
        "status": "operational", "ram": ram, "disk": disk, "containers": containers,
        "credential": {
            "type": "delegated" if user is not None else "master",
            "expires_at": format_expiry(parse_expiry(user.get("expires_at"))) if user is not None else None,
            "can_list_tokens": has_permission(auth_context, "api_user_admin") and not auth_context.get("allowed_containers"),
            "can_read_upgrade_history": has_permission(auth_context, "upgrade_history_read")
            and not auth_context.get("allowed_containers"),
            "can_read_proxy_inventory": has_permission(auth_context, "connectivity_read"),
            "can_read_shared_mounts": has_permission(auth_context, "shared_mount_read"),
            "can_manage_shared_mounts": has_permission(auth_context, "connectivity")
            and not auth_context.get("allowed_containers"),
            "can_read_container_accounts": has_permission(auth_context, "user_inventory_read"),
            "can_manage_container_accounts": has_permission(auth_context, "user_management"),
            "can_read_terminal_recordings": has_permission(auth_context, TERMINAL_RECORDING_PERMISSION),
            "package_inventory": package_inventory,
        },
    }

@app.get("/monitoring/resources")
def monitoring_resources(
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
    host_memory_threshold: float = DEFAULT_HOST_THRESHOLDS["memory_percent"],
    host_disk_threshold: float = DEFAULT_HOST_THRESHOLDS["disk_percent"],
    host_load_threshold: float = DEFAULT_HOST_THRESHOLDS["load_per_cpu"],
    container_memory_threshold: float = DEFAULT_CONTAINER_THRESHOLDS["memory_percent"],
    container_disk_threshold: float = DEFAULT_CONTAINER_THRESHOLDS["disk_percent"],
    container_process_threshold: int = DEFAULT_CONTAINER_THRESHOLDS["process_count"],
    container_memory_absolute_mb: int = int(DEFAULT_CONTAINER_THRESHOLDS["memory_absolute_bytes"] / (1024 * 1024)),
    container_disk_absolute_gb: int = int(DEFAULT_CONTAINER_THRESHOLDS["disk_absolute_bytes"] / (1024 * 1024 * 1024)),
    history_limit: int = DEFAULT_HISTORY_LIMIT,
    anomaly_baseline_samples: int = DEFAULT_BASELINE_SAMPLES,
    anomaly_host_cpu_multiplier: float = DEFAULT_ANOMALY_THRESHOLDS["host_cpu"]["multiplier"],
    anomaly_host_cpu_min_percent: float = DEFAULT_ANOMALY_THRESHOLDS["host_cpu"]["min_usage_percent"],
    anomaly_host_network_multiplier: float = DEFAULT_ANOMALY_THRESHOLDS["host_network"]["multiplier"],
    anomaly_host_network_min_bytes_per_sec: int = int(DEFAULT_ANOMALY_THRESHOLDS["host_network"]["min_bytes_per_sec"]),
    anomaly_container_cpu_multiplier: float = DEFAULT_ANOMALY_THRESHOLDS["container_cpu"]["multiplier"],
    anomaly_container_cpu_min_cores: float = DEFAULT_ANOMALY_THRESHOLDS["container_cpu"]["min_cores"],
    anomaly_container_network_multiplier: float = DEFAULT_ANOMALY_THRESHOLDS["container_network"]["multiplier"],
    anomaly_container_network_min_bytes_per_sec: int = int(DEFAULT_ANOMALY_THRESHOLDS["container_network"]["min_bytes_per_sec"]),
    include_history: bool = False,
    history_samples: int = 12,
):
    auth_context = authorize("monitoring_resources", "read_status", x_api_key, x_user_token)
    host_thresholds = {
        "memory_percent": host_memory_threshold,
        "disk_percent": host_disk_threshold,
        "load_per_cpu": host_load_threshold,
    }
    container_thresholds = {
        "memory_percent": container_memory_threshold,
        "disk_percent": container_disk_threshold,
        "process_count": container_process_threshold,
        "memory_absolute_bytes": max(container_memory_absolute_mb, 0) * 1024 * 1024,
        "disk_absolute_bytes": max(container_disk_absolute_gb, 0) * 1024 * 1024 * 1024,
    }
    anomaly_thresholds = {
        "host_cpu": {
            "multiplier": max(anomaly_host_cpu_multiplier, 0.0),
            "min_usage_percent": max(anomaly_host_cpu_min_percent, 0.0),
        },
        "host_network": {
            "multiplier": max(anomaly_host_network_multiplier, 0.0),
            "min_bytes_per_sec": max(anomaly_host_network_min_bytes_per_sec, 0),
        },
        "container_cpu": {
            "multiplier": max(anomaly_container_cpu_multiplier, 0.0),
            "min_cores": max(anomaly_container_cpu_min_cores, 0.0),
        },
        "container_network": {
            "multiplier": max(anomaly_container_network_multiplier, 0.0),
            "min_bytes_per_sec": max(anomaly_container_network_min_bytes_per_sec, 0),
        },
    }
    snapshot = gather_resource_snapshot(host_thresholds, container_thresholds)
    snapshot = record_resource_snapshot(
        snapshot,
        MONITORING_HISTORY_DB,
        history_limit=max(history_limit, 0),
        baseline_samples=max(anomaly_baseline_samples, 0),
        anomaly_thresholds=anomaly_thresholds,
    )
    if include_history:
        try:
            history = load_json(MONITORING_HISTORY_DB, default=[], label="Monitoring history")
            if isinstance(history, list) and history_samples > 0:
                snapshot["history_samples"] = history[-max(1, history_samples) :]
        except Exception:
            snapshot["history_samples"] = []
    allowed = auth_context.get("allowed_containers")
    if allowed:
        snapshot = scope_resource_snapshot(snapshot, set(allowed))
    else:
        snapshot["scheduled_tls_renewal"] = command_logger.scheduled_tls_renewal()
        snapshot["scheduled_host_backup"] = command_logger.scheduled_host_backup(HOST_BACKUP_MAX_AGE_HOURS)
        snapshot["audit_export"] = audit_export_report(AUDIT_EXPORT_DB, AUDIT_EXPORT_MAX_AGE_MINUTES)
        snapshot["alert_webhook"] = {"configured": ALERT_WEBHOOK is not None, **alert_store.summary()}
    permissions = auth_context["permissions"]
    if RECIPE_HEALTH_ALERT_FAILURE_STREAK and ("recipes_apply" in permissions or "*" in permissions):
        snapshot["recipe_health_alerts"] = recipe_health_failure_alerts(
            _load_recipe_health_history_store()["entries"], RECIPE_HEALTH_ALERT_FAILURE_STREAK, allowed,
        )
    alert_summary = {
        "host_alerts": len(snapshot.get("alerts", {}).get("host", [])),
        "containers": {name: len(alerts) for name, alerts in snapshot.get("alerts", {}).get("containers", {}).items()},
    }
    audit_api("monitoring_resources", details=alert_summary)
    return snapshot

@app.post("/routing/add")
def add_domain_routing(route: DomainRoute, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("routing_add", "manage_routing", x_api_key, x_user_token, containers=route.container_name)
    if route.tls and route.tls.challenge == "dns-01":
        # The DNS credential can validate any name in its zone, including names that point elsewhere.
        authorize("routing_add", "tls_dns_issue", x_api_key, x_user_token, containers=route.container_name)
        if route.tls.mode != "letsencrypt":
            raise HTTPException(status_code=400, detail="challenge applies only to tls.mode=letsencrypt")
    try:
        with json_store_lock(ROUTING_DB):
            return _add_domain_routing(route, auth_context)
    except Exception as exc:
        # The command events under the same request ID show which program failed.
        audit_api("routing_add", target=route.domain, details={
            "container": route.container_name,
            "listen": f"{route.listen_address}:{route.listen_port}",
            "tls": bool(route.tls),
            "tls_mode": route.tls.mode if route.tls else None,
            "challenge": route.tls.challenge if route.tls and route.tls.mode == "letsencrypt" else None,
            "status_code": exc.status_code if isinstance(exc, HTTPException) else 500,
        }, status="error")
        raise


def _add_domain_routing(route: DomainRoute, auth_context: Dict[str, Any]):
    validate_domain(route.domain)
    normalized_domains = normalize_domains(route.domain, route.domains)
    domain_aliases = [name for name in normalized_domains if name != route.domain]
    routes = load_routes()
    existing = routes.get(route.domain)
    if existing is not None:
        enforce_container_scope(auth_context, existing.get("container_name") or "")
    conflicts = find_domain_conflicts(normalized_domains, routes, ignore_domain=route.domain)
    if conflicts:
        raise HTTPException(status_code=409, detail={"message": "Routing domain conflict detected", "conflicts": conflicts})
    validate_port(route.container_port, "container_port")
    validate_port(route.listen_port, "listen_port")
    tls_payload = None
    tls_mode = None
    ip = get_container_ip(route.container_name, route.container_interface)
    previous_config = _read_nginx_config(route.domain)
    if route.tls:
        tls_mode = route.tls.mode
        validate_port(route.tls.listen_port, "tls.listen_port")
        if route.tls.listen_port == route.listen_port:
            raise HTTPException(status_code=400, detail="TLS listen_port must differ from listen_port")
        if route.tls.mode == "manual":
            if not route.tls.cert_path or not route.tls.key_path:
                raise HTTPException(status_code=400, detail="TLS cert_path and key_path are required")
            validate_tls_paths(route.tls.cert_path, route.tls.key_path, route.tls.chain_path)
            tls_payload = route.tls.dict()
        elif route.tls.mode == "letsencrypt":
            dns_challenge = ACME_DNS_CHALLENGE if route.tls.challenge == "dns-01" else None
            cert_name = route.tls.cert_name or default_certificate_name(route.domain)
            needs_bootstrap = False
            if dns_challenge is None:
                ensure_acme_challenge_dir(ACME_CHALLENGE_DIR)
                cert_paths = build_certificate_paths(cert_name)
                cert_ready = os.path.isfile(cert_paths["cert_path"]) and os.path.isfile(cert_paths["key_path"])
                needs_bootstrap = (not cert_ready) or (previous_config is None) or ("/.well-known/acme-challenge/" not in previous_config)
            if needs_bootstrap:
                bootstrap_content = build_nginx_proxy_config(
                    domain=route.domain,
                    domains=domain_aliases,
                    listen_address=route.listen_address,
                    listen_port=route.listen_port,
                    upstream_host=ip,
                    upstream_port=route.container_port,
                    tls=None,
                    acme_challenge_dir=ACME_CHALLENGE_DIR,
                )
                _apply_nginx_config(route.domain, bootstrap_content, previous_config)
            try:
                cert_paths = issue_letsencrypt_certificate(
                    normalized_domains,
                    route.tls.email,
                    ACME_CHALLENGE_DIR,
                    staging=route.tls.staging,
                    cert_name=cert_name,
                    dns=dns_challenge,
                )
            except Exception:
                if needs_bootstrap:
                    _restore_nginx_config(route.domain, previous_config)
                raise
            tls_payload = {
                "mode": "letsencrypt",
                "email": route.tls.email,
                "staging": route.tls.staging,
                "challenge": route.tls.challenge,
                "cert_name": cert_name,
                "cert_path": cert_paths["cert_path"],
                "key_path": cert_paths["key_path"],
                "chain_path": cert_paths.get("chain_path"),
                "listen_port": route.tls.listen_port,
                "redirect_http": route.tls.redirect_http,
            }
        else:
            raise HTTPException(status_code=400, detail="Unsupported TLS mode")

    config_content = build_nginx_proxy_config(
        domain=route.domain,
        domains=domain_aliases,
        listen_address=route.listen_address,
        listen_port=route.listen_port,
        upstream_host=ip,
        upstream_port=route.container_port,
        tls=tls_payload,
        acme_challenge_dir=ACME_CHALLENGE_DIR,
    )
    _apply_nginx_config(route.domain, config_content, previous_config)

    route_payload = route.dict()
    route_payload["domains"] = domain_aliases or None
    route_payload["tls"] = tls_payload
    update_routes(lambda current: current.update({route.domain: route_payload}))

    audit_api(
        "routing_add",
        target=route.domain,
        details={
            "container": route.container_name,
            "port": route.container_port,
            "listen": f"{route.listen_address}:{route.listen_port}",
            "interface": route.container_interface,
            "tls": bool(tls_payload),
            "tls_mode": tls_mode,
            "tls_port": route.tls.listen_port if route.tls else None,
            "domains": domain_aliases or None,
        },
    )
    return {"message": f"Routing set for {route.domain} -> {ip}"}


@app.post("/routing/refresh")
def refresh_domain_routing(
    domain: Optional[str] = None,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("routing_refresh", "manage_routing", x_api_key, x_user_token)
    with json_store_lock(ROUTING_DB):
        return _refresh_domain_routing(domain, auth_context)


def _refresh_domain_routing(domain: Optional[str], auth_context: Dict[str, Any]):
    if domain:
        validate_domain(domain)
    routes = load_routes()
    targets = {domain: routes.get(domain)} if domain else dict(routes)
    if domain and not targets.get(domain):
        audit_api("routing_refresh", target=domain, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="Route not found")
    allowed_containers = auth_context.get("allowed_containers")
    rendered = []
    for route_domain, record in targets.items():
        if not record:
            continue
        container_name = record.get("container_name")
        if allowed_containers and container_name not in allowed_containers:
            continue
        if container_name:
            enforce_container_scope(auth_context, container_name)
        normalize_domains(route_domain, record.get("domains"))
        ip = get_container_ip(container_name, record.get("container_interface", "eth0"))
        tls_payload = record.get("tls")
        config_content = build_nginx_proxy_config(
            domain=route_domain,
            domains=record.get("domains"),
            listen_address=record.get("listen_address", "0.0.0.0"),
            listen_port=record.get("listen_port", 80),
            upstream_host=ip,
            upstream_port=record.get("container_port", 80),
            tls=tls_payload,
            acme_challenge_dir=ACME_CHALLENGE_DIR,
        )
        rendered.append(
            {
                "domain": route_domain,
                "config": config_content,
                "config_path": os.path.join(NGINX_CONFIG_DIR, route_domain),
            }
        )

    if not rendered:
        return {"message": "No routes eligible for refresh.", "refreshed": []}

    backups = {}
    try:
        for item in rendered:
            config_path = item["config_path"]
            previous_config = None
            if os.path.exists(config_path):
                with open(config_path, "r") as fh:
                    previous_config = fh.read()
            backups[item["domain"]] = previous_config
            write_nginx_config(item["domain"], item["config"], NGINX_CONFIG_DIR)
            ensure_nginx_site(item["domain"], config_path, NGINX_ENABLED_DIR)
        test_nginx_config()
        reload_nginx()
    except Exception as exc:
        for item in reversed(rendered):
            if item["domain"] not in backups:
                continue
            previous_config = backups[item["domain"]]
            config_path = item["config_path"]
            if previous_config is not None:
                write_nginx_config(item["domain"], previous_config, NGINX_CONFIG_DIR)
                ensure_nginx_site(item["domain"], config_path, NGINX_ENABLED_DIR)
            else:
                remove_nginx_site(item["domain"], config_path, NGINX_ENABLED_DIR)
        audit_api(
            "routing_refresh",
            target=domain,
            details={"error": str(exc)},
            status="error",
        )
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=500, detail=str(exc))

    refreshed_domains = [item["domain"] for item in rendered]
    audit_api("routing_refresh", target=domain, details={"refreshed": refreshed_domains})
    return {"message": "Routing refreshed.", "refreshed": refreshed_domains}

@app.get("/routing")
def list_domain_routing(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("routing_list", "manage_routing", x_api_key, x_user_token)
    routes = load_routes()
    allowed_containers = auth_context.get("allowed_containers")
    response = []
    for domain, record in routes.items():
        if allowed_containers and record.get("container_name") not in allowed_containers:
            continue
        entry = dict(record)
        entry["domain"] = domain
        enabled_path = os.path.join(NGINX_ENABLED_DIR, domain)
        entry["enabled"] = os.path.exists(enabled_path)
        response.append(entry)
    audit_api("routing_list", details={"count": len(response)})
    payload = {"routes": response}
    if not allowed_containers:
        payload["scheduled_refresh"] = command_logger.scheduled_routing_refresh()
    return payload


@app.delete("/routing/{domain}")
def remove_domain_routing(domain: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("routing_remove", "manage_routing", x_api_key, x_user_token)
    with json_store_lock(ROUTING_DB):
        return _remove_domain_routing(domain, auth_context)


def _remove_domain_routing(domain: str, auth_context: Dict[str, Any]):
    validate_domain(domain)
    routes = load_routes()
    record = routes.get(domain)
    if not record:
        audit_api("routing_remove", target=domain, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="Route not found")
    if record.get("container_name"):
        enforce_container_scope(auth_context, record["container_name"])

    config_path = os.path.join(NGINX_CONFIG_DIR, domain)
    previous_config = None
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            previous_config = f.read()

    try:
        remove_nginx_site(domain, config_path, NGINX_ENABLED_DIR)
        test_nginx_config()
        reload_nginx()
    except Exception as exc:
        if previous_config is not None:
            write_nginx_config(domain, previous_config, NGINX_CONFIG_DIR)
            ensure_nginx_site(domain, config_path, NGINX_ENABLED_DIR)
        audit_api(
            "routing_remove",
            target=domain,
            details={"container": record.get("container_name"), "error": str(exc)},
            status="error",
        )
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=500, detail=str(exc))

    update_routes(lambda current: current.pop(domain, None))
    audit_api("routing_remove", target=domain, details={"container": record.get("container_name")})
    return {"message": f"Routing removed for {domain}"}


def _resolve_renewal_certificate(domain: str, auth_context: Dict[str, Any]) -> str:
    validate_domain(domain)
    entries = [(primary, record, "Route") for primary, record in load_routes().items()]
    entries.extend((site["primary_domain"], site, "Site") for site in _load_site_store().values())
    for primary, record, kind in entries:
        names = normalize_domains(primary, record.get("domains") or [])
        if not any(domains_conflict(domain, candidate) for candidate in names):
            continue
        enforce_container_scope(auth_context, record.get("container_name"))
        tls = record.get("tls") or {}
        if tls.get("mode") != "letsencrypt":
            raise HTTPException(status_code=400, detail=f"{kind} TLS mode is not letsencrypt")
        cert_name = tls.get("cert_name") or primary
        if auth_context.get("allowed_containers"):
            for other_primary, other, _ in entries:
                other_tls = other.get("tls") or {}
                if other_tls.get("mode") == "letsencrypt" and (other_tls.get("cert_name") or other_primary) == cert_name:
                    enforce_container_scope(auth_context, other.get("container_name"))
        return cert_name
    raise HTTPException(status_code=404, detail="Domain not found for TLS renewal")


def _reload_renewed_certificates(details: Dict[str, Any]) -> bool:
    """nginx keeps the certificates it read at startup until it reloads."""
    try:
        test_nginx_config()
        reload_nginx()
    except (HTTPException, OSError) as exc:
        logging.error("Could not reload nginx after a TLS renewal: %s", getattr(exc, "detail", exc))
        details["nginx_reloaded"] = False
        return False
    details["nginx_reloaded"] = True
    return True


@app.post("/tls/renew")
def renew_tls(payload: TLSRenewRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("tls_renew", "manage_routing", x_api_key, x_user_token)
    cert_name = None
    details: Dict[str, Any] = {"dry_run": payload.dry_run}
    try:
        if payload.domain:
            cert_name = _resolve_renewal_certificate(payload.domain, auth_context)
            details["domain"] = payload.domain
        elif auth_context.get("allowed_containers"):
            raise HTTPException(status_code=403, detail="TLS renewal without a domain requires unrestricted container scope")
        else:
            cert_name = payload.cert_name or None
        if cert_name:
            details["cert_name"] = cert_name
        try:
            output = renew_letsencrypt(cert_name, dry_run=payload.dry_run)
        except HTTPException:
            # Certbot can renew some certificates before it fails on another one.
            if not payload.dry_run:
                _reload_renewed_certificates(details)
            raise
        if not payload.dry_run and not _reload_renewed_certificates(details):
            raise HTTPException(
                status_code=500,
                detail="Certbot finished, but nginx could not be reloaded and may still serve the previous certificate",
            )
    except Exception as exc:
        details["status_code"] = exc.status_code if isinstance(exc, HTTPException) else 500
        audit_api("tls_renew", target=cert_name, details=details, status="error")
        raise
    audit_api("tls_renew", target=cert_name, details=details)
    response = {"message": "TLS renewal complete", "output": output}
    if cert_name:
        response["cert_name"] = cert_name
    return response

# --- API USER MANAGEMENT ---

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_api_token_expiry(expires_at: Optional[datetime], ttl_seconds: Optional[int]) -> Optional[str]:
    """Return the ISO-8601 ``expires_at`` to store, or ``None`` for a non-expiring token."""
    if expires_at is not None and ttl_seconds is not None:
        raise HTTPException(status_code=400, detail="Provide either expires_at or ttl_seconds, not both")
    now = _utcnow()
    if ttl_seconds is not None:
        return format_expiry(datetime.fromtimestamp(now.timestamp() + ttl_seconds, tz=timezone.utc))
    if expires_at is None:
        return None
    resolved = parse_expiry(expires_at)
    if resolved <= now:
        raise HTTPException(status_code=400, detail="expires_at must be in the future")
    return format_expiry(resolved)


def _present_api_user(key: str, record: Dict[str, Any]) -> Dict[str, Any]:
    payload = {
        field: record[field]
        for field in ("username", "allowed_containers", "created_at", "expires_at", "terminal_host", "terminal_container")
        if field in record
    }
    payload["permissions"] = record.get("permissions", [])
    payload["token_id"] = api_tokens.api_token_id(key)
    return payload


def _authorize_api_user_admin(endpoint: str, x_api_key: Optional[str], x_user_token: Optional[str]) -> None:
    auth_context = authorize(endpoint, "api_user_admin", x_api_key, x_user_token)
    if auth_context.get("allowed_containers"):
        audit_api(endpoint, details={"error": "unrestricted container scope required"}, status="error")
        raise HTTPException(status_code=403, detail="API user administration requires unrestricted container scope")


class _APIUserNotFound(Exception):
    pass


@app.post("/api-users")
def create_api_user(user: APIUserCreate, response: Response, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    _authorize_api_user_admin("api_user_create", x_api_key, x_user_token)
    token = secrets.token_hex(32)
    key = api_tokens.api_token_key(token)
    try:
        expires_at = _resolve_api_token_expiry(user.expires_at, user.ttl_seconds)
        terminal_host_policy = _serialize_terminal_policy(user.terminal_host, "terminal_host")
        terminal_container_policy = _serialize_terminal_policy(user.terminal_container, "terminal_container")
        record: Dict[str, Any] = {
            "username": user.username,
            "permissions": user.permissions,
            "allowed_containers": user.allowed_containers,
            "created_at": format_expiry(_utcnow()),
            "expires_at": expires_at,
        }
        if terminal_host_policy is not None:
            record["terminal_host"] = terminal_host_policy
        if terminal_container_policy is not None:
            record["terminal_container"] = terminal_container_policy

        api_tokens.insert_api_token(API_USERS_DB, token, record)
        audit_api(
            "api_user_create",
            target=user.username,
            details={
                "token_id": api_tokens.api_token_id(key),
                "permissions": user.permissions,
                "expires_at": expires_at,
                "terminal_host_policy": bool(terminal_host_policy),
                "terminal_container_policy": bool(terminal_container_policy),
            },
        )
        response.headers["Cache-Control"] = "no-store"
        return {"token": token, "user": _present_api_user(key, record)}
    except Exception as exc:
        detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
        audit_api("api_user_create", target=user.username, details={"error": detail}, status="error")
        raise

@app.get("/api-users")
def list_api_users(
    response: Response,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
    expiry_summary: bool = False,
):
    _authorize_api_user_admin("api_user_list", x_api_key, x_user_token)
    users = load_api_users()
    now = _utcnow()
    entries = []
    for key, record in users.items():
        if not isinstance(record, dict):
            continue
        if expiry_summary:
            try:
                expiry = parse_expiry(record.get("expires_at"))
                expired = expiry is not None and expiry <= now
            except (TypeError, ValueError):
                expiry = None
                expired = True
            token_id = api_tokens.api_token_id(key)
            entries.append({
                "username": record.get("username", "api-user"),
                "token_id": token_id,
                "token_hint": mask_token(token_id.removeprefix("ftu_")),
                "expires_at": format_expiry(expiry),
                "expired": expired,
            })
        else:
            entries.append({**_present_api_user(key, record), "expired": is_token_expired(record, now)})
    audit_api("api_user_list", details={"count": len(entries)})
    response.headers["Cache-Control"] = "no-store"
    return {"users": entries}

@app.put("/api-users/{token}")
def update_api_user(token: str, update: APIUserUpdate, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    _authorize_api_user_admin("api_user_update", x_api_key, x_user_token)
    audit_details: Dict[str, Any] = {}
    fields_set = update.__fields_set__
    try:
        terminal_host_policy = (
            _serialize_terminal_policy(update.terminal_host, "terminal_host") if "terminal_host" in fields_set else None
        )
        terminal_container_policy = (
            _serialize_terminal_policy(update.terminal_container, "terminal_container")
            if "terminal_container" in fields_set
            else None
        )
        expiry_change = "expires_at" in fields_set or "ttl_seconds" in fields_set
        new_expiry = (
            _resolve_api_token_expiry(
                update.expires_at if "expires_at" in fields_set else None,
                update.ttl_seconds if "ttl_seconds" in fields_set else None,
            )
            if expiry_change
            else None
        )
    except HTTPException as exc:
        audit_api("api_user_update", details={"error": exc.detail}, status="error")
        raise

    updated: Dict[str, Any] = {}

    def _mutate(users: Dict[str, Dict]) -> None:
        key = api_tokens.find_api_token_key(users, token, allow_id=True)
        record = users.get(key)
        if not isinstance(record, dict):
            raise _APIUserNotFound()
        if update.permissions is not None:
            record["permissions"] = update.permissions
            audit_details["permissions"] = update.permissions
        if update.allowed_containers is not None:
            record["allowed_containers"] = update.allowed_containers
            audit_details["allowed_containers"] = update.allowed_containers
        if "terminal_host" in fields_set:
            if terminal_host_policy is None:
                record.pop("terminal_host", None)
                audit_details["terminal_host"] = "removed"
            else:
                record["terminal_host"] = terminal_host_policy
                audit_details["terminal_host"] = "updated"
        if "terminal_container" in fields_set:
            if terminal_container_policy is None:
                record.pop("terminal_container", None)
                audit_details["terminal_container"] = "removed"
            else:
                record["terminal_container"] = terminal_container_policy
                audit_details["terminal_container"] = "updated"
        if expiry_change:
            record["expires_at"] = new_expiry
            audit_details["expires_at"] = new_expiry
        updated.update(_present_api_user(key, record))

    try:
        update_api_users(_mutate)
    except _APIUserNotFound:
        audit_api("api_user_update", details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="API user token not found")
    except Exception:
        audit_api("api_user_update", details={"error": "API user store write failed"}, status="error")
        raise
    audit_api("api_user_update", target=updated["token_id"], details=audit_details)
    return {"message": "API user updated", "user": updated}

@app.delete("/api-users/{token}")
def delete_api_user(token: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    _authorize_api_user_admin("api_user_delete", x_api_key, x_user_token)
    removed: Dict[str, Any] = {}

    def _mutate(users: Dict[str, Dict]) -> None:
        key = api_tokens.find_api_token_key(users, token, allow_id=True)
        if not isinstance(users.get(key), dict):
            raise _APIUserNotFound()
        removed.update(_present_api_user(key, users.pop(key)))

    try:
        update_api_users(_mutate)
    except _APIUserNotFound:
        audit_api("api_user_delete", details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="API user token not found")
    except Exception:
        audit_api("api_user_delete", details={"error": "API user store write failed"}, status="error")
        raise
    audit_api("api_user_delete", target=removed["token_id"], details={"username": removed.get("username")})
    return {"message": f"API user {removed.get('username')} removed"}

# --- TERMINAL SESSION MANAGEMENT ---

def _prune_terminal_recordings() -> None:
    for item in terminal_recordings.prune(terminal_manager.active_recordings()):
        command_logger.log(
            "system", "terminal_recordings", "internal", "terminal_recording_expired",
            item.get("container_name") or "host", {"recording_id": item["id"], "sha256": item.get("sha256")},
        )


def _start_terminal_recording(auth_context: Dict[str, Any], details: Dict[str, Any], cols: int, rows: int) -> Recording:
    request_id = get_request_context().get("request_id")
    actor = auth_context.get("actor", "unknown")
    place = details["container_name"] or "host"

    def on_alert(recording: Dict[str, Any], rule: str) -> None:
        command_logger.log(
            actor, "terminal_recording", "internal", "terminal_alert", place,
            {"recording_id": recording["id"], "type": rule, "os_user": details["os_user"]}, "warning", request_id,
        )
        if ALERT_WEBHOOK is None:
            return
        event = {
            "event": "terminal.suspicious_command", "scope": details["target"],
            **({"container_name": details["container_name"]} if details["container_name"] else {}),
            "type": rule, "recording_id": recording["id"], "actor": actor, "os_user": details["os_user"],
            "occurred_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        try:
            alert_store.enqueue(event, f"terminal:{recording['id']}:{rule}", actor, request_id)
            # This runs while the session is locked, so leave the delivery to the background thread.
            alert_store.retry_in_background(ALERT_WEBHOOK, audit_delivery(command_logger, "alert_webhook_task"))
        except OSError as exc:
            logging.error("Could not queue a terminal alert: %s", exc)

    def on_close(recording: Dict[str, Any]) -> None:
        # The register can leave the host, so the hash there shows whether the recording was changed later.
        command_logger.log(
            actor, "terminal_recording", "internal", "terminal_recording", place,
            {"recording_id": recording["id"], "os_user": details["os_user"], "alerts": recording["alerts"],
             **{key: recording[key] for key in ("sha256", "bytes", "duration_seconds", "redactions", "end_reason")}},
            "error" if recording["end_reason"] == "recording_failed" else "success", request_id,
        )

    try:
        _prune_terminal_recordings()
        return terminal_recordings.start(
            {"actor": actor, "request_id": request_id, **details}, cols, rows, on_alert=on_alert, on_close=on_close,
        )
    except OSError as exc:
        logging.error("Could not start a terminal recording: %s", exc)
        raise HTTPException(status_code=503, detail="This terminal session must be recorded, but recording is unavailable")


@app.post("/terminal/sessions")
def create_terminal_session(
    payload: TerminalSessionCreateRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("terminal_session_create", None, x_api_key, x_user_token)
    target = payload.target
    container_name = payload.container_name.strip() if payload.container_name else None
    _require_terminal_permission(auth_context, target, container_name)
    policy = _resolve_terminal_policy(auth_context, target)
    os_user = _resolve_terminal_os_user(
        auth_context,
        target=target,
        requested_os_user=payload.requested_os_user,
        policy=policy,
    )
    requested_shell = payload.shell.strip() if payload.shell else policy.get("default_shell", "/bin/bash")
    shell = terminal_manager.validate_shell(requested_shell, policy.get("allowed_shells"))
    owner_id = _terminal_owner_id(auth_context)

    if target == "container" and not container_name:
        raise HTTPException(status_code=400, detail="container_name is required when target=container")
    details = {"target": target, "os_user": os_user, "shell": shell, "cols": payload.cols, "rows": payload.rows}
    options = {
        "owner_id": owner_id, "actor": auth_context.get("actor", "unknown"), "os_user": os_user, "shell": shell,
        "cols": payload.cols, "rows": payload.rows, "policy_shells": policy.get("allowed_shells"),
    }
    recording = None
    try:
        if TERMINAL_RECORDING_ALL or policy["record_sessions"]:
            recording = _start_terminal_recording(
                auth_context,
                {"target": target, "container_name": container_name if target == "container" else None,
                 "os_user": os_user, "shell": shell},
                payload.cols, payload.rows,
            )
        if target == "host":
            session = terminal_manager.create_host_session(**options, cwd=payload.cwd, recording=recording)
        else:
            session = terminal_manager.create_container_session(
                **options, container_name=container_name, recording=recording,
            )
    except Exception as exc:
        if recording:
            recording.discard()
        audit_api(
            "terminal_session_create", target=container_name or "host",
            details={**details, "status_code": getattr(exc, "status_code", 500)}, status="error",
        )
        raise
    if recording:
        details["recording_id"] = session["recording_id"]

    audit_api("terminal_session_create", target=container_name or "host", details=details)
    return {"session": session}


@app.get("/terminal/sessions/{session_id}/output")
def read_terminal_session_output(
    session_id: str,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    _, owner_id, allow_any, _ = _authorize_terminal_session_access(
        "terminal_session_output",
        session_id,
        x_api_key,
        x_user_token,
    )
    result = terminal_manager.read(session_id, owner_id, allow_any=allow_any)
    output_bytes = result.get("output") or b""
    output_b64 = base64.b64encode(output_bytes).decode("ascii") if output_bytes else ""
    return {
        "session_id": session_id,
        "output_b64": output_b64,
        "running": bool(result.get("running")),
        "exit_code": result.get("exit_code"),
    }


@app.websocket("/terminal/sessions/{session_id}/stream")
async def stream_terminal_session(websocket: WebSocket, session_id: str):
    """Carry output, input, and resizes over one connection. The HTTP routes keep working as the fallback."""
    metadata: Dict[str, Any] = {}

    def check() -> Tuple[str, bool]:
        _, owner_id, allow_any, described = _authorize_terminal_session_access(
            "terminal_session_stream", session_id,
            websocket.headers.get("x-api-key"), websocket.headers.get("x-user-token"),
        )
        metadata.update(described)
        return owner_id, allow_any

    try:
        access = await run_in_threadpool(check)
    except HTTPException as exc:
        await websocket.send_denial_response(JSONResponse({"detail": exc.detail}, exc.status_code, exc.headers))
        return
    await websocket.accept()
    result = await TerminalStream(websocket, terminal_manager, session_id, check, access).run()
    await run_in_threadpool(
        audit_api, "terminal_session_stream", metadata.get("container_name") or "host",
        {**result, "recording_id": metadata.get("recording_id")}, "error" if "status_code" in result else "success",
    )


@app.post("/terminal/sessions/{session_id}/input")
def write_terminal_session_input(
    session_id: str,
    payload: TerminalSessionInputRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    _, owner_id, allow_any, _ = _authorize_terminal_session_access(
        "terminal_session_input",
        session_id,
        x_api_key,
        x_user_token,
    )
    try:
        raw = base64.b64decode(payload.data_b64.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(status_code=400, detail="data_b64 must be valid base64")
    result = terminal_manager.write(session_id, owner_id, raw, allow_any=allow_any)
    return {
        "session_id": session_id,
        "written": int(result.get("written", 0)),
    }


@app.post("/terminal/sessions/{session_id}/resize")
def resize_terminal_session(
    session_id: str,
    payload: TerminalSessionResizeRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    _, owner_id, allow_any, _ = _authorize_terminal_session_access(
        "terminal_session_resize",
        session_id,
        x_api_key,
        x_user_token,
    )
    result = terminal_manager.resize(
        session_id,
        owner_id,
        payload.cols,
        payload.rows,
        allow_any=allow_any,
    )
    return result


@app.delete("/terminal/sessions/{session_id}")
def close_terminal_session(
    session_id: str,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    _, owner_id, allow_any, metadata = _authorize_terminal_session_access(
        "terminal_session_close",
        session_id,
        x_api_key,
        x_user_token,
    )
    result = terminal_manager.close(session_id, owner_id, allow_any=allow_any)
    audit_api(
        "terminal_session_close",
        target=metadata.get("container_name") or "host",
        details={
            "target": metadata.get("target"),
            "os_user": metadata.get("os_user"),
            "shell": metadata.get("shell"),
            "exit_code": result.get("exit_code"),
            "input_bytes": result.get("input_bytes"),
            "output_bytes": result.get("output_bytes"),
            "closed_reason": result.get("closed_reason"),
        },
    )
    return {"message": "Terminal session closed", "session": result}


@app.get("/terminal/recordings")
def list_terminal_recordings(
    container_name: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=500),
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize(
        "terminal_recording_list", TERMINAL_RECORDING_PERMISSION, x_api_key, x_user_token, containers=container_name,
    )
    _prune_terminal_recordings()
    allowed = auth_context.get("allowed_containers")
    recordings = [
        item for item in terminal_recordings.list(terminal_manager.active_recordings())
        if (not container_name or item.get("container_name") == container_name)
        and (not allowed or item.get("container_name") in allowed)
    ]
    audit_api("terminal_recording_list", target=container_name, details={"count": len(recordings)})
    return {"recordings": recordings[:limit], "total": len(recordings)}


@app.get("/terminal/recordings/{recording_id}/cast")
def read_terminal_recording(
    recording_id: str,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("terminal_recording_read", TERMINAL_RECORDING_PERMISSION, x_api_key, x_user_token)
    details: Dict[str, Any] = {}
    try:
        recording = terminal_recordings.get(recording_id, terminal_manager.active_recordings())
        if recording is None:
            raise HTTPException(status_code=404, detail="Terminal recording not found")
        details = {"recording_id": recording["id"], "actor": recording.get("actor")}
        if recording.get("container_name"):
            enforce_container_scope(auth_context, recording["container_name"])
        elif auth_context.get("allowed_containers"):
            raise HTTPException(status_code=403, detail="Host recordings require unrestricted container scope")
        try:
            source = terminal_recordings.cast_path(recording["id"]).open("rb")
        except OSError:
            raise HTTPException(status_code=404, detail="Terminal recording not found")
    except HTTPException as exc:
        audit_api("terminal_recording_read", details={**details, "status_code": exc.status_code}, status="error")
        raise
    audit_api("terminal_recording_read", target=recording.get("container_name") or "host", details=details)
    # A live recording keeps growing. Send what it holds now.
    size = os.fstat(source.fileno()).st_size

    def chunks():
        remaining = size
        with source:
            while remaining:
                data = source.read(min(65536, remaining))
                if not data:
                    return
                remaining -= len(data)
                yield data

    return StreamingResponse(chunks(), media_type="application/x-asciicast", headers={
        "Content-Disposition": f'attachment; filename="{recording["id"]}.cast"', "X-Content-Type-Options": "nosniff",
    })

# --- FIREWALL MANAGEMENT ---

@app.post("/firewall/open")
def open_firewall(rule: FirewallRule, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("firewall_open", "firewall_admin", x_api_key, x_user_token)
    try:
        apply_firewall_rule(rule.port, rule.protocol, rule.source, allow=True)
        audit_api("firewall_open", target=f"{rule.port}/{rule.protocol}", details={"source": rule.source})
    except Exception as exc:
        audit_api("firewall_open", target=f"{rule.port}/{rule.protocol}", details={"error": str(exc)}, status="error")
        raise
    return {"message": f"Firewall opened for port {rule.port}/{rule.protocol}"}

@app.post("/firewall/close")
def close_firewall(rule: FirewallRule, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("firewall_close", "firewall_admin", x_api_key, x_user_token)
    try:
        apply_firewall_rule(rule.port, rule.protocol, rule.source, allow=False)
        audit_api("firewall_close", target=f"{rule.port}/{rule.protocol}", details={"source": rule.source})
    except Exception as exc:
        audit_api("firewall_close", target=f"{rule.port}/{rule.protocol}", details={"error": str(exc)}, status="error")
        raise
    return {"message": f"Firewall closing rule applied for port {rule.port}/{rule.protocol}"}

@app.get("/firewall/status")
def firewall_status(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("firewall_status", "firewall_admin", x_api_key, x_user_token)
    status = get_firewall_status()
    try:
        policy = DdosPolicyRequest.parse_obj(get_ddos_policy(FIREWALL_DDOS_POLICY_PATH)).dict()
    except (OSError, ValueError):
        policy = None
    connlimit = inspect_connlimit_policy(policy)
    audit_api("firewall_status", details={
        "backend": status.get("backend"),
        "active": status.get("active"),
        "connlimit_status": connlimit["status"],
        "connlimit_backend": connlimit["preferred_backend"],
    })
    return {**status, "connlimit": connlimit}

@app.get("/firewall/rules")
def firewall_rules(
    port: Optional[int] = None,
    protocol: Optional[str] = None,
    source: Optional[str] = None,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    authorize("firewall_rules", "firewall_admin", x_api_key, x_user_token)
    rules = list_firewall_rules()
    if port is not None:
        rules = [rule for rule in rules if rule.get("port") == port]
    if protocol:
        rules = [rule for rule in rules if rule.get("protocol") == protocol]
    if source:
        rules = [rule for rule in rules if rule.get("source") == source]
    audit_api("firewall_rules", details={"count": len(rules)})
    backend = get_firewall_status().get("backend")
    return {"backend": backend, "rules": rules}

@app.post("/firewall/rules/apply")
def firewall_rules_apply(
    payload: FirewallRulesApplyRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    authorize("firewall_rules_apply", "firewall_admin", x_api_key, x_user_token)
    rules = [rule.dict() for rule in payload.rules]
    try:
        result = apply_firewall_rules(rules, payload.mode, payload.dry_run, FIREWALL_ROLLBACK_DIR)
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {"error": str(exc.detail)}
        audit_api(
            "firewall_rules_apply",
            details={
                "mode": payload.mode,
                "dry_run": payload.dry_run,
                "error": detail.get("error"),
                "reverted": detail.get("reverted"),
                "revert_errors": len(detail.get("revert_errors") or []),
            },
            status="error",
        )
        raise
    audit_api(
        "firewall_rules_apply",
        details={
            "mode": payload.mode,
            "dry_run": payload.dry_run,
            "applied": result.get("applied"),
            "rollback_id": result.get("rollback_id"),
        },
    )
    backend = get_firewall_status().get("backend")
    return {
        "message": "Firewall rules applied",
        "backend": backend,
        "applied_count": result.get("applied"),
        "skipped_count": result.get("skipped"),
        "rollback_id": result.get("rollback_id"),
        "dry_run": payload.dry_run,
    }

@app.post("/firewall/rules/diff")
def firewall_rules_diff(
    payload: FirewallRulesDiffRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    authorize("firewall_rules_diff", "firewall_admin", x_api_key, x_user_token)
    current = list_firewall_rules()
    baseline = payload.baseline if isinstance(payload.baseline, list) else []

    def normalize(rule: Dict[str, Any]) -> tuple:
        return (
            rule.get("port"),
            (rule.get("protocol") or "tcp").lower(),
            rule.get("source") or None,
            rule.get("action") or "allow",
            rule.get("direction") or "in",
        )

    current_set = {normalize(rule) for rule in current}
    baseline_set = {normalize(rule) for rule in baseline}
    added = [rule for rule in current if normalize(rule) not in baseline_set]
    removed = [rule for rule in baseline if normalize(rule) not in current_set]
    audit_api("firewall_rules_diff", details={"current": len(current), "added": len(added), "removed": len(removed)})
    return {"current": current, "added": added, "removed": removed}

@app.post("/firewall/rollback")
def firewall_rollback(
    payload: FirewallRollbackRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    authorize("firewall_rollback", "firewall_admin", x_api_key, x_user_token)
    rollback_path = os.path.join(FIREWALL_ROLLBACK_DIR, f"{payload.rollback_id}.json")
    rollback_firewall_rules(rollback_path, payload.dry_run)
    audit_api("firewall_rollback", details={"rollback_id": payload.rollback_id, "dry_run": payload.dry_run})
    return {"message": "Firewall rollback complete"}

@app.get("/firewall/ddos")
def firewall_ddos_status(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("firewall_ddos_status", "firewall_admin", x_api_key, x_user_token)
    policy = get_ddos_policy(FIREWALL_DDOS_POLICY_PATH)
    audit_api("firewall_ddos_status", details={"enabled": policy.get("enabled")})
    return {"policy": policy, "effective_rules": [], "warnings": []}

@app.put("/firewall/ddos")
def firewall_ddos_update(
    payload: DdosPolicyRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    authorize("firewall_ddos_update", "firewall_admin", x_api_key, x_user_token)
    policy = payload.dict()
    dry_run = bool(policy.pop("dry_run", False))
    effective_rules: List[str] = []
    warnings: List[str] = []
    if dry_run:
        if policy.get("conn_limit"):
            if policy.get("protocol", "tcp") != "tcp":
                warnings.append("conn_limit only supported for tcp")
            else:
                conn_backend = detect_connlimit_backend()
                if conn_backend is None:
                    warnings.append("conn_limit requires iptables or nftables")
                else:
                    effective_rules.append(f"conn_limit backend {conn_backend}")
        if policy.get("rate_limit_per_sec"):
            effective_rules.append("rate_limit enabled")
    else:
        with json_store_lock(FIREWALL_DDOS_POLICY_PATH):
            existing = get_ddos_policy(FIREWALL_DDOS_POLICY_PATH)
            remove_ddos_policy(existing)
            effective_rules, warnings = apply_ddos_policy(policy)
            update_ddos_policy(policy, FIREWALL_DDOS_POLICY_PATH)
    audit_api(
        "firewall_ddos_update",
        details={"enabled": policy.get("enabled"), "dry_run": dry_run, "warnings": warnings},
    )
    return {"policy": policy, "effective_rules": effective_rules, "warnings": warnings}

# --- PACKAGE MANAGEMENT ---

@app.get("/packages/installed")
def installed_packages(
    response: Response,
    container_name: Optional[str] = None,
    search: str = Query(default="", max_length=128),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=20, ge=1, le=100),
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("packages_installed", "package_read", x_api_key, x_user_token, containers=container_name)
    if container_name is None:
        if auth_context.get("allowed_containers"):
            raise HTTPException(status_code=403, detail="Host package inventory requires unrestricted container scope")
    elif not CONTAINER_NAME_PATTERN.fullmatch(container_name):
        raise HTTPException(status_code=400, detail="Invalid container name")

    manager, packages = list_installed_packages(container_name)
    if search:
        needle = search.casefold()
        packages = [package for package in packages if needle in package["name"].casefold()]
    audit_api("packages_installed", target=container_name or "host", details={"manager": manager, "matches": len(packages)})
    response.headers["Cache-Control"] = "no-store"
    return {
        "container_name": container_name,
        "manager": manager,
        "total": len(packages),
        "packages": packages[offset:offset + limit],
    }


@app.post("/packages/install")
def install_packages(request: PackageInstallRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("packages_install", "package_manage", x_api_key, x_user_token, containers=request.container_name)
    ensure_packages_list(request.packages)
    manager = detect_package_manager(request.container_name)
    if request.update_index:
        update_package_index(manager, request.container_name)
    if manager == "apt":
        cmd = ["apt-get", "install", "-y"] + request.packages
    elif manager == "dnf":
        cmd = ["dnf", "install", "-y"] + request.packages
    else:
        cmd = ["yum", "install", "-y"] + request.packages
    try:
        run_package_command(cmd, request.container_name)
        audit_api("packages_install", target=request.container_name or "host", details={"packages": request.packages, "manager": manager})
    except Exception as exc:
        audit_api("packages_install", target=request.container_name or "host", details={"error": str(exc)}, status="error")
        raise
    return {"message": f"Installed packages: {', '.join(request.packages)}"}

@app.post("/packages/remove")
def remove_packages(request: PackageRemoveRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("packages_remove", "package_manage", x_api_key, x_user_token, containers=request.container_name)
    ensure_packages_list(request.packages)
    manager = detect_package_manager(request.container_name)
    if manager == "apt":
        cmd = ["apt-get", "remove", "-y"] + request.packages
    elif manager == "dnf":
        cmd = ["dnf", "remove", "-y"] + request.packages
    else:
        cmd = ["yum", "remove", "-y"] + request.packages
    try:
        run_package_command(cmd, request.container_name)
        audit_api("packages_remove", target=request.container_name or "host", details={"packages": request.packages, "manager": manager})
    except Exception as exc:
        audit_api("packages_remove", target=request.container_name or "host", details={"error": str(exc)}, status="error")
        raise
    return {"message": f"Removed packages: {', '.join(request.packages)}"}

@app.post("/packages/update")
def update_packages(request: PackageUpdateRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("packages_update", "package_manage", x_api_key, x_user_token, containers=request.container_name)
    manager = detect_package_manager(request.container_name)
    update_package_index(manager, request.container_name)
    if manager == "apt":
        command = ["apt-get", "dist-upgrade" if request.full_upgrade else "upgrade", "-y"]
    elif manager == "dnf":
        command = ["dnf", "upgrade" if request.full_upgrade else "update", "-y"]
    else:
        command = ["yum", "upgrade" if request.full_upgrade else "update", "-y"]
    try:
        run_package_command(command, request.container_name)
        audit_api("packages_update", target=request.container_name or "host", details={"manager": manager, "full_upgrade": request.full_upgrade})
    except Exception as exc:
        audit_api("packages_update", target=request.container_name or "host", details={"error": str(exc)}, status="error")
        raise
    return {"message": "Package update completed", "full_upgrade": request.full_upgrade}

@app.post("/system/upgrade")
def system_upgrade(payload: SystemUpgradeRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("system_upgrade", "migration_admin", x_api_key, x_user_token)
    if payload.update_packages and not has_permission(auth_context, "package_manage"):
        raise HTTPException(status_code=403, detail="package_manage permission required for package updates")
    audit_options = {
        "dry_run": payload.dry_run,
        "packages": payload.update_packages,
        "migrations": payload.apply_migrations,
    }
    response: Dict[str, Any] = {
        "dry_run": payload.dry_run,
        "update_packages": payload.update_packages,
        "apply_migrations": payload.apply_migrations,
    }
    try:
        package_result = None
        if payload.update_packages:
            manager = detect_package_manager(None)
            if manager == "apt":
                command = ["apt-get", "dist-upgrade" if payload.full_upgrade else "upgrade", "-y"]
            elif manager == "dnf":
                command = ["dnf", "upgrade" if payload.full_upgrade else "update", "-y"]
            else:
                command = ["yum", "upgrade" if payload.full_upgrade else "update", "-y"]
            if not payload.dry_run:
                update_package_index(manager, None)
                run_package_command(command, None)
            package_result = {"manager": manager, "command": command, "full_upgrade": payload.full_upgrade}
        response["packages"] = package_result
        if payload.apply_migrations:
            if payload.dry_run:
                plan = MIGRATION_ENGINE.plan()
                response["migrations"] = [
                    {"store": entry.store, "from_schema": entry.from_schema, "to_schema": entry.to_schema, "actions": entry.actions}
                    for entry in plan
                ]
            else:
                response["migrations"] = MIGRATION_ENGINE.apply()
        else:
            response["migrations"] = {"skipped": True}
    except Exception as exc:
        audit_api("system_upgrade", details=audit_options, status="error")
        if isinstance(exc, HTTPException):
            raise
        logging.error("System upgrade failed with %s", type(exc).__name__)
        raise HTTPException(status_code=500, detail="System upgrade failed") from exc
    audit_api("system_upgrade", details=audit_options)
    return response


@app.get("/system/upgrade/history")
def system_upgrade_history(
    response: Response,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("system_upgrade_history", "upgrade_history_read", x_api_key, x_user_token)
    if auth_context.get("allowed_containers"):
        raise HTTPException(status_code=403, detail="System upgrade history requires unrestricted container scope")
    entries = command_logger.system_upgrade_history()
    if entries is None:
        raise HTTPException(status_code=503, detail="System upgrade history is unavailable")
    response.headers["Cache-Control"] = "no-store"
    return {"entries": entries}


@app.post("/system/update-reload")
def system_update_reload(
    payload: SystemUpdateReloadRequest,
    background_tasks: BackgroundTasks,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    authorize("system_update_reload", "migration_admin", x_api_key, x_user_token)
    try:
        response = _run_system_update_reload(payload, background_tasks)
    except UpdateRefused as exc:
        audit_api(
            "system_update_reload",
            details={"error": str(exc), "policy": UPDATE_POLICY.describe(), "restart_mode": payload.restart_mode},
            status="error",
        )
        raise HTTPException(status_code=409, detail=f"Update refused: {exc}") from None
    except HTTPException as exc:
        audit_api(
            "system_update_reload",
            details={
                "error": str(exc.detail),
                "restart_mode": payload.restart_mode,
                "auto_stash": bool(payload.auto_stash),
            },
            status="error",
        )
        raise
    except Exception as exc:
        audit_api(
            "system_update_reload",
            details={
                "error": str(exc),
                "restart_mode": payload.restart_mode,
                "auto_stash": bool(payload.auto_stash),
            },
            status="error",
        )
        raise HTTPException(status_code=500, detail=str(exc))

    audit_api(
        "system_update_reload",
        details={
            "updated": response.get("updated"),
            "reload_scheduled": response.get("reload", {}).get("scheduled"),
            "apply_migrations": payload.apply_migrations,
            "restart_mode": payload.restart_mode,
            "auto_stash": bool(payload.auto_stash),
            "stash_used": bool(response.get("stash", {}).get("used")),
            "stash_restore_conflict": bool(response.get("stash", {}).get("restore_conflict")),
            "policy": UPDATE_POLICY.describe(),
            "verified": response.get("verified"),
        },
    )
    return response

# --- VM MANAGEMENT ---

def _audit_store_error(endpoint: str, target: Optional[str], exc: HTTPException) -> None:
    audit_api(endpoint, target=target, details={"error": str(exc.detail)[:500], "status_code": exc.status_code}, status="error")


def _locked_store_operation(path: str, load, save, endpoint: str, target: Optional[str], operation, persist: bool = True):
    """Run ``operation(store)`` under the store lock (load -> mutate -> save) so concurrent requests
    cannot lose each other's updates. Nothing is persisted when the operation raises; failures are audited."""
    try:
        with json_store_lock(path):
            store = load(path)
            result = operation(store)
            if persist:
                save(path, store)
        return result
    except HTTPException as exc:
        _audit_store_error(endpoint, target, exc)
        raise


def _long_store_operation(path: str, load, save, endpoint: str, name: str, operation, not_found: str):
    """For slow remote work (SSH provision/probe): run without holding the store lock, then merge only the
    fields the operation changed back into the current record under the lock (a record deleted meanwhile
    stays deleted)."""
    try:
        store = load(path)
        if name not in store:
            raise HTTPException(status_code=404, detail=not_found)
        before = copy.deepcopy(store[name])
        working = {name: store[name]}
        result = operation(working)
        changed = {key: value for key, value in working[name].items() if before.get(key) != value}
    except HTTPException as exc:
        _audit_store_error(endpoint, name, exc)
        raise

    def _merge(current: Dict[str, Dict[str, Any]]) -> None:
        if name in current and changed:
            current[name].update(changed)

    _locked_store_operation(path, load, save, endpoint, name, _merge)
    return result


def _load_vm_store() -> Dict[str, Dict[str, Any]]:
    return load_vms(VMS_DB)

def _vm_store_op(endpoint: str, target: Optional[str], operation, persist: bool = True):
    try:
        return _locked_store_operation(VMS_DB, load_vms, save_vms, endpoint, target, operation, persist=persist)
    except OSError as exc:
        error = HTTPException(500, "Could not complete the VM operation due to a host file error")
        _audit_store_error(endpoint, target, error)
        raise error from exc

@app.get("/vms")
def list_vms(
    x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None),
    include_validation: bool = False,
):
    auth_context = authorize("vms_list", "vm_read", x_api_key, x_user_token)
    vms = _load_vm_store()
    response = []
    details = {"count": len(vms)}
    if include_validation:
        details["invalid_configurations"] = 0
    for name, record in sorted(vms.items()):
        summary = build_vm_summary(name, record)
        if include_validation:
            validation = check_vm_configuration(name, record)
            summary["validation"] = validation
            details["invalid_configurations"] += int(not validation["valid"])
        response.append(summary)
    audit_api("vms_list", details=details)
    return {"vms": response, "can_manage": has_permission(auth_context, "vm_manage")}

@app.get("/vms/{name}")
def get_vm(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_get", "vm_read", x_api_key, x_user_token)
    vms = _load_vm_store()
    record = vms.get(name)
    if not record:
        audit_api("vms_get", target=name, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="VM not found")
    audit_api("vms_get", target=name)
    return {"vm": sanitize_vm_record(record)}

@app.post("/vms")
def create_vm_record(payload: VMCreateRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("vms_create", "vm_manage", x_api_key, x_user_token)
    if payload.use_existing_disk:
        try:
            require_permission(auth_context["permissions"], "vm_import")
        except HTTPException as exc:
            _audit_store_error("vms_create", payload.name, exc)
            raise
    record = _vm_store_op("vms_create", payload.name, lambda vms: create_vm(payload, vms))
    audit_api("vms_create", target=payload.name, details={"provider": payload.provider, "use_existing_disk": payload.use_existing_disk})
    return {"message": f"VM {payload.name} created", "vm": sanitize_vm_record(record)}

@app.put("/vms/{name}")
def update_vm_record(name: str, payload: VMUpdateRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("vms_update", "vm_manage", x_api_key, x_user_token)
    if payload.disk_path is not None:
        try:
            require_permission(auth_context["permissions"], "vm_import")
        except HTTPException as exc:
            _audit_store_error("vms_update", name, exc)
            raise
    record = _vm_store_op("vms_update", name, lambda vms: update_vm(name, payload, vms))
    audit_api("vms_update", target=name, details={"fields": sorted(payload.dict(exclude_unset=True).keys())})
    return {"message": f"VM {name} updated", "vm": sanitize_vm_record(record)}

@app.delete("/vms/{name}")
def delete_vm_record(name: str, purge: bool = False, force: bool = False, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_delete", "vm_manage", x_api_key, x_user_token)
    record = _vm_store_op("vms_delete", name, lambda vms: delete_vm(name, vms, purge=purge, force=force))
    audit_api("vms_delete", target=name, details={"purge": purge, "force": force})
    return {"message": f"VM {name} removed", "vm": sanitize_vm_record(record)}

@app.post("/vms/{name}/start")
def start_vm_instance(name: str, payload: VMStartRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_start", "vm_manage", x_api_key, x_user_token)
    record = _vm_store_op("vms_start", name, lambda vms: start_vm_record(name, payload, vms))
    audit_api("vms_start", target=name, details={"headless": payload.headless, "use_iso": payload.use_iso})
    return {"message": f"VM {name} started", "vm": sanitize_vm_record(record)}

@app.post("/vms/{name}/stop")
def stop_vm_instance(name: str, payload: VMStopRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_stop", "vm_manage", x_api_key, x_user_token)
    record = _vm_store_op("vms_stop", name, lambda vms: stop_vm_record(name, payload, vms))
    audit_api("vms_stop", target=name, details={"force": payload.force})
    return {"message": f"VM {name} stopped", "vm": sanitize_vm_record(record)}

@app.get("/vms/{name}/status")
def get_vm_status(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_status", "vm_read", x_api_key, x_user_token)
    status = _vm_store_op("vms_status", name, lambda vms: vm_status(name, vms))
    audit_api("vms_status", target=name, details={"state": status.get("state")})
    return status

@app.get("/vms/{name}/snapshots")
def get_vm_snapshots(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_snapshots_list", "vm_read", x_api_key, x_user_token)
    try:
        snapshots = list_snapshots(name, _load_vm_store())
    except HTTPException as exc:
        _audit_store_error("vms_snapshots_list", name, exc)
        raise
    audit_api("vms_snapshots_list", target=name, details={"count": len(snapshots)})
    return {"snapshots": snapshots}

@app.post("/vms/{name}/snapshots")
def create_vm_snapshot(name: str, payload: VMSnapshotRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_snapshots_create", "vm_manage", x_api_key, x_user_token)
    snapshot = _vm_store_op("vms_snapshots_create", name, lambda vms: create_snapshot(name, payload, vms))
    audit_api("vms_snapshots_create", target=name, details={"snapshot": payload.name, "live": payload.live})
    return {"message": f"Snapshot {payload.name} created", "snapshot": snapshot}

@app.post("/vms/{name}/snapshots/{snapshot_name}/restore")
def restore_vm_snapshot(name: str, snapshot_name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None), live: bool = False):
    authorize("vms_snapshots_restore", "vm_manage", x_api_key, x_user_token)
    restored = _vm_store_op("vms_snapshots_restore", name, lambda vms: restore_snapshot(name, snapshot_name, vms, live=live))
    audit_api("vms_snapshots_restore", target=name, details={"snapshot": snapshot_name, "live": live})
    return {"message": f"Snapshot {snapshot_name} restored", "restore": restored}

@app.delete("/vms/{name}/snapshots/{snapshot_name}")
def delete_vm_snapshot(name: str, snapshot_name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None), live: bool = False):
    authorize("vms_snapshots_delete", "vm_manage", x_api_key, x_user_token)
    result = _vm_store_op("vms_snapshots_delete", name, lambda vms: delete_snapshot(name, snapshot_name, vms, live=live))
    audit_api("vms_snapshots_delete", target=name, details={"snapshot": snapshot_name, "live": live})
    return {"message": f"Snapshot {snapshot_name} deleted", "result": result}

@app.post("/vms/{name}/provision")
def provision_vm_instance(name: str, payload: VMProvisionRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_provision", "vm_manage", x_api_key, x_user_token)
    result = _long_store_operation(VMS_DB, load_vms, save_vms, "vms_provision", name, lambda vms: provision_vm(name, payload, vms), "VM not found")
    audit_api("vms_provision", target=name, details={"profile": payload.profile})
    return {"message": "Provisioning complete", "result": result}

@app.post("/vms/{name}/probe")
def probe_vm_instance(name: str, payload: VMProbeRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_probe", "vm_read", x_api_key, x_user_token)
    result = _long_store_operation(VMS_DB, load_vms, save_vms, "vms_probe", name, lambda vms: probe_vm(name, payload, vms), "VM not found")
    audit_api("vms_probe", target=name, details={"saved_as": payload.save_as})
    return {"probe": result}

@app.get("/vms/{name}/states")
def list_vm_states(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("vms_states", "vm_read", x_api_key, x_user_token)
    vms = _load_vm_store()
    record = vms.get(name)
    if not record:
        audit_api("vms_states", target=name, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="VM not found")
    states = record.get("saved_states", [])
    audit_api("vms_states", target=name, details={"count": len(states)})
    return {"states": states}

# --- HOST MANAGEMENT ---


def _load_host_store() -> Dict[str, Dict[str, Any]]:
    return load_hosts(HOSTS_DB)


def _host_store_op(endpoint: str, target: Optional[str], operation):
    return _locked_store_operation(HOSTS_DB, load_hosts, save_hosts, endpoint, target, operation)


@app.get("/hosts")
def list_hosts(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_list", "host_read", x_api_key, x_user_token)
    hosts = _load_host_store()
    response = [build_host_summary(record) for _, record in sorted(hosts.items())]
    audit_api("hosts_list", details={"count": len(response)})
    return {"hosts": response}


@app.get("/hosts/{name}")
def get_host(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_get", "host_read", x_api_key, x_user_token)
    hosts = _load_host_store()
    record = hosts.get(name)
    if not record:
        audit_api("hosts_get", target=name, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="Host not found")
    audit_api("hosts_get", target=name)
    return {"host": sanitize_host_record(record)}


@app.post("/hosts")
def create_host_record(payload: HostCreateRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_create", "host_manage", x_api_key, x_user_token)
    record = _host_store_op("hosts_create", payload.name, lambda hosts: create_host(payload, hosts))
    audit_api("hosts_create", target=payload.name)
    return {"message": f"Host {payload.name} created", "host": sanitize_host_record(record)}


@app.put("/hosts/{name}")
def update_host_record(name: str, payload: HostUpdateRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_update", "host_manage", x_api_key, x_user_token)
    record = _host_store_op("hosts_update", name, lambda hosts: update_host(name, payload, hosts))
    audit_api("hosts_update", target=name, details={"fields": sorted(payload.dict(exclude_unset=True).keys())})
    return {"message": f"Host {name} updated", "host": sanitize_host_record(record)}


@app.delete("/hosts/{name}")
def delete_host_record(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_delete", "host_manage", x_api_key, x_user_token)
    record = _host_store_op("hosts_delete", name, lambda hosts: delete_host(name, hosts))
    audit_api("hosts_delete", target=name)
    return {"message": f"Host {name} removed", "host": sanitize_host_record(record)}


@app.post("/hosts/{name}/provision")
def provision_host_instance(name: str, payload: HostProvisionRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_provision", "host_manage", x_api_key, x_user_token)
    result = _long_store_operation(HOSTS_DB, load_hosts, save_hosts, "hosts_provision", name, lambda hosts: provision_host(name, payload, hosts), "Host not found")
    audit_api("hosts_provision", target=name, details={"profile": payload.profile})
    return {"message": "Provisioning complete", "result": result}


@app.post("/hosts/{name}/probe")
def probe_host_instance(name: str, payload: HostProbeRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_probe", "host_read", x_api_key, x_user_token)
    result = _long_store_operation(HOSTS_DB, load_hosts, save_hosts, "hosts_probe", name, lambda hosts: probe_host(name, payload, hosts), "Host not found")
    audit_api("hosts_probe", target=name, details={"saved_as": payload.save_as})
    return {"probe": result}


@app.get("/hosts/{name}/states")
def list_host_states(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("hosts_states", "host_read", x_api_key, x_user_token)
    hosts = _load_host_store()
    record = hosts.get(name)
    if not record:
        audit_api("hosts_states", target=name, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="Host not found")
    states = record.get("saved_states", [])
    audit_api("hosts_states", target=name, details={"count": len(states)})
    return {"states": states}


# --- RECIPE AUTOMATION ---

def _load_recipe_store() -> Dict[str, Dict[str, Any]]:
    # Locked so a metadata backfill save cannot overwrite a concurrent recipe write.
    with json_store_lock(RECIPES_DB):
        recipes = load_recipes(RECIPES_DB)
        normalized: Dict[str, Dict[str, Any]] = {}
        changed = False
        for name, record in recipes.items():
            normalized_record = normalize_recipe_record(
                name,
                record,
                init_history_action="metadata_initialized",
                init_history_note="Recipe metadata was backfilled",
            )
            normalized[name] = normalized_record
            if normalized_record != record:
                changed = True
        if changed:
            save_recipes(RECIPES_DB, normalized)
        return normalized

def _ensure_recipe_dependencies(recipes: Dict[str, Dict[str, Any]], dependencies: List[str], recipe_name: str):
    for dep in dependencies:
        if dep == recipe_name:
            raise HTTPException(status_code=400, detail="Recipe cannot depend on itself")
        if dep not in recipes:
            raise HTTPException(status_code=400, detail=f"Missing recipe dependency: {dep}")

def _validate_recipe_graph(recipes: Dict[str, Dict[str, Any]], targets: Optional[List[str]] = None) -> None:
    recipe_names = sorted(set(targets or recipes.keys()))
    for recipe_name in recipe_names:
        recipe = recipes.get(recipe_name)
        if not recipe:
            continue
        _ensure_recipe_dependencies(recipes, recipe.get("dependencies", []), recipe_name)
        try:
            resolve_recipe_plan(recipe_name, recipes, include_dependencies=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

FILEMANAGER_PHP = (
    r'$file=getenv("FM_FILE"); $user=getenv("FM_USER"); $pass=getenv("FM_PASS"); '
    r'$hash=password_hash($pass, PASSWORD_DEFAULT); '
    r'$u=addcslashes($user, "\\\"\\$"); $h=addcslashes($hash, "\\\"\\$"); '
    r'$replacement="\\$auth_users = array(\\"{$u}\\" => \\"{$h}\\");"; '
    r'$pattern="/\\$auth_users\\s*=\\s*array\\(.*?\\);/s"; '
    r'$content=file_get_contents($file); '
    r'$content=preg_replace_callback($pattern, function() use ($replacement) { return $replacement; }, $content, 1, $count); '
    r'if ($count===0){$content="<?php\\n".$replacement."\\n?>\\n".$content;} '
    r'file_put_contents($file, $content);'
)

FILEMANAGER_COMMAND = " && ".join(
    [
        'FM_DIR="/var/www/html/filemanager"',
        'FM_FILE="$FM_DIR/index.php"',
        'mkdir -p "$FM_DIR"',
        'curl -fsSL https://raw.githubusercontent.com/prasathmani/tinyfilemanager/master/tinyfilemanager.php -o "$FM_FILE"',
        f'FM_USER="{{{{fm_user}}}}" FM_PASS="{{{{fm_password}}}}" FM_FILE="$FM_FILE" php -r \'{FILEMANAGER_PHP}\'',
    ]
)

LAMP_RECIPE_BUNDLE = {
    "lamp-apache": {
        "name": "lamp-apache",
        "description": "Install Apache and PHP runtime.",
        "dependencies": [],
        "packages": [],
        "commands": [
            "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y apache2 apache2-utils libapache2-mod-php php{{php_version}} php{{php_version}}-cli php{{php_version}}-mysql php{{php_version}}-curl php{{php_version}}-xml php{{php_version}}-zip php{{php_version}}-mbstring; systemctl enable --now apache2 >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y httpd httpd-tools php php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now httpd >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y httpd httpd-tools php php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now httpd >/dev/null 2>&1 || true; fi",
        ],
        "parameters": {"php_version": ""},
        "required_parameters": [],
    },
    "lamp-nginx": {
        "name": "lamp-nginx",
        "description": "Install Nginx with PHP-FPM.",
        "dependencies": [],
        "packages": [],
        "commands": [
            "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y nginx php{{php_version}}-fpm php{{php_version}}-cli php{{php_version}}-mysql php{{php_version}}-curl php{{php_version}}-xml php{{php_version}}-zip php{{php_version}}-mbstring; systemctl enable --now nginx php-fpm >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y nginx php-fpm php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now nginx php-fpm >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y nginx php-fpm php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now nginx php-fpm >/dev/null 2>&1 || true; fi",
        ],
        "parameters": {"php_version": ""},
        "required_parameters": [],
    },
    "lamp-mysql": {
        "name": "lamp-mysql",
        "description": "Install MariaDB or MySQL engine.",
        "dependencies": [],
        "packages": [],
        "commands": [
            "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y mariadb-server mariadb-client; systemctl enable --now mariadb >/dev/null 2>&1 || systemctl enable --now mysql >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y mariadb-server mariadb; systemctl enable --now mariadb >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y mariadb-server mariadb; systemctl enable --now mariadb >/dev/null 2>&1 || true; fi; if command -v mysql >/dev/null 2>&1; then ROOT_PWD='{{db_root_password}}'; if [ -n \"$ROOT_PWD\" ]; then mysqladmin -u root status >/dev/null 2>&1 && mysqladmin -u root password \"$ROOT_PWD\" >/dev/null 2>&1 || true; export MYSQL_PWD=\"$ROOT_PWD\"; fi; if [ -n \"{{db_name}}\" ] && [ -n \"{{db_user}}\" ] && [ -n \"{{db_password}}\" ]; then mysql -u root -e \"CREATE DATABASE IF NOT EXISTS \\`{{db_name}}\\`\"; mysql -u root -e \"CREATE USER IF NOT EXISTS '{{db_user}}'@'%' IDENTIFIED BY '{{db_password}}'\"; mysql -u root -e \"GRANT ALL PRIVILEGES ON \\`{{db_name}}\\`.* TO '{{db_user}}'@'%'\"; mysql -u root -e \"FLUSH PRIVILEGES\"; fi; fi",
        ],
        "parameters": {"db_root_password": "", "db_name": "", "db_user": "", "db_password": ""},
        "required_parameters": [],
    },
    "lamp-ftp": {
        "name": "lamp-ftp",
        "description": "Install vsftpd for legacy FTP.",
        "dependencies": [],
        "packages": [],
        "commands": [
            "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y vsftpd; systemctl enable --now vsftpd >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y vsftpd; systemctl enable --now vsftpd >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y vsftpd; systemctl enable --now vsftpd >/dev/null 2>&1 || true; fi",
        ],
        "parameters": {},
        "required_parameters": [],
    },
    "lamp-filemanager": {
        "name": "lamp-filemanager",
        "description": "Install Tiny File Manager web panel.",
        "dependencies": [],
        "packages": ["curl", "php", "php-cli"],
        "commands": [FILEMANAGER_COMMAND],
        "parameters": {"fm_user": "", "fm_password": ""},
        "required_parameters": ["fm_user", "fm_password"],
    },
    "lamp-stack": {
        "name": "lamp-stack",
        "description": "Install Apache, database, FTP, and file manager tools.",
        "dependencies": ["lamp-apache", "lamp-mysql", "lamp-ftp", "lamp-filemanager"],
        "packages": [],
        "commands": [],
        "parameters": {},
        "required_parameters": [],
    },
}

def _format_recipe_plan(steps: List[Dict[str, Any]]) -> List[str]:
    rendered: List[str] = []
    for step in steps:
        rendered.append(
            f"{step['name']} packages={len(step['packages'])} commands={len(step['commands'])}"
        )
    return rendered


RECIPE_HEALTH_RC_MARKER = "__FORTRESS_HEALTH_RC__="


def _run_container_health_command(container_name: str, command: str) -> Tuple[int, str]:
    wrapped = f"set +e; ({command}) 2>&1; rc=$?; echo {RECIPE_HEALTH_RC_MARKER}$rc"
    output = exec_in_container(container_name, ["sh", "-c", wrapped])
    rc = 1
    details: List[str] = []
    for line in output.splitlines():
        if line.startswith(RECIPE_HEALTH_RC_MARKER):
            value = line[len(RECIPE_HEALTH_RC_MARKER) :].strip()
            try:
                rc = int(value)
            except ValueError:
                rc = 1
            continue
        details.append(line)
    return rc, "\n".join(details).strip()


def _build_service_process_probe_command(processes: List[str]) -> str:
    names = " ".join(shlex.quote(name) for name in processes)
    return (
        f'for name in {names}; do '
        'if command -v pgrep >/dev/null 2>&1; then '
        'pgrep -x "$name" >/dev/null 2>&1 && { echo "$name"; exit 0; }; '
        'else '
        'ps -eo comm= | grep -x "$name" >/dev/null 2>&1 && { echo "$name"; exit 0; }; '
        'fi; '
        'done; '
        'echo "no matching process found"; '
        "exit 1"
    )


def _build_port_probe_command(port: int) -> str:
    return (
        f'if command -v ss >/dev/null 2>&1; then ss -ltn "sport = :{port}" | '
        "awk 'NR > 1 {print; found=1} END {exit(found ? 0 : 1)}'; "
        f"elif command -v netstat >/dev/null 2>&1; then netstat -ltn | awk '$4 ~ /:{port}$/ {{print; found=1}} END {{exit(found ? 0 : 1)}}'; "
        'else echo "ss/netstat unavailable"; exit 2; fi'
    )


def _health_status_from_rc(rc: int) -> str:
    if rc == 0:
        return "pass"
    if rc == 2:
        return "skipped"
    return "fail"


def _collect_lamp_health_report(container_name: str, targets: Dict[str, Any]) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    for item in targets.get("service_processes", []):
        service = str(item.get("service", ""))
        processes = [str(name) for name in item.get("processes", []) if name]
        if not service or not processes:
            continue
        command = _build_service_process_probe_command(processes)
        try:
            rc, details = _run_container_health_command(container_name, command)
        except HTTPException as exc:
            rc, details = 1, str(exc.detail)
        checks.append(
            {
                "type": "service_status",
                "name": service,
                "status": _health_status_from_rc(rc),
                "details": details or None,
            }
        )

    for port in targets.get("ports", []):
        port_int = int(port)
        command = _build_port_probe_command(port_int)
        try:
            rc, details = _run_container_health_command(container_name, command)
        except HTTPException as exc:
            rc, details = 1, str(exc.detail)
        checks.append(
            {
                "type": "port_probe",
                "name": str(port_int),
                "status": _health_status_from_rc(rc),
                "details": details or None,
            }
        )

    for config_check in targets.get("config_checks", []):
        check_id = str(config_check.get("id", "config"))
        check_name = str(config_check.get("name", check_id))
        command = str(config_check.get("command", "")).strip()
        if not command:
            continue
        try:
            rc, details = _run_container_health_command(container_name, command)
        except HTTPException as exc:
            rc, details = 1, str(exc.detail)
        checks.append(
            {
                "type": "config_validation",
                "id": check_id,
                "name": check_name,
                "status": _health_status_from_rc(rc),
                "details": details or None,
            }
        )

    summary = {"passed": 0, "failed": 0, "skipped": 0}
    for check in checks:
        status = check.get("status")
        if status == "pass":
            summary["passed"] += 1
        elif status == "skipped":
            summary["skipped"] += 1
        else:
            summary["failed"] += 1

    return {
        "recipes": targets.get("recipes", []),
        "checks": checks,
        "summary": summary,
    }


def _load_recipe_health_history_store() -> Dict[str, Any]:
    payload = load_json(RECIPE_HEALTH_HISTORY_DB, {"entries": []}, label="recipe health history")
    return _normalize_recipe_health_history_payload(payload)


def _normalize_recipe_health_history_payload(payload: Any) -> Dict[str, Any]:
    if isinstance(payload, dict):
        entries = payload.get("entries")
        if isinstance(entries, list):
            return {"entries": entries}
    if isinstance(payload, list):
        return {"entries": payload}
    return {"entries": []}


def _trim_recipe_health_check_details(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    max_len = 400
    if len(text) <= max_len:
        return text
    return f"{text[:max_len]}... (truncated)"


def _sanitize_recipe_health_checks(checks: Any) -> List[Dict[str, Any]]:
    if not isinstance(checks, list):
        return []
    sanitized: List[Dict[str, Any]] = []
    for check in checks:
        if not isinstance(check, dict):
            continue
        entry = {
            "type": str(check.get("type") or "check"),
            "name": str(check.get("name") or check.get("id") or "unnamed"),
            "status": str(check.get("status") or "unknown"),
        }
        details = _trim_recipe_health_check_details(check.get("details"))
        if details:
            entry["details"] = details
        if check.get("id"):
            entry["id"] = str(check.get("id"))
        sanitized.append(entry)
    return sanitized


def _append_recipe_health_history_entry(
    container_name: str,
    requested_recipe: str,
    applied_recipes: List[str],
    report: Dict[str, Any],
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    checks = _sanitize_recipe_health_checks(report.get("checks"))
    now = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    entry = {
        "id": f"rh-{uuid.uuid4().hex[:12]}",
        "timestamp": now,
        "container_name": container_name,
        "requested_recipe": requested_recipe,
        "applied_recipes": [str(name) for name in applied_recipes if name],
        "recipes": [str(name) for name in report.get("recipes", []) if name],
        "summary": {
            "passed": int(summary.get("passed") or 0),
            "failed": int(summary.get("failed") or 0),
            "skipped": int(summary.get("skipped") or 0),
        },
        "checks": checks,
    }
    max_entries = max(1, int(RECIPE_HEALTH_HISTORY_MAX))
    transition: Optional[Dict[str, Any]] = None

    def _append(current: Any) -> Dict[str, Any]:
        nonlocal transition
        entries = _normalize_recipe_health_history_payload(current)["entries"]
        # Decide under the store lock so parallel runs open or clear an alert once.
        transition = recipe_health_transition(entries, entry, RECIPE_HEALTH_ALERT_FAILURE_STREAK)
        entries.append(entry)
        if len(entries) > max_entries:
            entries = entries[-max_entries:]
        return {"entries": entries}

    update_json(RECIPE_HEALTH_HISTORY_DB, {"entries": []}, _append, label="recipe health history")
    return entry, transition


def _deliver_alerts() -> None:
    record = audit_delivery(command_logger, "alert_webhook_task")
    alert_store.deliver_pending(ALERT_WEBHOOK, record)
    alert_store.retry_in_background(ALERT_WEBHOOK, record)


def _build_recipe_health_trend(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    totals = {"passed": 0, "failed": 0, "skipped": 0}
    failed_runs = 0
    series: List[Dict[str, Any]] = []
    for item in entries:
        summary = item.get("summary") if isinstance(item.get("summary"), dict) else {}
        passed = int(summary.get("passed") or 0)
        failed = int(summary.get("failed") or 0)
        skipped = int(summary.get("skipped") or 0)
        totals["passed"] += passed
        totals["failed"] += failed
        totals["skipped"] += skipped
        if failed > 0:
            failed_runs += 1
        series.append(
            {
                "timestamp": item.get("timestamp"),
                "container_name": item.get("container_name"),
                "requested_recipe": item.get("requested_recipe"),
                "passed": passed,
                "failed": failed,
                "skipped": skipped,
            }
        )
    runs = len(entries)
    pass_rate = None
    if runs:
        pass_rate = round(((runs - failed_runs) / runs) * 100, 2)
    return {
        "runs": runs,
        "failed_runs": failed_runs,
        "pass_rate": pass_rate,
        "totals": totals,
        "series": series,
    }

@app.get("/recipes")
def list_recipes(
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
    container_name: Optional[str] = None,
):
    permission = "recipes_manage" if container_name is None else None
    auth_context = authorize("recipes_list", permission, x_api_key, x_user_token, containers=container_name)
    if container_name is not None:
        if not has_permission(auth_context, "recipes_manage"):
            require_permission(auth_context["permissions"], "recipes_catalog_read")
        if not CONTAINER_NAME_PATTERN.fullmatch(container_name):
            raise HTTPException(status_code=400, detail="Invalid container name")
    recipes = _load_recipe_store()
    response = []
    for name, recipe in sorted(recipes.items()):
        response.append({
            "name": name,
            "description": recipe.get("description"),
            "dependencies": recipe.get("dependencies", []),
            "packages_count": len(recipe.get("packages", [])),
            "commands_count": len(recipe.get("commands", [])),
            "parameter_keys": sorted(recipe.get("parameters", {}).keys()),
            "required_parameters": recipe.get("required_parameters", []),
            "version": recipe.get("version", "1.0.0"),
            "history_count": len(recipe.get("history", [])),
            "updated_at": recipe.get("updated_at"),
        })
    audit_api("recipes_list", target=container_name, details={"count": len(response)})
    result: Dict[str, Any] = {"recipes": response}
    if container_name is not None:
        result["can_apply"] = has_permission(auth_context, "recipes_apply")
    return result

@app.get("/recipes/health-history")
def recipe_health_history(
    container_name: Optional[str] = None,
    recipe_name: Optional[str] = None,
    limit: int = 30,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("recipes_health_history", "recipes_apply", x_api_key, x_user_token, containers=container_name)
    if container_name and auth_context.get("allowed_containers"):
        enforce_container_scope(auth_context, container_name)
    normalized_limit = max(1, min(200, int(limit or 30)))
    store = _load_recipe_health_history_store()
    entries = store.get("entries") if isinstance(store.get("entries"), list) else []
    filtered: List[Dict[str, Any]] = []
    allowed_containers = auth_context.get("allowed_containers")
    recipe_filter = recipe_name.strip() if isinstance(recipe_name, str) else None
    for item in entries:
        if not isinstance(item, dict):
            continue
        entry_container = str(item.get("container_name") or "")
        if container_name and entry_container != container_name:
            continue
        if allowed_containers and entry_container not in allowed_containers:
            continue
        if recipe_filter:
            requested = str(item.get("requested_recipe") or "")
            applied = [str(name) for name in item.get("applied_recipes", []) if name]
            if requested != recipe_filter and recipe_filter not in applied:
                continue
        filtered.append(item)
    filtered.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)
    limited_entries = filtered[:normalized_limit]
    trend = _build_recipe_health_trend(list(reversed(filtered)))
    audit_api(
        "recipes_health_history",
        target=container_name or "all",
        details={"count": len(limited_entries), "total": len(filtered), "recipe": recipe_filter},
    )
    return {
        "container_name": container_name,
        "recipe_name": recipe_filter,
        "limit": normalized_limit,
        "total": len(filtered),
        "entries": limited_entries,
        "trend": trend,
    }

@app.get("/recipes/{name}")
def get_recipe(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("recipes_get", "recipes_manage", x_api_key, x_user_token)
    recipes = _load_recipe_store()
    recipe = recipes.get(name)
    if not recipe:
        audit_api("recipes_get", target=name, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="Recipe not found")
    audit_api("recipes_get", target=name)
    return {"recipe": recipe}

@app.post("/recipes")
@_holds_store_lock(lambda: RECIPES_DB)
def create_recipe(recipe: RecipeDefinition, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("recipes_create", "recipes_manage", x_api_key, x_user_token)
    try:
        validate_recipe_name(recipe.name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    recipes = _load_recipe_store()
    if recipe.name in recipes:
        raise HTTPException(status_code=409, detail="Recipe already exists")
    try:
        recipe_record = create_recipe_record(recipe.dict(), action="create")
        _ensure_recipe_dependencies(recipes, recipe_record.get("dependencies", []), recipe.name)
        staged = dict(recipes)
        staged[recipe.name] = recipe_record
        _validate_recipe_graph(staged, targets=[recipe.name])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    recipes[recipe.name] = recipe_record
    save_recipes(RECIPES_DB, recipes)
    audit_api(
        "recipes_create",
        target=recipe.name,
        details={
            "dependencies": recipe_record.get("dependencies", []),
            "packages": len(recipe_record.get("packages", [])),
            "commands": len(recipe_record.get("commands", [])),
            "parameter_keys": sorted(recipe_record.get("parameters", {}).keys()),
            "required_parameters": recipe_record.get("required_parameters", []),
            "version": recipe_record.get("version"),
        },
    )
    return {"message": f"Recipe {recipe.name} created", "recipe": recipe_record}

@app.post("/recipes/seed")
@_holds_store_lock(lambda: RECIPES_DB)
def seed_recipes(payload: RecipeSeedRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("recipes_seed", "recipes_manage", x_api_key, x_user_token)
    bundle = payload.bundle.lower().strip()
    if bundle != "lamp":
        raise HTTPException(status_code=400, detail="Unsupported bundle")
    recipes = _load_recipe_store()
    seeded: List[str] = []
    overwritten: List[str] = []
    skipped: List[str] = []
    for name, definition in LAMP_RECIPE_BUNDLE.items():
        if name in recipes and not payload.overwrite:
            skipped.append(name)
            continue
        if name in recipes:
            updated, _changed_fields = update_recipe_record(
                name,
                recipes[name],
                dict(definition),
                version_bump="minor",
                action="seed_overwrite",
                note="Curated LAMP bundle overwrite",
            )
            overwritten.append(name)
            recipes[name] = updated
            continue
        recipes[name] = create_recipe_record(dict(definition), action="seed", note="Curated LAMP bundle seed")
        seeded.append(name)
    _validate_recipe_graph(recipes, targets=list(LAMP_RECIPE_BUNDLE.keys()))
    save_recipes(RECIPES_DB, recipes)
    audit_api("recipes_seed", details={"bundle": bundle, "seeded": seeded, "overwritten": overwritten, "skipped": skipped})
    return {"message": "Recipes seeded", "recipes": seeded, "overwritten": overwritten, "skipped": skipped}

@app.post("/recipes/export")
def export_recipes(payload: RecipeExportRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("recipes_export", "recipes_manage", x_api_key, x_user_token)
    if payload.include_signature and not RECIPE_BUNDLE_SIGNING_KEY:
        audit_api("recipes_export", details={"reason": "signing_key_unavailable"}, status="error")
        raise HTTPException(status_code=400, detail="Recipe bundle signing key is not configured on this server")
    recipes = _load_recipe_store()
    try:
        bundle = build_recipe_export_bundle(
            recipes,
            names=payload.names,
            include_history=payload.include_history,
            signing_key=RECIPE_BUNDLE_SIGNING_KEY if payload.include_signature else None,
            signing_key_id=RECIPE_BUNDLE_SIGNING_KEY_IDS.get(RECIPE_BUNDLE_SIGNING_KEY),
        )
    except ValueError as exc:
        audit_api("recipes_export", details={"reason": "invalid_bundle_selection"}, status="error")
        detail = str(exc)
        if "not found" in detail:
            raise HTTPException(status_code=404, detail=detail)
        raise HTTPException(status_code=400, detail=detail)
    exported_names = [record.get("name") for record in bundle.get("recipes", []) if record.get("name")]
    audit_api(
        "recipes_export",
        details={
            "count": bundle.get("count", len(exported_names)),
            "recipes": exported_names,
            "include_history": payload.include_history,
            "signed": bool(bundle.get("signature")),
            "key_id": bundle.get("key_id"),
        },
    )
    return {"bundle": bundle, "count": bundle.get("count", len(exported_names))}

@app.post("/recipes/import")
@_holds_store_lock(lambda: RECIPES_DB)
def import_recipes(payload: RecipeImportRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("recipes_import", "recipes_manage", x_api_key, x_user_token)
    recipes = _load_recipe_store()
    try:
        verification = verify_recipe_bundle(
            payload.bundle,
            signing_key=RECIPE_BUNDLE_SIGNING_KEY,
            signing_keys=RECIPE_BUNDLE_SIGNING_KEYS,
            require_signature=payload.require_signature,
            key_ids=RECIPE_BUNDLE_SIGNING_KEY_IDS,
        )
        bundle_records = extract_recipe_bundle(payload.bundle)
    except ValueError as exc:
        audit_api("recipes_import", details={"reason": "bundle_validation_failed"}, status="error")
        raise HTTPException(status_code=400, detail=str(exc))
    staged = dict(recipes)
    imported: List[str] = []
    overwritten: List[str] = []
    skipped: List[str] = []
    for name in sorted(bundle_records.keys()):
        existing = staged.get(name)
        if existing and not payload.overwrite:
            skipped.append(name)
            continue
        try:
            staged[name] = prepare_import_recipe_record(
                name,
                bundle_records[name],
                existing=existing,
                preserve_history=payload.preserve_history,
            )
        except ValueError as exc:
            audit_api("recipes_import", target=name, details={"reason": "invalid_recipe"}, status="error")
            raise HTTPException(status_code=400, detail=f"Invalid recipe '{name}': {exc}")
        if existing:
            overwritten.append(name)
        else:
            imported.append(name)
    try:
        _validate_recipe_graph(staged, targets=imported + overwritten)
        if imported or overwritten:
            save_recipes(RECIPES_DB, staged)
    except (HTTPException, OSError):
        audit_api("recipes_import", details={"reason": "import_not_applied"}, status="error")
        raise
    audit_api(
        "recipes_import",
        details={
            "imported": imported,
            "overwritten": overwritten,
            "skipped": skipped,
            "preserve_history": payload.preserve_history,
            "require_signature": payload.require_signature,
            "overwrite": payload.overwrite,
            "signed": verification.get("signed", False),
            "verified_with_primary": verification.get("verified_with_primary"),
            "verified_with_index": verification.get("verified_with_index"),
            "verified_with_key_id": verification.get("verified_with_key_id"),
        },
    )
    return {
        "message": "Recipes imported",
        "imported": imported,
        "overwritten": overwritten,
        "skipped": skipped,
        "total_changed": len(imported) + len(overwritten),
        "verification": verification,
    }

@app.put("/recipes/{name}")
@_holds_store_lock(lambda: RECIPES_DB)
def update_recipe(name: str, payload: RecipeUpdate, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("recipes_update", "recipes_manage", x_api_key, x_user_token)
    recipes = _load_recipe_store()
    if name not in recipes:
        audit_api("recipes_update", target=name, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="Recipe not found")
    update_data = payload.dict(exclude_unset=True, exclude_none=True)
    version_bump = update_data.pop("version_bump", "patch")
    change_note = update_data.pop("change_note", None)
    if "dependencies" in update_data:
        _ensure_recipe_dependencies(recipes, update_data["dependencies"], name)
    try:
        updated, changed_fields = update_recipe_record(
            name,
            recipes[name],
            update_data,
            version_bump=version_bump,
            action="update",
            note=change_note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    staged = dict(recipes)
    staged[name] = updated
    _validate_recipe_graph(staged, targets=[name])
    recipes[name] = updated
    if changed_fields or change_note:
        save_recipes(RECIPES_DB, recipes)
    audit_api(
        "recipes_update",
        target=name,
        details={
            "fields": changed_fields,
            "version_bump": version_bump,
            "version": updated.get("version"),
            "change_note": bool(change_note),
        },
    )
    message = f"Recipe {name} updated" if changed_fields or change_note else f"Recipe {name} unchanged"
    return {"message": message, "recipe": recipes[name]}

@app.delete("/recipes/{name}")
@_holds_store_lock(lambda: RECIPES_DB)
def delete_recipe(name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("recipes_delete", "recipes_manage", x_api_key, x_user_token)
    recipes = _load_recipe_store()
    if name not in recipes:
        audit_api("recipes_delete", target=name, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="Recipe not found")
    dependents = [recipe_name for recipe_name, record in recipes.items() if name in record.get("dependencies", [])]
    if dependents:
        raise HTTPException(status_code=409, detail=f"Recipe is required by: {', '.join(sorted(dependents))}")
    recipes.pop(name)
    save_recipes(RECIPES_DB, recipes)
    audit_api("recipes_delete", target=name)
    return {"message": f"Recipe {name} removed"}

def _authorize_recipe_target(
    endpoint: str, container_name: Optional[str], x_api_key: Optional[str], x_user_token: Optional[str]
) -> None:
    auth_context = authorize(endpoint, "recipes_apply", x_api_key, x_user_token, containers=container_name)
    if not container_name and auth_context.get("allowed_containers"):
        raise HTTPException(status_code=403, detail="Host recipe operations require unrestricted container scope")
    if container_name and not CONTAINER_NAME_PATTERN.fullmatch(container_name):
        raise HTTPException(status_code=400, detail="Invalid container name")


@app.post("/recipes/apply")
def apply_recipe(
    payload: RecipeApplyRequest, background_tasks: BackgroundTasks = None,
    x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None),
):
    _authorize_recipe_target("recipes_apply", payload.container_name, x_api_key, x_user_token)
    recipes = _load_recipe_store()
    if payload.recipe_name not in recipes:
        audit_api("recipes_apply", target=payload.container_name or "host", details={"error": "recipe not found"}, status="error")
        raise HTTPException(status_code=404, detail="Recipe not found")
    overrides = normalize_parameters(payload.parameters)
    try:
        plan, steps = build_recipe_execution(
            payload.recipe_name,
            recipes,
            include_dependencies=payload.include_dependencies,
            overrides=overrides,
        )
    except ValueError as exc:
        audit_api("recipes_apply", target=payload.container_name or "host", details={"error": str(exc)}, status="error")
        raise HTTPException(status_code=400, detail=str(exc))
    audit_api(
        "recipes_apply",
        target=payload.container_name or "host",
        details={
            "recipe": payload.recipe_name,
            "plan": plan,
            "parameters_count": len(overrides),
            "dry_run": payload.dry_run,
        },
    )
    if payload.dry_run:
        return {
            "message": "Recipe plan generated",
            "recipe": payload.recipe_name,
            "applied": [],
            "container": payload.container_name,
            "plan": _format_recipe_plan(steps),
            "probe": {},
        }
    manager = None
    index_updated = False
    installed_packages: set[str] = set()
    applied: List[str] = []
    try:
        for step in steps:
            recipe_name = step["name"]
            packages = [package for package in step["packages"] if package and package not in installed_packages]
            if packages:
                if manager is None:
                    manager = detect_package_manager(payload.container_name)
                if payload.update_index and not index_updated:
                    update_package_index(manager, payload.container_name)
                    index_updated = True
                if manager == "apt":
                    cmd = ["apt-get", "install", "-y"] + packages
                elif manager == "dnf":
                    cmd = ["dnf", "install", "-y"] + packages
                else:
                    cmd = ["yum", "install", "-y"] + packages
                run_package_command(cmd, payload.container_name)
                installed_packages.update(packages)
            for command in step["commands"]:
                if payload.container_name:
                    exec_in_container(payload.container_name, ["sh", "-c", command], audit_arguments=False)
                else:
                    run_command(["sh", "-c", command])
            applied.append(recipe_name)
    except Exception as exc:
        status_code = exc.status_code if isinstance(exc, HTTPException) else 500
        audit_api("recipes_apply", target=payload.container_name or "host", details={
            "recipe": payload.recipe_name, "failed_step": recipe_name, "applied": applied, "status_code": status_code,
        }, status="error")
        raise HTTPException(status_code=status_code, detail=f"Recipe step '{recipe_name}' failed") from exc
    probe = {}
    health_history_entry = None
    if payload.container_name and payload.probe_services:
        from fortress.containers import probe_container_services

        try:
            probe = probe_container_services(payload.container_name)
        except Exception as exc:
            probe = {"error": str(exc)}
        lamp_targets = collect_lamp_health_targets(applied)
        if lamp_targets.get("detected"):
            probe["health_checks"] = _collect_lamp_health_report(payload.container_name, lamp_targets)
            health_history_entry, alert_event = _append_recipe_health_history_entry(
                payload.container_name,
                payload.recipe_name,
                applied,
                probe["health_checks"],
            )
            if alert_event and ALERT_WEBHOOK and background_tasks is not None:
                ctx = get_request_context()
                subject = f"recipe_health:{alert_event['container_name']}:{alert_event['recipe_name']}"
                try:
                    alert_store.enqueue(alert_event, subject, ctx.get("actor", "system"), ctx.get("request_id"))
                except OSError as exc:
                    # The recipe has already been applied. Do not report it as failed.
                    logging.error("Could not queue a recipe health alert: %s", exc)
                else:
                    background_tasks.add_task(_deliver_alerts)
    audit_api(
        "recipes_apply_complete",
        target=payload.container_name or "host",
        details={
            "recipe": payload.recipe_name,
            "applied": applied,
            "probe": bool(probe),
            "health_failures": probe.get("health_checks", {}).get("summary", {}).get("failed"),
            "health_recorded": bool(health_history_entry),
        },
    )
    response = {
        "message": "Recipe applied",
        "recipe": payload.recipe_name,
        "applied": applied,
        "container": payload.container_name,
        "plan": _format_recipe_plan(steps),
        "probe": probe,
    }
    if health_history_entry is not None:
        response["health_history"] = {
            "id": health_history_entry.get("id"),
            "timestamp": health_history_entry.get("timestamp"),
        }
    return response

@app.post("/recipes/plan")
def plan_recipe(payload: RecipeApplyRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    _authorize_recipe_target("recipes_plan", payload.container_name, x_api_key, x_user_token)
    recipes = _load_recipe_store()
    if payload.recipe_name not in recipes:
        audit_api("recipes_plan", target=payload.container_name or "host", details={"error": "recipe not found"}, status="error")
        raise HTTPException(status_code=404, detail="Recipe not found")
    overrides = normalize_parameters(payload.parameters)
    try:
        plan, steps = build_recipe_execution(
            payload.recipe_name,
            recipes,
            include_dependencies=payload.include_dependencies,
            overrides=overrides,
        )
    except ValueError as exc:
        audit_api("recipes_plan", target=payload.container_name or "host", details={"error": str(exc)}, status="error")
        raise HTTPException(status_code=400, detail=str(exc))
    audit_api("recipes_plan", target=payload.container_name or "host", details={"recipe": payload.recipe_name, "plan": plan})
    return {"recipe": payload.recipe_name, "container": payload.container_name, "plan": _format_recipe_plan(steps), "dependencies": plan}


# --- WEBSITE MANAGEMENT ---

def _load_site_store() -> Dict[str, Dict[str, Any]]:
    return load_sites(SITES_DB)

def _resolve_site_record(sites: Dict[str, Dict[str, Any]], site_id: str) -> Dict[str, Any]:
    record = sites.get(site_id)
    if not record:
        raise HTTPException(status_code=404, detail="Site not found")
    return record


@contextmanager
def _audit_site_failure(action: str, site_id: str):
    try:
        yield
    except Exception as exc:
        # System error text can contain command arguments or database credentials.
        details = {"status_code": exc.status_code} if isinstance(exc, HTTPException) else {"error_type": type(exc).__name__}
        audit_api(action, target=site_id, details=details, status="error")
        raise


@contextmanager
def _site_mutation(
    action: str, auth_context: Dict[str, Any], site_id: str,
    *, write_store: bool = False, new_id: Optional[str] = None, allow_pending: bool = False,
):
    with _audit_site_failure(action, site_id):
        # Check scope before allocating a lock, then recheck against the locked record.
        record = _resolve_site_record(_load_site_store(), site_id)
        enforce_container_scope(auth_context, record["container_name"])
        if new_id is not None:
            validate_site_name(new_id)
        with ExitStack() as locks:
            # Always acquire site locks first, in the same order for both sides of a rename.
            for name in sorted({site_id, new_id or site_id}):
                locks.enter_context(json_store_lock(site_lock_path(SITES_DB, name)))
            if write_store:
                locks.enter_context(json_store_lock(SITES_DB))
            sites = _load_site_store()
            record = _resolve_site_record(sites, site_id)
            enforce_container_scope(auth_context, record["container_name"])
            if not allow_pending:
                pending = _load_site_operation(site_id)
                if pending:
                    # The site lock is ours, so its previous owner did not finish.
                    raise HTTPException(409, {
                        "message": f"An unfinished {pending.record['action']} needs recovery before this site can change",
                        "operation_id": pending.record["operation_id"],
                    })
            yield sites, record


def _load_site_operation(site_id: str) -> Optional[SiteOperation]:
    try:
        return SiteOperation.load(SITES_DB, site_id)
    except (OSError, ValueError):
        raise HTTPException(500, "Could not read the site recovery record") from None


def _require_site_database_available(container_name: str, database: Optional[Dict[str, Any]], site_id: str) -> None:
    """Call with the site store locked. Rollbacks register their database under the same lock."""
    name = (database or {}).get("name")
    if not isinstance(name, str):
        return
    try:
        operations = list(iter_operations(SITES_DB))
    except (OSError, ValueError):
        raise HTTPException(500, "Could not read the site recovery records") from None
    for operation in operations:
        if (
            operation["site_id"] != site_id
            and operation["container_name"] == container_name
            and (operation.get("database_name") or "").casefold() == name.casefold()
        ):
            raise HTTPException(409, "Database is in use by an unfinished rollback of another site")


def _new_site_staging_path() -> str:
    # Guests clear /tmp at boot. Recovery checkpoints have to outlive a restart.
    return f"/var/tmp/fortress-site-{uuid.uuid4().hex}"


@contextmanager
def _site_operation(
    action: str, site_id: str, record: Dict[str, Any], docroot: str,
    *, backup_id: Optional[str] = None, database: Optional[Dict[str, Any]] = None,
):
    container_name = record["container_name"]
    operation = SiteOperation.create(
        SITES_DB, site_id, action=action, container_name=container_name, docroot=docroot, backup_id=backup_id,
        database_name=database["name"] if database else None, staging_path=_new_site_staging_path(),
        request_id=(REQUEST_CONTEXT.get() or {}).get("request_id"),
    )
    with json_store_lock(SITES_DB):
        if database:
            # Another site may have claimed this database since the plan was checked.
            _site_rollback_database(_load_site_store(), record, site_id)
        operation.save()
    recovery_failed = False
    try:
        with _site_staging_dir(container_name, operation.staging):
            try:
                yield operation
            except _SiteRecoveryFailed:
                recovery_failed = True
                operation.note("recovery_failed")
                raise
            finally:
                if not recovery_failed:
                    operation.settle()
    finally:
        if not recovery_failed:
            operation.finish()


@contextmanager
def _site_staging_dir(container_name: str, path: Optional[str] = None):
    path = path or _new_site_staging_path()
    exec_in_container(container_name, ["mkdir", "-m", "700", "--", path])
    keep_checkpoint = False
    try:
        yield path
    except _SiteRecoveryFailed:
        keep_checkpoint = True
        raise
    finally:
        if not keep_checkpoint:
            try:
                exec_in_container(container_name, ["rm", "-rf", "--", path])
            except Exception:
                logging.warning("Could not clean up site staging directory in container %s", container_name)


class _SiteRecoveryFailed(HTTPException):
    pass


# Resolve the parent physically to check both the private workspace and any
# guest mount points under the docroot. The docroot itself may be a mount.
_SITE_DOCROOT_GUARD = r"""
root_arg=$1
workspace=$2
parent=${root_arg%/*}
parent=${parent:-/}
mkdir -p -- "$parent"
parent=$(cd -P -- "$parent" && pwd -P)
root="${parent%/}/${root_arg##*/}"
workspace=$(cd -P -- "$workspace" && pwd -P)
case "$workspace" in
    "$root"|"$root"/*) echo 'Site staging must be outside the document root' >&2; exit 1 ;;
esac
if [ -f "$workspace/docroot-path" ]; then
    IFS= read -r checkpoint_root < "$workspace/docroot-path"
    if [ "$root" != "$checkpoint_root" ]; then
        echo 'Document root parent changed during site operation' >&2
        exit 1
    fi
fi
if [ -r /proc/self/mountinfo ]; then
    while IFS=' ' read -r id parent_id device mount_root target rest; do
        case "$target" in *\\*) target=$(printf '%b' "$target") ;; esac
        case "$target" in
            "$root"/*) echo 'Document root contains a nested mount' >&2; exit 1 ;;
        esac
    done < /proc/self/mountinfo
fi
"""
_SITE_DOCROOT_CLEAR = r"""
clear_docroot() {
    (cd -- "$root" && find . -xdev -depth -mindepth 1 "$@" -delete)
}
"""


def _validate_site_docroot(docroot: str) -> str:
    docroot = posixpath.normpath(docroot)
    if not docroot.startswith("/") or not docroot.strip("/") or not docroot.isprintable():
        raise HTTPException(status_code=400, detail="Site document root must be an absolute directory below /")
    return docroot


def _run_docroot_script(container_name: str, docroot: str, staging: str, *, script: str, mode: str = "replace") -> None:
    exec_in_container(container_name, ["sh", "-ec", _SITE_DOCROOT_GUARD + script, "fortress-site", docroot, staging, mode])


def _restore_site_docroot(container_name: str, docroot: str, staging: str) -> None:
    # Check that the checkpoint is complete before clearing anything. Replaying it is safe.
    _run_docroot_script(container_name, docroot, staging, script=_SITE_DOCROOT_CLEAR + r"""
if [ ! -f "$workspace/docroot-path" ] ||
    { [ ! -d "$workspace/previous-docroot" ] && [ ! -f "$workspace/previous-docroot-absent" ]; }; then
    echo 'Document root checkpoint is missing' >&2
    exit 1
fi
if [ -L "$root" ] || { [ -e "$root" ] && [ ! -d "$root" ]; }; then
    rm -f -- "$root"
fi
if [ -d "$root" ]; then
    clear_docroot
fi
if [ -d "$workspace/previous-docroot" ]; then
    mkdir -p -- "$root"
    cp -a -- "$workspace/previous-docroot/." "$root/"
elif [ -d "$root" ]; then
    rmdir -- "$root"
fi
""")


@contextmanager
def _site_docroot_change(operation: SiteOperation, *, keep_dotfiles: bool = False):
    container_name, docroot, staging, site_id = (
        operation.record[key] for key in ("container_name", "docroot", "staging_path", "site_id")
    )
    mode = "keep-dotfiles" if keep_dotfiles else "replace"
    _run_docroot_script(container_name, docroot, staging, mode=mode, script=r"""
if [ -L "$root" ] || { [ -e "$root" ] && [ ! -d "$root" ]; }; then
    echo 'Document root must be a directory' >&2
    exit 1
fi
if [ -d "$root" ]; then
    cp -a -- "$root" "$workspace/previous-docroot"
else
    : > "$workspace/previous-docroot-absent"
fi
printf '%s\n' "$root" > "$workspace/docroot-path"
sync -f "$workspace" 2>/dev/null || sync
""")
    audit_internal("site_docroot_checkpoint", target=site_id, details={"staging_path": staging})
    operation.changing(DOCUMENT_ROOT, "replacing_files")
    try:
        _run_docroot_script(container_name, docroot, staging, mode=mode, script=_SITE_DOCROOT_CLEAR + r"""
test ! -L "$root"
mkdir -p -- "$root"
if [ "$3" = keep-dotfiles ]; then
    clear_docroot ! -path './.*'
else
    clear_docroot
fi
""")
        yield
    except BaseException as failure:
        operation.note("recovering")
        try:
            _restore_site_docroot(container_name, docroot, staging)
        except BaseException:
            audit_internal("site_docroot_restore_failed", target=site_id, details={"staging_path": staging}, status="error")
            detail = {"message": "Could not recover the site document root", "staging_path": staging}
            if isinstance(failure, _SiteRecoveryFailed):
                detail.update(failure.detail)
                detail["message"] = "Could not recover the site database and document root"
                detail["document_root_recovery_failed"] = True
            raise _SiteRecoveryFailed(
                status_code=500,
                detail=detail,
            ) from None
        operation.note("recovering", restored=DOCUMENT_ROOT)
        audit_internal("site_docroot_restored", target=site_id)
        raise


def _site_backup_paths(backup_id: str) -> Tuple[str, str]:
    if not backup_id or not backup_id.isprintable() or "/" in backup_id or "\\" in backup_id:
        raise HTTPException(status_code=400, detail="Invalid site backup identifier")
    return (
        os.path.join(SITE_BACKUP_DIR, f"{backup_id}.tar.gz"),
        os.path.join(SITE_BACKUP_DIR, f"{backup_id}.json"),
    )


@contextmanager
def _renamed_site_backups(site_id: str, new_id: str, container_name: str):
    """Give a site's backups to its new name, and return them if the rename fails.

    Backup IDs keep the old name because archives and their database dumps are named after them.
    Hold both site locks. Repeating a rename that was cut short picks up the remaining backups.
    """
    backups: Dict[str, Dict[str, Any]] = {}
    for entry in sorted(os.listdir(SITE_BACKUP_DIR)) if os.path.isdir(SITE_BACKUP_DIR) else []:
        if not entry.endswith(".json"):
            continue
        path = os.path.join(SITE_BACKUP_DIR, entry)
        meta = load_json_dict(path, label="Site backup metadata")
        if meta.get("site_id") == site_id and meta.get("container_name", container_name) == container_name:
            backups[path] = meta
    started: List[str] = []
    try:
        for path, meta in backups.items():
            started.append(path)
            save_json(path, {**meta, "site_id": new_id})
        yield len(backups)
    except BaseException:
        for path in started:
            try:
                save_json(path, backups[path])
            except OSError:
                audit_internal(
                    "site_backup_owner_restore_failed", target=site_id,
                    details={"metadata": os.path.basename(path), "site_id": new_id}, status="error",
                )
        raise


def _parse_certificate_expiry(raw_value: str) -> Optional[datetime]:
    text = str(raw_value or "").strip()
    if text.startswith("notAfter="):
        text = text.split("=", 1)[1].strip()
    if not text:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _resolve_site_tls_status(site: Dict[str, Any]) -> Dict[str, Any]:
    tls = site.get("tls") if isinstance(site.get("tls"), dict) else {}
    mode = str(tls.get("mode") or "disabled").lower()
    cert_path = str(tls.get("cert_path") or "").strip() or None
    cert_name = str(tls.get("cert_name") or site.get("primary_domain") or "").strip() or None
    status: Dict[str, Any] = {
        "mode": mode,
        "cert_name": cert_name,
        "cert_path": cert_path,
        "checked_at": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "auto_renewal_supported": mode == "letsencrypt",
        "renewal_due": None,
        "status": "unknown",
    }
    if mode == "letsencrypt" and cert_name:
        status["renewal_history"] = command_logger.tls_renewal_history(cert_name)
    if mode == "disabled":
        status.update(
            {
                "enabled": False,
                "status": "disabled",
                "message": "TLS is disabled for this site",
                "certificate_present": False,
            }
        )
        return status
    status["enabled"] = True
    if not cert_path:
        status.update(
            {
                "status": "missing",
                "message": "TLS certificate path is not configured",
                "certificate_present": False,
            }
        )
        return status
    cert_exists = os.path.isfile(cert_path)
    status["certificate_present"] = cert_exists
    if not cert_exists:
        status.update(
            {
                "status": "missing",
                "message": "TLS certificate file is missing on disk",
            }
        )
        return status
    if not shutil.which("openssl"):
        status.update(
            {
                "status": "unknown",
                "message": "openssl is unavailable; expiry could not be read",
            }
        )
        return status
    try:
        output = run_command(["openssl", "x509", "-in", cert_path, "-noout", "-enddate"])
        expires_at = _parse_certificate_expiry(output)
        if expires_at is None:
            status.update(
                {
                    "status": "unknown",
                    "message": "Unable to parse certificate expiry timestamp",
                }
            )
            return status
        now = datetime.now(timezone.utc)
        seconds_left = int((expires_at - now).total_seconds())
        days_left = round(seconds_left / 86400, 2)
        status["expires_at"] = expires_at.isoformat().replace("+00:00", "Z")
        status["days_remaining"] = days_left
        status["renewal_due"] = days_left <= 30
        if seconds_left <= 0:
            status["status"] = "expired"
            status["message"] = "TLS certificate is expired"
        elif days_left <= 30:
            status["status"] = "expiring_soon"
            status["message"] = "TLS certificate expires within 30 days"
        else:
            status["status"] = "valid"
            status["message"] = "TLS certificate is valid"
    except HTTPException as exc:
        status.update(
            {
                "status": "error",
                "message": f"Failed to inspect TLS certificate: {exc.detail}",
            }
        )
    return status

def _container_user_exists(container_name: str, username: str) -> bool:
    try:
        exec_in_container(container_name, ["id", "-u", username])
        return True
    except HTTPException:
        return False

def _resolve_runtime_identity(container_name: str, runtime: Dict[str, Any]) -> Tuple[str, str]:
    user = runtime.get("user")
    group = runtime.get("group")
    if user and group:
        return user, group
    if _container_user_exists(container_name, "www-data"):
        return "www-data", "www-data"
    if _container_user_exists(container_name, "apache"):
        return "apache", "apache"
    return "root", "root"

def _ensure_docroot(container_name: str, docroot: str, user: str, group: str) -> None:
    exec_in_container(container_name, [
        "sh", "-ec", 'test ! -L "$1"; mkdir -p -- "$1"; chown -R -- "$2" "$1"',
        "fortress-site", docroot, f"{user}:{group}",
    ])

PHP_VERSION_PATTERN = re.compile(r"^\d+\.\d+$")
FPM_TIMEOUT_PATTERN = re.compile(r"^\d+(?:ms|s|m|h|d)?$")

def _container_dir_exists(container_name: str, path: str) -> bool:
    try:
        exec_in_container(container_name, ["sh", "-c", f"test -d {shlex.quote(path)}"])
        return True
    except HTTPException:
        return False

def _detect_php_version(container_name: str) -> Optional[str]:
    try:
        output = exec_in_container(
            container_name,
            ["sh", "-c", "php -r 'echo PHP_MAJOR_VERSION.\".\".PHP_MINOR_VERSION;'"],
        )
        version = output.strip()
        if PHP_VERSION_PATTERN.match(version):
            return version
    except HTTPException:
        pass
    output = exec_in_container(container_name, ["sh", "-c", "ls -1 /etc/php 2>/dev/null || true"])
    candidates = []
    for line in output.splitlines():
        line = line.strip()
        if PHP_VERSION_PATTERN.match(line):
            candidates.append(line)
    if not candidates:
        return None
    candidates.sort(key=lambda value: tuple(int(part) for part in value.split(".")))
    return candidates[-1]

def _resolve_php_ini_dir(container_name: str, php_version: Optional[str]) -> Optional[str]:
    candidates: List[str] = []
    resolved_version = php_version or _detect_php_version(container_name)
    if resolved_version:
        candidates.append(f"/etc/php/{resolved_version}/fpm/conf.d")
        candidates.append(f"/etc/php/{resolved_version}/cli/conf.d")
    candidates.append("/etc/php.d")
    candidates.append("/etc/php/conf.d")
    for path in candidates:
        if _container_dir_exists(container_name, path):
            return path
    return None

def _php_ini_file_name(site_id: str) -> str:
    return f"99-fortress-{site_id}.ini"


def _php_fpm_pool_file_name(site_id: str) -> str:
    return f"zz-fortress-{site_id}.conf"


def _apply_php_ini_overrides(container_name: str, site_id: str, runtime: Dict[str, Any]) -> Dict[str, Any]:
    overrides = runtime.get("php_ini_overrides") or {}
    if overrides is None:
        overrides = {}
    if not isinstance(overrides, dict):
        raise HTTPException(status_code=400, detail="php_ini_overrides must be an object map")
    php_version = runtime.get("php_version")
    ini_dir = _resolve_php_ini_dir(container_name, php_version)
    if not ini_dir:
        if overrides:
            raise HTTPException(status_code=400, detail="Unable to locate PHP ini directory inside container")
        return {"path": None, "applied": False, "removed": False}
    ini_path = os.path.join(ini_dir, _php_ini_file_name(site_id))
    if not overrides:
        exec_in_container(container_name, ["sh", "-c", f"rm -f {shlex.quote(ini_path)}"])
        return {"path": ini_path, "applied": False, "removed": True}
    lines = [
        f"; Fortress overrides for site {site_id}",
        f"; Generated {datetime.utcnow().isoformat()}Z",
    ]
    for key in sorted(overrides.keys()):
        key_str = str(key).strip()
        value_str = str(overrides[key]).strip()
        if not key_str:
            continue
        if "\n" in key_str or "\n" in value_str:
            raise HTTPException(status_code=400, detail="php_ini_overrides entries cannot contain newlines")
        lines.append(f"{key_str} = {value_str}")
    content = "\n".join(lines) + "\n"
    delimiter = "__FORTRESS_INI__"
    if delimiter in content:
        raise HTTPException(status_code=400, detail="php_ini_overrides contains an unsupported delimiter value")
    cmd = f"mkdir -p {shlex.quote(ini_dir)} && cat <<'{delimiter}' > {shlex.quote(ini_path)}\n{content}{delimiter}\n"
    exec_in_container(container_name, ["sh", "-c", cmd])
    return {"path": ini_path, "applied": True, "removed": False}


def _resolve_php_fpm_pool_dir(container_name: str, php_version: Optional[str]) -> Optional[str]:
    candidates: List[str] = []
    resolved_version = php_version or _detect_php_version(container_name)
    if resolved_version:
        candidates.append(f"/etc/php/{resolved_version}/fpm/pool.d")
    candidates.append("/etc/php-fpm.d")
    for path in candidates:
        if _container_dir_exists(container_name, path):
            return path
    return None


def _normalize_fpm_pool_tuning(raw_config: Any) -> Dict[str, Any]:
    if raw_config is None:
        return {"name": "www", "directives": {}}
    if isinstance(raw_config, str):
        name = raw_config.strip() or "www"
        return {"name": name, "directives": {}}
    if not isinstance(raw_config, dict):
        raise HTTPException(status_code=400, detail="runtime.fpm_pool must be null, string, or object")

    pool_name = str(raw_config.get("name") or "www").strip() or "www"
    directives: Dict[str, str] = {}

    if raw_config.get("pm") is not None:
        pm_value = str(raw_config.get("pm")).strip().lower()
        if pm_value not in {"static", "dynamic", "ondemand"}:
            raise HTTPException(status_code=400, detail="runtime.fpm_pool.pm must be static, dynamic, or ondemand")
        directives["pm"] = pm_value

    numeric_mappings = [
        ("max_children", "pm.max_children"),
        ("start_servers", "pm.start_servers"),
        ("min_spare_servers", "pm.min_spare_servers"),
        ("max_spare_servers", "pm.max_spare_servers"),
        ("max_requests", "pm.max_requests"),
    ]
    numeric_values: Dict[str, int] = {}
    for source_key, directive_key in numeric_mappings:
        value = raw_config.get(source_key)
        if value is None:
            continue
        try:
            int_value = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"runtime.fpm_pool.{source_key} must be an integer")
        if int_value < 0:
            raise HTTPException(status_code=400, detail=f"runtime.fpm_pool.{source_key} must be >= 0")
        numeric_values[source_key] = int_value
        directives[directive_key] = str(int_value)

    timeout_mappings = [
        ("process_idle_timeout", "pm.process_idle_timeout"),
        ("request_terminate_timeout", "request_terminate_timeout"),
    ]
    for source_key, directive_key in timeout_mappings:
        value = raw_config.get(source_key)
        if value is None:
            continue
        text = str(value).strip()
        if not text or not FPM_TIMEOUT_PATTERN.match(text):
            raise HTTPException(status_code=400, detail=f"runtime.fpm_pool.{source_key} must be a timeout value (e.g. 30s)")
        directives[directive_key] = text

    additional = raw_config.get("additional_overrides") or {}
    if not isinstance(additional, dict):
        raise HTTPException(status_code=400, detail="runtime.fpm_pool.additional_overrides must be an object")
    for key, value in additional.items():
        key_str = str(key).strip()
        value_str = "" if value is None else str(value).strip()
        if not key_str:
            continue
        if "\n" in key_str or "\n" in value_str:
            raise HTTPException(status_code=400, detail="runtime.fpm_pool.additional_overrides entries cannot contain newlines")
        directives[key_str] = value_str

    pm_mode = directives.get("pm")
    if pm_mode == "ondemand":
        invalid_keys = [key for key in ("start_servers", "min_spare_servers", "max_spare_servers") if key in numeric_values]
        if invalid_keys:
            raise HTTPException(
                status_code=400,
                detail=f"runtime.fpm_pool.{invalid_keys[0]} is not valid when pm=ondemand",
            )
    if pm_mode == "static":
        invalid_keys = [key for key in ("start_servers", "min_spare_servers", "max_spare_servers") if key in numeric_values]
        if invalid_keys:
            raise HTTPException(
                status_code=400,
                detail=f"runtime.fpm_pool.{invalid_keys[0]} is not valid when pm=static",
            )
    if "min_spare_servers" in numeric_values and "max_spare_servers" in numeric_values:
        if numeric_values["min_spare_servers"] > numeric_values["max_spare_servers"]:
            raise HTTPException(status_code=400, detail="runtime.fpm_pool.min_spare_servers must be <= max_spare_servers")
    if "max_children" in numeric_values and "start_servers" in numeric_values:
        if numeric_values["start_servers"] > numeric_values["max_children"]:
            raise HTTPException(status_code=400, detail="runtime.fpm_pool.start_servers must be <= max_children")

    return {"name": pool_name, "directives": directives}


def _apply_php_fpm_pool_tuning(container_name: str, site_id: str, runtime: Dict[str, Any]) -> Dict[str, Any]:
    pool_dir = _resolve_php_fpm_pool_dir(container_name, runtime.get("php_version"))
    raw_pool_config = runtime.get("fpm_pool")
    normalized = _normalize_fpm_pool_tuning(raw_pool_config)
    pool_name = normalized.get("name", "www")
    directives = normalized.get("directives", {})
    if not pool_dir:
        if directives:
            raise HTTPException(status_code=400, detail="Unable to locate PHP-FPM pool directory inside container")
        return {"path": None, "pool": pool_name, "applied": False, "removed": False}

    pool_path = os.path.join(pool_dir, _php_fpm_pool_file_name(site_id))
    if not directives:
        exec_in_container(container_name, ["sh", "-c", f"rm -f {shlex.quote(pool_path)}"])
        return {"path": pool_path, "pool": pool_name, "applied": False, "removed": True}

    lines = [
        f"; Fortress PHP-FPM overrides for site {site_id}",
        f"; Generated {datetime.utcnow().isoformat()}Z",
        f"[{pool_name}]",
    ]
    for key in sorted(directives.keys()):
        value = str(directives[key]).strip()
        if "\n" in key or "\n" in value:
            raise HTTPException(status_code=400, detail="runtime.fpm_pool contains unsupported newline characters")
        lines.append(f"{key} = {value}")
    content = "\n".join(lines) + "\n"
    delimiter = "__FORTRESS_FPM_POOL__"
    if delimiter in content:
        raise HTTPException(status_code=400, detail="runtime.fpm_pool contains an unsupported delimiter value")
    cmd = f"mkdir -p {shlex.quote(pool_dir)} && cat <<'{delimiter}' > {shlex.quote(pool_path)}\n{content}{delimiter}\n"
    exec_in_container(container_name, ["sh", "-c", cmd])
    return {
        "path": pool_path,
        "pool": pool_name,
        "applied": True,
        "removed": False,
        "directives": sorted(directives.keys()),
    }

# Every step before the copy is an atomic rename, so the originals are always complete.
# PHP does not load the saved names because of their suffix. A saved original without
# an old file belongs to a rename that was cut short.
_MOVE_SITE_PHP_FILE = r"""
old=$1 new=$2 saved=$3 replaced=$4
[ ! -e "$new" ] || mv -f -- "$new" "$replaced"
[ ! -e "$old" ] || mv -f -- "$old" "$saved"
if [ -e "$saved" ]; then
    cp -p -- "$saved" "$new"
    echo moved
elif [ -e "$replaced" ]; then
    cp -p -- "$replaced" "$new"
fi
"""
_RESTORE_SITE_PHP_FILE = r"""
old=$1 new=$2 saved=$3 replaced=$4 finished=$5
if [ -e "$replaced" ]; then
    mv -f -- "$replaced" "$new"
elif [ -e "$saved" ] || [ "$finished" = yes ]; then
    rm -f -- "$new"
fi
[ ! -e "$saved" ] || mv -f -- "$saved" "$old"
"""


@contextmanager
def _renamed_site_php_file(container_name: str, site_id: str, old_path: str, new_path: str):
    """Move one PHP settings file, and put back both original files if the site update fails."""
    paths = [
        old_path, new_path,
        f"{old_path}.to-{os.path.basename(new_path)}.saved", f"{new_path}.from-{os.path.basename(old_path)}.saved",
    ]
    finished = "no"
    try:
        moved = exec_in_container(container_name, ["sh", "-ec", _MOVE_SITE_PHP_FILE, "fortress-site-rename", *paths])
        finished = "yes"
        yield moved == "moved"
    except BaseException:
        try:
            exec_in_container(
                container_name, ["sh", "-ec", _RESTORE_SITE_PHP_FILE, "fortress-site-rename", *paths, finished],
            )
        except (HTTPException, OSError):
            audit_internal(
                "site_php_file_restore_failed", target=site_id,
                details={"path": old_path, "saved_path": paths[2]}, status="error",
            )
        raise
    try:
        exec_in_container(container_name, ["rm", "-f", "--", *paths[2:]])
    except (HTTPException, OSError):
        logging.warning("Could not remove saved PHP settings files in container %s", container_name)


def _site_php_files_to_rename(
    container_name: str, site_id: str, new_id: str, previous: Dict[str, Any], current: Dict[str, Any], changed: Set[str],
) -> List[Tuple[str, str]]:
    """Files the site has now, and files this update is about to write under the new name."""
    pool = previous.get("fpm_pool")
    kinds = (
        ("php_ini_overrides", previous.get("php_ini_overrides"), _resolve_php_ini_dir, _php_ini_file_name),
        ("fpm_pool", pool and _normalize_fpm_pool_tuning(pool)["directives"], _resolve_php_fpm_pool_dir, _php_fpm_pool_file_name),
    )
    files: List[Tuple[str, str]] = []
    for key, recorded, resolve_dir, file_name in kinds:
        directories: List[str] = []
        if recorded or key in changed:
            directory = resolve_dir(container_name, previous.get("php_version"))
            if directory:
                directories.append(directory)
            elif recorded:
                raise HTTPException(
                    409, "Could not find the site's PHP settings directory. Start the container, or clear the PHP settings before renaming",
                )
        if key in changed and current.get("php_version") != previous.get("php_version"):
            directory = resolve_dir(container_name, current.get("php_version"))
            if directory and directory not in directories:
                directories.append(directory)
        files.extend(
            (os.path.join(directory, file_name(site_id)), os.path.join(directory, file_name(new_id)))
            for directory in directories
        )
    return files


def _read_nginx_config(domain: str) -> Optional[str]:
    config_path = os.path.join(NGINX_CONFIG_DIR, domain)
    if os.path.exists(config_path):
        with open(config_path, "r") as fh:
            return fh.read()
    return None

def _restore_nginx_config(domain: str, previous_config: Optional[str]) -> None:
    config_path = os.path.join(NGINX_CONFIG_DIR, domain)
    if previous_config is not None:
        write_nginx_config(domain, previous_config, NGINX_CONFIG_DIR)
        ensure_nginx_site(domain, config_path, NGINX_ENABLED_DIR)
    else:
        remove_nginx_site(domain, config_path, NGINX_ENABLED_DIR)
    test_nginx_config()
    reload_nginx()

def _apply_nginx_config(domain: str, config_content: str, previous_config: Optional[str]) -> None:
    config_path = os.path.join(NGINX_CONFIG_DIR, domain)
    write_nginx_config(domain, config_content, NGINX_CONFIG_DIR)
    try:
        ensure_nginx_site(domain, config_path, NGINX_ENABLED_DIR)
        test_nginx_config()
        reload_nginx()
    except Exception as exc:
        _restore_nginx_config(domain, previous_config)
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=500, detail=str(exc))

def _apply_nginx_route(
    domain: str,
    domains: Optional[List[str]],
    payload: Dict[str, Any],
    previous_config: Optional[str] = None,
) -> None:
    validate_domain(domain)
    normalize_domains(domain, domains or [])
    validate_port(int(payload["container_port"]), "container_port")
    validate_port(int(payload["listen_port"]), "listen_port")
    tls_payload = payload.get("tls")
    if tls_payload:
        validate_port(int(tls_payload.get("listen_port", 443)), "tls.listen_port")
        if int(tls_payload.get("listen_port", 443)) == int(payload["listen_port"]):
            raise HTTPException(status_code=400, detail="TLS listen_port must differ from listen_port")
        validate_tls_paths(tls_payload["cert_path"], tls_payload["key_path"], tls_payload.get("chain_path"))
    ip = get_container_ip(payload["container_name"], payload["container_interface"])
    config_content = build_nginx_proxy_config(
        domain=domain,
        domains=domains or [],
        listen_address=payload["listen_address"],
        listen_port=payload["listen_port"],
        upstream_host=ip,
        upstream_port=payload["container_port"],
        tls=tls_payload,
        acme_challenge_dir=ACME_CHALLENGE_DIR,
    )
    rollback_config = previous_config if previous_config is not None else _read_nginx_config(domain)
    _apply_nginx_config(domain, config_content, rollback_config)

def _remove_nginx_route(domain: str) -> None:
    config_path = os.path.join(NGINX_CONFIG_DIR, domain)
    previous_config = _read_nginx_config(domain)
    try:
        remove_nginx_site(domain, config_path, NGINX_ENABLED_DIR)
        test_nginx_config()
        reload_nginx()
    except Exception as exc:
        if previous_config is not None:
            write_nginx_config(domain, previous_config, NGINX_CONFIG_DIR)
            ensure_nginx_site(domain, config_path, NGINX_ENABLED_DIR)
        raise HTTPException(status_code=500, detail=str(exc))

def _uses_dns_challenge(tls: Dict[str, Any]) -> bool:
    return tls.get("mode") == "letsencrypt" and tls.get("challenge") == "dns-01"


@_holds_store_lock(lambda: ROUTING_DB)
def _apply_site_routing(site: Dict[str, Any], previous_domain: Optional[str] = None) -> None:
    tls_config = site.get("tls") or {}
    tls_payload = None
    tls_mode = tls_config.get("mode", "manual")
    tls_port = tls_config.get("listen_port")
    if tls_port is None:
        tls_port = 443
    routing = {key: value for key, value in (site.get("routing") or {}).items() if value is not None}
    normalized_domains = normalize_domains(site["primary_domain"], site.get("domains") or [])
    domain_aliases = [name for name in normalized_domains if name != site["primary_domain"]]
    routes = load_routes()
    ignore_domain = previous_domain or site["primary_domain"]
    conflicts = find_domain_conflicts(normalized_domains, routes, ignore_domain=ignore_domain)
    if conflicts:
        raise HTTPException(status_code=409, detail={"message": "Routing domain conflict detected", "conflicts": conflicts})
    payload = {
        "container_name": site["container_name"],
        "container_port": routing.get("container_port", 80),
        "container_interface": routing.get("container_interface", "eth0"),
        "listen_address": routing.get("listen_address", "0.0.0.0"),
        "listen_port": routing.get("listen_port", 80),
        "tls": None,
    }
    previous_config = _read_nginx_config(site["primary_domain"])
    if tls_mode == "manual" and tls_config.get("cert_path") and tls_config.get("key_path"):
        tls_payload = {
            "mode": "manual",
            "cert_path": tls_config.get("cert_path"),
            "key_path": tls_config.get("key_path"),
            "chain_path": tls_config.get("chain_path"),
            "listen_port": tls_port,
            "redirect_http": tls_config.get("redirect_http", True),
        }
    elif tls_mode == "disabled":
        tls_payload = None
    elif tls_mode == "letsencrypt":
        dns_challenge = ACME_DNS_CHALLENGE if _uses_dns_challenge(tls_config) else None
        cert_name = tls_config.get("cert_name") or default_certificate_name(site["primary_domain"])
        needs_bootstrap = False
        if dns_challenge is None:
            ensure_acme_challenge_dir(ACME_CHALLENGE_DIR)
            cert_paths = build_certificate_paths(cert_name)
            cert_ready = os.path.isfile(cert_paths["cert_path"]) and os.path.isfile(cert_paths["key_path"])
            needs_bootstrap = (not cert_ready) or (previous_config is None) or ("/.well-known/acme-challenge/" not in previous_config)
        if needs_bootstrap:
            _apply_nginx_route(site["primary_domain"], domain_aliases, payload, previous_config=previous_config)
        try:
            cert_paths = issue_letsencrypt_certificate(
                normalized_domains,
                tls_config.get("email"),
                ACME_CHALLENGE_DIR,
                staging=bool(tls_config.get("staging")),
                cert_name=cert_name,
                dns=dns_challenge,
            )
        except Exception:
            if needs_bootstrap:
                _restore_nginx_config(site["primary_domain"], previous_config)
            raise
        tls_payload = {
            "mode": "letsencrypt",
            "email": tls_config.get("email"),
            "staging": bool(tls_config.get("staging")),
            "challenge": tls_config.get("challenge") or "http-01",
            "cert_name": cert_name,
            "cert_path": cert_paths["cert_path"],
            "key_path": cert_paths["key_path"],
            "chain_path": cert_paths.get("chain_path"),
            "listen_port": tls_port,
            "redirect_http": tls_config.get("redirect_http", True),
        }
        site["tls"] = tls_payload
    elif tls_mode not in ("manual", "disabled"):
        raise HTTPException(status_code=400, detail="Unsupported TLS mode")
    payload["tls"] = tls_payload
    _apply_nginx_route(site["primary_domain"], domain_aliases, payload, previous_config=previous_config)
    route_record = {
        "domain": site["primary_domain"],
        "domains": domain_aliases or None,
        "container_name": site["container_name"],
        "container_port": payload["container_port"],
        "container_interface": payload["container_interface"],
        "listen_address": payload["listen_address"],
        "listen_port": payload["listen_port"],
        "tls": tls_payload,
    }

    def _persist_site_route(current: Dict[str, Any]) -> None:
        if previous_domain and previous_domain != site["primary_domain"]:
            current.pop(previous_domain, None)
        current[site["primary_domain"]] = route_record

    update_routes(_persist_site_route)
    if previous_domain and previous_domain != site["primary_domain"]:
        _remove_nginx_route(previous_domain)

def _backup_site_files(container_name: str, docroot: str, archive_path: str, backup_path: str, dump_path: Optional[str]) -> None:
    cmd = ["tar", "-czf", archive_path, "-C", docroot, "."]
    if dump_path:
        dump_dir, dump_name = os.path.split(dump_path)
        cmd.extend(["-C", dump_dir, "--", dump_name])
    exec_in_container(container_name, cmd)
    run_command(["lxc", "file", "pull", f"{container_name}{archive_path}", backup_path])

def _extract_site_archive(
    container_name: str, archive_path: str, docroot: str, strip_components: int = 0, *, dump_name: Optional[str] = None
) -> None:
    extract_args = ["tar", "-xzf", archive_path, "-C", docroot]
    if strip_components:
        extract_args.append(f"--strip-components={strip_components}")
    if dump_name:
        extract_args.extend(["--anchored", "--no-wildcards", f"--exclude={dump_name}"])
    exec_in_container(container_name, extract_args)

def _site_rollback_database(
    sites: Dict[str, Dict[str, Any]], record: Dict[str, Any], site_id: str
) -> Dict[str, Any]:
    database = record.get("database") or {}
    name = local_site_database_name(database)
    if not database.get("username"):
        raise HTTPException(400, "Database rollback requires a site database account")
    for other_id, other in sites.items():
        other_name = (other.get("database") or {}).get("name")
        if (
            other_id != site_id
            and other.get("container_name") == record["container_name"]
            and isinstance(other_name, str)
            and other_name.casefold() == name.casefold()
        ):
            raise HTTPException(409, "Database rollback requires a database dedicated to this site")
    return database


def _run_site_db_client(
    container_name: str, database: Dict[str, Any], client: str, args: List[str],
    *, staging: str, error: str, sql: str = "", input_path: Optional[str] = None, output_path: Optional[str] = None,
) -> str:
    user = database["username"]
    password = database.get("password") or (database.get("root_password") if user == "root" else None)
    # The file API finishes transmitting stdin before the container command starts.
    # Unlink the private input before starting the client, retaining only its open descriptor.
    client_input = f"{staging}/database-client.input"
    encoded_password = base64.b64encode((password or "").encode()).decode("ascii")
    setup = r'''
input=$1
shift
exec 3< "$input"
rm -f -- "$input"
IFS= read -r encoded <&3
MYSQL_PWD=$(printf '%s' "$encoded" | base64 -d && printf '.')
export MYSQL_PWD=${MYSQL_PWD%.}
'''
    command = [client, "--protocol=socket", f"--user={user}", *args]
    if input_path:
        script = setup + 'dump=$1; shift; exec "$@" < "$dump" 3<&-'
        command.insert(0, input_path)
    elif output_path:
        script = setup + 'umask 077; dump=$1; shift; "$@" > "$dump" 3<&-; test -s "$dump"'
        command.insert(0, output_path)
    else:
        script = setup + 'exec "$@" <&3 3<&-'
    try:
        run_command(
            ["lxc", "file", "push", "--mode=0600", "--", "-", f"{container_name}{client_input}"],
            input_text=f"{encoded_password}\n{sql}",
        )
        return exec_in_container(
            container_name, ["sh", "-ec", script, "fortress-site-db", client_input, *command], audit_arguments=False,
        )
    except (HTTPException, OSError):
        try:
            exec_in_container(container_name, ["rm", "-f", "--", client_input])
        except (HTTPException, OSError):
            logging.warning("Could not clean up private database input in container %s", container_name)
        # Client stderr may include a statement from the dump or account credentials.
        raise HTTPException(500, error) from None


def _checkpoint_site_db(container_name: str, database: Dict[str, Any], path: str) -> None:
    name = database["name"]
    staging = posixpath.dirname(path)
    batch_args = ["--batch", "--raw", "--skip-column-names"]
    grants = _run_site_db_client(
        container_name, database, "mysql", [*batch_args, "--execute=SHOW GRANTS"],
        staging=staging, error="Could not check site database recovery privileges",
    )
    escaped_name = name.replace("_", r"\_")
    prefixes = tuple(f"GRANT ALL PRIVILEGES ON {target} TO " for target in ("*.*", f"`{name}`.*", f"`{escaped_name}`.*"))
    if not any(line.startswith(prefixes) for line in grants.splitlines()):
        raise HTTPException(409, "Database rollback requires a direct ALL PRIVILEGES grant on the site database")
    exists = _run_site_db_client(
        container_name, database, "mysql", [
            *batch_args, "--execute=SELECT EXISTS(SELECT 1 FROM information_schema.SCHEMATA "
            f"WHERE SCHEMA_NAME = '{name}')",
        ], staging=staging, error="Could not check whether the site database exists",
    )
    if exists == "0":
        # Replaying this checkpoint restores the original absence of the database.
        exec_in_container(container_name, [
            "sh", "-ec", 'umask 077; printf "%s\n" "$1" > "$2"',
            "fortress-site-db", f"DROP DATABASE IF EXISTS `{name}`;", path,
        ])
        return
    if exists != "1":
        raise HTTPException(500, "Could not determine whether the site database exists")
    _run_site_db_client(
        container_name, database, "mysqldump",
        ["--skip-force", "--single-transaction", "--quick", "--routines", "--events", "--triggers",
         "--add-drop-database", "--databases", "--", name],
        staging=staging, error="Could not checkpoint the site database", output_path=path,
    )


def _restore_site_db(container_name: str, database: Dict[str, Any], dump_path: str, *, checkpoint: bool = False) -> None:
    args = ["--binary-mode", "--local-infile=0", "--skip-force", "--skip-reconnect"]
    staging = posixpath.dirname(dump_path)
    # The checkpoint recreates and selects the database itself.
    if not checkpoint:
        name = database["name"]
        _run_site_db_client(
            container_name, database, "mysql", [f"--execute=CREATE DATABASE IF NOT EXISTS `{name}`"],
            staging=staging, error="Could not prepare the site database for import",
        )
        args.append(f"--database={name}")
    _run_site_db_client(
        container_name, database, "mysql", args, staging=staging,
        error="Could not import the site database", input_path=dump_path,
    )


@contextmanager
def _site_database_change(operation: SiteOperation, database: Dict[str, Any], checkpoint: str):
    container_name, site_id = operation.record["container_name"], operation.record["site_id"]
    operation.changing(DATABASE, "importing_database")
    try:
        yield
    except BaseException:
        operation.note("recovering")
        try:
            _restore_site_db(container_name, database, checkpoint, checkpoint=True)
        except BaseException:
            audit_internal("site_database_restore_failed", target=site_id, details={"checkpoint": checkpoint}, status="error")
            raise _SiteRecoveryFailed(500, {
                "message": "Could not recover the site database",
                "staging_path": posixpath.dirname(checkpoint),
                "database_checkpoint": checkpoint,
            }) from None
        operation.note("recovering", restored=DATABASE)
        audit_internal("site_database_restored", target=site_id)
        raise

def _restart_site_services(container_name: str, runtime: Dict[str, Any], services: Optional[List[str]]) -> Dict[str, Any]:
    service_sets = build_service_names(runtime)
    targets = extract_service_targets(services)
    restarted: List[str] = []
    failed: List[str] = []
    for target in targets:
        candidates = service_sets.get(target, [target])
        for service in candidates:
            try:
                exec_in_container(container_name, ["sh", "-c", f"systemctl restart {shlex.quote(service)} || service {shlex.quote(service)} restart"])
                restarted.append(service)
                break
            except HTTPException:
                continue
        else:
            failed.append(target)
    return {"restarted": restarted, "failed": failed}


def _restart_site_after_publish(container_name: str, runtime: Dict[str, Any], restart: bool) -> Dict[str, Any]:
    if not restart:
        return {}
    result = _restart_site_services(container_name, runtime, None)
    if result["failed"]:
        raise HTTPException(status_code=500, detail={"message": "Site service restart failed", **result})
    return result

@app.get("/sites")
def list_sites(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_list", "sites_read", x_api_key, x_user_token)
    sites = _load_site_store()
    allowed = auth_context.get("allowed_containers")
    response = []
    for site_id, site in sites.items():
        if allowed and site.get("container_name") not in allowed:
            continue
        response.append({**build_site_summary(site), "pending_recovery": summarize_operation(SITES_DB, site_id)})
    audit_api("sites_list", details={"count": len(response)})
    return {"sites": response}

@app.post("/sites")
@_holds_store_lock(lambda: SITES_DB)
def create_site(payload: SiteCreateRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("sites_create", "sites_manage", x_api_key, x_user_token, containers=payload.container_name)
    if payload.tls and _uses_dns_challenge(payload.tls.dict()):
        authorize("sites_create", "tls_dns_issue", x_api_key, x_user_token, containers=payload.container_name)
    with _audit_site_failure("sites_create", payload.name):
        return _create_site(payload)


def _create_site(payload: SiteCreateRequest):
    sites = _load_site_store()
    record = create_site_record(payload, sites)
    record["docroot"] = _validate_site_docroot(record["docroot"])
    database = record.get("database")
    _require_site_database_available(payload.container_name, database, record["name"])
    database_sql = None
    if database and (payload.create_database or payload.create_user):
        database_sql = build_database_provisioning_sql(
            database, create_database=payload.create_database, create_user=payload.create_user,
        )
    runtime = record.get("runtime") or {}
    user, group = _resolve_runtime_identity(payload.container_name, runtime)
    runtime.setdefault("user", user)
    runtime.setdefault("group", group)
    record["runtime"] = runtime
    _ensure_docroot(payload.container_name, record["docroot"], user, group)
    runtime_changes: Dict[str, Any] = {}
    restart_targets: set[str] = set()
    if payload.runtime is not None:
        runtime_payload = payload.runtime.dict(exclude_unset=True)
        if "php_ini_overrides" in runtime_payload:
            ini_result = _apply_php_ini_overrides(payload.container_name, record["name"], runtime)
            runtime_changes["php_ini"] = ini_result
            if ini_result.get("applied") or ini_result.get("removed"):
                restart_targets.add("php-fpm")
        if "fpm_pool" in runtime_payload:
            fpm_result = _apply_php_fpm_pool_tuning(payload.container_name, record["name"], runtime)
            runtime_changes["fpm_pool"] = fpm_result
            if fpm_result.get("applied") or fpm_result.get("removed"):
                restart_targets.add("php-fpm")
    if restart_targets:
        runtime_changes["restart"] = _restart_site_services(payload.container_name, runtime, sorted(restart_targets))
    if database_sql and database:
        with _site_staging_dir(payload.container_name) as staging:
            _run_site_db_client(
                payload.container_name, {"username": "root", "password": database.get("root_password")}, "mysql",
                ["--binary-mode", "--skip-force", "--skip-reconnect"], staging=staging,
                error="Could not provision the site database", sql=f"{database_sql};\n",
            )
    _apply_site_routing(record)
    save_sites(SITES_DB, sites)
    audit_api("sites_create", target=record["name"], details={"domain": record["primary_domain"]})
    response = {"message": "Site created", "site": sanitize_site_record(record)}
    if runtime_changes:
        response["runtime"] = runtime_changes
    return response

@app.get("/sites/{site_id}")
def get_site(site_id: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_get", "sites_read", x_api_key, x_user_token)
    sites = _load_site_store()
    record = _resolve_site_record(sites, site_id)
    if auth_context.get("allowed_containers"):
        enforce_container_scope(auth_context, record["container_name"])
    audit_api("sites_get", target=site_id)
    response = sanitize_site_record(record)
    response["tls_status"] = _resolve_site_tls_status(record)
    response["pending_recovery"] = summarize_operation(SITES_DB, site_id)
    return {"site": response}


@app.get("/sites/{site_id}/tls/status")
def site_tls_status(site_id: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_tls_status", "sites_read", x_api_key, x_user_token)
    sites = _load_site_store()
    record = _resolve_site_record(sites, site_id)
    if auth_context.get("allowed_containers"):
        enforce_container_scope(auth_context, record["container_name"])
    status = _resolve_site_tls_status(record)
    audit_api("sites_tls_status", target=site_id, details={"status": status.get("status"), "mode": status.get("mode")})
    return {"site_id": site_id, "tls_status": status}

@app.get("/sites/{site_id}/backups")
def list_site_backups(site_id: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_backup_list", "sites_read", x_api_key, x_user_token)
    sites = _load_site_store()
    record = _resolve_site_record(sites, site_id)
    if auth_context.get("allowed_containers"):
        enforce_container_scope(auth_context, record["container_name"])
    backups: List[Dict[str, Any]] = []
    if os.path.isdir(SITE_BACKUP_DIR):
        for entry in os.listdir(SITE_BACKUP_DIR):
            if not entry.endswith(".json"):
                continue
            meta_path = os.path.join(SITE_BACKUP_DIR, entry)
            try:
                meta = load_json_dict(meta_path, label="Site backup metadata")
            except Exception:
                continue
            if meta.get("site_id") != site_id or meta.get("container_name", record["container_name"]) != record["container_name"]:
                continue
            backup_id = meta.get("backup_id") or entry[:-5]
            archive_path = os.path.join(SITE_BACKUP_DIR, f"{backup_id}.tar.gz")
            size = os.path.getsize(archive_path) if os.path.exists(archive_path) else None
            backups.append(
                {
                    "backup_id": backup_id,
                    "created_at": meta.get("created_at"),
                    "include_database": bool(meta.get("include_database")),
                    "path": archive_path if os.path.exists(archive_path) else None,
                    "size_bytes": size,
                }
            )
    backups.sort(key=lambda item: item.get("created_at") or "", reverse=True)
    audit_api("sites_backup_list", target=site_id, details={"count": len(backups)})
    return {"backups": backups}

@app.put("/sites/{site_id}")
def update_site(site_id: str, payload: SiteUpdateRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_update", "sites_manage", x_api_key, x_user_token)
    with _site_mutation("sites_update", auth_context, site_id, write_store=True, new_id=payload.name) as (sites, record), ExitStack() as undo:
        previous_domain = record.get("primary_domain")
        previous_runtime = record.get("runtime") or {}
        record = update_site_record(site_id, payload, sites)
        changes_routing = bool(payload.primary_domain or payload.domains or payload.routing or payload.tls)
        if changes_routing and _uses_dns_challenge(record.get("tls") or {}):
            # Check the merged settings. New names on a site that already uses DNS-01 would be issued too.
            require_permission(auth_context["permissions"], "tls_dns_issue")
        if payload.database is not None:
            _require_site_database_available(record["container_name"], record.get("database"), site_id)
        audit_details: Dict[str, Any] = {"fields": sorted(payload.dict(exclude_unset=True).keys())}
        if record["name"] != site_id:
            moved = undo.enter_context(_renamed_site_backups(site_id, record["name"], record["container_name"]))
            audit_details.update(renamed_from=site_id, backups_moved=moved)
        runtime_changes: Dict[str, Any] = {}
        restart_targets: set[str] = set()
        if record["name"] != site_id:
            container_name = record["container_name"]

            @undo.push
            def restart_with_restored_settings(exc_type, *_):
                # Runs after the files are back. PHP-FPM may have loaded the new settings.
                if exc_type and restart_targets:
                    _restart_site_services(container_name, previous_runtime, sorted(restart_targets))

            php_files = _site_php_files_to_rename(
                container_name, site_id, record["name"], previous_runtime, record.get("runtime") or {},
                set(payload.runtime.dict(exclude_unset=True)) if payload.runtime else set(),
            )
            audit_details["php_files_moved"] = [
                new_path for old_path, new_path in php_files
                if undo.enter_context(_renamed_site_php_file(container_name, site_id, old_path, new_path))
            ]
        if payload.docroot is not None:
            record["docroot"] = _validate_site_docroot(record["docroot"])
            runtime = record.get("runtime") or {}
            user, group = _resolve_runtime_identity(record["container_name"], runtime)
            _ensure_docroot(record["container_name"], record["docroot"], user, group)
        if payload.runtime is not None:
            runtime = record.get("runtime") or {}
            runtime_payload = payload.runtime.dict(exclude_unset=True)
            if "php_ini_overrides" in runtime_payload:
                ini_result = _apply_php_ini_overrides(record["container_name"], record["name"], runtime)
                runtime_changes["php_ini"] = ini_result
                if ini_result.get("applied") or ini_result.get("removed"):
                    restart_targets.add("php-fpm")
            if "fpm_pool" in runtime_payload:
                fpm_result = _apply_php_fpm_pool_tuning(record["container_name"], record["name"], runtime)
                runtime_changes["fpm_pool"] = fpm_result
                if fpm_result.get("applied") or fpm_result.get("removed"):
                    restart_targets.add("php-fpm")
        if restart_targets:
            runtime_changes["restart"] = _restart_site_services(record["container_name"], record.get("runtime") or {}, sorted(restart_targets))
        if changes_routing:
            _apply_site_routing(record, previous_domain=previous_domain)
        save_sites(SITES_DB, sites)
        audit_api("sites_update", target=record["name"], details=audit_details)
        response = {"message": "Site updated", "site": sanitize_site_record(record)}
        if runtime_changes:
            response["runtime"] = runtime_changes
        return response

@app.delete("/sites/{site_id}")
def delete_site(site_id: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_delete", "sites_manage", x_api_key, x_user_token)
    with _site_mutation("sites_delete", auth_context, site_id, write_store=True) as (sites, record):
        delete_site_record(site_id, sites)
        with json_store_lock(ROUTING_DB):
            _remove_nginx_route(record["primary_domain"])
            update_routes(lambda current: current.pop(record["primary_domain"], None))
        save_sites(SITES_DB, sites)
        audit_api("sites_delete", target=site_id, details={"domain": record.get("primary_domain")})
        return {"message": "Site removed", "site": sanitize_site_record(record)}

@app.post("/sites/{site_id}/deploy")
def deploy_site(site_id: str, payload: SiteDeployRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_deploy", "sites_manage", x_api_key, x_user_token)
    with _site_mutation("sites_deploy", auth_context, site_id) as (_, record):
        container_name = record["container_name"]
        remote_archive = payload.source_type == "archive" and payload.source.startswith(("http://", "https://"))
        if payload.source_type == "local" or (payload.source_type == "archive" and not remote_archive):
            require_permission(auth_context["permissions"], "sites_deploy_local")
            if auth_context.get("allowed_containers"):
                raise HTTPException(status_code=403, detail="Deploying from host files requires unrestricted container scope")

        docroot = _validate_site_docroot(record["docroot"])
        with _site_operation("deploy", site_id, record, docroot) as operation:
            staging = operation.staging
            if payload.source_type == "git":
                checkout = f"{staging}/source"
                exec_in_container(container_name, ["git", "clone", "--", payload.source, checkout], audit_arguments=False)
                exec_in_container(container_name, ["git", "-C", checkout, "checkout", payload.ref or "main"])
                src_path = f"{checkout}/{payload.subdir}" if payload.subdir else checkout
            elif payload.source_type == "archive":
                archive_path = f"{staging}/source.tar.gz"
                if remote_archive:
                    exec_in_container(container_name, ["curl", "-fsSL", "-o", archive_path, "--", payload.source], audit_arguments=False)
                else:
                    run_command(["lxc", "file", "push", "--", payload.source, f"{container_name}{archive_path}"])
            with _site_docroot_change(operation, keep_dotfiles=True):
                if payload.source_type == "git":
                    exec_in_container(container_name, ["cp", "-a", "--", f"{src_path}/.", f"{docroot}/"])
                elif payload.source_type == "archive":
                    _extract_site_archive(container_name, archive_path, docroot, payload.strip_components)
                else:
                    run_command(["lxc", "file", "push", "-r", "--", payload.source, f"{container_name}{docroot}"])
                for command in payload.post_deploy_commands:
                    exec_in_container(container_name, ["sh", "-c", command], audit_arguments=False)
                restart_result = _restart_site_after_publish(container_name, record.get("runtime") or {}, payload.restart_services)
        audit_api("sites_deploy", target=site_id, details={"source_type": payload.source_type, "restart": payload.restart_services})
        return {"message": "Site deployed", "restart": restart_result}

@app.post("/sites/{site_id}/backup")
def backup_site(site_id: str, payload: SiteBackupRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_backup", "sites_manage", x_api_key, x_user_token)
    with _site_mutation("sites_backup", auth_context, site_id) as (_, record):
        container_name = record["container_name"]
        docroot = _validate_site_docroot(record["docroot"])
        backup_id = f"{build_site_backup_id(site_id, payload.label)}-{uuid.uuid4().hex}"
        backup_path, meta_path = _site_backup_paths(backup_id)
        os.makedirs(SITE_BACKUP_DIR, exist_ok=True)
        with (
            tempfile.TemporaryDirectory(dir=SITE_BACKUP_DIR, prefix=".site-backup-") as partial_dir,
            _site_staging_dir(container_name) as staging,
        ):
            dump_path = None
            database = record.get("database") or {}
            if payload.include_database and database.get("name") and database.get("username"):
                name = local_site_database_name(database)
                dump_path = f"{staging}/{backup_id}.sql"
                _run_site_db_client(
                    container_name, database, "mysqldump", ["--skip-force", "--", name],
                    staging=staging, error="Could not back up the site database", output_path=dump_path,
                )
            partial_path = os.path.join(partial_dir, "archive.tar.gz")
            _backup_site_files(container_name, docroot, f"{staging}/archive.tar.gz", partial_path, dump_path)
            os.chmod(partial_path, 0o600)
            os.replace(partial_path, backup_path)
            try:
                save_json(meta_path, {
                    "backup_id": backup_id,
                    "site_id": site_id,
                    "container_name": container_name,
                    "include_database": bool(dump_path),
                    **({"database_name": database["name"]} if dump_path else {}),
                    "dump_path": dump_path,
                    "created_at": datetime.utcnow().isoformat(),
                })
            except Exception:
                os.unlink(backup_path)
                raise
        audit_api("sites_backup", target=site_id, details={"backup_id": backup_id, "include_db": bool(dump_path)})
        return {"message": "Backup created", "backup_id": backup_id, "path": backup_path}

def _plan_site_rollback(
    sites: Dict[str, Dict[str, Any]], record: Dict[str, Any], site_id: str, backup_id: str,
) -> Tuple[str, os.stat_result, str, Optional[str], Optional[Dict[str, Any]]]:
    container_name = record["container_name"]
    backup_path, meta_path = _site_backup_paths(backup_id)
    meta = load_json_dict(meta_path, label="Site backup metadata")
    if meta.get("site_id") != site_id or meta.get("container_name", container_name) != container_name:
        raise HTTPException(404, "Backup not found")
    try:
        archive = os.stat(backup_path)
    except FileNotFoundError:
        raise HTTPException(404, "Backup not found") from None
    except OSError:
        raise HTTPException(500, "Could not read backup information") from None
    if not stat.S_ISREG(archive.st_mode):
        raise HTTPException(404, "Backup not found")
    if archive.st_size == 0:
        raise HTTPException(409, "Backup archive is empty")
    docroot = _validate_site_docroot(record["docroot"])
    dump_name = f"{backup_id}.sql" if meta.get("include_database") else None
    database = _site_rollback_database(sites, record, site_id) if dump_name else None
    if database and meta.get("database_name", database["name"]) != database["name"]:
        raise HTTPException(409, "Site backup database does not match the current site binding")
    return backup_path, archive, docroot, dump_name, database


def _site_rollback_revision(
    site_id: str, backup_id: str, container_name: str, archive: os.stat_result, docroot: str,
    database: Optional[Dict[str, Any]], restart_services: bool,
) -> str:
    # Optimistic concurrency marker, not archive authentication or authorization.
    data = (
        site_id, backup_id, container_name, archive.st_dev, archive.st_ino,
        archive.st_size, archive.st_mtime_ns, archive.st_ctime_ns, docroot,
        database and (database["name"], database["username"]), restart_services,
    )
    return hashlib.sha256(json.dumps(data).encode()).hexdigest()


@app.get("/sites/{site_id}/rollback/plan")
def plan_site_rollback(
    site_id: str, backup_id: str, restart_services: bool = True,
    x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None),
):
    action = "sites_rollback_plan"
    auth_context = authorize(action, "sites_manage", x_api_key, x_user_token)
    with _site_mutation(action, auth_context, site_id) as (sites, record):
        _, archive, docroot, _, database = _plan_site_rollback(sites, record, site_id, backup_id)
        result = {
            "site_id": site_id,
            "backup_id": backup_id,
            "container_name": record["container_name"],
            "docroot": docroot,
            "archive_bytes": archive.st_size,
            "includes_database": database is not None,
            "restart_services": restart_services,
            "revision": _site_rollback_revision(
                site_id, backup_id, record["container_name"], archive, docroot, database, restart_services,
            ),
        }
        audit_api(action, target=site_id, details={"backup_id": backup_id, "includes_database": database is not None})
        return result


@app.post("/sites/{site_id}/rollback")
def rollback_site(site_id: str, payload: SiteRollbackRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_rollback", "sites_manage", x_api_key, x_user_token)
    with _site_mutation("sites_rollback", auth_context, site_id) as (sites, record):
        container_name = record["container_name"]
        backup_path, archive, docroot, dump_name, database = _plan_site_rollback(sites, record, site_id, payload.backup_id)
        if payload.plan_revision is not None:
            current = _site_rollback_revision(
                site_id, payload.backup_id, container_name, archive, docroot, database, payload.restart_services,
            )
            if payload.plan_revision != current:
                raise HTTPException(409, "Rollback plan changed; check the backup again")
        with _site_operation(
            "rollback", site_id, record, docroot, backup_id=payload.backup_id, database=database,
        ) as operation:
            staging = operation.staging
            archive_path = f"{staging}/archive.tar.gz"
            input_dump = f"{staging}/restore-database.sql"
            checkpoint = f"{staging}/previous-database.sql"
            run_command(["lxc", "file", "push", backup_path, f"{container_name}{archive_path}"])
            if dump_name and database:
                exec_in_container(container_name, [
                    "sh", "-ec", 'umask 077; tar -xOzf "$1" -- "$2" > "$3"; test -s "$3"',
                    "fortress-site-db", archive_path, dump_name, input_dump,
                ])
                _checkpoint_site_db(container_name, database, checkpoint)
                audit_internal("site_database_checkpoint", target=site_id, details={"checkpoint": checkpoint})
            with _site_docroot_change(operation), ExitStack() as recovery:
                _extract_site_archive(container_name, archive_path, docroot, dump_name=dump_name)
                if database:
                    recovery.enter_context(_site_database_change(operation, database, checkpoint))
                    _restore_site_db(container_name, database, input_dump)
                restart_result = _restart_site_after_publish(container_name, record.get("runtime") or {}, payload.restart_services)
        audit_api("sites_rollback", target=site_id, details={"backup_id": payload.backup_id})
        return {"message": "Rollback complete", "restart": restart_result}

@app.get("/sites/{site_id}/recovery")
def get_site_recovery(site_id: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_recovery_get", "sites_manage", x_api_key, x_user_token)
    with _audit_site_failure("sites_recovery_get", site_id):
        # Read without the site lock so an active operation stays visible.
        record = _resolve_site_record(_load_site_store(), site_id)
        enforce_container_scope(auth_context, record["container_name"])
        operation = _load_site_operation(site_id)
        recovery = describe_operation(SITES_DB, operation.record) if operation else None
        audit_api("sites_recovery_get", target=site_id, details={"state": recovery["state"] if recovery else "none"})
        return {"site_id": site_id, "recovery": recovery}


# A killed API worker can leave its guest command running. Those commands name
# the staging directory in their arguments or hold a file open inside it.
_SITE_STAGING_BUSY = r"""
workspace=$1
for match in $(grep -lF -e "$workspace" /proc/[0-9]*/cmdline 2>/dev/null); do
    process=${match%/cmdline}
    # Skip this shell, and matches that have ended, such as the grep itself.
    if [ "$process" != "/proc/$$" ] && [ -d "$process" ]; then
        echo busy
        exit 0
    fi
done
if ls -l /proc/[0-9]*/fd 2>/dev/null | grep -qF -e "$workspace"; then
    echo busy
fi
"""


def _require_site_staging_idle(container_name: str, staging: str) -> None:
    if exec_in_container(container_name, ["sh", "-c", _SITE_STAGING_BUSY, "fortress-site-check", staging]) == "busy":
        raise HTTPException(409, "A command from the unfinished operation is still running in the container")


def _replay_site_checkpoints(operation: SiteOperation, record: Dict[str, Any]) -> List[str]:
    container_name, docroot, staging, site_id = (
        operation.record[key] for key in ("container_name", "docroot", "staging_path", "site_id")
    )
    database = record.get("database") or {}
    if DATABASE in operation.record["changed"] and database.get("name") != operation.record.get("database_name"):
        raise HTTPException(409, "Site database binding changed since the unfinished operation")
    checkpoint = f"{staging}/previous-database.sql"
    steps = (
        (DATABASE, "site_database", lambda: _restore_site_db(container_name, database, checkpoint, checkpoint=True)),
        (DOCUMENT_ROOT, "site_docroot", lambda: _restore_site_docroot(container_name, docroot, staging)),
    )
    restored: List[str] = []
    operation.note("recovering")
    for part, audit_action, restore in steps:
        if part not in operation.record["changed"]:
            continue
        try:
            restore()
        except (HTTPException, OSError):
            # Keep the checkpoint and try the other part. Either can be replayed again.
            audit_internal(f"{audit_action}_restore_failed", target=site_id, details={"staging_path": staging}, status="error")
            continue
        operation.note("recovering", restored=part)
        audit_internal(f"{audit_action}_restored", target=site_id)
        restored.append(part)
    if operation.record["changed"]:
        operation.note("recovery_failed")
        raise HTTPException(500, {
            "message": "Could not recover the site completely",
            "restored": restored, "remaining": operation.record["changed"], "staging_path": staging,
        })
    return restored


@app.post("/sites/{site_id}/recovery")
def resolve_site_recovery(
    site_id: str, payload: SiteRecoveryRequest,
    x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("sites_recovery", "sites_manage", x_api_key, x_user_token)
    with _site_mutation("sites_recovery", auth_context, site_id, allow_pending=True) as (_, record):
        operation = _load_site_operation(site_id)
        if operation is None:
            raise HTTPException(404, "No unfinished operation for this site")
        if payload.operation_id != operation.record["operation_id"]:
            raise HTTPException(409, "The unfinished operation changed; check it again")
        container_name, staging = record["container_name"], operation.staging
        if operation.record["container_name"] != container_name:
            raise HTTPException(409, "Site container changed since the unfinished operation")
        restored: List[str] = []
        restart: Dict[str, Any] = {}
        if payload.action == "restore":
            _require_site_staging_idle(container_name, staging)
            restored = _replay_site_checkpoints(operation, record)
            if payload.restart_services:
                restart = _restart_site_services(container_name, record.get("runtime") or {}, None)
        try:
            if payload.action == "discard":
                _require_site_staging_idle(container_name, staging)
            operation.settle()
            exec_in_container(container_name, ["rm", "-rf", "--", staging])
            staging_removed = True
        except HTTPException as exc:
            if exc.status_code == 409:
                raise
            # The guest may be gone. Release the site and report where the private files were.
            staging_removed = False
        operation.finish()
        audit_api("sites_recovery", target=site_id, details={
            "operation_id": payload.operation_id, "action": payload.action, "restored": restored,
            "staging_removed": staging_removed, **({} if staging_removed else {"staging_path": staging}),
            **({"restart_failed": restart["failed"]} if restart.get("failed") else {}),
        })
        return {
            "message": "Previous site restored" if payload.action == "restore" else "Unfinished operation discarded",
            "restored": restored, "staging_removed": staging_removed,
            "staging_path": None if staging_removed else staging, "restart": restart,
        }


@app.get("/sites/{site_id}/logs")
def site_logs(
    site_id: str,
    service: Optional[str] = None,
    lines: int = 200,
    since: Optional[str] = None,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("sites_logs", "sites_read", x_api_key, x_user_token)
    sites = _load_site_store()
    record = _resolve_site_record(sites, site_id)
    enforce_container_scope(auth_context, record["container_name"])
    service_name = (service or "apache").lower()
    log_candidates = {
        "apache": ["/var/log/apache2/access.log", "/var/log/httpd/access_log"],
        "nginx": ["/var/log/nginx/access.log"],
        "php-fpm": ["/var/log/php-fpm/error.log", "/var/log/php8.2-fpm.log", "/var/log/php8.1-fpm.log"],
        "app": [os.path.join(record["docroot"], "storage/logs/laravel.log")],
    }
    paths = log_candidates.get(service_name, [])
    if not paths:
        raise HTTPException(status_code=400, detail="Unknown log service")
    for path in paths:
        try:
            output = exec_in_container(record["container_name"], ["sh", "-c", f"tail -n {int(lines)} {shlex.quote(path)}"])
            audit_api("sites_logs", target=site_id, details={"service": service_name})
            return {"logs": output, "truncated": False}
        except HTTPException:
            continue
    raise HTTPException(status_code=404, detail="Log file not found")

@app.get("/sites/{site_id}/health")
def site_health(site_id: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("sites_health", "sites_read", x_api_key, x_user_token)
    sites = _load_site_store()
    record = _resolve_site_record(sites, site_id)
    enforce_container_scope(auth_context, record["container_name"])
    checks = []
    try:
        exec_in_container(record["container_name"], ["test", "-d", record["docroot"]])
        checks.append({"check": "docroot", "status": "ok"})
    except HTTPException as exc:
        checks.append({"check": "docroot", "status": "error", "detail": str(exc.detail)})
    runtime = record.get("runtime") or {}
    services = build_service_names(runtime)
    for label, candidates in services.items():
        ok = False
        for service in candidates:
            try:
                exec_in_container(record["container_name"], ["sh", "-c", f"systemctl is-active {shlex.quote(service)} >/dev/null 2>&1"])
                ok = True
                break
            except HTTPException:
                continue
        checks.append({"check": label, "status": "ok" if ok else "error"})
    status = "ok" if all(item["status"] == "ok" for item in checks) else "error"
    audit_api("sites_health", target=site_id, details={"status": status})
    return {"status": status, "checks": checks}

@app.post("/sites/{site_id}/services/restart")
def restart_site_services(
    site_id: str,
    payload: SiteServiceActionRequest,
    x_api_key: Optional[str] = Header(default=None),
    x_user_token: Optional[str] = Header(default=None),
):
    auth_context = authorize("sites_restart", "sites_manage", x_api_key, x_user_token)
    with _site_mutation("sites_restart", auth_context, site_id) as (_, record):
        result = _restart_site_services(record["container_name"], record.get("runtime") or {}, payload.services)
        status = "error" if result["failed"] else "success"
        audit_api("sites_restart", target=site_id, details=result, status=status)
        message = "Some services failed to restart" if result["failed"] else "Services restarted"
        return {"message": message, **result}

# --- MIGRATIONS ---

@app.get("/migrations/status")
def migration_status(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("migrations_status", "migration_admin", x_api_key, x_user_token)
    status = MIGRATION_ENGINE.status()
    audit_api("migrations_status", details={"pending": status.get("pending")})
    return status

@app.post("/migrations/plan")
def migration_plan(payload: Optional[MigrationPlanRequest] = None, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("migrations_plan", "migration_admin", x_api_key, x_user_token)
    resolved = payload or MigrationPlanRequest()
    plan = MIGRATION_ENGINE.plan(stores=resolved.stores)
    audit_api("migrations_plan", details={"count": len(plan), "stores": resolved.stores})
    return {"dry_run": True, "plan": [entry.__dict__ for entry in plan]}

@app.post("/migrations/apply")
def migration_apply(payload: Optional[MigrationApplyRequest] = None, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("migrations_apply", "migration_admin", x_api_key, x_user_token)
    resolved = payload or MigrationApplyRequest()
    result = MIGRATION_ENGINE.apply(stores=resolved.stores, dry_run=resolved.dry_run, backup=resolved.backup)
    audit_api("migrations_apply", details={"patch_id": result.get("patch_id"), "applied": result.get("applied")})
    return result

@app.post("/migrations/rollback")
def migration_rollback(payload: MigrationRollbackRequest, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("migrations_rollback", "migration_admin", x_api_key, x_user_token)
    try:
        result = MIGRATION_ENGINE.rollback(payload.patch_id, dry_run=payload.dry_run)
    except MigrationRollbackConflict as exc:
        details = {"patch_id": payload.patch_id, "changed_stores": exc.stores}
        audit_api("migrations_rollback", details=details, status="error")
        raise HTTPException(status_code=409, detail={"message": str(exc), "changed_stores": exc.stores}) from exc
    audit_api("migrations_rollback", details={"patch_id": payload.patch_id, "restored": result.get("restored")})
    return result

@app.get("/migrations/ledger")
def migration_ledger(x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("migrations_ledger", "migration_admin", x_api_key, x_user_token)
    entries = load_ledger_entries(MIGRATIONS_DIR)
    audit_api("migrations_ledger", details={"count": len(entries)})
    return {"entries": entries}

# --- ENCRYPTED BACKUP SYSTEM ---

BACKUP_FILENAME_PATTERN = re.compile(
    r"(?P<container>[A-Za-z][A-Za-z0-9-]{0,62})_(?P<timestamp>[0-9]{8}_[0-9]{6})"
    r"(?:-[0-9a-f]{32})?\.tar\.gz\.enc"
)


def _validate_container_name(container_name: str) -> str:
    if not isinstance(container_name, str) or not CONTAINER_NAME_PATTERN.fullmatch(container_name):
        raise HTTPException(status_code=400, detail="Invalid container name")
    return container_name


def _ensure_backup_dir() -> str:
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    root = os.path.realpath(BACKUP_DIR)
    info = os.stat(root)
    if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
        raise HTTPException(status_code=500, detail="Backup directory must be writable only by its trusted owner")
    return root


def _parse_backup_filename(filename: str) -> Optional[Dict[str, str]]:
    if not isinstance(filename, str) or os.path.basename(filename) != filename:
        return None
    match = BACKUP_FILENAME_PATTERN.fullmatch(filename)
    if not match:
        return None
    return {"container": match.group("container"), "timestamp": match.group("timestamp")}


def _container_in_scope(auth_context: Dict[str, Any], container_name: str) -> bool:
    allowed = auth_context.get("allowed_containers")
    return not allowed or container_name in allowed


def perform_encrypted_backup(container_name: str, initiator: str = "system", request_id: Optional[str] = None):
    context_token = REQUEST_CONTEXT.set({"actor": initiator, "endpoint": "backup_task", "request_id": request_id})
    command_token = command_audit.set(audit_event)
    try:
        _validate_container_name(container_name)
        root = Path(_ensure_backup_dir())
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"{container_name}_{timestamp}-{uuid.uuid4().hex}.tar.gz.enc"
        audit_internal("backup_start", target=container_name, details={"filename": filename})
        with tempfile.TemporaryDirectory(dir=root, prefix=".export-") as staging:
            raw_file = Path(staging) / "export.tar.gz"
            run_command(["lxc", "export", container_name, str(raw_file)])
            with raw_file.open("rb") as source, backup_output(root / filename) as output:
                encrypt_backup(source, output, BACKUP_ENCRYPTION_PASSWORD)
        audit_internal("backup_complete", target=container_name, details={"filename": filename})
    except Exception as exc:
        logging.error("Backup failed for %s (%s)", container_name, type(exc).__name__)
        audit_internal("backup_failed", target=container_name, details={"error_type": type(exc).__name__}, status="error")
    finally:
        command_audit.reset(command_token)
        REQUEST_CONTEXT.reset(context_token)

@app.post("/backup/{container_name}")
def trigger_backup(container_name: str, background_tasks: BackgroundTasks, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    authorize("backup_trigger", "manage_backups", x_api_key, x_user_token, containers=container_name)
    try:
        _validate_container_name(container_name)
    except HTTPException as exc:
        audit_api("backup_trigger", details={"error": exc.detail}, status="error")
        raise
    if BACKUP_ENCRYPTION_PASSWORD in ("", DEFAULT_BACKUP_PASSWORD):
        audit_api("backup_trigger", target=container_name, details={"error": "backup password unset"}, status="error")
        raise HTTPException(status_code=503, detail="Set FORTRESS_BACKUP_PASSWORD before creating backups")
    ctx = get_request_context()
    background_tasks.add_task(perform_encrypted_backup, container_name, ctx.get("actor", "system"), ctx.get("request_id"))
    audit_api("backup_trigger", target=container_name)
    return {"message": "Backup started in background"}

@app.get("/backup/list")
def list_backups(container: Optional[str] = None, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("backup_list", "manage_backups", x_api_key, x_user_token, containers=container)
    restricted = bool(auth_context.get("allowed_containers"))
    files: List[str] = []
    items: List[Dict[str, Any]] = []
    root = _ensure_backup_dir()
    for name in sorted(os.listdir(root)):
        if not name.endswith(".enc"):
            continue
        parsed = _parse_backup_filename(name)
        owner = parsed["container"] if parsed else None
        if restricted and (owner is None or not _container_in_scope(auth_context, owner)):
            continue
        if container and owner != container:
            continue
        path = os.path.join(root, name)
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        files.append(name)
        items.append({"filename": name, "container": owner, "timestamp": parsed["timestamp"] if parsed else None, "size_bytes": info.st_size})
    audit_api("backup_list", target=container, details={"count": len(files), "scoped": restricted})
    return {"backups": files, "items": items}

@app.get("/backup/download/{filename}")
def download_backup(filename: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    auth_context = authorize("backup_download", "manage_backups", x_api_key, x_user_token)
    parsed = _parse_backup_filename(filename)
    if parsed is None:
        audit_api("backup_download", details={"error": "invalid filename"}, status="error")
        raise HTTPException(status_code=400, detail="Invalid backup filename")
    try:
        enforce_container_scope(auth_context, parsed["container"])
    except HTTPException:
        audit_api("backup_download", target=filename, details={"error": "container out of scope"}, status="error")
        raise
    backup_root = _ensure_backup_dir()
    file_path = os.path.join(backup_root, filename)
    if os.path.islink(file_path) or not os.path.isfile(file_path):
        audit_api("backup_download", target=filename, details={"error": "not found"}, status="error")
        raise HTTPException(status_code=404, detail="File not found")
    audit_api("backup_download", target=filename, details={"container": parsed["container"]})
    return FileResponse(file_path, media_type="application/octet-stream", filename=filename)

# --- RESTORE LOGIC ---

def _restore_backup(source, container_name: str, dry_run: bool) -> Dict[str, str]:
    if dry_run:
        decrypt_backup(source, None, BACKUP_ENCRYPTION_PASSWORD)
        return {"message": "Backup integrity verified"}
    with tempfile.TemporaryDirectory(prefix=".restore-", dir=_ensure_backup_dir()) as staging:
        archive = Path(staging) / "restore.tar.gz"
        with open(archive, "xb", opener=_owner_only_open) as output:
            decrypt_backup(source, output, BACKUP_ENCRYPTION_PASSWORD)
        run_command(["lxc", "import", str(archive), container_name])
    return {"message": f"Container {container_name} restored successfully"}


def _owner_only_open(path, flags):
    return os.open(path, flags, 0o600)


def _open_stored_backup(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    if stat.S_ISREG(os.fstat(fd).st_mode):
        return fd
    os.close(fd)
    raise FileNotFoundError(errno.ENOENT, "Backup not found")


@app.post("/backup/restore/{filename}")
def restore_stored_backup(
    filename: str, container_name: Optional[str] = None, dry_run: bool = False,
    x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None),
):
    action = "backup_restore"
    auth_context = authorize(action, "restore_container", x_api_key, x_user_token)
    try:
        parsed = _parse_backup_filename(filename)
        if parsed is None:
            raise HTTPException(status_code=400, detail="Invalid backup filename")
        target = _validate_container_name(parsed["container"] if container_name is None else container_name)
        enforce_container_scopes(auth_context, [parsed["container"], target])
        path = os.path.join(_ensure_backup_dir(), filename)
        try:
            source = open(path, "rb", opener=_open_stored_backup)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ELOOP):
                raise HTTPException(status_code=404, detail="Backup not found") from exc
            raise
        with source:
            result = _restore_backup(source, target, dry_run)
        audit_api(action, target=target, details={"filename": filename, "dry_run": dry_run})
        return result
    except HTTPException as exc:
        audit_api(action, details={"status_code": exc.status_code, "dry_run": dry_run}, status="error")
        raise
    except (InvalidBackup, OSError) as exc:
        audit_api(action, details={"error_type": type(exc).__name__, "dry_run": dry_run}, status="error")
        detail = str(exc) if isinstance(exc, InvalidBackup) else "Unable to read or stage backup"
        raise HTTPException(status_code=500, detail=detail) from exc


@app.post("/restore")
def restore_container(file: UploadFile, container_name: str, x_api_key: Optional[str] = Header(default=None), x_user_token: Optional[str] = Header(default=None)):
    action = "restore_container"
    auth_context = authorize(action, "restore_container", x_api_key, x_user_token, containers=container_name)
    try:
        require_permission(auth_context["permissions"], "restore_external_backup")
        if auth_context.get("allowed_containers"):
            raise HTTPException(status_code=403, detail="External backup imports require unrestricted container scope")
        _validate_container_name(container_name)
        size = file.size
        if size is None:
            size = file.file.seek(0, os.SEEK_END)
            file.file.seek(0)
        if RESTORE_MAX_BYTES and size > RESTORE_MAX_BYTES:
            raise HTTPException(status_code=413, detail="Backup upload exceeds FORTRESS_RESTORE_MAX_BYTES")
        result = _restore_backup(file.file, container_name, False)
        audit_api(action, target=container_name, details={"size_bytes": size})
        return result
    except HTTPException as exc:
        audit_api(action, details={"status_code": exc.status_code}, status="error")
        raise
    except (InvalidBackup, OSError) as exc:
        audit_api(action, details={"error_type": type(exc).__name__}, status="error")
        detail = str(exc) if isinstance(exc, InvalidBackup) else "Unable to read or stage backup"
        raise HTTPException(status_code=500, detail=f"Restore failed: {detail}") from exc

if __name__ == "__main__":
    # In production, run behind a real webserver or use SSL context here
    uvicorn.run(
        app, host=HOST_INTERFACE, port=HOST_PORT, access_log=False,
        ssl_keyfile="/etc/fortress/ssl/key.pem", ssl_certfile="/etc/fortress/ssl/cert.pem",
        ws_max_size=terminal_manager.write_limit_bytes, ws_per_message_deflate=False,
    )
