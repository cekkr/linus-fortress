#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="/etc/fortress/fortress.env"
SSL_DIR="/etc/fortress/ssl"
STATE_DIR="/var/lib/fortress"
API_USERS_DB="${STATE_DIR}/api_users.json"
LOG_FILE="/var/log/fortress.log"
API_LOG="/var/log/fortress-api.log"
UI_LOG="/var/log/fortress-ui.log"
SELF_SIGNED_MARKER="${SSL_DIR}/self-signed"
ACME_DIR="${STATE_DIR}/acme-challenges"
VENV_DIR="${ROOT_DIR}/.venv"
UI_DIR="${ROOT_DIR}/ui"

RUN_MODE_ARG=""
UI_ENABLED_ARG=""
DEBUG_ARG=""
FORCE_SETUP=""
RESET_SETTINGS=""
ORIG_ARGS=()

usage() {
  cat <<'EOF'
Usage: ./run-server.sh [options]

Options:
  --mode foreground|screen|service  Choose how to run the server.
  --foreground                      Shortcut for --mode foreground.
  --screen                          Shortcut for --mode screen.
  --service                         Shortcut for --mode service.
  --skip-ui                         Do not start the admin UI server.
  --enable-ui                       Force-start the admin UI server.
  --debug-enable                    Enable debug responses (default).
  --debug-disable                   Disable debug responses.
  --configure                       Re-run first-run prompts.
  --reset                           Reset saved settings (removes fortress.env).
  -h, --help                        Show this help.
EOF
}

log() {
  echo "[fortress] $*"
}

fail() {
  echo "[fortress] Error: $*" >&2
  exit 1
}

prompt_yes_no() {
  local prompt=$1
  local default=${2:-Y}
  local answer=""
  local suffix="[Y/n]"
  if [[ "$default" =~ ^[Nn]$ ]]; then
    suffix="[y/N]"
  fi
  read -r -p "${prompt} ${suffix} " answer || true
  if [[ -z "$answer" ]]; then
    answer="$default"
  fi
  case "$answer" in
    y|Y|yes|YES) return 0 ;;
    n|N|no|NO) return 1 ;;
    *) return 1 ;;
  esac
}

prompt_default() {
  local prompt=$1
  local default=$2
  local answer=""
  read -r -p "${prompt} [${default}]: " answer || true
  if [[ -z "$answer" ]]; then
    answer="$default"
  fi
  printf '%s' "$answer"
}

prompt_secret() {
  local prompt=$1
  local answer=""
  read -r -s -p "${prompt}: " answer || true
  echo
  printf '%s' "$answer"
}

TOKEN_TYPE=""
TOKEN_VALUE=""

parse_typed_token() {
  local raw=$1
  TOKEN_TYPE=""
  TOKEN_VALUE="${raw}"
  if [[ -z "${raw}" || "${raw}" != *:* ]]; then
    return 0
  fi
  local prefix="${raw%%:*}"
  local token="${raw#*:}"
  local normalized="${prefix,,}"
  case "${normalized}" in
    api-key|api_key|master|master-key|master_key|api)
      TOKEN_TYPE="api-key"
      TOKEN_VALUE="${token}"
      ;;
    user-token|user_token|user|delegated|token)
      TOKEN_TYPE="user-token"
      TOKEN_VALUE="${token}"
      ;;
    *)
      TOKEN_TYPE=""
      TOKEN_VALUE="${raw}"
      ;;
  esac
}

format_typed_token() {
  local token_type=$1
  local token=$2
  printf '%s:%s' "${token_type}" "${token}"
}

generate_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
    return 0
  fi
  python3 - <<'PY'
import secrets
print(secrets.token_hex(32))
PY
}

create_delegated_token() {
  local username=$1
  local permissions_raw=$2
  local token
  token=$(generate_secret) || return
  FORTRESS_BOOTSTRAP_TOKEN="${token}" \
  FORTRESS_BOOTSTRAP_USER="${username}" \
  FORTRESS_BOOTSTRAP_PERMS="${permissions_raw}" \
  FORTRESS_BOOTSTRAP_DB="${API_USERS_DB}" \
  PYTHONPATH="${ROOT_DIR}/py" \
    python3 - <<'PY'
import os
import re

from fortress.api_tokens import insert_api_token

path = os.environ["FORTRESS_BOOTSTRAP_DB"]
token = os.environ["FORTRESS_BOOTSTRAP_TOKEN"]
permissions = re.split(r"[,\s]+", os.environ["FORTRESS_BOOTSTRAP_PERMS"].strip())
insert_api_token(path, token, {
    "username": os.environ["FORTRESS_BOOTSTRAP_USER"],
    "permissions": [permission for permission in permissions if permission],
    "allowed_containers": None,
})
print(token)
PY
}

generate_password() {
  local length=$((24 + RANDOM % 9))
  local password=""
  while true; do
    if command -v openssl >/dev/null 2>&1; then
      password=$(openssl rand -base64 64 | tr -dc 'A-Za-z0-9' | head -c "${length}")
    else
      password=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c "${length}")
    fi
    if [[ ${#password} -ge ${length} && "$password" =~ [A-Z] && "$password" =~ [a-z] && "$password" =~ [0-9] ]]; then
      break
    fi
  done
  printf '%s' "${password:0:length}"
}

escape_env_value() {
  local value=$1
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  printf '%s' "$value"
}

write_env_line() {
  local key=$1
  local value=$2
  printf '%s="%s"\n' "$key" "$(escape_env_value "$value")"
}

# The setup wizard owns these settings and rewrites them. Anything else in the
# file, such as signing keys or the update policy, belongs to the operator.
WIZARD_ENV_KEYS=" FORTRESS_HOST_INTERFACE FORTRESS_HOST_PORT FORTRESS_BACKUP_PASSWORD FORTRESS_ACME_CHALLENGE_DIR \
FORTRESS_DEBUG FORTRESS_API_KEY FORTRESS_RUN_MODE FORTRESS_UI_ENABLED FORTRESS_UI_HOST FORTRESS_UI_PORT \
FORTRESS_API_URL FORTRESS_UI_API_KEY FORTRESS_UI_USER_TOKEN FORTRESS_UI_INSECURE_TLS "

print_operator_env() {
  local line key
  [[ -f "${ENV_FILE}" ]] || return 0
  while IFS= read -r line || [[ -n "${line}" ]]; do
    key="${line%%=*}"
    key="${key#export }"
    if [[ "${line}" == *=* && "${WIZARD_ENV_KEYS}" != *" ${key} "* ]]; then
      printf '%s\n' "${line}"
    fi
  done < "${ENV_FILE}"
}

set_env_var() {
  local key=$1
  local value=$2
  local tmp
  tmp=$(mktemp)
  local replaced=0
  if [[ -f "${ENV_FILE}" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      if [[ "$line" == "${key}="* ]]; then
        write_env_line "${key}" "${value}" >> "${tmp}"
        replaced=1
      else
        printf '%s\n' "$line" >> "${tmp}"
      fi
    done < "${ENV_FILE}"
  fi
  if [[ "${replaced}" -eq 0 ]]; then
    write_env_line "${key}" "${value}" >> "${tmp}"
  fi
  chmod 640 "${tmp}"
  chown root:root "${tmp}" >/dev/null 2>&1 || true
  mv "${tmp}" "${ENV_FILE}"
}

selinux_enforcing() {
  if command -v getenforce >/dev/null 2>&1; then
    [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]]
    return
  fi
  if [[ -f /sys/fs/selinux/enforce ]]; then
    [[ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" == "1" ]]
    return
  fi
  return 1
}

restorecon_path() {
  local path=$1
  if selinux_enforcing && command -v restorecon >/dev/null 2>&1; then
    restorecon -Rv "${path}" >/dev/null 2>&1 || true
  fi
}

path_has_noexec() {
  if command -v findmnt >/dev/null 2>&1; then
    if findmnt -no OPTIONS -T "${ROOT_DIR}" 2>/dev/null | grep -qw noexec; then
      return 0
    fi
  fi
  return 1
}

should_relocate_repo() {
  if [[ "${ROOT_DIR}" == /opt/* ]]; then
    return 1
  fi
  if [[ "${ROOT_DIR}" == /root/* || "${ROOT_DIR}" == /home/* ]]; then
    return 0
  fi
  if selinux_enforcing; then
    return 0
  fi
  if path_has_noexec; then
    return 0
  fi
  return 1
}

relocate_repo_for_service() {
  if [[ -n "${FORTRESS_RELOCATED:-}" ]]; then
    return 0
  fi
  if ! should_relocate_repo; then
    return 0
  fi
  local target="/opt/linus-fortress"
  log "Service mode from ${ROOT_DIR} may be blocked by SELinux or noexec mounts."
  if ! prompt_yes_no "Relocate Fortress repo to ${target} for systemd compatibility?" "Y"; then
    log "Continuing without relocating; systemd may fail to execute ${ROOT_DIR}/.venv/bin/python."
    return 0
  fi
  mkdir -p "${target}"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete "${ROOT_DIR}/" "${target}/"
  else
    rm -rf "${target:?}/"*
    cp -a "${ROOT_DIR}/." "${target}/"
  fi
  restorecon_path "${target}"
  log "Re-running from ${target}."
  exec env FORTRESS_RELOCATED=1 "${target}/run-server.sh" "${ORIG_ARGS[@]}"
}

detect_os_id() {
  if [[ -f /etc/os-release ]]; then
    ( . /etc/os-release && printf '%s' "${ID:-}" )
  fi
}

detect_os_version() {
  if [[ -f /etc/os-release ]]; then
    ( . /etc/os-release && printf '%s' "${VERSION_ID:-}" )
  fi
}

maybe_add_snap_path() {
  if [[ -d /snap/bin && ":${PATH}:" != *":/snap/bin:"* ]]; then
    export PATH="/snap/bin:${PATH}"
  fi
}

detect_package_manager() {
  if command -v apt-get >/dev/null 2>&1; then
    echo "apt"
    return 0
  fi
  if command -v dnf >/dev/null 2>&1; then
    echo "dnf"
    return 0
  fi
  if command -v yum >/dev/null 2>&1; then
    echo "yum"
    return 0
  fi
  return 1
}

install_packages() {
  local manager=$1
  shift
  local packages=("$@")
  if [[ ${#packages[@]} -eq 0 ]]; then
    return 0
  fi
  if [[ "$manager" == "apt" ]]; then
    apt-get update -y
    local rc=0
    set +e
    apt-get install -y "${packages[@]}"
    rc=$?
    set -e
    if [[ $rc -ne 0 ]]; then
      fail "apt-get install failed. Try 'apt-get -y --fix-broken install' and re-run."
    fi
  elif [[ "$manager" == "dnf" ]]; then
    local rc=0
    set +e
    dnf -y install "${packages[@]}"
    rc=$?
    if [[ $rc -ne 0 ]]; then
      log "dnf install failed; retrying with --nobest."
      dnf -y --nobest install "${packages[@]}"
      rc=$?
    fi
    if [[ $rc -ne 0 ]]; then
      log "dnf install failed; retrying with --skip-broken."
      dnf -y --skip-broken install "${packages[@]}"
      rc=$?
    fi
    set -e
    return $rc
  else
    local rc=0
    set +e
    yum -y install "${packages[@]}"
    rc=$?
    if [[ $rc -ne 0 ]]; then
      log "yum install failed; retrying with --nobest."
      yum -y --nobest install "${packages[@]}"
      rc=$?
    fi
    if [[ $rc -ne 0 ]]; then
      log "yum install failed; retrying with --skip-broken."
      yum -y --skip-broken install "${packages[@]}"
      rc=$?
    fi
    set -e
    return $rc
  fi
}

package_installed() {
  local manager=$1
  local package=$2
  if [[ "$manager" == "apt" ]]; then
    dpkg -s "$package" >/dev/null 2>&1
  else
    rpm -q "$package" >/dev/null 2>&1
  fi
}

ensure_packages_installed() {
  local manager=$1
  shift
  local packages=("$@")
  local missing=()
  local package=""
  for package in "${packages[@]}"; do
    if ! package_installed "$manager" "$package"; then
      missing+=("$package")
    fi
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    log "Installing missing packages: ${missing[*]}"
    install_packages "$manager" "${missing[@]}"
    local still_missing=()
    for package in "${missing[@]}"; do
      if ! package_installed "$manager" "$package"; then
        still_missing+=("$package")
      fi
    done
    if [[ ${#still_missing[@]} -gt 0 ]]; then
      fail "Unable to install required packages: ${still_missing[*]}"
    fi
  fi
}

ensure_epel_release() {
  local manager=$1
  if [[ "$manager" != "dnf" && "$manager" != "yum" ]]; then
    return 0
  fi
  if rpm -q epel-release >/dev/null 2>&1; then
    return 0
  fi
  log "Installing EPEL repository."
  install_packages "$manager" epel-release
}

ensure_snapd() {
  local manager=$1
  if command -v snap >/dev/null 2>&1; then
    maybe_add_snap_path
    return 0
  fi
  ensure_epel_release "$manager"
  log "Installing snapd for LXD."
  ensure_packages_installed "$manager" snapd
  systemctl enable --now snapd.socket
  if [[ ! -e /snap ]]; then
    ln -s /var/lib/snapd/snap /snap
  fi
  maybe_add_snap_path
}

report_snap_selinux_failure() {
  local output=$1
  [[ "$output" == *"cannot mount squashfs image"* ]] || return 0
  command -v getenforce >/dev/null 2>&1 && command -v semodule >/dev/null 2>&1 || return 0
  local mode modules release
  mode=$(getenforce 2>/dev/null) || return 0
  [[ "$mode" == "Enforcing" || "$mode" == "Permissive" ]] || return 0
  modules=$(semodule -l 2>/dev/null) || return 0
  if grep -Eq '^snappy([[:space:]]|$)' <<< "$modules"; then
    return 0
  fi
  release=$(detect_os_version)
  [[ "$release" =~ ^[0-9]+\.[0-9]+$ ]] || return 0
  log "Snap could not mount SquashFS and the snappy SELinux policy is missing on AlmaLinux $release." >&2
  log "Install matching signed snapd, snap-confine, and snapd-selinux RPMs from EPEL $release, then rerun run-server.sh." >&2
}

ensure_snap_lxd() {
  if command -v lxc >/dev/null 2>&1 && command -v lxd >/dev/null 2>&1; then
    return 0
  fi
  if ! command -v snap >/dev/null 2>&1; then
    fail "snap is not available; cannot install LXD via snap."
  fi
  if snap list lxd >/dev/null 2>&1; then
    maybe_add_snap_path
    return 0
  fi
  log "Installing LXD via snap."
  local output status
  if output=$(LC_ALL=C snap install lxd 2>&1); then
    [[ -z "$output" ]] || printf '%s\n' "$output"
  else
    status=$?
    printf '%s\n' "$output" >&2
    report_snap_selinux_failure "$output"
    return "$status"
  fi
  maybe_add_snap_path
  if ! command -v lxc >/dev/null 2>&1; then
    log "Warning: lxc not found in PATH; log out and back in to refresh snap paths."
  fi
}

ensure_root() {
  if [[ $(id -u) -eq 0 ]]; then
    return 0
  fi
  if command -v sudo >/dev/null 2>&1; then
    exec sudo -E bash "$0" "$@"
  fi
  fail "Run as root or install sudo."
}

ensure_dirs() {
  mkdir -p "${SSL_DIR}" "${STATE_DIR}" "${STATE_DIR}/backups" "${STATE_DIR}/shares" "${ACME_DIR}"
  touch "${LOG_FILE}" "${API_LOG}" "${UI_LOG}"
}

ensure_tls() {
  if [[ -f "${SSL_DIR}/key.pem" && -f "${SSL_DIR}/cert.pem" ]]; then
    return 0
  fi
  log "Generating self-signed TLS certificate under ${SSL_DIR}."
  openssl req -x509 -nodes -newkey rsa:2048 -days 365 -subj "/CN=fortress" \
    -keyout "${SSL_DIR}/key.pem" -out "${SSL_DIR}/cert.pem"
  touch "${SELF_SIGNED_MARKER}"
}

ensure_python_venv_support() {
  local manager=$1
  if python3 - <<'PY' >/dev/null 2>&1
import venv
PY
  then
    return 0
  fi
  if [[ "$manager" == "apt" ]]; then
    ensure_packages_installed "$manager" python3-venv
  else
    ensure_packages_installed "$manager" python3-virtualenv
  fi
  if ! python3 - <<'PY' >/dev/null 2>&1
import venv
PY
  then
    fail "python3 venv module is unavailable; install python3-venv or python3-virtualenv."
  fi
}

ensure_python_env() {
  if [[ ! -d "${VENV_DIR}" ]]; then
    python3 -m venv "${VENV_DIR}"
  fi
  "${VENV_DIR}/bin/pip" install --upgrade pip
  "${VENV_DIR}/bin/pip" install -r "${ROOT_DIR}/requirements.txt"
}

ensure_node_deps() {
  if [[ ! -d "${UI_DIR}" ]]; then
    return 0
  fi
  (cd "${UI_DIR}" && npm install)
}

ensure_nginx_sites_include() (
  nginx_dir=${1:-/etc/nginx}
  enabled_dir="${nginx_dir}/sites-enabled"
  managed_include="${nginx_dir}/conf.d/fortress-sites.conf"
  candidate=""
  installed=0

  mkdir -p -m 0755 -- "${nginx_dir}/sites-available" "$enabled_dir" || exit 1
  # Fortress names route files after domains without a .conf suffix.
  probe=$(mktemp "${enabled_dir}/fortress-include-check.XXXXXXXX") || exit 1
  trap '
    rm -f -- "$probe"
    if [[ -n "$candidate" ]]; then rm -f -- "$candidate"; fi
    if (( installed )); then rm -f -- "$managed_include"; fi
  ' EXIT

  dump=$(nginx -T) || exit 1
  if grep -Fxq "# configuration file ${probe}:" <<< "$dump"; then
    exit 0
  fi

  candidate=$(mktemp "${nginx_dir}/conf.d/.fortress-sites.XXXXXXXX") || exit 1
  printf 'include %s/*;\n' "$enabled_dir" > "$candidate" || exit 1
  chmod 0644 "$candidate" || exit 1
  # Publish without overwriting an existing operator file or following a symlink.
  ln -T -- "$candidate" "$managed_include" || exit 1
  installed=1
  dump=$(nginx -T) || exit 1
  if ! grep -Fxq "# configuration file ${probe}:" <<< "$dump"; then
    log "nginx did not load ${managed_include}; include conf.d/*.conf inside its http block."
    exit 1
  fi

  rm -f -- "$probe" || exit 1
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx; then
    if ! systemctl reload nginx; then
      rm -f -- "$managed_include" || exit 1
      installed=0
      systemctl reload nginx || log "Warning: nginx could not reload its previous configuration."
      exit 1
    fi
  fi
  installed=0
)

ensure_certbot() {
  local manager=$1
  if command -v certbot >/dev/null 2>&1; then
    return 0
  fi
  log "Attempting to install certbot for Let's Encrypt."
  set +e
  if [[ "$manager" == "apt" ]]; then
    apt-get update -y
    apt-get install -y certbot
  elif [[ "$manager" == "dnf" ]]; then
    dnf -y install epel-release
    dnf -y install certbot
  else
    yum -y install epel-release
    yum -y install certbot
  fi
  set -e
  if ! command -v certbot >/dev/null 2>&1; then
    log "Warning: certbot install failed. Install certbot manually to enable Let's Encrypt."
  fi
}

find_lxc_binary() {
  local lxc_bin=""
  lxc_bin=$(command -v lxc || true)
  if [[ -z "${lxc_bin}" && -x /snap/bin/lxc ]]; then
    lxc_bin="/snap/bin/lxc"
  fi
  printf '%s' "${lxc_bin}"
}

find_lxd_binary() {
  local lxd_bin=""
  lxd_bin=$(command -v lxd || true)
  if [[ -z "${lxd_bin}" && -x /snap/bin/lxd ]]; then
    lxd_bin="/snap/bin/lxd"
  fi
  printf '%s' "${lxd_bin}"
}

ensure_lxd_initialized() {
  local lxc_bin=""
  local lxd_bin=""
  lxc_bin=$(find_lxc_binary)
  lxd_bin=$(find_lxd_binary)
  if [[ -z "${lxc_bin}" ]]; then
    log "lxc not found; container features will be unavailable."
    return 0
  fi
  if "${lxc_bin}" info >/dev/null 2>&1; then
    return 0
  fi
  log "LXD is installed but not initialized."
  if [[ -z "${lxd_bin}" ]]; then
    log "lxd command not found; cannot run lxd init."
    return 0
  fi
  log "LXD is installed but not initialized; running 'lxd init --auto'."
  if ! "${lxd_bin}" init --auto >/dev/null 2>&1; then
    log "Warning: automatic 'lxd init --auto' failed. Container APIs may fail until LXD is initialized."
    return 0
  fi
  if "${lxc_bin}" info >/dev/null 2>&1; then
    log "LXD initialization completed."
  else
    log "Warning: LXD still appears unavailable after auto-init."
  fi
}

select_lxd_storage_pool() {
  local lxc_bin=$1
  local raw=""
  raw=$("${lxc_bin}" storage list --format json 2>/dev/null || true)
  if [[ -z "${raw}" ]]; then
    printf ''
    return 0
  fi
  FORTRESS_STORAGE_POOLS_JSON="${raw}" python3 - <<'PY'
import json
import os

raw = os.environ.get("FORTRESS_STORAGE_POOLS_JSON", "")
if not raw:
    raise SystemExit(0)
try:
    payload = json.loads(raw)
except json.JSONDecodeError:
    raise SystemExit(0)

names = []
seen = set()

def add(value):
    if not isinstance(value, str):
        return
    normalized = value.strip()
    lowered = normalized.lower()
    if not normalized or lowered in seen:
        return
    seen.add(lowered)
    names.append(normalized)

if isinstance(payload, list):
    for item in payload:
        if isinstance(item, dict):
            add(item.get("name") or item.get("Name"))
        else:
            add(item)
elif isinstance(payload, dict):
    for key, value in payload.items():
        if isinstance(value, dict):
            add(value.get("name") or value.get("Name"))
        add(key)
elif isinstance(payload, str):
    add(payload)

for preferred in ("default", "local"):
    for name in names:
        if name.lower() == preferred:
            print(name)
            raise SystemExit(0)

if names:
    print(names[0])
PY
}

find_default_profile_root_device() {
  local lxc_bin=$1
  local device=""
  while IFS= read -r device; do
    device=$(printf '%s' "${device}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    if [[ -z "${device}" ]]; then
      continue
    fi
    local dtype=""
    local dpath=""
    dtype=$("${lxc_bin}" profile device get default "${device}" type 2>/dev/null || true)
    dpath=$("${lxc_bin}" profile device get default "${device}" path 2>/dev/null || true)
    if [[ "${dtype}" == "disk" && "${dpath}" == "/" ]]; then
      printf '%s' "${device}"
      return 0
    fi
  done < <("${lxc_bin}" profile device list default 2>/dev/null || true)
  return 1
}

ensure_lxd_root_disk_profile() {
  local lxc_bin=""
  lxc_bin=$(find_lxc_binary)
  if [[ -z "${lxc_bin}" ]]; then
    return 0
  fi
  if ! "${lxc_bin}" info >/dev/null 2>&1; then
    log "LXD daemon unreachable; skipping default profile root disk checks."
    return 0
  fi
  local pool=""
  pool=$(select_lxd_storage_pool "${lxc_bin}")
  if [[ -z "${pool}" ]]; then
    log "No LXD storage pool detected; attempting to create 'default' (dir) pool."
    if "${lxc_bin}" storage create default dir >/dev/null 2>&1; then
      pool="default"
      log "Created LXD storage pool '${pool}'."
    else
      log "Warning: unable to detect or create an LXD storage pool; container launch may fail."
      return 0
    fi
  fi
  if ! "${lxc_bin}" profile show default >/dev/null 2>&1; then
    log "LXD profile 'default' missing; creating it."
    if ! "${lxc_bin}" profile create default >/dev/null 2>&1; then
      log "Warning: unable to create LXD profile 'default'."
      return 0
    fi
  fi
  local root_device=""
  root_device=$(find_default_profile_root_device "${lxc_bin}" || true)
  if [[ -z "${root_device}" ]]; then
    log "Adding LXD default profile root disk device on pool '${pool}'."
    if ! "${lxc_bin}" profile device add default root disk path=/ pool="${pool}" >/dev/null 2>&1; then
      log "Warning: failed to add default profile root disk device."
    fi
    return 0
  fi
  local root_pool=""
  root_pool=$("${lxc_bin}" profile device get default "${root_device}" pool 2>/dev/null || true)
  if [[ -z "${root_pool}" ]]; then
    log "Setting pool '${pool}' on LXD default profile root device '${root_device}'."
    if ! "${lxc_bin}" profile device set default "${root_device}" pool "${pool}" >/dev/null 2>&1; then
      log "Warning: failed to set pool on default profile root device '${root_device}'."
    fi
  fi
}

has_running_instances() {
  local found="0"
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet fortress.service; then
      found="1"
    fi
    if systemctl is-active --quiet fortress-ui.service; then
      found="1"
    fi
  fi
  if command -v screen >/dev/null 2>&1; then
    if screen -list | grep -q "fortress-api"; then
      found="1"
    fi
    if screen -list | grep -q "fortress-ui"; then
      found="1"
    fi
  fi
  if pgrep -f "${ROOT_DIR}/py/server.py" >/dev/null 2>&1; then
    found="1"
  fi
  if [[ -d "${UI_DIR}" ]] && pgrep -f "${UI_DIR}/server.js" >/dev/null 2>&1; then
    found="1"
  fi
  [[ "${found}" == "1" ]]
}

kill_pids() {
  local pids=$1
  if [[ -z "${pids}" ]]; then
    return 0
  fi
  kill -TERM ${pids} >/dev/null 2>&1 || true
  for _ in {1..10}; do
    if ! kill -0 ${pids} >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  kill -KILL ${pids} >/dev/null 2>&1 || true
}

stop_existing_instances() {
  if ! has_running_instances; then
    return 0
  fi
  if ! prompt_yes_no "Detected running Fortress processes/services. Stop them now?" "Y"; then
    log "Continuing without stopping existing Fortress processes."
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop fortress.service >/dev/null 2>&1 || true
    systemctl stop fortress-ui.service >/dev/null 2>&1 || true
  fi
  if command -v screen >/dev/null 2>&1; then
    screen -S fortress-api -X quit >/dev/null 2>&1 || true
    screen -S fortress-ui -X quit >/dev/null 2>&1 || true
  fi
  local api_pids=""
  api_pids=$(pgrep -f "${ROOT_DIR}/py/server.py" || true)
  kill_pids "${api_pids}"
  if [[ -d "${UI_DIR}" ]]; then
    local ui_pids=""
    ui_pids=$(pgrep -f "${UI_DIR}/server.js" || true)
    kill_pids "${ui_pids}"
  fi
}

warn_selinux_service_path() {
  local run_mode=$1
  if [[ "${run_mode}" != "service" ]]; then
    return 0
  fi
  if ! selinux_enforcing; then
    return 0
  fi
  if [[ "${ROOT_DIR}" == /root/* || "${ROOT_DIR}" == /home/* ]]; then
    log "Warning: SELinux can block systemd from executing files under ${ROOT_DIR}."
    log "Consider moving the repo to /opt/linus-fortress, or run: chcon -R -t bin_t ${ROOT_DIR}"
  fi
}

is_loopback_host() {
  local host=$1
  case "${host}" in
    127.0.0.1|localhost|::1) return 0 ;;
    *) return 1 ;;
  esac
}

ensure_firewalld_port_open() {
  local port=$1
  local zone=$2
  if firewall-cmd --zone="${zone}" --query-port="${port}/tcp" >/dev/null 2>&1; then
    return 0
  fi
  set +e
  firewall-cmd --zone="${zone}" --add-port="${port}/tcp"
  firewall-cmd --zone="${zone}" --permanent --add-port="${port}/tcp"
  firewall-cmd --reload
  set -e
}

ensure_ufw_port_open() {
  local port=$1
  if ! command -v ufw >/dev/null 2>&1; then
    return 0
  fi
  if ! ufw status >/dev/null 2>&1; then
    return 0
  fi
  if ufw status | grep -q "Status: inactive"; then
    return 0
  fi
  if ufw status | grep -qE "\\b${port}/tcp\\b"; then
    return 0
  fi
  ufw allow "${port}/tcp" >/dev/null 2>&1 || true
}

ensure_firewall_port_open() {
  local host=$1
  local port=$2
  if is_loopback_host "${host}"; then
    return 0
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    local zone
    zone=$(firewall-cmd --get-default-zone 2>/dev/null || true)
    if [[ -z "${zone}" ]]; then
      zone="public"
    fi
    ensure_firewalld_port_open "${port}" "${zone}"
    return 0
  fi
  ensure_ufw_port_open "${port}"
}

maybe_open_firewall_ports() {
  local api_host=$1
  local api_port=$2
  local ui_enabled=$3
  local ui_host=$4
  local ui_port=$5
  ensure_firewall_port_open "${api_host}" "${api_port}"
  if [[ "${ui_enabled}" == "1" ]]; then
    ensure_firewall_port_open "${ui_host}" "${ui_port}"
  fi
}

ensure_sshd_setting() {
  local key=$1
  local value=$2
  local config="/etc/ssh/sshd_config"
  if [[ ! -f "${config}" ]]; then
    fail "Missing ${config}; cannot update SSH settings."
  fi
  if grep -qE "^[#[:space:]]*${key}\\b" "${config}"; then
    sed -i -E "s|^[#[:space:]]*${key}\\b.*|${key} ${value}|" "${config}"
  else
    printf '\n%s %s\n' "${key}" "${value}" >> "${config}"
  fi
}

create_admin_user() {
  local username=$1
  local password=$2
  if id -u "${username}" >/dev/null 2>&1; then
    log "User ${username} already exists; ensuring sudo access."
  else
    if command -v adduser >/dev/null 2>&1; then
      adduser "${username}"
    else
      useradd -m "${username}"
    fi
  fi
  usermod -aG wheel "${username}"
  if [[ -n "${password}" ]]; then
    printf '%s:%s\n' "${username}" "${password}" | chpasswd
  fi
}

maybe_harden_ssh() {
  local username=""
  local password=""
  local user_exists="0"
  local ssh_changed="0"
  if ! prompt_yes_no "Apply AlmaLinux SSH hardening (create sudo user + optional root login disable)?" "N"; then
    return 0
  fi
  username=$(prompt_default "SSH admin username" "adminuser")
  if [[ "${username}" == "root" ]]; then
    fail "Refusing to use root as the SSH admin user."
  fi
  if id -u "${username}" >/dev/null 2>&1; then
    user_exists="1"
  fi
  if [[ "${user_exists}" == "1" ]]; then
    log "User ${username} already exists."
    if prompt_yes_no "Reset password for ${username}?" "N"; then
      password=$(prompt_secret "Password for ${username} (leave blank to auto-generate)")
      if [[ -z "${password}" ]]; then
        password=$(generate_password)
        log "Generated password for ${username}: ${password}"
      fi
    fi
  else
    password=$(prompt_secret "Password for ${username} (leave blank to auto-generate)")
    if [[ -z "${password}" ]]; then
      password=$(generate_password)
      log "Generated password for ${username}: ${password}"
    fi
  fi
  create_admin_user "${username}" "${password}"
  if getent group lxd >/dev/null 2>&1; then
    if prompt_yes_no "Add ${username} to the lxd group?" "Y"; then
      usermod -aG lxd "${username}"
    fi
  fi
  if prompt_yes_no "Disable root SSH login now?" "Y"; then
    ensure_sshd_setting "PermitRootLogin" "no"
    ssh_changed="1"
  fi
  if prompt_yes_no "Disable SSH password authentication (requires SSH keys)?" "N"; then
    ensure_sshd_setting "PasswordAuthentication" "no"
    ssh_changed="1"
  fi
  if [[ "${ssh_changed}" == "1" ]]; then
    systemctl restart sshd
    log "SSH configuration updated. Test login as ${username} before ending this session."
  fi
}

resolve_node_bin() {
  local for_service=${1:-0}
  local candidate=""
  if [[ -n "${FORTRESS_NODE_BIN:-}" && -x "${FORTRESS_NODE_BIN}" ]]; then
    printf '%s' "${FORTRESS_NODE_BIN}"
    return 0
  fi
  if [[ "${for_service}" == "1" ]]; then
    if [[ -x /root/.nvm/versions/node/current/bin/node ]]; then
      printf '%s' "/root/.nvm/versions/node/current/bin/node"
      return 0
    fi
    local nvm_latest=""
    nvm_latest=$(ls -1 /root/.nvm/versions/node/v*/bin/node 2>/dev/null | sort -V | tail -1 || true)
    if [[ -n "${nvm_latest}" && -x "${nvm_latest}" ]]; then
      printf '%s' "${nvm_latest}"
      return 0
    fi
  fi
  if [[ "${for_service}" == "1" ]]; then
    for candidate in /usr/bin/node /usr/local/bin/node /bin/node /snap/bin/node; do
      if [[ -x "${candidate}" ]]; then
        printf '%s' "${candidate}"
        return 0
      fi
    done
  fi
  candidate=$(command -v node || true)
  if [[ -n "${candidate}" && -x "${candidate}" ]]; then
    printf '%s' "${candidate}"
    return 0
  fi
  return 1
}

start_ui_nohup() {
  if [[ ! -d "${UI_DIR}" ]]; then
    log "UI directory not found; skipping admin UI."
    return 0
  fi
  local node_bin
  node_bin=$(resolve_node_bin 0 || true)
  if [[ -z "$node_bin" ]]; then
    fail "node not found; install Node.js or disable the UI."
  fi
  log "Starting admin UI in background (logs: ${UI_LOG})."
  nohup "${node_bin}" "${UI_DIR}/server.js" >> "${UI_LOG}" 2>&1 &
}

start_api_foreground() {
  log "Starting Fortress API server in foreground."
  exec "${VENV_DIR}/bin/python" "${ROOT_DIR}/py/server.py"
}

start_screen_sessions() {
  if ! command -v screen >/dev/null 2>&1; then
    fail "screen not installed; rerun with --mode foreground or install screen."
  fi
  local path_prefix=""
  if [[ -d /snap/bin ]]; then
    path_prefix="export PATH=\"/snap/bin:\\$PATH\"; "
  fi
  local node_bin=""
  if [[ "${FORTRESS_UI_ENABLED:-}" == "1" ]]; then
    node_bin=$(resolve_node_bin 0 || true)
    if [[ -z "$node_bin" ]]; then
      fail "node not found; install Node.js or disable the UI."
    fi
  fi
  if screen -list | grep -q "fortress-api"; then
    log "Screen session fortress-api already running; skipping."
  else
    screen -dmS fortress-api bash -lc "${path_prefix}cd \"${ROOT_DIR}\" && set -a && source \"${ENV_FILE}\" && set +a && exec \"${VENV_DIR}/bin/python\" \"${ROOT_DIR}/py/server.py\""
  fi
  if [[ "${FORTRESS_UI_ENABLED:-}" == "1" ]]; then
    if screen -list | grep -q "fortress-ui"; then
      log "Screen session fortress-ui already running; skipping."
    else
      screen -dmS fortress-ui bash -lc "${path_prefix}cd \"${UI_DIR}\" && set -a && source \"${ENV_FILE}\" && set +a && exec \"${node_bin}\" \"${UI_DIR}/server.js\""
    fi
  fi
}

write_systemd_service() {
  local node_bin=$1
  local api_service="/etc/systemd/system/fortress.service"
  local ui_service="/etc/systemd/system/fortress-ui.service"
  local path_line=""
  if [[ -d /snap/bin ]]; then
    path_line="Environment=PATH=/snap/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  fi

  cat > "${api_service}" <<EOF
[Unit]
Description=Linus Fortress API
After=network.target

[Service]
Type=simple
WorkingDirectory=${ROOT_DIR}
EnvironmentFile=${ENV_FILE}
${path_line}
ExecStart=${VENV_DIR}/bin/python ${ROOT_DIR}/py/server.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

  if [[ "${FORTRESS_UI_ENABLED:-}" == "1" ]]; then
    cat > "${ui_service}" <<EOF
[Unit]
Description=Linus Fortress Admin UI
After=network.target

[Service]
Type=simple
WorkingDirectory=${UI_DIR}
EnvironmentFile=${ENV_FILE}
${path_line}
ExecStart=${node_bin} ${UI_DIR}/server.js
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
  else
    rm -f "${ui_service}"
    systemctl disable --now fortress-ui.service >/dev/null 2>&1 || true
  fi

  systemctl daemon-reload
  systemctl enable --now fortress.service
  if [[ "${FORTRESS_UI_ENABLED:-}" == "1" ]]; then
    systemctl enable --now fortress-ui.service
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --mode)
        RUN_MODE_ARG=${2:-}
        shift 2
        ;;
      --foreground)
        RUN_MODE_ARG="foreground"
        shift
        ;;
      --screen)
        RUN_MODE_ARG="screen"
        shift
        ;;
      --service)
        RUN_MODE_ARG="service"
        shift
        ;;
      --skip-ui)
        UI_ENABLED_ARG="0"
        shift
        ;;
      --enable-ui)
        UI_ENABLED_ARG="1"
        shift
        ;;
      --debug-enable)
        DEBUG_ARG="1"
        shift
        ;;
      --debug-disable)
        DEBUG_ARG="0"
        shift
        ;;
      --configure)
        FORCE_SETUP="1"
        shift
        ;;
      --reset)
        RESET_SETTINGS="1"
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        fail "Unknown argument: $1"
        ;;
    esac
  done
}

main() {
  ORIG_ARGS=("$@")
  parse_args "$@"
  ensure_root "$@"
  maybe_add_snap_path

  if [[ -n "${RESET_SETTINGS}" ]]; then
    if prompt_yes_no "Reset saved settings in ${ENV_FILE}?" "Y"; then
      rm -f "${ENV_FILE}"
      FORCE_SETUP="1"
      log "Settings reset; configuration will be collected again."
    fi
  fi

  local first_run="0"
  if [[ -n "${FORCE_SETUP}" || ! -f "${ENV_FILE}" ]]; then
    first_run="1"
  fi

  local manager
  manager=$(detect_package_manager) || fail "Unsupported OS (requires apt-get, dnf, or yum)."
  local os_id=""
  os_id=$(detect_os_id)
  local is_almalinux="0"
  if [[ "${os_id}" == "almalinux" ]]; then
    is_almalinux="1"
  fi

  if [[ "${is_almalinux}" == "1" ]]; then
    ensure_epel_release "$manager"
  fi

  local base_packages=()
  if [[ "$manager" == "apt" ]]; then
    base_packages=(python3 python3-pip openssl git curl nginx ufw nodejs npm lxd lxc)
  else
    base_packages=(python3 python3-pip openssl git curl nginx firewalld nodejs npm)
    if [[ "${is_almalinux}" != "1" ]]; then
      base_packages+=(lxd lxc)
    fi
  fi
  ensure_packages_installed "$manager" "${base_packages[@]}"
  if [[ "$manager" != "apt" ]]; then
    ensure_nginx_sites_include || fail "Could not activate Fortress sites in nginx; check the nginx configuration and service."
  fi
  ensure_python_venv_support "$manager"
  if [[ "${is_almalinux}" == "1" ]]; then
    if ! command -v lxc >/dev/null 2>&1 || ! command -v lxd >/dev/null 2>&1; then
      ensure_snapd "$manager"
      ensure_snap_lxd
    fi
  fi
  ensure_lxd_initialized
  ensure_lxd_root_disk_profile
  stop_existing_instances

  if [[ "${first_run}" == "1" ]]; then
    log "First run detected; preparing Fortress configuration."
    ensure_dirs
    ensure_tls
    ensure_python_env
    ensure_node_deps
    ensure_certbot "$manager"
    if [[ "${is_almalinux}" == "1" ]]; then
      maybe_harden_ssh
    fi

    log "Collecting first-run configuration."
    local host_interface
    host_interface=$(prompt_default "Fortress API host interface" "0.0.0.0")
    local host_port=""
    while true; do
      host_port=$(prompt_default "Fortress API port" "8443")
      if [[ "$host_port" =~ ^[0-9]+$ ]] && ((host_port >= 1 && host_port <= 65535)); then
        break
      fi
      log "Port must be a number between 1 and 65535."
    done
    local enable_master="1"
    if ! prompt_yes_no "Enable master API key for bootstrap?" "Y"; then
      enable_master="0"
    fi
    local api_key=""
    if [[ "${enable_master}" == "1" ]]; then
      api_key=$(prompt_secret "Master API key (leave blank to auto-generate)")
      if [[ -z "$api_key" ]]; then
        api_key=$(generate_secret)
        log "Generated master API key: ${api_key}"
        log "Typed token: $(format_typed_token "api-key" "${api_key}")"
      fi
    fi
    local backup_password
    backup_password=$(prompt_secret "Backup encryption password (leave blank to auto-generate)")
    if [[ -z "$backup_password" ]]; then
      backup_password=$(generate_secret)
      log "Generated backup password: ${backup_password}"
    fi

    local ui_enabled="1"
    if ! prompt_yes_no "Enable admin UI server?" "Y"; then
      ui_enabled="0"
    fi

    local ui_host=""
    local ui_port=""
    local api_url=""
    local ui_api_key=""
    local ui_user_token=""
    local ui_insecure_tls="0"
    if [[ "${ui_enabled}" == "1" ]]; then
      if prompt_yes_no "Make admin UI public (bind 0.0.0.0)?" "N"; then
        ui_host="0.0.0.0"
      else
        ui_host=$(prompt_default "Admin UI host" "127.0.0.1")
      fi
      while true; do
        ui_port=$(prompt_default "Admin UI port" "8090")
        if [[ "$ui_port" =~ ^[0-9]+$ ]] && ((ui_port >= 1 && ui_port <= 65535)); then
          break
        fi
        log "Port must be a number between 1 and 65535."
      done
      api_url=$(prompt_default "Admin UI API URL" "https://127.0.0.1:${host_port}")
      local ui_token_input=""
      if [[ -n "${api_key}" ]]; then
        if prompt_yes_no "Use master API key for UI auth?" "Y"; then
          ui_api_key="${api_key}"
        else
          ui_token_input=$(prompt_secret "UI access token (user-token:... or api-key:...)")
        fi
      else
        ui_token_input=$(prompt_secret "Delegated user token for UI (user-token:...)")
      fi
      if [[ -n "${ui_token_input}" ]]; then
        parse_typed_token "${ui_token_input}"
        if [[ "${TOKEN_TYPE}" == "api-key" ]]; then
          if [[ -n "${api_key}" ]]; then
            ui_api_key="${TOKEN_VALUE}"
          else
            log "Master API key disabled; UI cannot use api-key tokens. Use a user-token instead."
          fi
        else
          if [[ -z "${TOKEN_TYPE}" ]]; then
            log "Assuming delegated user token for UI."
          fi
          ui_user_token="${TOKEN_VALUE}"
        fi
      fi
      if [[ -f "${SELF_SIGNED_MARKER}" ]]; then
        if prompt_yes_no "Allow UI to trust self-signed TLS from API?" "Y"; then
          ui_insecure_tls="1"
        fi
      fi
      if [[ -z "${ui_api_key}" && -z "${ui_user_token}" ]]; then
        log "Warning: UI has no API credentials; it will not be able to call the Fortress API."
      fi
      if ! is_loopback_host "${ui_host}"; then
        log "Public UI configured; opening firewall for ${ui_port}/tcp."
        ensure_firewall_port_open "${ui_host}" "${ui_port}"
      fi
    fi

    local bootstrap_token=""
    if prompt_yes_no "Create an initial delegated token for clients/UI now?" "Y"; then
      local token_label
      token_label=$(prompt_default "Delegated token label" "bootstrap-ui")
      local token_permissions
      token_permissions=$(prompt_default "Delegated token permissions (comma-separated or *)" "*")
      bootstrap_token=$(create_delegated_token "${token_label}" "${token_permissions}")
      local typed_bootstrap
      typed_bootstrap=$(format_typed_token "user-token" "${bootstrap_token}")
      log "Delegated token created:"
      log "  ${bootstrap_token}"
      log "  ${typed_bootstrap}"
      log "Copy/paste helpers:"
      log "  FORTRESS_UI_USER_TOKEN=${bootstrap_token}"
      log "  ./run-client.sh --server <host> --token ${typed_bootstrap}"
      log "  ./fortress-cli.py setup --server https://<host>:${host_port} --user-token ${bootstrap_token}"
      if [[ "${ui_enabled}" == "1" && -z "${ui_api_key}" && -z "${ui_user_token}" ]]; then
        if prompt_yes_no "Use this token for the UI now?" "Y"; then
          ui_user_token="${bootstrap_token}"
        fi
      fi
    fi

    local run_mode="foreground"
    while true; do
      run_mode=$(prompt_default "Run mode (foreground/screen/service)" "foreground")
      if [[ "$run_mode" == "foreground" || "$run_mode" == "screen" || "$run_mode" == "service" ]]; then
        break
      fi
      log "Run mode must be foreground, screen, or service."
    done
    if [[ "${ui_enabled}" == "1" && "${run_mode}" == "service" ]]; then
      if ! prompt_yes_no "Run admin UI as a systemd service too?" "Y"; then
        log "Admin UI will not run in service mode. Re-run with --configure to enable."
        ui_enabled="0"
      fi
    fi

    mkdir -p "$(dirname "${ENV_FILE}")"
    local tmp_env
    tmp_env=$(mktemp)
    {
      write_env_line "FORTRESS_HOST_INTERFACE" "${host_interface}"
      write_env_line "FORTRESS_HOST_PORT" "${host_port}"
      write_env_line "FORTRESS_BACKUP_PASSWORD" "${backup_password}"
      write_env_line "FORTRESS_ACME_CHALLENGE_DIR" "${ACME_DIR}"
      write_env_line "FORTRESS_DEBUG" "1"
      if [[ -n "${api_key}" ]]; then
        write_env_line "FORTRESS_API_KEY" "${api_key}"
      fi
      write_env_line "FORTRESS_RUN_MODE" "${run_mode}"
      write_env_line "FORTRESS_UI_ENABLED" "${ui_enabled}"
      if [[ "${ui_enabled}" == "1" ]]; then
        write_env_line "FORTRESS_UI_HOST" "${ui_host}"
        write_env_line "FORTRESS_UI_PORT" "${ui_port}"
        write_env_line "FORTRESS_API_URL" "${api_url}"
        if [[ -n "${ui_api_key}" ]]; then
          write_env_line "FORTRESS_UI_API_KEY" "${ui_api_key}"
        fi
        if [[ -n "${ui_user_token}" ]]; then
          write_env_line "FORTRESS_UI_USER_TOKEN" "${ui_user_token}"
        fi
        write_env_line "FORTRESS_UI_INSECURE_TLS" "${ui_insecure_tls}"
      fi
      print_operator_env
    } > "${tmp_env}"

    chmod 640 "${tmp_env}"
    chown root:root "${tmp_env}" >/dev/null 2>&1 || true
    mv "${tmp_env}" "${ENV_FILE}"
    restorecon_path "$(dirname "${ENV_FILE}")"
    log "Saved configuration to ${ENV_FILE}."
  fi

  ensure_dirs
  restorecon_path "$(dirname "${ENV_FILE}")"

  if [[ ! -f "${ENV_FILE}" ]]; then
    fail "Missing ${ENV_FILE}; run with --configure to create it."
  fi
  restorecon_path "${ENV_FILE}"

  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a

  local debug_value="${DEBUG_ARG:-${FORTRESS_DEBUG:-1}}"
  export FORTRESS_DEBUG="${debug_value}"
  if [[ -n "${DEBUG_ARG}" ]]; then
    set_env_var "FORTRESS_DEBUG" "${debug_value}"
  fi

  local run_mode="${RUN_MODE_ARG:-${FORTRESS_RUN_MODE:-foreground}}"
  if [[ "$run_mode" != "foreground" && "$run_mode" != "screen" && "$run_mode" != "service" ]]; then
    fail "Invalid run mode: ${run_mode}"
  fi
  if [[ "${run_mode}" == "service" ]]; then
    relocate_repo_for_service
  fi
  warn_selinux_service_path "${run_mode}"

  local ui_enabled="${UI_ENABLED_ARG:-${FORTRESS_UI_ENABLED:-1}}"
  export FORTRESS_UI_ENABLED="${ui_enabled}"
  local api_host_value="${FORTRESS_HOST_INTERFACE:-0.0.0.0}"
  local api_port_value="${FORTRESS_HOST_PORT:-8443}"
  local ui_host_value="${FORTRESS_UI_HOST:-127.0.0.1}"
  local ui_port_value="${FORTRESS_UI_PORT:-8090}"
  maybe_open_firewall_ports "${api_host_value}" "${api_port_value}" "${ui_enabled}" "${ui_host_value}" "${ui_port_value}"

  if [[ "${run_mode}" == "screen" ]]; then
    if ! command -v screen >/dev/null 2>&1; then
      ensure_packages_installed "$manager" screen
    fi
  fi

  if [[ ! -d "${VENV_DIR}" ]]; then
    ensure_python_env
  fi

  if [[ "${ui_enabled}" == "1" && -d "${UI_DIR}" && ! -d "${UI_DIR}/node_modules" ]]; then
    ensure_node_deps
  fi

  if [[ "${run_mode}" == "service" ]]; then
    if ! command -v systemctl >/dev/null 2>&1; then
      fail "systemctl not found; cannot install service."
    fi
    local node_bin
    node_bin=$(resolve_node_bin 1 || true)
    if [[ -z "$node_bin" && "${ui_enabled}" == "1" ]]; then
      fail "node not found; install Node.js or disable the UI."
    fi
    if [[ -n "${node_bin}" ]]; then
      set_env_var "FORTRESS_NODE_BIN" "${node_bin}"
    fi
    if [[ "${ui_enabled}" == "1" && "${node_bin}" == /root/.nvm/* ]]; then
      log "Warning: node resolved to ${node_bin}; systemd may not execute binaries under /root/.nvm. Install system node or set FORTRESS_NODE_BIN."
    fi
    write_systemd_service "${node_bin:-/usr/bin/node}"
    log "Service mode enabled. Use 'systemctl status fortress' to inspect."
    exit 0
  fi

  if [[ "${run_mode}" == "screen" ]]; then
    start_screen_sessions
    log "Screen sessions started. Attach with 'screen -r fortress-api' or 'screen -r fortress-ui'."
    exit 0
  fi

  if [[ "${ui_enabled}" == "1" ]]; then
    start_ui_nohup
  fi

  start_api_foreground
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
