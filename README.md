# linus-fortress

Linus' Fortress is a FastAPI service that centralizes automation for LXD-based deployments: container lifecycle, routing, encrypted backups, delegated API users, monitoring and audit trails, recipe automation, and firewall/package orchestration for Ubuntu/Debian (`apt`) and AlmaLinux/RHEL (`dnf`/`yum`) style hosts. It also supports SSH-based host provisioning and VM-based test environments.

## Screenshots

Lizard UI, the optional web control deck, rendered against the demo API (placeholder data: `example.com` domains, documentation IP ranges). Regenerate with `cd ui && npm run screenshots -- --offline-fonts`. Every capture is in [`docs/screenshots/`](docs/screenshots/).

| | |
| --- | --- |
| ![Control deck: app cards, fast actions, pages tree, and inspector panels](docs/screenshots/deck-home.webp) | ![A LAMP container with its sub-apps and quick actions](docs/screenshots/container-lamp.webp) |
| **Control deck**: app cards, fast-actions bar, pages tree, and inspector (preview, operation, command log, debug). | **LAMP container**: per-container sub-apps (access, network, packages, recipes, backups, terminal) and lifecycle/snapshot controls. |
| ![Create-container wizard with step strip and image catalog](docs/screenshots/create-container-wizard.webp) | ![Monitoring home with host metrics and a scheduled TLS renewal alert](docs/screenshots/monitoring.webp) |
| **Guided wizards**: full-stage slides with step breadcrumbs, validation, ← / → keys and swipe navigation, and resume after a page refresh. | **Monitoring** shows live host and container metrics, CPU history, threshold alerts, anomalies, and scheduled TLS renewal failures. |
| ![Sites home with TLS renewal history, runtime, database, and backups](docs/screenshots/sites.webp) | ![Recipes home with LAMP health-check trend](docs/screenshots/recipes.webp) |
| **PHP sites**: runtime, TLS status, database binding, and backups with rollback. | **Recipes**: versioned install recipes and LAMP health-check trends. |
| ![Stored LXD backups with Download, Verify, and Restore actions](docs/screenshots/backups.webp) | ![Installed package inventory with search and paging](docs/screenshots/packages.webp) |
| **Container backups** with archive downloads, integrity checks, and guided restore. | **Host Packages** shows installed versions and architectures, with name search and paging. |
| ![Container recipe catalog with scoped health history and review actions](docs/screenshots/container-recipes.webp) | ![Review of a host listener and its container destination](docs/screenshots/container-network.webp) |
| **Container Recipes** shows the in-scope catalog and health history, with plan review before applying. | **Container Network** shows the listener and destination before creating a link. |

<details>
<summary>More screens: routing, firewall, VM labs, settings, card details, admin sign-in, mobile</summary>

| | |
| --- | --- |
| ![Domain routing](docs/screenshots/routing.webp) | ![Firewall rules](docs/screenshots/firewall.webp) |
| **Domain routing** shows nginx routes, TLS modes, and the latest scheduled upstream refresh. | **Firewall** shows backend status and rule inventory. |
| ![VM labs](docs/screenshots/vms.webp) | ![Settings](docs/screenshots/settings.webp) |
| **VM labs** shows status, configuration checks, QEMU boot media and snapshots. | **Settings** includes upgrade history, image presets, and delegated-token expiry. |
| ![App card details panel](docs/screenshots/app-card-details.webp) | ![Admin sign-in overlay](docs/screenshots/admin-login.webp) |
| **App card details**: the more-info panel opened from a card title. | **Admin sign-in**: UI admin gate (password policy, lockout, optional TOTP). |
| ![Containers home with image catalog](docs/screenshots/containers.webp) | <img src="docs/screenshots/mobile-deck.webp" alt="Mobile layout" width="260"> |
| **Containers**: container handles and the live LXD image catalog. | **Mobile**: the deck at phone width. |
| ![Review of an SSH access gate before opening it](docs/screenshots/container-access.webp) | ![Container Network showing local and profile proxy devices](docs/screenshots/container-proxy-inventory.webp) |
| **Access Gates**: open and close SSH or FTP proxy devices for a selected container. | **Proxy devices** shows configured listeners and destinations in Container Network. |
| ![Container Accounts showing local users and supplementary group membership](docs/screenshots/container-accounts.webp) | ![Review of a shared directory and its mount path in two containers](docs/screenshots/container-shared-mounts.webp) |
| **Accounts** shows local identities and lets authorized operators review user and group changes. | **Shared Mounts** shows mounted directories and lets operators review attachments and detachments. |
| ![Admin security settings](docs/screenshots/admin-security.webp) | **Admin security** manages authenticators and one-time recovery codes. |
| ![Admin activity settings](docs/screenshots/admin-activity.webp) | **Admin activity** lets you sign out individual sessions and review recent sign-ins and account changes. |
| ![API credentials in Settings](docs/screenshots/settings-credentials.webp) | **API credentials** lists delegated-token expiry and public IDs for managing credentials through the CLI. |

</details>

## Security posture

The system assumes capable adversaries and focuses on least privilege, scoped credentials, audit trails, and safe rollback behavior when applying changes.

### Threat model (concise)
- Stolen or leaked API tokens that could be used to manage containers or exfiltrate data.
- Malicious or compromised containers attempting lateral movement to the host or other containers.
- Abuse of exposed ports/routing to pivot into internal services.
- Unauthorized SSH or provisioning access to managed hosts or VMs.
- Supply chain risk via package installs or recipe execution.

### Hardening checklist (operator)
- Disable the master API key after bootstrap; rely on delegated tokens with minimal permissions and `allowed_containers`.
- Bind the API to a private interface; terminate TLS at a trusted proxy; rotate credentials regularly.
- Set `FORTRESS_BACKUP_PASSWORD` and store it outside the host; verify backup restores.
- Protect an off-host copy of backups and the command register with retention controlled off-host. See [Host recovery](#host-recovery).
- Keep host OS and LXD patched; apply security updates before provisioning new containers.
- Restrict firewall rules and `POST /containers/expose` to known allowlists; prefer specific bind addresses.
- For terminal access, grant `terminal_host`/`terminal_container` only where needed and map each delegated token to a least-privilege OS user via `terminal_host.os_user` / `terminal_container.os_user`.
- Run the service under a dedicated user with a tight sudoers policy for the required system commands (see Run Server Script).
- Keep audit logs (`/var/lib/fortress/command_log.db`) and ship them off-host for retention.
- Use SSH keys only for host/VM provisioning; disable password login for privileged accounts.

## Authentication

- `X-API-Key`: optional centralized master key with unrestricted access, best used only during bootstrap (set `FORTRESS_API_KEY` or `API_SECRET_KEY`). Disable it long-term to reduce blast radius.
- `X-User-Token`: delegated token created via `/api-users` endpoints. Each token carries its own permissions (`manage_containers`, `manage_routing`, `access_control`, `user_inventory_read`, `user_management`, `connectivity_read`, `connectivity`, `shared_mount_read`, `shared_mount_host_path`, `manage_backups`, `restore_container`, `restore_external_backup`, `api_user_admin`, `firewall_admin`, `package_read`, `package_manage`, `recipes_manage`, `recipes_catalog_read`, `recipes_apply`, `read_status`, `vm_read`, `vm_manage`, `vm_import`, `host_read`, `host_manage`, `sites_read`, `sites_manage`, `sites_deploy_local`, `tls_dns_issue`, `migration_admin`, `upgrade_history_read`, `terminal_host`, `terminal_container`, optional `terminal_root`, optional `terminal_impersonate`, `terminal_recording_read`) and optional `allowed_containers` scope.
- Either header grants access; if both are provided the master key takes precedence. Tokens scoped to containers must match the container(s) referenced by the request payload.
- Delegated tokens may carry an expiry (`expires_at`, set at creation with `ttl_seconds`/`expires_at` or later via `PUT /api-users/{token}`). Tokens without one never expire. An unparseable `expires_at` is treated as expired.
- New delegated tokens are stored as SHA-256 verifiers. Save the bearer token when you create it. Use the public `token_id` from the creation or list response for later management. API user administration requires `api_user_admin` and unrestricted container scope.
- Status codes: **401** (with `WWW-Authenticate`) = no credential, unknown credential, or expired token — re-authenticate; **403** = authenticated, but the token lacks the permission or the container is outside `allowed_containers`.

Once bootstrap tokens are created, unset `FORTRESS_API_KEY` (or keep the default placeholder) to disable the centralized key and reduce long-term risk.
If `FORTRESS_API_KEY` is unset or left as the default placeholder, `X-API-Key` authentication is disabled.

## Code map (selected)

- `py/server.py`: FastAPI routes and orchestration.
- `py/fortress/auth.py`: master key resolution, delegated token checks, container scope enforcement.
- `py/fortress/storage.py`: JSON load/save helpers for API users, recipes, hosts, and VMs. `save_json` writes atomically (temp file + fsync + rename) under a per-store lock (`flock` on a hidden `.<name>.lock` sidecar); new stores are created `0600`; `update_json` does locked read-modify-write, and `json_store_lock` is re-entrant per thread so a route can hold it across load → mutate → save.
- `py/fortress/routing.py`: nginx routing config rendering, domain validation, TLS path checks.
- `py/fortress/recipes.py`: recipe models, dependency resolution, and template rendering.
- `ui/`: optional Node/Express Lizard UI with modular app directories in `ui/apps`.
- Full per-file reference and contracts: `AGENTS.md`.

## Optional Lizard UI (Node/Express)

The `ui/` directory ships an optional app-based web interface inspired by the legacy Lizardim control panel. It runs on a separate port and proxies calls to the Fortress API.

Quick start:
- `cd ui`
- `npm install`
- `FORTRESS_UI_API_KEY=... FORTRESS_API_URL=https://127.0.0.1:8443 npm start`

When no UI credentials are set via environment, the UI prompts for a delegated token. The UI process keeps the token in memory and sends the browser an opaque session cookie.

Environment variables:
- `FORTRESS_UI_HOST` (default `127.0.0.1`) and `FORTRESS_UI_PORT` (default `8090`).
- `FORTRESS_API_URL` (default `https://127.0.0.1:8443`).
- `FORTRESS_UI_API_KEY` or `FORTRESS_UI_USER_TOKEN` for authentication.
- `FORTRESS_UI_INSECURE_TLS=1` to allow self-signed TLS when proxying to the API.
- `FORTRESS_UI_SESSION_TTL` (seconds, default `43200`) and `FORTRESS_UI_SESSION_COOKIE` to tune UI session lifetimes.
- `FORTRESS_UI_COOKIE_SECURE=1` to set Secure on the UI session cookie when served via HTTPS.
- Admin security: `FORTRESS_UI_ADMIN_DB`, `FORTRESS_UI_ADMIN_AUDIT_LOG`, `FORTRESS_UI_ADMIN_SESSION_COOKIE`, `FORTRESS_UI_ADMIN_SESSION_TTL`, `FORTRESS_UI_PASSWORD_MIN_LENGTH`, `FORTRESS_UI_LOCKOUT_THRESHOLD`, `FORTRESS_UI_LOCKOUT_MINUTES`, `FORTRESS_UI_TOTP_ISSUER`, `FORTRESS_UI_TOTP_WINDOW`, `FORTRESS_UI_ADMIN_ENABLED=0` to disable enforcement (not recommended).

For full LAMP automation and routing flows, the delegated token should include `manage_containers`, `manage_routing`, `recipes_manage`, `recipes_apply`, and `sites_manage`.
For interactive shell access in the UI Terminal apps, add `terminal_host` (host shell) and/or `terminal_container` (container shell), then set per-token OS-user mappings in `/api-users`.

The UI service enforces admin login (password policy, lockout, audit log, and optional TOTP) before allowing delegated-token sessions. If no admin exists yet, the UI presents a bootstrap form backed by `/api/admin/bootstrap`. Admin sessions are stored in a UI-only cookie (`FORTRESS_UI_ADMIN_SESSION_COOKIE`). Setting `FORTRESS_UI_ADMIN_ENABLED=0` bypasses the gate for Fortress proxy requests. Admin account management still requires an admin session.

First run (UI admin bootstrap):
- Open the WebUI and use the “Create admin” form shown on first load, or
- `POST /api/admin/bootstrap` with `{ "username": "...", "password": "..." }` to create the first UI admin.
Note: the UI admin store is local to the UI server process (default `/var/lib/fortress/ui_admins.json` when running as root; `~/.fortress-ui/ui_admins.json` when running as an unprivileged user). If you run the UI locally, you must bootstrap a local admin on that machine.
The admin store file is initialized on the first UI request, even before bootstrap, so you can verify the path exists.

Open **Settings → Admin security** to set up a time-based authenticator. Save the ten recovery codes when Lizard UI displays them. Each code works once with your admin password and signs out your previous admin sessions at sign-in. Replace the full set with your password and a fresh authenticator code. If you lose your authenticator, use **Lost your authenticator?** with your password and another unused recovery code, then enroll a replacement. If you also lose the recovery codes, another administrator with TOTP enabled can reset your MFA using their own password and a fresh code.

Open **Settings → Admin activity** to see your sign-in times, expiry times, and browser details. Use **Sign out other sessions** to keep this browser signed in and end your other admin sessions. Recent activity includes successful and failed sign-ins, account and MFA changes, and session revocations. With the admin gate enabled, ending an admin session also clears its delegated-token session in Lizard UI. Enter your delegated token again when signing in without a server-configured API credential, including after first-admin setup.

Delegated token notes:
- The WebUI validates delegated tokens by calling `GET /status`, so the token must include `read_status`.
- You can generate a token with `fortress-cli api-users create ...` or let `run-server.sh`/`run-client.sh` prompt for one.
- Open **Settings → API credentials → Review delegated tokens** to see public IDs, expiry dates, and the request ID for the inventory read. Use the public ID with `fortress-cli api-users expire` or `fortress-cli api-users delete`.
- Typed tokens (`user-token:<token>` / `api-key:<key>`) are accepted and shown in copy/paste helpers.
- `fortress-cli` also honors `FORTRESS_API_KEY` / `FORTRESS_USER_TOKEN` environment variables (handy if the local keypair was reset).

LAMP stack apps appear when a container is tagged with `user.lizard.stack=lamp` (or `user.fortress.stack=lamp`) via LXD config, or when the container name includes `lamp`.
Optional service hints can be supplied with `user.lizard.services=apache,mysql,ftp` (comma-separated) to remove the install badge.
The UI can probe service availability via `POST /containers/probe` (permission `manage_containers`) and update the LXD labels automatically.
The file manager install uses Tiny File Manager under `/var/www/html/filemanager` and prompts for `fm_user`/`fm_password`.
Recipe apply results now surface `probe.health_checks` with pass/fail/skipped badges and per-check summaries in the recipes views.
Container create and operation flows now run in a full-stage horizontal sliding wizard (instead of the old right sidebar card) while the right panel shows current operation context.
Wizard mode now includes a clickable hierarchy breadcrumb (back to Home/previous sections) and a grouped step strip that keeps completed steps available for quick jump/review.
The Containers page lets you filter the live image catalog by remote before opening the create-container wizard. Containers and Settings → Image presets show the health of the public fallback index, its age at the last check, and the API request ID. **Cached** means Fortress is using the last successful lookup. **Unavailable** means it has no usable public data. Use **Refresh** to check configured remotes again. Lizard UI rechecks once after five seconds if the API reports a refresh in progress.
Global maintenance actions now live in a dedicated **Settings** app card (System Upgrade + Check Update/Reload) rather than being split across unrelated feature cards.
The stage now includes a configurable fast-actions horizontal menu; action selection is editable from Settings and persisted in browser local storage.
The Settings app includes a guided System Upgrade wizard that runs `/system/upgrade` preflight (`dry_run=true`) and requires backup confirmation before execution.
Under **System upgrade history**, select **Load history** to review recent preflight and execution outcomes and their audit request IDs. The panel requires `upgrade_history_read` and unrestricted container scope in addition to the UI session's `read_status` permission.
The Settings app also includes **Check Update + Reload**, which runs `/system/update-reload` to `git pull --ff-only`, auto-stashes/restores local changes by default, applies pending migrations when new commits arrive, then restarts API/UI using auto mode detection.
Wizards support keyboard and touch navigation: ← / → (when focus is not in a form field) and horizontal swipes on the wizard viewport move between steps. Gestures only advance through validated intermediate steps; the final submit always needs an explicit click.
Wizard progress is saved per browser tab for 12 hours in `sessionStorage` (`lizard.wizard-progress.v1`). After a refresh, choose **Resume** or **Discard** in the fast-actions bar. Passwords, secrets, tokens, environment fields, and recipe parameter blocks are excluded from saved progress. Resuming a System Upgrade that passed Scope automatically reruns the dry-run preflight. A saved Execute step resumes at Backups and requires fresh confirmation. If preflight fails, the wizard returns to Scope with the saved options available for retry.
The Debug panel keeps the last 20 captured API errors and offers **Copy latest**, **Copy all**, **Export JSON** (`lizard-debug-<timestamp>.json`, format `lizard.debug-export.v1`), and **Clear**. Exports redact password/secret/token/API-key/cookie-like keys.
In Settings, use **Save a copy** to create a named fast-action profile from the current selection and order. Switch profiles using **Active profile**. Selection changes, drag-and-drop, and the ↑ / ↓ buttons update the active profile. Profiles and the active selection are stored in this browser under `lizard.fast-action-profiles.v1`. Existing `lizard.fast-actions.v1` preferences become the **Default** profile.
The UI now includes an xterm.js-powered **Terminal** app for host shells and a recursive per-container **Terminal** sub-app; both use server-managed terminal sessions (`/terminal/sessions*`), over a WebSocket where possible and polling otherwise, so delegated token scope and OS-user mapping are enforced server-side.

Open **Backups** from the control deck to find accessible archives, including archives for containers that have been deleted. A container’s **Backups** sub-app filters this list and can queue a new export. Refresh the list after the export completes. **Verify** checks integrity without importing, **Download** streams the encrypted archive, and **Restore** asks for an unused destination name and confirmation. The UI shows the Fortress request ID for queued exports and completed verification and restore operations. The same API permissions and scope checks apply through the UI.

The UI shows permission denials as operation errors. If Fortress rejects an expired API token, the session prompt preserves the expiry message.

### Lizard UI app manifests

Put each app's `app.json` in a directory under `ui/apps`. The [v1 JSON Schema](ui/app-manifest.schema.json) is also used by the server. Existing manifests without `schema_version` use v1.

- Use a unique lowercase `id` and a `title`. Use `description`, `icon`, `badge`, and integer `order` for presentation. Unknown icon names use the default compass icon.
- Set `root: true` on at most one app. Top-level apps default to the deck root. A `parent` points to an existing app in the same scope.
- Use `template: "container"` once to define the per-container node. Its parent defaults to `containers`. Use `scope: "container"` for its sub-apps. Optional `stack` filters visibility by container stack and optional `service` controls the install badge. Set `install_badge` to override the default label.
- Each `actions` entry has a unique `id` within its app, a `label`, and an optional `variant` of `primary`, `ghost`, or `danger`. Use IDs already handled by Lizard UI.

Select **Sync** to apply additions, edits, and removals without restarting Lizard UI. Each `GET /api/apps` checks the manifests and returns `manifest_status` as `ready`, `stale`, or `unavailable`. If validation fails, Lizard UI uses the last valid deck or the default root on a cold start. Check the UI server log for the validation error and sync again after correcting it.

## Run Server Script

`run-server.sh` bootstraps the host, writes `/etc/fortress/fortress.env`, and starts the API (and optional UI) in foreground, `screen`, or systemd service mode.

On RPM-based hosts, bootstrap verifies that nginx reads Fortress site files from `/etc/nginx/sites-enabled/`. If needed, it configures the include in `/etc/nginx/conf.d/fortress-sites.conf` and reloads a running nginx. The main nginx configuration must include `conf.d/*.conf` inside its HTTP block for this to work. A failed verification or reload removes the new include.
Use `--reset` to delete the saved env file and re-run the first-run configuration prompts. If an existing Fortress process or service is detected, the script will prompt to stop it before starting.
When the API/UI bind to a non-loopback address, the script opens the corresponding ports via firewalld (RHEL/AlmaLinux) or ufw (Ubuntu) if the firewall is active.
If `--mode service` is selected and the repo lives under `/root` or `/home` (or on a `noexec` mount), the script offers to relocate the clone to `/opt/linus-fortress` to avoid systemd/SELinux execution failures.
On first run, the script can also generate a delegated token for copy/paste into the CLI or WebUI configuration.
Debug responses (default enabled) can be toggled with `./run-server.sh --debug-enable` or `./run-server.sh --debug-disable`.
If systemd fails to start the UI due to a Node.js path (common when `node` points to `/root/.nvm/...`), install system Node.js and/or set `FORTRESS_NODE_BIN=/usr/bin/node` before re-running `./run-server.sh --mode service`.

Host assumptions:
- Linux distro with `apt`, `dnf`, or `yum` (Ubuntu/Debian or AlmaLinux/RHEL-like).
- `nginx` plus `ufw` (apt) or `firewalld` (dnf/yum) for routing and firewall ops.
- nginx must include `/etc/nginx/sites-enabled/*` in its HTTP configuration. On an AlmaLinux host with the stock `conf.d/*.conf` include, put `include /etc/nginx/sites-enabled/*;` in a file under `/etc/nginx/conf.d/`, then run `nginx -t` before reloading. Check the site's route through nginx after setup.
- `lxc`/`lxd` for container APIs; on AlmaLinux the script installs LXD via snap (snapd) when missing and ensures `/snap/bin` is reachable for service/screen runs. `run-server.sh` now auto-runs `lxd init --auto` when needed and auto-heals the `default` profile root disk device/pool so container creation avoids `No root device could be found` failures.
- If Snap reports a SquashFS mount failure and the `snappy` SELinux policy is missing, the script prints the AlmaLinux minor release. Install the matching signed `snapd`, `snap-confine`, and `snapd-selinux` RPMs from that EPEL minor stream, then rerun the script with SELinux enabled.
- `certbot` for automated Let's Encrypt issuance/renewal (the script attempts to install it when possible).
- The script checks for missing OS packages on each run and installs them when possible.
- On SELinux-enforcing hosts (AlmaLinux/RHEL), systemd may need proper file contexts; if you run as a service from `/root` or `/home`, consider moving the repo to `/opt/linus-fortress` or relabeling it.

AlmaLinux hardening (first-run prompt):
- Optional SSH hardening can create a sudo admin user, generate a 24-32 character A-Z/a-z/0-9 password by default, and disable root SSH login (plus optional password authentication disable).
- Always test SSH access as the new user before ending the root session.
- When the UI is bound to a non-loopback address on AlmaLinux, the script can prompt to open the UI port in firewalld.

Least-privilege setup:
- Use `scripts/setup-service-user.sh` (run as root) to create a service user and install a sudoers entry, or apply `scripts/fortress-sudoers.template` manually.
- Ensure `run-server.sh` is root-owned and not group/other writable before granting sudo rights.

## Run Client Script

`run-client.sh` is an interactive helper for configuring local access to a remote Fortress API.

Quick start:
- `./run-client.sh` to run `fortress-cli setup` with prompts.
- You can pass a plain IP/hostname via `--server` (defaults to `https://<addr>:8443`).
- `./run-client.sh --server <ip> --token user-token:<token>` for a one-line remote bootstrap.
- `./run-client.sh --webui` to generate a local WebUI env file and print steps to run the UI locally against a remote API.
- `./run-client.sh --issue-token` creates a delegated token after setup. Use the master API key or an unrestricted token with `api_user_admin`.
- `./run-client.sh --reset-keys` to regenerate the CLI RSA keypair.
- TLS helpers:
  - Default for public hosts is strict TLS verification; Let's Encrypt works out-of-the-box.
  - `--pin-cert` fetches the server cert and stores it under `~/.fortress-cli/api-ca.pem` (preferred for self-signed).
  - `--ca-bundle /path/to/ca.pem` reuses an existing CA bundle (stored in CLI config and exported to the WebUI via `NODE_EXTRA_CA_CERTS`).
  - Use `--insecure` only if you explicitly want to skip verification.
During `--webui`, the script also prompts to bootstrap a local UI admin (use `--no-bootstrap-admin` to skip).
Tip: `fortress-cli setup --show-keys` prints the key paths (and `--show-passphrase` prints the passphrase when keys are regenerated).

## Remote server + local client (recommended flow)

### 1) Server (remote host)
1. Run `./run-server.sh --configure` and answer:
   - API host interface: use `0.0.0.0` if the API is remote.
   - API port: default `8443`.
   - Enable master API key for bootstrap (recommended).
   - Enable admin UI server only if you want a **server-side** UI.
   - If UI is enabled, choose whether to make it public (bind `0.0.0.0`).
2. If you make the UI public, the script will **offer to open the firewall** for the UI port.
3. If run mode is `service`, the script asks whether to run the UI as a systemd service too.
4. When prompted, create an initial delegated token (default permissions now `*`; tighten later).

### 2) Client (your laptop)
CLI:
- For public domains/IPs, just run `./run-client.sh --server <host>` (strict TLS by default).
- For self-signed TLS, prefer `./run-client.sh --server <host> --pin-cert` to pin the certificate, or reuse a bundle with `--ca-bundle <pem>`. Fall back to `--insecure` only if pinning is not possible.
- Point to the remote API (a bare IP/hostname is enough; it expands to `https://<addr>:8443`).
- Use the master API key or an unrestricted delegated token with `api_user_admin` to create delegated tokens.

Local WebUI (recommended):
1. `./run-client.sh --webui`
2. It writes `ui/.env.local` with `FORTRESS_API_URL=https://<server-ip>:8443` and TLS settings.
3. Start the UI: `cd ui && npm install && npm start`
4. The **UI admin is local** to your laptop. Bootstrap it once using the form.
5. Enter a delegated token (must include `read_status`).

Server-side WebUI (optional):
- Only use if you want the UI hosted on the server.
- Make sure the firewall allows the UI port and consider additional access controls (VPN, IP allowlist, reverse proxy auth).

## Fast remote demo (server + client + remote WebUI)

Goal: quickest secure-ish setup for a remote server with a **server-hosted WebUI**, plus a local CLI client.

### Server (remote host) — first time or reconfigure
1. Reconfigure (keeps repo, rewrites env):  
   `./run-server.sh --configure`
2. Recommended answers:
   - API host interface: `0.0.0.0`
   - API port: `8443`
   - Enable master API key for bootstrap: **Yes**
   - Enable admin UI server: **Yes**
   - Make admin UI public (bind `0.0.0.0`): **Yes**
   - Admin UI port: `8090`
   - Admin UI API URL: `https://127.0.0.1:8443`
   - Allow UI to trust self-signed TLS from API: **Yes** (if using self-signed)
   - Create initial delegated token: **Yes** (default permissions `*`)
   - Run mode: `service` (recommended)
   - Run admin UI as a systemd service too: **Yes**

Security recommendations (fast but safer):
- Use a strong master API key; disable it after you create delegated tokens.
- Prefer delegated tokens with least privilege + `read_status` for the UI.
- If the UI is public, restrict access (VPN, IP allowlist, reverse proxy auth).
- Rotate tokens if you pasted them into terminals or chat.

### Client (your laptop)
1. Configure CLI against the remote API (self-signed? use `--insecure`):  
   `./run-client.sh --server <server-ip> --token user-token:<token> --insecure`
2. Create a delegated token (if you didn’t already):  
   `./run-client.sh --issue-token --insecure`

### Remote WebUI usage
1. Open `http://<server-ip>:8090` (or your chosen UI port).
2. Bootstrap the **UI admin** (first visit).
3. Paste the delegated token (must include `read_status`; `user-token:<token>` accepted).

Tip: If you only want a **local WebUI**, use `./run-client.sh --webui` instead and keep the UI port closed on the server.

## API Reference

A full OpenAPI description is provided in [`api-v1.yaml`](api-v1.yaml) (import it into Swagger UI, Postman, Insomnia, etc.). The summaries below highlight each route, the permissions enforced by `py/server.py`, and the body/parameter semantics that `fortress-cli.py` uses under the hood.

All endpoints require either `X-API-Key` or `X-User-Token`. Typed tokens (`api-key:<key>` or `user-token:<token>`) are accepted in either header and normalized by the API. Permissions listed below map to the capabilities stored in the delegated API user records.

### Status & Routing

#### `GET /status` (permission `read_status`)
- No body or query params; returns `{status, ram, disk, containers}` strings from `free`, `df`, and `lxc list --format json`.
- For tokens with a non-empty `allowed_containers`, `containers` only lists in-scope containers (unparseable `lxc` output becomes `"[]"` for scoped tokens).
- The `credential` object identifies the current credential's type, UTC `expires_at` (or `null`), token and upgrade history access, package inventory access, `can_read_proxy_inventory`, `can_read_shared_mounts`, `can_manage_shared_mounts`, and container account read and management access. Lizard UI refreshes these fields when syncing the deck.
- Example: `fortress-cli status`

#### `GET /monitoring/resources` (permission `read_status`)
- Optional query params to tune alerting thresholds: `host_memory_threshold` (default `90`), `host_disk_threshold` (`90`), `host_load_threshold` (`1.5` 1m load per CPU), `container_memory_threshold` (`85`), `container_disk_threshold` (`85`), `container_process_threshold` (`300`), `container_memory_absolute_mb` (`1024`), `container_disk_absolute_gb` (`5`).
- Anomaly and history controls: `history_limit` (`120`, set `0` to disable history retention), `anomaly_baseline_samples` (`6`), `anomaly_host_cpu_multiplier` (`2.5`), `anomaly_host_cpu_min_percent` (`75`), `anomaly_host_network_multiplier` (`3`), `anomaly_host_network_min_bytes_per_sec` (`5242880`), `anomaly_container_cpu_multiplier` (`2.5`), `anomaly_container_cpu_min_cores` (`0.5`), `anomaly_container_network_multiplier` (`3`), `anomaly_container_network_min_bytes_per_sec` (`5242880`).
- Returns structured host+container metrics with `alerts`, `anomalies`, and the thresholds applied (snapshots are persisted for baseline comparisons), e.g.:
```json
{
  "timestamp": "2024-02-11T10:22:33Z",
  "host": {
    "memory": {"used_percent": 73.2},
    "cpu": {"per_cpu_load_1m": 0.34},
    "disk": {"used_percent": 61.8},
    "network": {"bytes_received": 123456, "bytes_sent": 654321},
    "alerts": []
  },
  "containers": [
    {
      "name": "web01",
      "memory": {"used_percent": 81.5},
      "disk": {"used_percent": 62.1},
      "network": {"bytes_received": 112233, "bytes_sent": 221133},
      "processes": 44,
      "alerts": []
    }
  ],
  "alerts": {"host": [], "containers": {}},
  "anomalies": {"host": [], "containers": {}},
  "history": {"count": 12, "limit": 120}
}
```
- Designed for automation: anomalous usage (memory/disk saturation, runaway processes, high host load) surfaces in `alerts`, while rate spikes (CPU/network deltas) appear in `anomalies` for downstream tooling.
- `include_history=true` returns up to `history_samples` recent samples (default `12`). Consecutive usable samples provide host `cpu.used_percent` and container `cpu.usage_cores`. Lizard UI shows these rates alongside memory, disk usage, and alert details. Scoped tokens see current and historical metrics and signals only for their allowed containers.
- Set `FORTRESS_RECIPE_HEALTH_ALERT_FAILURE_STREAK` to the number of consecutive failed recipe health-check runs that triggers an alert. The default `0` disables alerts. Fortress evaluates each recipe and container independently using retained history. An all-skipped run leaves the streak as it was, and a passing run clears it. The response includes `recipe_health_alerts` for in-scope containers when the token also has `recipes_apply`. Monitoring displays active streaks.
- To send these alerts to another system, also set `FORTRESS_ALERT_WEBHOOK_URL` on the API host. See [Alert webhook](#alert-webhook).
- With unrestricted container scope, `scheduled_tls_renewal` reports the latest completed Fortress timer run. Its status is `never_run`, `unavailable`, `success`, or `error`. Recorded results include `timestamp`, `run_id`, and `failed_steps`. Lizard UI Monitoring flags a failed run until the next successful run. See [Scheduled TLS renewal](#scheduled-tls-renewal).
- `scheduled_host_backup` has the same access rule and reports `status`, `last_success_at`, `overdue`, and `max_age_hours`. Recorded runs add `timestamp`, `run_id`, `failed_steps`, and when known `reason` and `snapshot_id`. See [Scheduled host backup](#scheduled-host-backup).
- `audit_export` has the same access rule and reports `status`, `checked_at`, `delivered_through`, `unconfirmed`, `overdue`, `max_age_minutes`, `register_changed_at`, `failed_steps`, and `run_id`. The collector has every event recorded before `delivered_through`. See [Audit log delivery](#audit-log-delivery).
- `alert_webhook` has the same access rule and reports `configured`, `pending`, `retrying`, `oldest_pending_at`, and `last_check`. `retrying` counts queued alerts that the endpoint has already failed to accept. `last_check` is the latest run of the alert timer.

#### `POST /routing/add` (permission `manage_routing`, container scoped)
Body:
```json
{
  "domain": "app.example.com",
  "domains": ["www.app.example.com", "*.app.example.com"],
  "container_name": "web01",
  "container_port": 8080,
  "container_interface": "eth0",
  "listen_address": "192.0.2.10",
  "listen_port": 8080,
  "tls": {
    "mode": "manual",
    "cert_path": "/etc/letsencrypt/live/app.example.com/fullchain.pem",
    "key_path": "/etc/letsencrypt/live/app.example.com/privkey.pem",
    "chain_path": "/etc/letsencrypt/live/app.example.com/chain.pem",
    "listen_port": 443,
    "redirect_http": true
  }
}
```
- `domain` (string, required)
- `domains` (string array, optional) – additional server names; supports wildcard entries like `*.example.com`.
- `container_name` (string, required)
- `container_port` (int, optional, default `80`) – target port inside the container.
- `container_interface` (string, optional, default `eth0`) – which container NIC to resolve for upstream traffic.
- `listen_address` / `listen_port` (optional, default `0.0.0.0:80`) – bind nginx to a specific host interface/port.
- `tls` (object, optional) – enable HTTPS termination on the host.
  - `mode` (`manual|letsencrypt`, default `manual`).
  - `cert_path` / `key_path` (string, required for `mode=manual`) – absolute paths to PEM files.
  - `chain_path` (string, optional) – additional trust chain.
  - `listen_port` (int, optional, default `443`) – HTTPS listen port (must differ from `listen_port`).
  - `redirect_http` (bool, optional, default `true`) – redirect HTTP to HTTPS instead of proxying plain HTTP.
  - `email` (string, required for `mode=letsencrypt`) – notification email for certificate issuance.
  - `staging` (bool, optional) – use the Let's Encrypt staging CA.
  - `cert_name` (string, optional) – override the certbot certificate name (defaults to primary domain).
- Creates an nginx vhost that proxies to the container IP+port and reloads nginx. Useful for dual-homed hosts or segmented container networks.
- Routes are tracked in `/var/lib/fortress/routes.json` and written to `/etc/nginx/sites-available` with symlinks in `/etc/nginx/sites-enabled`.
- Conflicting domains (including wildcard overlaps) return HTTP 409 with conflict details.
- `tls.challenge` (default `http-01`) selects how Let's Encrypt validates the names. `dns-01` allows wildcard names and needs no public port 80. It also requires `tls_dns_issue`, because the DNS credential can obtain a certificate for any name in its zone. See [DNS-01 certificates](#dns-01-certificates).
- Replacing a primary domain requires scope for both its current container and the requested container.
- Let's Encrypt mode requires port 80 reachability and certbot installed on the host.

#### `GET /routing` (permission `manage_routing`)
- Returns stored routing entries plus an `enabled` flag for the nginx symlink.
- Credentials with unrestricted container scope also receive `scheduled_refresh` with the latest status, timestamp, run ID and aggregate route counts when available.

#### `POST /routing/refresh` (permission `manage_routing`, container scoped)
- Rebuilds nginx configs from stored routing entries to pick up updated container IPs.
- Optional query param `domain` to refresh a single routing entry (primary domain only).

#### `DELETE /routing/{domain}` (permission `manage_routing`, container scoped)
- Removes the nginx vhost for the given domain and reloads nginx.

#### Scheduled upstream refresh

Fortress ships an opt-in systemd timer that checks generated, enabled nginx routes about once a minute. It looks up each configured container by exact name and keeps an existing address while it remains available on the configured interface. An address change must stay within one approved network and use the same IP family. Disabled routes and custom nginx configurations are left in place. If no eligible address is available, the previous configuration stays in place and the check records an error. For changed routes, the service tests nginx and reloads once per batch. A failed test or reload triggers restoration of the previous configurations.

Use a root-owned installation and Python environment. Install the units from the repository root and add a service drop-in before enabling the timer. If Fortress lives outside `/opt/linus-fortress`, adjust `WorkingDirectory` and `ExecStart` in the drop-in. Set `FORTRESS_ROUTING_REFRESH_NETWORKS` to a comma-separated list of CIDRs belonging to trusted LXD networks where the configured containers may receive new addresses. The service requires that setting.

```bash
sudo install -m 0644 scripts/systemd/fortress-routing-refresh.{service,timer} /etc/systemd/system/
sudo systemctl edit fortress-routing-refresh.service
```

```ini
[Service]
Environment=FORTRESS_ROUTING_REFRESH_NETWORKS=10.42.0.0/24,fd42:42::/64
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fortress-routing-refresh.timer
sudo systemctl start fortress-routing-refresh.service
sudo journalctl -u fortress-routing-refresh.service
```

The service uses the API's SQLite audit register without API credentials. Supply the same `FORTRESS_COMMAND_LOG_DB` in the drop-in if the API overrides it. Lizard UI Routing shows the latest recorded run and its ID to unrestricted routing operators.

#### `POST /tls/renew` (permission `manage_routing`)
Body:
```json
{
  "domain": "app.example.com",
  "dry_run": false
}
```
- Renews Let's Encrypt certificates via certbot, then checks and reloads nginx so it serves the new files. A dry run does not reload nginx. Certbot's random startup delay is turned off, so the call returns as soon as the renewal is done.
- If the certificate was renewed but nginx could not be reloaded, the call returns `500` and the audit entry has `nginx_reloaded: false`. Fix the nginx configuration, then reload it or call the endpoint again.
- Provide `domain` to target a managed route or site. The token must cover the matching container and any other managed containers using the same certificate.
- With unrestricted container scope, provide `cert_name` without a domain to target a Certbot certificate, or omit both to renew all certificates.
- Fortress audits completed and failed calls. Calls that reach the named-certificate renewal step contribute to that certificate's history, including dry runs.

#### DNS-01 certificates

The host operator chooses the DNS provider. API callers cannot select a plugin or a credentials file.

1. Install Certbot's plugin for your provider, for example `python3-certbot-dns-cloudflare`. Supported names are `cloudflare`, `digitalocean`, `dnsimple`, `dnsmadeeasy`, `gehirn`, `google`, `linode`, `luadns`, `nsone`, `ovh`, `rfc2136`, and `sakuracloud`.
2. Write the plugin's credentials file as the user that runs Fortress, with mode `0600`. Use a provider token limited to the DNS records of the zones this host serves.
3. Set `FORTRESS_ACME_DNS_PLUGIN` and `FORTRESS_ACME_DNS_CREDENTIALS` (absolute path) in the API environment and restart it. `FORTRESS_ACME_DNS_PROPAGATION_SECONDS` sets the wait before validation, from `1` to `600` (default `60`).
4. Add the route with `manage_routing` and `tls_dns_issue`:

```bash
python fortress-cli.py call POST /routing/add --json '{"domain": "*.example.com", "domains": ["example.com"], "container_name": "web01", "container_port": 80, "tls": {"mode": "letsencrypt", "email": "ops@example.com", "challenge": "dns-01"}}'
```

The certificate name defaults to the domain without `*.`. Fortress writes the nginx configuration after the certificate exists, so a failed validation leaves routing as it was. Other routing changes wait while validation runs. Certbot saves the plugin settings with the certificate, so `/tls/renew` and the scheduled renewal keep working. To use another ACME server, for example a private or test CA, set `server = https://acme.example.com/directory` in Certbot's own `/etc/letsencrypt/cli.ini` and leave `tls.staging` off. Websites accept the same `tls.challenge` setting. With `dns-01`, changes to a site's domains, routing, or TLS also require `tls_dns_issue`.

#### Scheduled TLS renewal

Fortress ships opt-in systemd units for a host with running nginx and Certbot-managed certificates. The service runs `certbot renew` non-interactively and validates and reloads nginx. It reloads after a partial Certbot failure so nginx can pick up certificates that did renew, and retries a prior reload failure on later runs. The timer checks twice daily with up to one hour of jitter and catches up after downtime.

Use a root-owned installation and Python environment. From the repository root, install and enable the units. If your installation lives outside `/opt/linus-fortress`, adjust `WorkingDirectory` and `ExecStart` in the service. Disable any existing Certbot timer or cron renewal job for the same certificate store to avoid duplicate work and lock contention.

```bash
sudo install -m 0644 scripts/systemd/fortress-tls-renewal.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fortress-tls-renewal.timer
sudo systemctl start fortress-tls-renewal.service
systemctl list-timers fortress-tls-renewal.timer
sudo journalctl -u fortress-tls-renewal.service
```

The service shares the API's SQLite audit register and runs without API credentials. If the API uses a custom `FORTRESS_COMMAND_LOG_DB`, supply the same setting in the renewal service's `[Service]` drop-in. Lizard UI shows the last recorded outcome, failed steps, and run ID in Monitoring. For host-side alert delivery, monitor failed units or configure systemd `OnFailure=` with your notifier. Inspect the service journal and Certbot's own log for renewal issues, or run `sudo nginx -t` for nginx configuration errors.

### Website Management

#### `GET /sites` (permission `sites_read`)
- Returns a list of managed websites.

#### `POST /sites` (permission `sites_manage`)
Body:
```json
{
  "name": "app",
  "primary_domain": "app.example.com",
  "domains": ["www.app.example.com"],
  "container_name": "web01",
  "docroot": "/var/www/app",
  "runtime": {
    "php_version": "8.2",
    "php_ini_overrides": {"memory_limit": "256M"},
    "fpm_pool": {
      "name": "www",
      "pm": "dynamic",
      "max_children": 40,
      "start_servers": 8,
      "min_spare_servers": 4,
      "max_spare_servers": 12,
      "max_requests": 1000,
      "process_idle_timeout": "10s",
      "request_terminate_timeout": "60s",
      "additional_overrides": {"pm.status_path": "/fpm-status"}
    }
  },
  "database": {"engine": "mariadb", "name": "app_db", "username": "app_user", "password": "strong-secret", "root_password": "db-root"},
  "tls": {"mode": "manual", "cert_path": "/etc/ssl/certs/app.pem", "key_path": "/etc/ssl/private/app.key"}
}
```
- Creates the site record and configures routing/TLS. `create_database` and `create_user` independently control local database provisioning. Account creation requires a username and uses the supplied password or a generated one.
- Database provisioning accepts a local, non-system database name of 1–64 letters, digits, underscores, dollar signs, or hyphens. Omitted site routing values use `eth0`, container port `80`, listen address `0.0.0.0`, HTTP port `80`, and TLS port `443` when TLS is enabled.
- Use an absolute `docroot` below `/`. The site directory itself must be a directory path without a final symlink.
- `database.root_password` is optional and used to provision DB users/databases when root authentication requires a password.
- When `runtime.php_ini_overrides` is provided, Fortress writes a per-site ini file inside the container and restarts PHP-FPM.
- When `runtime.fpm_pool` is provided, Fortress writes a per-site PHP-FPM pool override file (`zz-fortress-<site>.conf`) and restarts PHP-FPM.
- `tls.mode=letsencrypt` provisions certificates via certbot and populates `cert_path`/`key_path` automatically. The default HTTP-01 validation needs port 80 to be reachable. Set `tls.challenge=dns-01` (CLI `--tls-challenge dns-01`) for wildcard names, which also requires `tls_dns_issue`. See [DNS-01 certificates](#dns-01-certificates).

#### `GET /sites/{site_id}` (permission `sites_read`)
- Retrieves full site details plus `tls_status` (certificate presence, expiry, renewal indicators).

Site deploy, backup, rollback, update, delete, and service restart requests for the same site run one at a time across API workers. The API stores the operation locks in `/var/lib/fortress/sites.json.locks/`. Deploy and backup operations for different sites can run concurrently and use separate staging directories inside their containers.

Deploy and rollback keep a private copy of the document root in the container while replacing its contents. The checkpoint includes hidden files, symlinks, and permissions. Deploy keeps existing top-level dotfiles unless the deployment overwrites them. Rollback replaces the entire tree with the selected backup. Use separate document roots for sites and leave space for the checkpoint and staged input under `/var/tmp`. A document root can be a mount. A nested mount within the document root blocks replacement.

If file replacement, a post-deploy command, database import, or a requested restart fails, Fortress restores the previous files. A failed file recovery preserves the checkpoint in `/var/tmp/fortress-site-…/previous-docroot` inside the container. Look up `site_docroot_checkpoint`, `site_docroot_restored`, and `site_docroot_restore_failed` using the API request ID. Changes made by deploy hooks outside the document root require separate recovery.

#### `PUT /sites/{site_id}` / `DELETE /sites/{site_id}` (permission `sites_manage`)
- Updates or removes a website definition.
- Setting `name` renames the site. Its `id`, existing backups, and PHP settings files in the container move to the new name, and later requests use the new name in the path. Backup IDs keep the old name as a prefix. If the update fails, the backups and settings files are restored. Send the same rename again if the API was killed during one.
- Renaming a site with recorded PHP settings returns `409` if its PHP directory cannot be found, for example because the container is stopped.
- For a site renamed by a version that left its backups or PHP settings files behind, rename it back to the old name and then to the new one. Check first that no other site used the old name.
- Updating `runtime.php_ini_overrides` rewrites the site ini override file and restarts PHP-FPM.
- Updating `runtime.fpm_pool` applies validated pool tuning (`pm`, `pm.max_children`, spare server controls, timeout directives, extra overrides) and restarts PHP-FPM.

#### `GET /sites/{site_id}/tls/status` (permission `sites_read`)
- Returns live TLS renewal/certificate state (`valid`, `expiring_soon`, `expired`, `missing`, `error`, `disabled`) with `expires_at`, `days_remaining`, and `renewal_due`.
- For Let's Encrypt sites, `renewal_history` lists up to ten named Fortress renewal attempts for the current certificate, newest first. Entries include a UTC timestamp, outcome, dry-run flag, and request ID. Lizard UI shows this history in the Sites preview. The field is `null` if the register is unavailable. The same data is available under `tls_status` in the site detail response.
- Each entry records the result of a named `POST /tls/renew` call from the history-enabled release onward. A completed call can mean Certbot found the certificate was already current. Host-wide runs and Certbot timers have separate logs.

#### `POST /sites/{site_id}/deploy` (permission `sites_manage`)
Body:
```json
{
  "source_type": "git",
  "source": "https://github.com/example/app.git",
  "ref": "main",
  "restart_services": true
}
```
- Deploys code, runs optional post-deploy commands, and restarts services as requested.
- Git checkouts and HTTP(S) archive downloads run inside the site's container. Deploying a host directory (`source_type=local`) or a host archive additionally requires `sites_deploy_local` and unrestricted container scope. That permission grants access to files readable by the Fortress service account.
- Requested service restart failures return `500` with the failed service targets. Deploy hooks and authenticated source URLs are omitted from argument previews in the audit register.

#### `POST /sites/{site_id}/backup` (permission `sites_manage`)
- Creates a site-level backup (files plus optional database).
- Returns a unique `backup_id`. The optional label must be printable and omit path separators.
- Database backups record the database name. Keep these archives readable only by trusted operators.

#### `GET /sites/{site_id}/rollback/plan` (permission `sites_manage`, scoped to the site's container)
- Supply `backup_id` and optionally `restart_services=false`. The plan reports the target container and document root, archive size, whether the database will be replaced, and a revision. It checks metadata and the database binding without running any guest commands. It does not verify archive contents, free space, or database grants.
- In Lizard UI, **Check backup** opens the review before **Restore backup**. From the CLI, run `fortress-cli sites rollback SITE BACKUP --plan`. To require the same reviewed plan when applying, pass `--plan-revision REVISION` with the same restart option.

#### `POST /sites/{site_id}/rollback` (permission `sites_manage`)
- Restores a backup listed for the site by `GET /sites/{site_id}/backups`. A missing archive or mismatched backup metadata returns `404`. A malformed identifier returns `400`. An optional `plan_revision` returns `409` if the destination, archive stamp, database binding, or restart option changed since review.
- For backups containing a database dump, stop application writes and schema changes before rollback. Use a dedicated local MySQL or MariaDB database and an account with a direct `ALL PRIVILEGES` grant on it. The account also needs to be able to dump its routines, events, and triggers. Leave space under `/var/tmp` for both the staged backup and the recovery checkpoint.
- Fortress checks the current database binding against backups that record a database name. It rejects a changed binding, a shared database registered to another site in the same container, or missing database-wide privileges with `409`. Legacy archives use the current binding.
- Fortress checkpoints the database before replacing site files. If the SQL import or a requested service restart fails, it restores the previous database and attempts file recovery independently. If the database was absent before rollback, recovery removes the one created by the failed operation.
- If database recovery fails, the API returns `500` with `detail.database_checkpoint` pointing to the owner-only `previous-database.sql` inside the retained container staging directory. Preserve that file before clearing temporary storage. After fixing the database error, replay the checkpoint using the site's database account. Its SQL recreates the previous schema or restores its previous absence. Find `site_database_checkpoint`, `site_database_restored`, and `site_database_restore_failed` by API request ID.

#### `GET` / `POST /sites/{site_id}/recovery` (permission `sites_manage`, scoped to the site's container)
- Fortress records the progress of each deploy and rollback in `/var/lib/fortress/sites.json.operations/` before it changes the container. If the API worker or host stops partway through, or automatic recovery fails, the record stays and `GET` reports the operation, phase, changed parts, staging path, and original request ID. `state` is `active` while an operation holds the site, `interrupted` if it stopped, and `recovery_failed` if recovery needs another attempt.
- `GET /sites` and `GET /sites/{site_id}` include a `pending_recovery` summary for `sites_read` callers. Lizard UI marks the site **Recovery needed**.
- Until the operation is resolved, deploy, backup, rollback, update, and delete return `409` for that site. An unfinished database rollback also reserves its database: creating or updating another site in the same container with that database returns `409`.
- `POST` takes the reported `operation_id` and an `action`. `restore` puts back the saved database and files, then restarts web and PHP-FPM services unless `restart_services` is `false`. `discard` keeps the current data and deletes the saved copies. If only one part can be restored, the response is `500` with `restored` and `remaining`, and another `restore` retries the remaining part.
- Both actions return `409` while a command left over from the operation is still running in the container. Quiesce database writers before restoring a database. If the container is no longer reachable, `discard` still releases the site and reports the staging path it could not remove.
- Saved copies survive a container restart. Many distributions remove files from `/var/tmp` after 30 days, so resolve interrupted operations promptly. A restore checks for a complete checkpoint before clearing the live document root.
- CLI: `fortress-cli sites recovery SITE` shows the operation. Add `--restore OPERATION_ID` or `--discard OPERATION_ID` to resolve it.

#### `GET /sites/{site_id}/logs` (permission `sites_read`)
- Query params: `service` (`apache|nginx|php-fpm|app`), `lines` (default `200`), optional `since` timestamp.

#### `GET /sites/{site_id}/health` (permission `sites_read`)
- Returns health check status and any failed checks. In Lizard UI, **Sites → Check health** shows results for the document root, web server, PHP-FPM, and database service on the site card, with the request ID for audit lookup. It does not restart services.

#### `POST /sites/{site_id}/services/restart` (permission `sites_manage`)
- Restarts one or more site services (defaults to web + PHP-FPM).
- Returns `restarted` and `failed` arrays. A failed target is recorded as an error in the audit register.

### Container Lifecycle

#### `POST /container/create` (permission `manage_containers`, scoped to `name`)
Body fields (defaults shown):
- `name` (**required** string) – LXD container name.
- `distro` (string, default `ubuntu:lts`) – image alias to launch (`ubuntu:lts` resolves to the latest LTS available on the `ubuntu:` remote; when unavailable, it falls back to canonical `images:ubuntu/<release>/cloud` aliases from the public simplestream catalog).
- `cpu_limit` (string, default `1`) – passed to `lxc config set limits.cpu`.
- `ram_limit` (string, default `512MB`).
- `disk_limit` (string, default `10GB`).

#### `GET /containers/images/popular` (permission `manage_containers`)
- Searches configured LXD remotes and uses the public simplestream index for missing families and alias resolution. The index suggests cloud aliases. The configured `images:` remote must confirm the exact alias for availability and before launch. The release mappings include [Ubuntu 26.04 LTS](https://releases.ubuntu.com/26.04/) and [Debian 13 stable](https://www.debian.org/releases/). Debian 14 requires an explicit request.
- `public_index` reports `state` (`unused`, `fresh`, `stale`, `refreshing`, or `unavailable`), `refreshing` (boolean), `age_seconds` since the last success (null before the first success), and `product_count` for usable amd64/x86_64 cloud products. This count can exceed the number of images in the popular list.
- Each API worker shares one download across concurrent lookups. The first lookup can wait up to the configured timeout. The first lookup after expiry refreshes in the background and can use the previous result for up to 15 more minutes. Failed attempts have a 30-second retry delay. A catalog read that needs no public data reports the worker's health without starting a download.
- Merges live LXD-discovered entries with saved custom presets from `/var/lib/fortress/container_images.json`.
- Each entry includes `source` (`lxd-cli`, `lxd-repo`, `custom`, or `fallback`), resolved alias, and availability metadata.
- The separate `presets` list includes every saved alias with its current availability. Settings and the create-container wizard show editing controls only when `can_manage_presets` is true. `latest.ubuntu_lts` reports the latest LTS alias found by LXD. Lizard UI Settings uses these fields for its preset editor and availability refresh.

#### `POST /containers/images/popular` (permission `manage_containers`)
Body:
```json
{"name": "images:almalinux/9/cloud", "label": "AlmaLinux 9"}
```
- Adds or updates a preset (saved in `/var/lib/fortress/container_images.json`).
- Requires unrestricted container scope. Saving by an existing alias updates its label when a label is supplied.

#### `POST /containers/images/popular/remove` (permission `manage_containers`)
Body:
```json
{"name": "images:almalinux/9/cloud"}
```
- Removes a preset entry.
- Requires unrestricted container scope. Records saved in older preset formats are also matched by alias.

#### `POST /containers/probe` (permission `manage_containers`, container scoped)
Body (example):
```json
{
  "container_name": "web01",
  "services": ["apache", "nginx", "mysql", "ftp", "filemanager"],
  "update_labels": true
}
```
- `container_name` (**required** string) – target container.
- `services` (array of strings, optional) – defaults to probing Apache, Nginx, MySQL/MariaDB, FTP, and file manager.
- `update_labels` (bool, optional, default `false`) – write `user.lizard.services` and `user.fortress.services` LXD labels from the detected services.
- Returns `services` (map), `available`, `missing`, and optional `label_value`.

#### `DELETE /containers/{name}` (permission `manage_containers`, scoped)
- Path parameter `name` is required; shuts down and deletes the container (`lxc delete --force`).
- From the CLI, run `fortress-cli containers delete NAME`. The legacy singular path `DELETE /container/{name}` remains an alias for names other than `users` and `groups`.

#### `POST /containers/start`, `/containers/stop`, and `/containers/restart` (permission `manage_containers`, scoped)
- Takes `container_name` and optional `force` for stop and restart. Each operation uses the corresponding LXD command and records success or failure.

#### `GET /containers/{name}/snapshots` (permission `manage_containers`, scoped)
- Returns `snapshots` as an array of snapshot names.

#### `POST /containers/exec` (permission `manage_containers`, scoped)
- Runs a command argument list inside the container and returns its output. Audit records omit environment variables and raw failure output.

### VM Testing (QEMU/VirtualBox)

VM records let you spin up real OS test environments (QEMU/UTM or VirtualBox) and keep SSH access + snapshots for deeper integration tests.
Provisioning uses SSH to run the install-from-scratch scripts in `scripts/provision/provision_ubuntu.sh` and `scripts/provision/provision_fedora.sh`.

#### `GET /vms` (permission `vm_read`)
- The response includes `can_manage` for callers with `vm_manage` and a `vms` list. VM Labs uses this flag to show power and snapshot actions. Read-only users can check status.
- Each summary includes `memory_mb`, `disk_gb`, `iso_configured` (a saved QEMU ISO, with its path omitted), stored snapshot metadata and `live_snapshots`, which indicates whether the VM record has a managed QEMU monitor from its last launch.
- Pass `include_validation=true` to report each stored configuration as valid or give its first issue. VM Labs requests this report and shows flagged records first. The check leaves stored records untouched and does not check installed tools, disk availability, or the live VM state.

#### `POST /vms` (permission `vm_manage`)
Body (excerpt):
```json
{
  "name": "lab-ubuntu",
  "provider": "qemu",
  "cpu_cores": 2,
  "memory_mb": 4096,
  "disk_gb": 30,
  "iso_path": "/var/lib/isos/ubuntu.iso",
  "network_mode": "user",
  "ssh_forward_port": 2222,
  "ssh": {"host": "127.0.0.1", "username": "ubuntu", "port": 2222, "key_path": "/root/.ssh/id_rsa"}
}
```
- QEMU uses `qemu-img` + `qemu-system-*`, VirtualBox uses `VBoxManage`. UTM is treated as QEMU.
- `use_existing_disk: true` also requires `vm_import`. Pass the staged disk's absolute `disk_path` under `FORTRESS_VM_ROOT`. Fortress checks a self-contained, unencrypted QCOW2 file, derives `disk_gb` from its virtual size, and registers a stopped VM. Use a unique VM name and disk path. See [Client-side recovery over SSH](#client-side-recovery-over-ssh).
- `ssh` is validated on create/update and before every SSH call: `username` must match `[A-Za-z_][A-Za-z0-9._-]{0,63}`, `host` must be a hostname or IP literal, `port` 1–65535, `key_path` absolute (`400` otherwise).
- Input constraints (create, update, and again before start/purge, so older records cannot bypass them; violations are `400` and audited):
  - `qemu_binary`: bare name from the allowlist `qemu-system-{x86_64,aarch64,i386,arm,riscv64,ppc64,s390x}` or `qemu-kvm` (resolved via `PATH`; `qemu-kvm` also via `/usr/libexec/qemu-kvm` as shipped on AlmaLinux/RHEL). Unset = `qemu-system-x86_64`, falling back to `qemu-kvm`. Paths are rejected.
  - `extra_args` (QEMU only, max 32 items): allowlisted options only — `-cpu`, `-machine`/`-M` (type + `accel|usb|smm|kernel-irqchip|gic-version|hpet|vmport|pic|pit`), `-accel`, `-vga`, `-rtc`, `-boot` (no `splash`), `-k`, `-overcommit`, `-device` (only `virtio-rng-pci`, `virtio-balloon-pci`, `virtio-{keyboard,mouse,tablet,gpu}-pci`, `qemu-xhci`, `usb-ehci`, `usb-{tablet,kbd,mouse}`, `i6300esb`, with `id|bus|addr` options), `-watchdog-action`, and the flags `-no-reboot`, `-no-shutdown`, `-nodefaults`, `-snapshot`. Anything that can name a host file, socket, helper or monitor (`-netdev`, `-chardev`, `-monitor`, `-qmp`, `-plugin`, `-drive`, `-kernel`, `-object`, `-serial`, `-readconfig`, `-D`, …) is rejected.
  - `bridge_name`: 1–15 chars `[A-Za-z0-9_.-]` (no `,helper=` injection); required when `network_mode=bridge`.
  - `vm_dir` and `disk_path`: absolute, no commas, and inside `FORTRESS_VM_ROOT` (default `/var/lib/fortress/vms`; the root itself is not allowed). `DELETE /vms/{name}?purge=true` refuses to remove paths outside the root.
  - `iso_path`: absolute `.iso` file without commas. `cpu_cores` 1–256, `memory_mb` 1–1048576, `disk_gb` 1–65536, `ssh_forward_port` 1–65535, `os_type` `[A-Za-z0-9_.-]{1,64}`.
- SSH port forwarding binds to `127.0.0.1` for QEMU user networking on the next launch and for newly created VirtualBox NAT rules. Use an SSH tunnel for remote access. Review existing VirtualBox rules separately.
- Use a dedicated directory for each VM. Creation, storage changes and QEMU purge check for overlap with other registered VM directories and disks. Keep the VM root under trusted ownership.
- VM and host store writes are serialized under the store lock; `provision`/`probe` run SSH without the lock and then merge only the fields they changed into the current record.

#### `PUT /vms/{name}` (permission `vm_manage`)
- Supply only the fields to update. Including a non-null `disk_path` also requires `vm_import`, including via `vms update --disk-path`.
- Change storage paths only on stopped QEMU guests. A replacement disk must pass the same checks as a recovered QCOW2 disk. The previous disk remains on the host. If snapshots are registered, create a separate VM for the new disk to preserve the original snapshot associations.

#### `POST /vms/{name}/start` + `POST /vms/{name}/stop` (permission `vm_manage`)
- Send `{}` to start QEMU without attaching the saved ISO, or `{"use_iso":true}` to boot from that ISO. The CLI equivalents are `vms start NAME` and `vms start NAME --use-iso`. For a one-time override use `{"use_iso":true,"iso_path":"/var/lib/isos/alma.iso"}` or `vms start NAME --iso /var/lib/isos/alma.iso`.
- ISO boot attaches read-only raw media for this launch. It rejects missing media and conflicting custom `-boot` options. VirtualBox uses media attached at creation.
- VM Labs offers **Start from disk** and **Boot ISO** for stopped QEMU guests with a saved ISO. It asks for confirmation before ISO boot or stopping. The installer can overwrite the guest disk. Use **Check status** to update a stale recorded state. The card displays the request ID.
- Send `{}` to stop. Shut down the guest OS first when possible. Stopping QEMU can lose unsaved work.
- An explicit QEMU accelerator in `extra_args` takes precedence over automatically enabling KVM.

#### `GET /vms/{name}/status` (permission `vm_read`)
- Returns `running`/`stopped` based on provider status checks.

#### `POST /vms/{name}/snapshots` (permission `vm_manage`)
- Create a disk snapshot of a stopped QEMU guest with `{"name": "baseline", "description": "clean install"}`.
- Set `"live": true` to include the running guest's disk and memory. Live mode requires QEMU 6.0 or later, a VM started by this version of Fortress, and a single writable QCOW2 disk. The guest pauses while QEMU captures its state.
- The API service keeps QEMU monitor sockets under `FORTRESS_VM_ROOT/.fortress-qmp/` in an owner-only directory. QEMU's temporary `-snapshot` mode and VM roots that cannot fit a Unix socket path support stopped-disk operations only.
- In VM Labs, choose **Include running VM memory** in the snapshot wizard to use live mode.

#### `GET /vms/{name}/snapshots` (permission `vm_read`)
- Lists registered snapshots. QEMU memory snapshots carry `"live": true`.

#### `POST /vms/{name}/snapshots/{snapshot}/restore` (permission `vm_manage`)
- Restore a stopped QEMU guest's disk snapshot with the default request. For a memory snapshot, start the VM with the same hardware configuration and boot media, then pass `?live=true` to rewind both disk and memory.

#### `DELETE /vms/{name}/snapshots/{snapshot}` (permission `vm_manage`)
- Delete a registered snapshot. Pass `?live=true` if the managed QEMU guest is running. If a live operation times out, retry the same operation to check or finish its outcome.

#### `POST /vms/{name}/provision` (permission `vm_manage`)
Body (excerpt):
```json
{
  "profile": "ubuntu",
  "repo_url": "https://github.com/your-org/linus-fortress.git",
  "branch": "main",
  "install_dir": "/opt/linus-fortress",
  "service_name": "fortress",
  "fortress_port": 8443
}
```
- Pushes the provisioning script over SSH and installs Linus' Fortress on a fresh VM.

#### `POST /vms/{name}/probe` (permission `vm_read`)
- SSH probe for hostname, OS, kernel, IP, CPU, memory, disk, and fortress service status.
- Use `save_as` to keep a named state in `/vms/{name}/states`.

CLI examples:
- `fortress-cli vms create --name lab-ubuntu --provider qemu --iso /var/lib/isos/ubuntu.iso --ssh-host 127.0.0.1 --ssh-user ubuntu --ssh-port 2222 --ssh-key ~/.ssh/id_rsa`
- `fortress-cli vms start lab-ubuntu --use-iso`
- `fortress-cli vms snapshot create lab-ubuntu --snapshot baseline --live`
- `fortress-cli vms snapshot restore lab-ubuntu --snapshot baseline --live`
- `fortress-cli vms snapshot delete lab-ubuntu --snapshot baseline --live`
- `fortress-cli vms provision lab-ubuntu --profile ubuntu --repo-url https://github.com/your-org/linus-fortress.git`
- `fortress-cli vms probe lab-ubuntu --save-as baseline`

### Host Provisioning (SSH)

Host records reuse the same provisioning/probing scripts for production or staging machines over SSH. Scripts live in `scripts/provision` and are shared with VM workflows.
Provisioning pulls fast-forward updates when the repo is clean; set `force_reset` (API/CLI) or `FORCE_RESET=1` (script) to overwrite local changes.

#### `GET /hosts` (permission `host_read`)
- Returns host summaries (`name`, `installed`, `ssh_host`, labels).

#### `POST /hosts` (permission `host_manage`)
Body (excerpt):
```json
{
  "name": "prod-eu-1",
  "os_type": "ubuntu",
  "service_name": "fortress",
  "ssh": {"host": "198.51.100.10", "username": "root", "key_path": "/root/.ssh/id_rsa"}
}
```
- `ssh` is validated on create/update and before every SSH call: `username` must match `[A-Za-z_][A-Za-z0-9._-]{0,63}`, `host` must be a hostname or IP literal, `port` 1–65535, `key_path` absolute (`400` otherwise).

#### `POST /hosts/{name}/provision` (permission `host_manage`)
- Pushes the provisioning script over SSH and installs Linus' Fortress on the remote host.

#### `POST /hosts/{name}/probe` (permission `host_read`)
- SSH probe for hostname, OS, kernel, IP, CPU, memory, disk, and fortress service status.
- Use `save_as` to keep a named state in `/hosts/{name}/states`.

CLI examples:
- `fortress-cli hosts create --name prod-eu-1 --ssh-host 198.51.100.10 --ssh-user root --ssh-key ~/.ssh/id_rsa`
- `fortress-cli hosts provision prod-eu-1 --profile ubuntu --repo-url https://github.com/your-org/linus-fortress.git`
- `fortress-cli hosts probe prod-eu-1 --save-as baseline`


### API Users

After upgrading an existing deployment, apply the `api_users` v3 migration with `POST /migrations/apply` and `{"stores":["api_users"]}`. It hashes legacy keys in place. Existing credentials and public IDs continue to work. The default migration backup is owner-only and may contain plaintext credentials, as may older backups. Keep those backups private and rotate any credentials that may have been exposed. Rolling back the migration can restore the old plaintext store. A later API user store change blocks rollback of the patch.

#### `POST /api-users` (permission `api_user_admin`)
Body:
```json
{
  "username": "automation-bot",
  "permissions": ["manage_containers", "read_status"],
  "allowed_containers": ["web01", "db01"],
  "terminal_host": {
    "os_user": "automation",
    "allow_root": false,
    "allow_user_override": false,
    "allowed_shells": ["/bin/bash", "/bin/sh"],
    "default_shell": "/bin/bash"
  },
  "terminal_container": {
    "os_user": "root",
    "allow_root": true,
    "allow_user_override": false,
    "allowed_shells": ["/bin/bash", "/bin/sh"],
    "default_shell": "/bin/bash"
  },
  "ttl_seconds": 2592000
}
```
- Returns the generated bearer token once, along with `user.token_id`, `created_at`, and `expires_at`. The response uses `Cache-Control: no-store`.
- Expiry (optional, mutually exclusive): `ttl_seconds` (1 s – 10 years from now) or `expires_at` (ISO-8601, must be in the future; naive values are UTC). Omit both for a non-expiring token. Conflicting or past values return `400`. CLI: `fortress-cli api-users create ci --permissions read_status --ttl 30d`.
- `terminal_host` / `terminal_container` are optional per-token terminal policies.
  - `os_user`: delegated username-to-OS-user mapping (required in hardened deployments).
  - `allow_root`: allow `root` shell sessions for that target.
  - `allow_user_override`: allow request-time `requested_os_user`.
  - `allowed_shells`: optional shell path allowlist (intersected with global `FORTRESS_TERMINAL_ALLOWED_SHELLS`).
  - `default_shell`: default shell when the client does not provide one.
  - `record_sessions`: [record](#terminal-recordings) the sessions this token opens (default `false`).

#### `GET /api-users` (permission `api_user_admin`)
- Lists public `token_id`, `username`, `permissions`, scope, `created_at`, `expires_at`, and a computed `expired` flag. The response uses `Cache-Control: no-store`.
- Use `?expiry_summary=true` to retrieve usernames, public IDs and their short display hints, expiry timestamps, and expired flags. Settings uses this summary to list expired tokens first. An invalid stored expiry appears as expired with an unavailable date.

#### `PUT /api-users/{token}` (permission `api_user_admin`)

Use the public `token_id` as the path value. Legacy clients can still pass a bearer token in the URL. Prefer public IDs to keep credentials out of proxy logs.

Body may include:
- `permissions` (array of strings, optional)
- `allowed_containers` (array of strings, optional)
- `terminal_host` (object or `null`, optional)
- `terminal_container` (object or `null`, optional)
- `ttl_seconds` (integer, optional) — reset the expiry to now + N seconds
- `expires_at` (ISO-8601 or `null`, optional) — set an absolute expiry, or `null` to remove it. CLI: `fortress-cli api-users expire <token_id> --ttl 12h | --expires-at <iso> | --never`.

#### `DELETE /api-users/{token}` (permission `api_user_admin`)
- Revokes the delegated token. Use `fortress-cli api-users delete <token_id>` or pass the public ID in the path. Legacy bearer values remain accepted.

### UI Admin (UI service)

The UI runs its own admin session cookie (see `FORTRESS_UI_ADMIN_SESSION_COOKIE`) and does not store tokens in the browser.

Lizard UI serves `/api` responses with `Cache-Control: no-store`. Serve its browser and API routes on the same origin. Browser writes must carry `Sec-Fetch-Site: same-origin` when Fetch Metadata is present. If a browser sends `Origin` without Fetch Metadata, it must also send `X-Fortress-UI-Request: 1`, which Lizard UI adds automatically. Keep cross-origin access to the UI API disabled at the reverse proxy.

#### `POST /api/admin/bootstrap`
- Bootstraps the first UI admin account (only when no admins exist).

#### `POST /api/admin/login`
- Validates `username` and `password` and establishes a cookie-based session.
- When TOTP is enabled, supply either `totp` or `recovery_code`. A successful recovery consumes that code and revokes previous admin sessions. Failed second-factor attempts count toward the account lockout.

#### `POST /api/admin/logout`
- Destroys the current UI admin session and records sign-out. With the admin gate enabled, it also clears the paired UI token session.

#### `GET /api/admin/session`
- Returns the active UI admin session details.

#### `GET /api/admin/sessions`
- Lists active sessions for the signed-in admin. Returns `reference`, `current`, `created_at`, `expires_at`, `ip`, and `user_agent` for each session. The reference identifies a session for sign-out and carries no authentication authority. `expires_at` is null when the UI admin session TTL is disabled.

#### `DELETE /api/admin/sessions/{reference}`
- Ends one other session belonging to the signed-in admin and records the outcome. Returns `{"revoked":1}` on success and `404` if the reference is unavailable to the caller. The current session stays active. The paired UI token session also ends when the admin gate is enabled.

#### `DELETE /api/admin/sessions/others`
- Ends the signed-in admin's other sessions and records the `revoked` count. The current session stays active. Paired UI token sessions also end when the admin gate is enabled.

#### `GET /api/admin/audit`
- Returns up to 30 recent UI admin events from the last 128 KiB of the local admin audit log, newest first. Available to signed-in UI admins. Responses include event type, outcome, timestamp, admin and actor when available, client IP and user agent, and revocation count when applicable.

#### `GET /api/admin/users` / `POST /api/admin/users`
- Lists or creates UI admin accounts (session required). The listing includes the number of remaining recovery codes.

#### `PUT /api/admin/users/{username}` / `DELETE /api/admin/users/{username}`
- Updates or removes a UI admin account (session required). At least one enabled admin must remain. Changing a password, disabling an account, or deleting it revokes that account's sessions.

#### `POST /api/admin/totp/enroll`
- Starts TOTP enrollment for the signed-in admin and returns the secret + otpauth URL.

#### `POST /api/admin/totp/verify`
- Verifies `code` to enable MFA for the signed-in admin. Returns ten one-time `recovery_codes` in this response. The store keeps SHA-256 digests of the randomly generated codes.

#### `POST /api/admin/totp/disable`
- Disables TOTP and clears recovery codes for the signed-in admin. Supply a fresh authenticator `code` or the admin's `password` and an unused `recovery_code`.

#### `POST /api/admin/totp/recovery-codes`
- Replaces the signed-in admin's recovery codes. Supply their `password` and a fresh authenticator `code`. The response shows the replacement `recovery_codes` once.

#### `POST /api/admin/users/{username}/mfa-reset`
- Clears another admin's authenticator and recovery codes and revokes their admin sessions. Supply the signed-in admin's own `password` and fresh authenticator `code`. The audit records the acting and target admins.

### External Access

In Lizard UI, open a container's **Access Gates** app to review and open or close SSH and FTP gates. The container's **Open SSH** and **Open FTP** shortcuts start the same wizard with the service selected. The wizard fixes the container and starts with a loopback host listener. To close a gate created here, choose the same service and host port. The app shows the latest outcome and its Fortress request ID for the current session.

#### `POST /access/external/open` (permission `access_control`, scoped to container)
Body:
```json
{
  "container_name": "web01",
  "service": "ssh",
  "host_port": 2222,
  "connect_port": 22,
  "bind_address": "0.0.0.0",
  "connect_address": "127.0.0.1",
  "connect_interface": "eth1",
  "device_name": "optional-custom-name"
}
```
- `service` is `ssh` or `ftp` and chooses default ports if `host_port`/`connect_port` unset.
- `connect_interface` (optional) resolves the container IP on that NIC instead of providing `connect_address` manually.
- Returns the actual device name created on the container.

#### `POST /access/external/close` (permission `access_control`)
Body requires `container_name` plus either:
- `device_name` (string) **or**
- `service` (`ssh`/`ftp`) with optional `host_port` (int) to resolve the auto-generated name.

### Container Users & Groups

Open a running container's **Accounts** app to inspect local users, group IDs, and supplementary memberships. The app fixes the target container and shows a review before submitting a change. It shows the Fortress request ID on receipts and API errors. To use both inventory and changes in Lizard UI, grant the delegated token `read_status`, `user_inventory_read`, and `user_management` for the target container.

#### `GET /containers/{name}/accounts` (permission `user_inventory_read`)

- Requires scope for the named running container. Returns `users` with `name`, `uid`, and primary `gid`, plus `groups` with `name`, `gid`, and supplementary `members`. The inventory comes from the container's local account files and omits passwords and home paths.
- From the CLI, run `fortress-cli containers accounts web01`.

The following changes require `user_management` and scope for the named container. The guest uses the Linux shadow account tools.

#### `POST /container/users/create`
- Body: `{ "container_name": "...", "username": "...", "password": "optional", "groups": ["sudo","www-data"] }`
- Omit the password to create a user with password login locked. If password setup fails after creation, Fortress attempts to remove the new user and retains any home directory to preserve existing files.

#### `POST /container/users/password`
- Body requires `container_name`, `username`, and new `password`.
- Use a non-empty password without line breaks or NUL characters. Fortress sends the password over stdin to the guest's `chpasswd` and omits it from audit details.

#### `POST /container/users/groups`
- Body requires `container_name`, `username`, and `groups` array. An empty array clears supplementary groups.

#### `DELETE /container/users`
- Body requires `container_name`, `username`, and optional `remove_home` (bool, default `false`). Set it to `true` to remove the home directory and mail spool.

#### `POST /container/groups`
- Body requires `container_name` and `group_name`; runs `groupadd -f`.

#### `DELETE /container/groups`

- Body requires `container_name` and `group_name`. The guest refuses to remove a user's primary group.
- From the CLI, run `fortress-cli containers group-delete web01 old-group`.

### Container Connectivity

Use a container's **Network** app to expose a port, create or remove a link, or open the HTTPS routing wizard. The port and link wizards start with a loopback host listener, and firewall opening is opt-in for port exposure. The link wizard lists other containers visible to the current token. To remove a link created here, enter the device name shown in the creation result. Keep the request ID to locate the operation in the Fortress audit register.

#### `GET /containers/{name}/proxies` (permission `connectivity_read`)

- Requires scope for the named container. Returns `{ "devices": [...] }` from the current effective LXD configuration. Each entry gives the device name, its configuration source (instance or profile), the listener location (host or instance), and the configured listen and connect endpoints. Unix socket paths are omitted.
- The container's **Network** app loads the inventory on entry and offers **Refresh proxy devices**. Each read shows its Fortress request ID. From the CLI, run `fortress-cli containers proxies web01`.

The following mutations require `connectivity`.

#### `POST /containers/connect/tcp`
- Body:
```json
{
  "source_container": "app",
  "target_container": "db",
  "listen_port": 5432,
  "target_port": 5432,
  "bind_address": "0.0.0.0",
  "protocol": "tcp",
  "target_interface": "eth1",
  "target_address": "10.10.0.25",
  "device_name": "optional-custom"
}
```
- Either `target_address` (explicit IP) or `target_interface` (default `eth0`) is used to pick the upstream IP when connecting to the target container.
- The proxy device belongs to `source_container` and listens on the host. The API checks scope for both containers and returns `device_name`.

#### `POST /containers/connect/tcp/remove`
- Body requires `container_name` (the container that owns the proxy device) and `device_name`.

#### `POST /containers/expose`
- Body:
```json
{
  "container_name": "web01",
  "exposures": [
    {
      "protocol": "tcp",
      "bind_address": "0.0.0.0",
      "host_ports": [8080, 8443],
      "container_port": 8080,
      "target_interface": "eth0",
      "device_name_prefix": "public",
      "open_firewall": true,
      "allow_sources": ["203.0.113.0/24"]
    },
    {
      "protocol": "udp",
      "port_range": {"start": 5000, "end": 5003},
      "target_interface": "eth1",
      "target_address": "10.10.0.25",
      "open_firewall": false
    }
  ]
}
```
- `host_ports` (array) or `port_range` (object `{start,end}`) defines which host ports to bind (max 50 per request). If neither is set, `container_port` is used for both sides.
- `container_port` defaults to the same as each host port; set explicitly to map many host ports to one container port.
- `target_interface` or `target_address` chooses the container NIC/IP to route toward (default `eth0`).
- `open_firewall` applies host firewall rules (`ufw`/`firewalld`) for each bound port, optionally restricted to `allow_sources`. Rolls back devices and firewall rules on failure.
- Returns created device names, bound ports, and firewall rules applied.

#### `GET /containers/{name}/mounts` (permission `shared_mount_read`)

- Returns `{container, mounts}` for the named container within the credential's scope. Each entry lists `share_name`, `device_name`, and the path inside the container. Host source paths, inherited devices, and unrelated disks are omitted.
- The CLI command is `fortress-cli containers mounts <name>`.
- Open **Network** on a container in Lizard UI to refresh its managed mounts. Operators with `connectivity` and unrestricted scope can attach a managed directory to the selected container and optional peers, or review and detach it from the selected container. Receipts show the API request ID.

#### `POST /containers/connect/share` (permission `connectivity`, unrestricted scope)

Example request

```json
{
  "share_name": "code",
  "containers": ["app", "worker"],
  "mount_path": "/srv/code"
}
```

- Provide 1–50 distinct local containers and a share name of up to 63 letters, digits, hyphens, or underscores starting with a letter or digit. The container mount path defaults to `/mnt/share` and must be normalized, absolute, and below `/`.
- Use a dedicated guest directory for the mount. LXD can obscure existing directory contents or replace a file at that path.
- The host directory defaults to `/var/lib/fortress/shares/{share_name}`. Keep the shares directory under trusted operator control. Prepare directory ownership or ACLs for the guest's mapped IDs when it needs write access.
- The optional `source_path` selects an explicit host directory and also requires `shared_mount_host_path`. Grant that permission only to trusted host operators.
- Returns the generated `device_name` for each attachment. Device or mount-path collisions return 409. If LXD rejects a later attachment, Fortress attempts to remove the attachments it made.

#### `POST /containers/connect/share/remove` (permission `connectivity`, unrestricted scope)

- Provide the same `share_name` and the list of `containers` to detach. Host directories and files are retained. For a disk backed by an explicit host directory, set `allow_host_path: true` and use a credential with `shared_mount_host_path`.
- If LXD rejects a later detachment, Fortress attempts to restore the earlier devices with their original configuration.

### Terminal Sessions

Interactive shell access now uses server-side terminal sessions so delegated tokens stay scoped and mapped to explicit OS identities.

#### `POST /terminal/sessions` (permission `terminal_host` or `terminal_container`)
Body:
```json
{
  "target": "container",
  "container_name": "web01",
  "requested_os_user": "root",
  "shell": "/bin/bash",
  "cols": 120,
  "rows": 32
}
```
- `target`: `host` or `container`.
- `container_name`: required when `target=container`; container scope (`allowed_containers`) is enforced.
- `requested_os_user`: optional override; allowed only when policy permits (`allow_user_override`) or token has `terminal_impersonate`.
- `shell`: absolute shell path; must pass the global allowlist (`FORTRESS_TERMINAL_ALLOWED_SHELLS`) and optional token allowlist.
- `cols`/`rows`: initial PTY dimensions (validated bounds).
- Root shells require `terminal_root` or a policy with `allow_root=true` (master key remains unrestricted when enabled).

#### `GET /terminal/sessions/{session_id}/output`
- Returns incremental terminal bytes as base64 (`output_b64`) plus `running` and `exit_code`.
- Session ownership is bound to the authenticated token fingerprint; other delegated tokens cannot read the stream.

#### `POST /terminal/sessions/{session_id}/input`
Body:
```json
{"data_b64": "bHMgLWxhCg=="}
```
- Sends base64-encoded UTF-8 keystrokes/input to the PTY.

#### `POST /terminal/sessions/{session_id}/resize`
Body:
```json
{"cols": 140, "rows": 40}
```
- Updates PTY geometry for responsive terminal rendering.

#### `WEBSOCKET /terminal/sessions/{session_id}/stream`
- Carries output, input, and resizes over one connection instead of polling. It needs the same headers, permissions, and session ownership as the routes above, and a refused handshake returns the same HTTP status and JSON body.
- Binary messages are raw terminal bytes in both directions. The client can send `{"type": "resize", "cols": 140, "rows": 40}` as text. The server sends `{"type": "exit", "exit_code": 0}` when the shell ends.
- Close code `1000` follows an exit. Errors use `4000` plus the HTTP status: `4401` or `4403` when the token expires or loses access, `4404` when the session is closed, and `4409` when a newer connection takes the session over.
- Access is checked before each message from the client and every two seconds. Messages can be at most `FORTRESS_TERMINAL_WRITE_LIMIT_BYTES` (default `65536`) long.
- Closing the connection leaves the session open. Connect again or use the other routes to continue. The audit register records each stream as `terminal_session_stream`.

Lizard UI uses the stream through its own server, so the token stays there. It accepts only same-origin connections from a signed-in UI session, and closes them when that session ends. If the connection cannot be opened or is lost, the Terminal app returns to polling. A reverse proxy in front of Lizard UI must forward WebSocket upgrades to avoid polling. In nginx:

```nginx
# In the http block
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

# In the server block
location / {
    proxy_pass http://127.0.0.1:8090;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
}
```

From a shell, `fortress-cli.py terminal open --attach` opens a session and connects your terminal to it. `terminal attach <session_id>` connects to one that is already open. Press Ctrl-] to detach.

#### `DELETE /terminal/sessions/{session_id}`
- Closes the terminal session and returns close metadata (`exit_code`, byte counters, reason).

#### Terminal recordings

Recording is off by default. Turn it on for one token with `record_sessions` in its `terminal_host` or `terminal_container` policy, or for every session, including those opened with the master key, by setting `FORTRESS_TERMINAL_RECORDING=1`. A recorded session returns its `recording_id` when it opens, and Lizard UI shows **recorded** next to the connection status.

- `GET /terminal/recordings` (permission `terminal_recording_read`) lists recordings, newest first. It accepts `container_name` and `limit` (1–500, default 50). `status` is `recording`, `complete`, or `interrupted` if the API died during the session.
- `GET /terminal/recordings/{recording_id}/cast` (permission `terminal_recording_read`) returns the recording as an asciicast v2 file, which `asciinema play` can also show. Tokens limited to certain containers can read only recordings of those containers, and none of the host. Every read is audited.
- In Lizard UI, open the host or container **Terminal** app and select **Load recordings**, then **Replay**. Pauses are shortened to one second. The CLI offers `terminal recordings [--container NAME]` and `terminal recording ID [--output FILE]`. Without `--output` it prints plain text, because the control codes in a recording could manipulate your own terminal.

What a recording contains:

- Only terminal output is saved. Commands appear because the shell echoes them. Passwords typed at a prompt that hides them do not appear.
- Common forms of secrets are replaced with `[redacted]` before the line is written: `PASSWORD=` and similar assignments, `--token` options, authorization headers, database client passwords, passwords in URLs, password hashes, well-known token formats, and private key blocks. A redacted line loses its colors. Redaction cannot recognize every secret, so give `terminal_recording_read` only to people who may see what was on the screen.
- Files are kept in `/var/lib/fortress/terminal-recordings`, which only the API's user can read. They are part of host backups. Recordings older than `FORTRESS_TERMINAL_RECORDING_RETENTION_DAYS` are deleted when a recorded session starts or the list is read.
- When a session ends, the audit register stores the SHA-256 hash of its recording. With [audit log delivery](#audit-log-delivery) set up, you can compare a recording with the hash on the collector to detect later changes.
- If a session must be recorded and cannot be, it does not start (`503`). It is closed if the recording reaches `FORTRESS_TERMINAL_RECORDING_MAX_BYTES` or the disk fills up. Recording does not start with less than 256 MB of free space.

Commands entered in a recorded session are also compared with patterns for reverse shells, downloads piped into a shell, log tampering, disabled protections, account changes, and access to credentials. A match is audited as `terminal_alert` and sent to the [alert webhook](#alert-webhook) as `terminal.suspicious_command`. Each kind is reported once per session, without the command itself.

Treat recordings and these alerts as a record of ordinary use. Someone who wants to avoid them can, for example by putting commands into a script, and a root shell on the host can delete recordings. Processes that outlive the shell are not recorded.

### Firewall Management (permission `firewall_admin`)

#### `POST /firewall/open` and `POST /firewall/close`
Common body:
```json
{
  "port": 443,
  "protocol": "tcp",
  "source": "203.0.113.0/24"
}
```
- `port` (int, required); `protocol` optional default `tcp`; `source` optional CIDR (only for ufw rich rule / firewalld rich rule).

#### `GET /firewall/status`
- Returns firewall backend (`ufw`/`firewalld`), active state, defaults, and rule counts.
- `connlimit` reports the saved anti-DDoS connection-limit policy state and the backend Fortress would select today. For an enabled TCP limit, each available backend reports the expected cap and allowlist rules as `present`, `missing`, or `unknown` if inspection failed. nftables reports the handles of all rules with matching Fortress tags. Lizard UI shows the same diagnostics in Firewall. Inspection leaves the rules and policy unchanged.

#### `GET /firewall/rules`
- Optional query params: `port`, `protocol`, `source`.

#### `POST /firewall/rules/apply`
Body:
```json
{
  "mode": "merge",
  "dry_run": false,
  "rules": [
    {"port": 443, "protocol": "tcp", "source": "203.0.113.0/24", "action": "allow"}
  ]
}
```
- Applies a bulk ruleset and returns a rollback id when changes are made.
- If any rule fails, every change already applied by the request is reverted in reverse order and the route returns `500` with `detail.failed_rule`, `detail.reverted`, and `detail.revert_errors`; no rollback id is written and the failure is audited.

#### `POST /firewall/rollback`
- Body: `{"rollback_id": "fw-20240301-120000"}`.

#### `GET /firewall/ddos` and `PUT /firewall/ddos`
- Manage anti-DDoS profiles (rate limits, connection caps, ban lists, allowlists) with safe rollback and observability. `conn_limit` uses `iptables` when present and falls back to `nftables` when `iptables` is unavailable, with allowlist bypass rules applied before conn-limit drops.

### Package Management

#### `GET /packages/installed` (permission `package_read`)

- Use `container_name` to inspect an allowed container. Omit it to read host packages with unrestricted container scope.
- Use `search` for a case-insensitive package-name substring. `offset` defaults to `0` and `limit` defaults to `20`, with a maximum of `100`.
- Returns the detected manager, total matching packages, and one page of names, installed versions, and architectures. Each request reads the current dpkg or RPM database.
- In Lizard UI, open **Host Packages** or a container's **Packages** app, then select **Load packages**. Search by name and page through the results. From the CLI, run `fortress-cli packages list` or `fortress-cli packages list --container web01 --search php`.

Package changes require `package_manage` and honor container scope when `container_name` is set.

#### `POST /packages/install`
- Body contains `packages` (array of strings, **required**), optional `container_name`, and `update_index` (bool, default `true`).

#### `POST /packages/remove`
- Body: `{"packages": ["vim"], "container_name": "web01"}` (`container_name` optional).

#### `POST /packages/update`
- Body: `{"container_name": "web01", "full_upgrade": true}` – both fields optional (`full_upgrade` default `false`).

### Recipes & Automation (permissions `recipes_manage` and `recipes_apply`)

Recipes are "nix-like" automation blueprints stored in `/var/lib/fortress/recipes.json`. Each recipe can install packages, run commands, and depend on other recipes. Command strings and package names support `{{param}}` placeholders resolved from the supplied parameters.

#### `GET /recipes`

- The global catalog requires `recipes_manage`. Pass `container_name` to use `recipes_catalog_read` or `recipes_manage` for an allowed container. Named-container results include `can_apply` for the current credential.
- Lists recipes with dependency and action counts, parameter names, required parameter names, and lifecycle metadata. Use `fortress-cli recipes list --container web01` from a delegated CLI session.
- In a container's **Recipes** app, use **Review plan** to validate parameters and review steps in dependency order. Tokens with `recipes_apply` can see the container's health history and confirm an apply. The review shows a request ID. Lizard UI requires a fresh review after revisiting the inputs or resuming the wizard.

#### `POST /recipes` (permission `recipes_manage`)
Body:
```json
{
  "name": "base-python",
  "description": "Install python runtime",
  "packages": ["python3", "python3-pip"],
  "commands": ["python3 --version"],
  "parameters": {},
  "required_parameters": []
}
```
- New recipes are initialized with semantic version `1.0.0`, timestamps, and a change-history entry.

#### `POST /recipes/seed` (permission `recipes_manage`)
Body:
```json
{"bundle": "lamp", "overwrite": false}
```
- Seeds curated recipe bundles (for example, LAMP stack recipes) into `/var/lib/fortress/recipes.json`.
- With `overwrite=true`, existing recipes are updated with semantic version bumps and history entries.

#### `POST /recipes/export` (permission `recipes_manage`)
Body:
```json
{"names": ["lamp-apache"], "include_history": true, "include_signature": true}
```
- Exports recipes to a portable bundle payload (`format: fortress.recipe-bundle.v1`) for backup/transfer.
- Omitting `names` exports all recipes.
- Bundles include `checksum` by default; set `FORTRESS_RECIPE_BUNDLE_SIGNING_KEY` (active key) to enable HMAC signatures, and optionally `FORTRESS_RECIPE_BUNDLE_SIGNING_KEYS` (comma-separated previous keys) for rotation-aware verification.
- When the active key has a configured public identifier, signed exports include it as a `key_id` hint. The v1 checksum and signature retain their existing format.

#### `POST /recipes/import` (permission `recipes_manage`)
Body:
```json
{
  "bundle": {
    "format": "fortress.recipe-bundle.v1",
    "checksum": "<sha256>",
    "signature": "<hmac-sha256>",
    "recipes": [
      {"name": "base-python", "packages": ["python3"], "version": "1.0.0"}
    ]
  },
  "overwrite": false,
  "preserve_history": true,
  "require_signature": true
}
```
- Imports recipe bundles with dependency/cycle validation.
- `overwrite=true` replaces existing definitions; `preserve_history=false` resets imported history to a single import event.
- `require_signature=true` enforces signature verification; use `false` only for trusted unsigned bundles.
- Signature verification checks the active key first, then any keys provided in `FORTRESS_RECIPE_BUNDLE_SIGNING_KEYS`.
- `verification.verified_with_key_id` and the import audit record report the locally configured identifier of the key that actually verified the signature, when available.

#### `PUT /recipes/{name}` (permission `recipes_manage`)
- Updates the recipe fields you provide; send empty arrays to clear lists.
- Optional payload fields: `version_bump` (`major|minor|patch|none`, default `patch`) and `change_note` for history entries.

#### `DELETE /recipes/{name}` (permission `recipes_manage`)
- Removes a recipe unless other recipes still depend on it.

#### `POST /recipes/apply` (permission `recipes_apply`)

- Name an allowed container or use an unrestricted credential for a host execution. An execution failure identifies the recipe step and carries the audit request ID.
Body:
```json
{
  "recipe_name": "app-bootstrap",
  "container_name": "web01",
  "parameters": {"app_user": "deploy"},
  "include_dependencies": true,
  "update_index": true,
  "dry_run": false,
  "probe_services": true
}
```
- Applies dependencies first, then installs packages and runs commands for each recipe in order.
- Use `{{app_user}}` inside commands/packages to parameterize installs.
- Response includes a deterministic `plan` list plus optional `probe` results when service checks are enabled.
- LAMP recipes additionally include `probe.health_checks` with structured `service_status`, `port_probe`, and `config_validation` results plus pass/fail/skipped summary counters.
- Successful container-side LAMP applies persist a `health_history` record id/timestamp in `/var/lib/fortress/recipe_health_history.json` for trend analysis.

Example dependency recipe:
```json
{
  "name": "app-bootstrap",
  "dependencies": ["base-python"],
  "commands": ["useradd -m {{app_user}}", "mkdir -p /srv/{{app_user}}"],
  "parameters": {"app_user": "deploy"},
  "required_parameters": ["app_user"]
}
```

#### `POST /recipes/plan` (permission `recipes_apply`)
- Uses the same body and scope checks as `/recipes/apply`. Returns an ordered summary with package and command counts.

#### `GET /recipes/health-history` (permission `recipes_apply`)
- Query params: `container_name` (optional), `recipe_name` (optional), `limit` (1-200, default `30`).
- Returns persisted health history entries plus trend aggregates:
  - run counters (`runs`, `failed_runs`, `pass_rate`),
  - total pass/fail/skipped checks,
  - time-series points for dashboards/WebUI trend views.

### Backup & Restore

#### `POST /backup/{container_name}` (permission `manage_backups`, scoped)
- Starts an encrypted LXD export in the background. A placeholder or missing `FORTRESS_BACKUP_PASSWORD` returns `503`. Check `backup_complete` or `backup_failed` using the response request ID.
- Successful exports are published atomically as `<container>_<YYYYmmdd_HHMMSS>-<uuidhex>.tar.gz.enc` (UTC, mode `0600`). Each export uses private staging. V2 archives use per-archive keys, authenticated chunks and an authenticated end marker.

#### `GET /backup/list` (permission `manage_backups`, scoped)
- Optional query `container` (must be in scope). Creates the backup directory on demand.
- Returns `{ "backups": ["web01_20240101_120000.tar.gz.enc", ...], "items": [{"filename", "container", "timestamp", "size_bytes"}] }`.
- Tokens with a non-empty `allowed_containers` only see archives of in-scope containers; legacy names that don't match the pattern are hidden from them.

#### `GET /backup/download/{filename}` (permission `manage_backups`, scoped)
- Accepts current filenames and legacy filenames without the unique suffix. The filename's container must be in scope. Returns an `application/octet-stream` attachment.

#### `POST /backup/restore/{filename}` (permission `restore_container`, scoped)
- Verifies and imports a stored backup. Set `dry_run=true` to authenticate the full archive without calling LXD. Both v2 and legacy Fernet archives are supported.
- Use `container_name` to choose a new instance name for a recovery drill. It defaults to the source name. Both source and destination must be in scope. LXD refuses to overwrite an existing instance.

#### `POST /restore` (permissions `restore_container` and `restore_external_backup`, unrestricted container scope)
- Supply `container_name` in the query and an encrypted v2 or legacy Fernet archive in the multipart `file` field. Import attaches the configuration from the archive. Grant upload access only to trusted recovery operators and use vetted exports.
- Keep routine delegated restores on `POST /backup/restore/{filename}`. Keep the server backup directory writable only by trusted administrators and the Fortress service account.
- `FORTRESS_RESTORE_MAX_BYTES` returns `413` for an oversized upload after multipart parsing. Apply a request-body limit at the reverse proxy to cap initial spooling.

### Migrations & Upgrades (permission `migration_admin`)

#### `GET /migrations/status`
- Returns schema versions per JSON store and whether migrations are pending.

#### `POST /migrations/plan`
Body (optional):
```json
{"stores": ["api_users", "recipes"], "dry_run": true}
```
- Computes a change plan without writing files.

#### `POST /migrations/apply`
- Applies pending migrations, emits a patch id, and records backups.
- Use `{"stores":["firewall_ddos_policy"]}` to migrate only `/var/lib/fortress/firewall/ddos_policy.json`. The v1 schema preserves active settings and places extra fields under `_legacy`. The migration changes the saved JSON only. A host without a saved policy retains the built-in disabled policy.

#### `POST /migrations/rollback`
- Body: `{"patch_id": "patch-20240301-120000", "dry_run": false}`.
- Firewall policy and API user rollback verify that the saved file still matches the migration output. If a later write changed it, dry run reports the store in `changed_stores` and execution returns `409` before restoring files from that patch.

#### `GET /migrations/ledger`
- Lists applied patches with timestamps and backup references.

#### `POST /system/upgrade` (permission `migration_admin` and `package_manage` for package updates)
Body:
```json
{
  "update_packages": true,
  "full_upgrade": false,
  "apply_migrations": true,
  "dry_run": false
}
```
- Performs a host package update and then applies pending migrations in one call.
- Set `dry_run=true` to preview the package command and migration plan without changes.

#### `GET /system/upgrade/history` (permission `upgrade_history_read` and unrestricted container scope)

- Returns `entries` with the ten latest recorded System Upgrade outcomes, newest first. Each entry includes a UTC `timestamp`, `status`, the requested `dry_run`, `packages`, and `migrations` flags, and the audit `request_id`. Missing metadata in older entries is `null`.
- The register records successful and failed upgrade operations after authorization. The response is limited to receipt metadata. An unavailable register returns `503`.
- Run `python fortress-cli.py system upgrade-history` to read the same entries from the CLI.

#### `POST /system/update-reload` (permission `migration_admin`)
Body:
```json
{
  "apply_migrations": true,
  "restart_mode": "auto",
  "auto_stash": true
}
```
- Runs `git pull --ff-only` in the Fortress repo, or applies the update policy below when one is configured.
- When `auto_stash=true` (default), local tracked/untracked changes are stashed before pull and restored after the update check.
- If new commits are pulled, applies pending schema migrations (when enabled) and schedules `restart.sh --no-pull` to reload API/UI.
- Returns commit-before/after metadata and whether reload scheduling occurred.
- If `auto_stash=false` and the working tree has local tracked changes, the endpoint returns `409` and skips pull/reload.

**Update policy.** Set these in `/etc/fortress/fortress.env` on the API host and restart Fortress. API callers can't change them. `./restart.sh` applies the same policy when it pulls.
- `FORTRESS_UPDATE_BRANCH=main` pins updates to that branch on the checkout's remote. Fortress refuses to update a checkout that is on another branch or a detached commit.
- `FORTRESS_UPDATE_SIGNERS_FILE=/etc/fortress/update-signers` requires a trusted SSH signature on the newest commit before any files change. That signature also covers the commits before it. The file uses the OpenSSH `allowed_signers` format, for example `release@example.com namespaces="git" ssh-ed25519 AAAA…`. Keep it outside the checkout, owned by root or the service user, and writable only by its owner.
- Sign releases with `git -c gpg.format=ssh -c user.signingKey=~/.ssh/release_key commit -S`. OpenPGP and X.509 signatures are not accepted. To revoke a signer, remove its line. The checks need Git 2.34 and OpenSSH 8.2 or later.
- A refused update returns `409`, restores auto-stashed changes, and leaves the installed commit running. The response and audit entry include the policy, and successful signed updates name the signer and key fingerprint.
- Local edits restored from the auto-stash are not covered by the signature.

### Command Register & Auditing
- The owner-only SQLite register records HTTP outcomes, including rejected credentials, denied permissions and invalid requests. Request records use the route template, actor, method and status code. Operation records carry the action and target. Commands run through Fortress's shared subprocess wrapper record the executable and exit status. The wrapper omits argument values, command output and SSH script contents.
- Use the response's `X-Fortress-Request-ID` to find the related records. Keep raw access logging disabled for token-bearing routes and configure custom uvicorn launches with `--no-access-log`.

```bash
sqlite3 -header -column /var/lib/fortress/command_log.db \
  'SELECT id,timestamp,actor,endpoint,action,target,status,request_id FROM command_log ORDER BY id DESC LIMIT 30;'
sqlite3 -header -column /var/lib/fortress/command_log.db \
  "SELECT timestamp,category,action,target,status,details FROM command_log WHERE request_id = 'PASTE_REQUEST_ID' ORDER BY id;"
```

### Audit log delivery

Anyone who gains root on the Fortress host can edit the audit register. To keep a copy they cannot change, send it to a separate collector with its own administrators and its own retention.

An opt-in timer copies new register events to the systemd journal every minute. `systemd-journal-upload` then sends the whole journal, which also holds the operating system's own audit, `sudo` and SSH events, to the collector over mutual TLS. Guests can send their journals the same way. Fortress compares the position the collector accepted with its last exported event, so it knows what has really left the host. Events from the last minute or two may not have left yet.

The journal can contain sensitive output from any service on the host. Give the collector at least the same protection as the host.

**Certificates.** Use a private CA that exists only for log delivery, and keep its key off both machines. Issue one server certificate for the collector and one client certificate per source. The client's subject must be exactly `CN=<source>`, with lowercase letters, digits and hyphens. The source name selects the directory the collector writes to, so a source cannot write under another name.

**1. Collector** (a separate machine, with nginx and the `systemd-journal-remote` package). Place `server.crt`, `server.key` and `ca.crt` in `/etc/fortress/collector`, owned by root with mode `0600`. Set `server_name` in the nginx file, and on Debian or Ubuntu change `SocketUser` to `www-data`:

```bash
sudo install -m 0644 scripts/collector/fortress-collector@.{socket,service} /etc/systemd/system/
```

```bash
sudo install -m 0644 scripts/collector/nginx-fortress-collector.conf /etc/nginx/conf.d/fortress-collector.conf
```

With SELinux, let nginx use the port that the sources are allowed to connect to:

```bash
sudo semanage port -m -t http_port_t -p tcp 19532
```

Set the retention in `/etc/systemd/journal-remote.conf.d/fortress.conf`. It is a size per source, and the oldest files are deleted first. Without it, systemd keeps at most 4 GB or 10% of the disk. Size it for the period you must keep, and back up `/var/log/journal/remote` if you need longer:

```ini
[Remote]
MaxUse=20G
```

Enable one socket per source, reload nginx, and open TCP port 19532 to the sources only. To revoke a source, run `systemctl disable --now` on its socket and stop its service:

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now fortress-collector@fortress-host.socket && sudo nginx -t && sudo systemctl reload nginx
```

Check that the collector refuses a client without a certificate. This must print `400`:

```bash
curl -s -o /dev/null -w '%{http_code}\n' --cacert ca.crt -X POST https://collector.example.com:19532/upload
```

Do not expose `systemd-journal-remote` directly. Without GnuTLS, as on AlmaLinux 10, it accepts any client even when a CA is configured.

**2. Fortress host, and each guest that should send its journal.** Install the `systemd-journal-remote` package. Create a group that may read the client key, and place `client.crt`, `client.key` and `ca.crt` in the new directory with mode `0640` and that group:

```bash
sudo groupadd -rf fortress-journal && sudo install -d -m 0750 -g fortress-journal /etc/fortress/journal-upload
```

```bash
sudo install -D -m 0644 scripts/systemd/journald-fortress.conf /etc/systemd/journald.conf.d/fortress.conf
```

```bash
sudo install -D -m 0644 scripts/systemd/journal-upload-fortress.conf /etc/systemd/system/systemd-journal-upload.service.d/fortress.conf
```

Write `/etc/systemd/journal-upload.conf.d/fortress.conf`:

```ini
[Upload]
URL=https://collector.example.com:19532
ServerKeyFile=/etc/fortress/journal-upload/client.key
ServerCertificateFile=/etc/fortress/journal-upload/client.crt
TrustedCertificateFile=/etc/fortress/journal-upload/ca.crt
```

AlmaLinux keeps the journal in memory by default, and the uploader cannot read a journal directory with the wrong permissions. Create it first, then restart journald. On the host, also send kernel audit events to the journal. Containers have no kernel audit of their own, so skip the audit socket there:

```bash
sudo mkdir -p /var/log/journal && sudo systemd-tmpfiles --create --prefix /var/log/journal && sudo systemctl restart systemd-journald && sudo journalctl --flush
```

```bash
sudo systemctl enable systemd-journald-audit.socket && sudo systemctl stop systemd-journald.socket systemd-journald-dev-log.socket systemd-journald.service; sudo systemctl start systemd-journald-audit.socket systemd-journald.socket systemd-journald-dev-log.socket systemd-journald.service
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now systemd-journal-upload.service
```

**3. Fortress host only.** Set `FORTRESS_AUDIT_EXPORT_MAX_AGE_MINUTES=15` in `/etc/fortress/fortress.env`, restart the API, and enable the export:

```bash
sudo install -m 0644 scripts/systemd/fortress-audit-export.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now fortress-audit-export.timer
```

Read the events on the collector. `--all` keeps long fields:

```bash
sudo journalctl -D /var/log/journal/remote/fortress-host -t fortress-audit --all -o json --output-fields=FORTRESS_EVENT
```

- Each entry has the full register row in `FORTRESS_EVENT`, and `FORTRESS_ACTION`, `FORTRESS_STATUS`, `FORTRESS_ACTOR`, `FORTRESS_REQUEST_ID` and `FORTRESS_EVENT_ID` for filtering. The first run exports the whole existing register.
- After a failure an event can arrive twice. `FORTRESS_REGISTER` and `FORTRESS_EVENT_ID` together identify it. A gap in the IDs of one register means events were deleted before they were exported.
- While the collector is unreachable, events wait in the journal and the register. If journald removes them first, Fortress exports them again. Other journal entries have no second copy, so size `SystemMaxUse` for the longest outage you want to cover.
- Monitoring shows the delivery state and raises an alert when the collector has not confirmed events within the limit. The [alert webhook](#alert-webhook) sends `audit_export.overdue` and `audit_export.recovered`.
- If the last exported event is gone or different on the next run, or events are missing before export, Fortress reports `register_changed_at`, sends `audit_register.changed`, and exports the register again under a new register ID. Changes to older events are not noticed on the host. Compare with the collector's copy.
- Details of events over 1 MiB are replaced by their length and SHA-256 hash.
- These steps were tested on AlmaLinux 10.2. Debian and Ubuntu provide the same packages but were not tested.

### Host recovery

Run recovery commands from a trusted operator shell. Install [restic](https://restic.readthedocs.io/en/stable/) and initialize a dedicated off-host repository. Configure `RESTIC_REPOSITORY` and a protected password source such as `RESTIC_PASSWORD_FILE`. Keep recovery credentials outside the Fortress host. Use server-side retention or append-only backup credentials so a compromised host account cannot delete the recovery history.

1. Export LXD instances and wait for `backup_complete` before taking the host snapshot. Quiesce databases or take application-consistent dumps first. Export LXD custom storage volumes separately and include those exports in the snapshot. Shut down Fortress and Lizard UI writers and any QEMU/VirtualBox guests whose disk files will be copied.
2. Run `bash scripts/host-recovery.sh backup`. It includes `/etc/fortress`, `/var/lib/fortress` (the audit DB, Fortress stores, backups, shared storage and VM disks in the default location), the checkout's `schemas/`, and available nginx, Let's Encrypt, firewall and Fortress service configuration. Set `FORTRESS_SCHEMA_DIR` to the absolute path used by the running API if you override its schema location. Pass other non-default locations as additional absolute paths, including an overridden audit DB, external VM disks, UI admin stores or custom volume exports. Check the exit status and record the snapshot ID off-host. Restic can retain an incomplete snapshot when the backup exits with code 3.
3. Run `bash scripts/host-recovery.sh snapshots` to list tagged snapshots. Run `bash scripts/host-recovery.sh verify` to read and check the repository data. For a drill or an incident, use a clean recovery machine and run `bash scripts/host-recovery.sh restore SNAPSHOT_ID /path/to/trusted/staging-parent`. This restores with verification into a new private directory. Use the stated directory only after a successful exit. On Linux, check command outcomes with `journalctl -t fortress-recovery`.
4. Rebuild the host from trusted OS and Fortress versions, then review the recovered state before installing it. Preserve ownership and permissions, restore SELinux labels where applicable, and check nginx and firewall configuration before enabling services. After a compromise, use a known-good snapshot and rotate restored credentials and signing keys before reopening network access. Keep old backup passwords in offline custody for historical archives.
5. Restore LXD profiles, networks, storage pools and volumes before importing instances. Verify encrypted exports locally with `fortress-cli backup verify`. Import a test copy into isolated networking, check application data and health, then restore production routing. VM disks require their matching hypervisor configuration and an isolated boot test. Keep OS images or other bare-metal recovery media separately.

#### Alert webhook

Set `FORTRESS_ALERT_WEBHOOK_URL`, and preferably `FORTRESS_ALERT_WEBHOOK_SECRET`, in `/etc/fortress/fortress.env` and restart the API. Fortress then posts these events as JSON:

| Event | Sent when |
| --- | --- |
| `recipe_health.failing`, `recipe_health.recovered` | A recipe reaches the failure streak set by `FORTRESS_RECIPE_HEALTH_ALERT_FAILURE_STREAK`, or a passing run clears it |
| `resource_alert.firing`, `resource_alert.recovered` | A host or container threshold is exceeded in three consecutive checks, or stays clear for three |
| `resource_anomaly.detected` | A CPU or network rate spikes above its baseline. The same spike is not reported again until 15 checks pass without it |
| `host_backup.overdue`, `host_backup.recovered` | The last good host backup is older than `FORTRESS_HOST_BACKUP_MAX_AGE_HOURS`, or a new one succeeds |
| `audit_export.overdue`, `audit_export.recovered` | The collector has not confirmed audit events within `FORTRESS_AUDIT_EXPORT_MAX_AGE_MINUTES`, or it has caught up. See [Audit log delivery](#audit-log-delivery) |
| `audit_register.changed` | Exported audit events were changed or removed on the host |
| `terminal.suspicious_command` | A command in a [recorded terminal session](#terminal-recordings) matches a suspicious pattern |

Recipe and terminal events are sent by the API. The others need the alert timer, which checks the host every minute. Install it after you set the webhook URL:

```bash
sudo install -m 0644 scripts/systemd/fortress-alert-check.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start fortress-alert-check.service
sudo journalctl -u fortress-alert-check.service
sudo systemctl enable --now fortress-alert-check.timer
```

- If your installation lives outside `/opt/linus-fortress`, adjust `WorkingDirectory` and `ExecStart` in the service.
- The timer uses the default Monitoring thresholds. Override them in `/etc/fortress/fortress.env` with `FORTRESS_ALERT_HOST_MEMORY_PERCENT`, `FORTRESS_ALERT_HOST_DISK_PERCENT`, `FORTRESS_ALERT_HOST_LOAD_PER_CPU`, `FORTRESS_ALERT_CONTAINER_MEMORY_PERCENT`, `FORTRESS_ALERT_CONTAINER_DISK_PERCENT`, and `FORTRESS_ALERT_CONTAINER_PROCESSES`. Thresholds in a `GET /monitoring/resources` query change only that response and never send an alert.
- Each check adds a sample to the monitoring history, so the default 120 samples cover two hours.
- If LXD cannot be read, the check still covers the host, leaves container alerts as they were, and ends with the unit in the failed state. A container that was stopped or deleted counts as recovered.
- Every event has `delivery_id`, `event`, `occurred_at`, and `request_id`. Timer events use the run ID from the systemd journal as `request_id`. Recipe events add `container_name`, `recipe_name`, `failed_runs`, `threshold`, and `run_id`. Terminal events add `scope`, `container_name` for containers, `type`, `recording_id`, `actor`, and `os_user`. Resource events add `scope`, `container_name` for containers, `type`, and `since`. Unless they report a recovery, they also carry `message` and the measured values. Health-check output is left out.
- With a secret set, `X-Fortress-Signature` is `sha256=` followed by the HMAC-SHA256 of `X-Fortress-Timestamp`, a period, and the raw body. Receivers should compare it in constant time and reject old timestamps.
- The endpoint must use HTTPS, or HTTP on `127.0.0.1` or `[::1]`. Redirects are not followed.
- Alerts wait in `/var/lib/fortress/alerts.json` until they are delivered, so they survive an API restart. Connection errors, `429`, and `5xx` are tried three times, then again after one minute and at growing intervals up to an hour. Other responses are final. Alerts are dropped after three days, or when more than 500 are waiting.
- A delivery can arrive twice if Fortress stops before it saves the result. Receivers should ignore a repeated `X-Fortress-Delivery`.
- Look up `alert_webhook` in the audit register by the request ID to see each outcome. The register and the queue omit the URL and secret.

#### Scheduled host backup

Opt-in systemd units run `host-recovery.sh backup` every day and record the outcome in the audit register. Use a root-owned installation. Give the host a repository credential that can add snapshots but cannot delete them, for example a [rest-server](https://github.com/restic/rest-server/) running in append-only mode. Initialize the repository from the operator computer first.

Create `/etc/fortress/recovery.env` as root with mode `0600`. The backup service reads it and the API does not:

```ini
RESTIC_REPOSITORY=rest:https://backup.example.com/fortress/
RESTIC_PASSWORD_FILE=/etc/fortress/restic-password
FORTRESS_HOST_BACKUP_PATHS=/srv/lxd-exports:/srv/other-state
```

`FORTRESS_HOST_BACKUP_PATHS` is optional and takes absolute paths separated by colons. If your installation lives outside `/opt/linus-fortress`, adjust `WorkingDirectory` and `ExecStart` in the service. Then install and test the units:

```bash
sudo install -m 0644 scripts/systemd/fortress-host-backup.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start fortress-host-backup.service
sudo journalctl -u fortress-host-backup.service
sudo systemctl enable --now fortress-host-backup.timer
```

- The API keeps running during a scheduled backup. The job first writes a consistent copy of the audit register to `/var/lib/fortress/host-backup/command_log.db`. Use that copy when you restore, because the live database file in the same snapshot may have been captured during a write.
- The job does not export LXD instances or stop virtual machines and databases. Schedule those exports separately and include their directory. Do not rely on the disk image of a virtual machine that was running during the backup.
- Set `FORTRESS_HOST_BACKUP_MAX_AGE_HOURS` in the API environment (for example `26`) to raise an alert in Monitoring when the last successful backup is older than that. The API measures the age, so a disabled timer also triggers it. The default `0` turns the age check off. A failed run is flagged in either case.
- If the API uses a custom `FORTRESS_COMMAND_LOG_DB`, set the same value in the service's `[Service]` drop-in.

Expire old snapshots from the operator computer, with a credential that is allowed to delete:

```bash
bash scripts/host-recovery.sh retain 90d
```

This lists what would be removed. Check the snapshots and look for unexpected or future timestamps, then repeat the command with `--apply`. The duration counts back from the newest snapshot of each host and path set, so old snapshots stay when backups stop. Fortress offers only this age-based policy because a compromised host could add snapshots that push good ones out of a policy based on counts.

Collect persistent OS, SSH, application and LXD logs from the host and guests and forward them to a separately administered collector for incident investigation. The Fortress register covers work through the control plane. OS login activity, processes started independently inside guests and commands typed into interactive terminals need their own telemetry.

#### Client-side recovery over SSH

Keep the restic repository, its recovery credentials, schema copies and VM creation JSON on the operator computer. Configure an OpenSSH host alias for the recovery server with key authentication and a verified `known_hosts` entry. The client needs restic with `restore --verify --sparse` and GNU tar or bsdtar. The SSH account needs Bash, tar and write access to a trusted staging parent on the server.

To verify a snapshot locally and send the recovered tree over SSH, run the following on the client. Set `RESTIC_REPOSITORY` and its password source in the client environment first. Provide an explicit snapshot ID from `host-recovery.sh snapshots`.

```bash
bash scripts/host-recovery.sh restore-ssh SNAPSHOT_ID "$HOME/recovery" \
  fortress-recovery /srv/recovery-staging
```

The command keeps a verified local copy and prints the remote staging directory after transfer. Remote staging creates a new private directory and uses the SSH account's ownership and permissions. Use the restic snapshot for original ownership and extended metadata. Review the recovered configuration against the matching trusted Fortress revision, then follow the host recovery steps above to install it with the required permissions and SELinux labels.

To recover a single QEMU VM, extract or verify its stopped disk on the client, then transfer the directory containing the QCOW2 disk alone. This keeps the configuration and schema files on the client. The remote parent must already exist inside `FORTRESS_VM_ROOT`. Stage as an SSH account that can provide the Fortress API service user with access to the staged disk. Use the path printed by the command to locate the disk.

```bash
bash scripts/host-recovery.sh stage-ssh "$HOME/recovery/selected-disk" \
  fortress-recovery /var/lib/fortress/vms/recovery
```

Use the configured HTTPS API connection or open an SSH tunnel to the VM manager. In the latter case, set the CLI's `server_url` to the local tunnel port using a hostname covered by the API certificate and the trusted CA. Keep the tunnel open during the import.

```bash
ssh -N -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=yes \
  -L 127.0.0.1:18443:127.0.0.1:8443 fortress-recovery
```

Give the operator `vm_manage` and `vm_import`. Use a local VM creation JSON object with a new `name`, `provider` set to `qemu` and the saved hardware settings. Remove obsolete paths and select an unused SSH forwarding port if needed. Pass the server-side path to the staged disk when registering it.

```bash
python fortress-cli.py vms create --json-file "$HOME/recovery/vm-config.json" \
  --use-existing-disk --disk-path /var/lib/fortress/vms/recovery/fortress-recovery.EXAMPLE/files/disk.qcow2
```

Register only a trusted standalone QCOW2 disk from a stopped VM. Flatten disk chains on a trusted recovery machine first. The staged disk becomes the VM's working disk, so retain the client copy. The new record starts stopped. Start and test the recovered guest on isolated networking before opening access. The existing method for VirtualBox is the reviewed host recovery procedure above. A one-disk import leaves the source VM's snapshot registry in the backup.

## Deployment Notes

- Server listens via uvicorn (`HOST_INTERFACE`, `HOST_PORT`). For production, terminate TLS via web server or provide `ssl_keyfile`/`ssl_certfile`.
- Set filesystem paths (`BACKUP_DIR`, `NGINX_CONFIG_DIR`, `API_USERS_DB`, `RECIPES_DB`, `SHARED_STORAGE_DIR`) to match your host.
- Migration schemas default to `./schemas`; override with `FORTRESS_SCHEMA_DIR` if you relocate them.
- Site backups default to `/var/lib/fortress/site_backups`; ensure the service user can read/write.
- Configure secrets via env vars (`FORTRESS_API_KEY`, `FORTRESS_BACKUP_PASSWORD`) instead of hardcoding defaults.
- Configure `FORTRESS_RECIPE_BUNDLE_SIGNING_KEY` as the active signing key for recipe exports; optional `FORTRESS_RECIPE_BUNDLE_SIGNING_KEYS` supports signature verification during key rotation.
- Set `FORTRESS_RECIPE_BUNDLE_SIGNING_KEY_IDS` to optional comma-separated public labels in verification order. List the active key first, then previous keys in their configured order after removing duplicates. Use an empty position to skip a key. Each label starts with an ASCII letter or digit and can contain letters, digits, periods, underscores, and hyphens up to 64 characters. Use unique labels such as `release-2026-11,release-2026-08`.
- Optional runtime paths: `FORTRESS_LOG_PATH` overrides the API log file target and `FORTRESS_COMMAND_LOG_DB` overrides the SQLite audit DB path.
- `FORTRESS_PUBLIC_IMAGE_INDEX_URL` defaults to [the public simplestream index](https://images.linuxcontainers.org/streams/v1/index.json). Use a direct HTTPS URL with no embedded credentials. Plain HTTP is accepted only on `127.0.0.1` and `::1`. The client ignores proxy environment variables and rejects redirects, compressed responses, bodies over 1 MiB and lists over 10,000 products.
- `FORTRESS_PUBLIC_IMAGE_INDEX_CACHE_SECONDS` defaults to 300 (range 30–86400). `FORTRESS_PUBLIC_IMAGE_INDEX_TIMEOUT_SECONDS` defaults to 4 (range 1–30). Values outside these ranges are clamped. Restart the API after changing these settings.
- `FORTRESS_ROUTING_REFRESH_NETWORKS` configures the opt-in routing refresh service with a comma-separated list of eligible LXD CIDRs. Set it in the service drop-in.
- `FORTRESS_RECIPE_HEALTH_ALERT_FAILURE_STREAK` enables recipe health alerts in Monitoring. Set a positive run count such as `3`, or use the default `0` to disable them.
- `FORTRESS_ALERT_WEBHOOK_URL` and `FORTRESS_ALERT_WEBHOOK_SECRET` configure [signed delivery](#alert-webhook) of recipe health, resource, and host backup alerts. `FORTRESS_ALERT_HOST_*` and `FORTRESS_ALERT_CONTAINER_*` set the thresholds of the alert timer.
- `FORTRESS_HOST_BACKUP_MAX_AGE_HOURS` raises a Monitoring alert when the last successful [scheduled host backup](#scheduled-host-backup) is older than this many hours. The default `0` disables the check.
- `FORTRESS_AUDIT_EXPORT_MAX_AGE_MINUTES` raises a Monitoring alert when the log collector has not confirmed [audit events](#audit-log-delivery) within this many minutes. The default `0` disables the check.
- `FORTRESS_TERMINAL_RECORDING=1` [records](#terminal-recordings) every terminal session. By default, only tokens with `record_sessions` are recorded.
- `FORTRESS_TERMINAL_RECORDING_RETENTION_DAYS` (default `30`, `0` keeps recordings forever) and `FORTRESS_TERMINAL_RECORDING_MAX_BYTES` (default 64 MiB per session) limit the space that recordings use.
- `FORTRESS_UPDATE_BRANCH` and `FORTRESS_UPDATE_SIGNERS_FILE` set the [update policy](#post-systemupdate-reload-permission-migration_admin) for update-reload and `restart.sh`.
- `FORTRESS_RESTORE_MAX_BYTES` checks `POST /restore` uploads in bytes (default `0` = unlimited). V2 decryption reads bounded chunks while legacy Fernet decryption reads the whole archive into memory.
- `FORTRESS_VM_ROOT` (default `/var/lib/fortress/vms`) is the directory that must contain every VM `vm_dir`/`disk_path`; it is read per request.
- ACME HTTP-01 challenges are served from `/var/lib/fortress/acme-challenges`; override via `FORTRESS_ACME_CHALLENGE_DIR`.
- `FORTRESS_ACME_DNS_PLUGIN`, `FORTRESS_ACME_DNS_CREDENTIALS`, and `FORTRESS_ACME_DNS_PROPAGATION_SECONDS` configure [DNS-01 certificates](#dns-01-certificates).
- Ensure the runtime user has permission to run `lxc`, manage firewall (`ufw` or `firewall-cmd`), manage nginx reloads, invoke `certbot`, run package commands (`apt-get`, `dnf`, or `yum`), and manage conn-limit tooling (`iptables` and/or `nft`) when anti-DDoS conn caps are enabled.

## Client CLI (`fortress-cli.py`)

`fortress-cli.py` is a companion script that securely stores API credentials, automates the HTTPS calls to the server, and handles encrypted backup archives.

Common helpers include `recipes *`, `sites *`, `migrations *`, `system upgrade`, `system update-reload`, `tls renew`, and `terminal open|attach|read|write|resize|close|recordings|recording` for one-command maintenance flows.

1. Run `python fortress-cli.py setup --server https://fortress.example.com:8443` to generate a 4096‑bit RSA keypair (protected by a passphrase) and enter the API master key, delegated user token, and/or backup password. Everything is saved under `~/.fortress-cli` (override via `FORTRESS_HOME`).
2. Subsequent commands unlock the private key (either interactively or via `--passphrase`/`FORTRESS_PASSPHRASE`) and reuse the stored credentials:
   - `python fortress-cli.py status` → GET `/status`
   - `python fortress-cli.py call POST /packages/install --json '{"packages":["vim"]}'`
   - `python fortress-cli.py backup list|trigger|download|verify|decrypt ...`
   - `python fortress-cli.py api-users create alice --permissions manage_containers read_status`
   - `python fortress-cli.py recipes list|create|apply ...`
   - `python fortress-cli.py recipes seed|plan|export|import ...`
   - `python fortress-cli.py firewall status|rules|apply|rollback|ddos ...`
   - `python fortress-cli.py sites list|create|deploy|backup|rollback|logs|health|restart ...`
   - `python fortress-cli.py migrations status|plan|apply|rollback|ledger ...`
   - `python fortress-cli.py terminal open|attach|read|write|resize|close|recordings|recording ...`
   - `python fortress-cli.py system update-reload --mode auto` (add `--no-auto-stash` only when you want dirty-tree pulls to fail instead of stashing)
3. Download an encrypted archive by its listed filename. Use `python fortress-cli.py backup verify ./foo.enc` to check integrity or `python fortress-cli.py backup decrypt ./foo.enc --output ./foo.tar.gz` to write a private decrypted archive. The verify and decrypt commands work offline with the backup password.

Stored credentials carry a format number, so a later CLI can change the encryption and still read older files. Manage them with:
- `python fortress-cli.py credentials status` shows the key size, fingerprint, and the format of each stored value. It needs no passphrase.
- `python fortress-cli.py credentials upgrade` re-encrypts the stored values in the current format with the same key. The CLI prints a reminder on stderr while older values remain.
- `python fortress-cli.py credentials rotate` creates a new keypair and moves every stored value to it. The new passphrase comes from `--new-passphrase`, then `FORTRESS_PASSPHRASE`, then a prompt. If the command is interrupted, the next command finishes the rotation or returns to the previous key.

Older CLI versions cannot read upgraded values. Rotation protects the local files only: if someone may have copied them together with the passphrase, also revoke the credentials on the server.

Recipe CLI examples:
- Create a recipe: `python fortress-cli.py recipes create --name base-python --package python3 --package python3-pip`
- Apply to a container: `python fortress-cli.py recipes apply base-python --container web01`
- Seed LAMP bundle: `python fortress-cli.py recipes seed lamp`
- LAMP PHP version: `python fortress-cli.py recipes apply lamp-apache --container web01 --param php_version=8.2`
- LAMP params: `python fortress-cli.py recipes apply lamp-mysql --container web01 --param db_name=app_db --param db_user=app_user --param db_password=strong-pass --param db_root_password=admin-pass`
- Dry-run plan: `python fortress-cli.py recipes plan app-bootstrap --container web01`
- Export recipes: `python fortress-cli.py recipes export --name lamp-stack`
- Import recipes: `python fortress-cli.py recipes import --bundle-file ./recipes-bundle.json --overwrite`
- Export unsigned bundle (only if needed): `python fortress-cli.py recipes export --name lamp-stack --no-signature`
- Import unsigned bundle (trusted sources only): `python fortress-cli.py recipes import --bundle-file ./recipes-bundle.json --allow-unsigned`

By default TLS certificates are verified; pass `--insecure` during `setup` only if you are pointing at a self-signed lab server. Use the CLI’s `info` command to inspect the stored metadata without revealing secrets.

## Testing

- Install Python test dependencies with `python -m pip install -r requirements-test.txt` in your development virtual environment. Runtime packages are pinned in [`requirements.txt`](requirements.txt) and their transitive versions in [`requirements-constraints.txt`](requirements-constraints.txt). Python 3.9 and 3.10 select compatible releases where package support has changed. Use a maintained Python version such as 3.12 for production to receive upstream runtime and dependency fixes. [Python release support](https://devguide.python.org/versions/)
- `python -m unittest discover -s tests`. On minimal Linux installations, install GNU tar and gzip for the archive round-trip tests.
- `python -m unittest discover -s tests -p 'test_permissions_matrix.py'` for route-level permission matrix checks.
- Permission matrix coverage includes recipes, system upgrade, system update-reload, routing, sites, firewall, and terminal endpoint sequences.
- Run UI tests with `cd ui && npm ci && npm test -- --test-concurrency=1`. If dependency install scripts are disabled, install Chromium from `ui/` with `npm exec --no -- puppeteer browsers install chrome`. Regenerate visual baselines only intentionally with `UPDATE_VISUAL_BASELINES=1` or `UPDATE_DARK_SURFACE_BASELINES=1`.
- The [GitHub Actions workflow](.github/workflows/tests.yml) checks the pinned installs on Python 3.9, 3.10, and 3.12, runs Chromium interaction tests, and checks README screenshots on macOS arm64. Run the separate platform-specific screenshot hash checks locally with the full UI test command above.
- The README check compares a fresh offline-font capture with the committed WebP images. It reports missing files, changed dimensions, and images where more than 8% of the downsampled pixels change substantially. CI saves the fresh images for review when the job fails.
- To reproduce the README check locally, run `npm run screenshots -- --offline-fonts --out /tmp/lizard-readme-screenshots` from `ui/`, then run `npm run screenshots:check -- /tmp/lizard-readme-screenshots`. Use a fresh output directory for each run. After reviewing intentional differences, use `npm run screenshots -- --offline-fonts` to update the committed images. The capture script uses a read-only demo API and a throwaway UI admin. Use `--only deck-home,monitoring` for a subset, `--list` for the capture names, or `--format png` for PNG output.
- AI agents: see `AGENTS.md` for the file-by-file ownership map, critical contracts, and known gaps.

## Roadmap

See `ROADMAP.md` for the detailed development paths and sequencing.
