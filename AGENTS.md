# Linus' Fortress — AI Agent Reference

Fast-access operational reference for AI agents working in this repository. Read it completely before changing code; keep it true for the checked-out revision.

**Linus' Fortress** is a single-host control plane for LXD-based servers: a FastAPI service ([`py/server.py`](py/server.py)) that automates container lifecycle, nginx domain routing with TLS, encrypted container backups, delegated API tokens, monitoring/anomaly detection, an SQLite audit register, "nix-like" install recipes, firewall/anti-DDoS rules, package management (`apt`/`dnf`/`yum`), PHP site lifecycle, JSON-store migrations, PTY terminal sessions, SSH host provisioning, and QEMU/VirtualBox test VMs. It ships with an encrypted-credential CLI ([`fortress-cli.py`](fortress-cli.py)) and an optional Node/Express web UI called **Lizard UI** ([`ui/`](ui/)).

- **Maturity:** actively developed, single-maintainer project; features are functional but not yet production-hardened (see [Current Status and Known Gaps](#current-status-and-known-gaps)). GitHub Actions runs the Python and UI test lanes.
- **Not to be confused with:**
  - **Lizardim** — the legacy PHP/jQuery control panel vendored under [`dev_samples/lizardim-main/`](dev_samples/lizardim-main/) as *visual/UX inspiration only*. It is not part of the product, is not served, and MUST NOT be edited as if it were Lizard UI.
  - **"VPS Fortress Manager"** — the FastAPI `title` string in `py/server.py`; same product, legacy name.
  - The UI is **optional**. The API is the product and the only place security decisions are enforced.

## Read This First

Source-of-truth order (higher wins; report and fix mismatches in the same change):

1. **This file's [Essential Project Principles](#essential-project-principles)** and the README [Security posture](README.md#security-posture) section — threat model and least-privilege rules. Code that contradicts them is a bug, even if it runs.
2. **Executable contracts:** route registrations in [`py/server.py`](py/server.py) and [`py/fortress/api/containers.py`](py/fortress/api/containers.py), schema registry [`schemas/*.json`](schemas/), and tests in [`tests/`](tests/) and [`ui/tests/`](ui/tests/).
3. **[`api-v1.yaml`](api-v1.yaml)** — OpenAPI 3.0.3 HTTP contract. Method+path parity with the route registry is enforced by [`tests/test_api_spec.py`](tests/test_api_spec.py); when request/response details disagree with the route code, the code is the current behavior and the spec MUST be updated.
4. **Current source and launch scripts** ([`run-server.sh`](run-server.sh), [`restart.sh`](restart.sh), [`run-client.sh`](run-client.sh), [`requirements.txt`](requirements.txt), [`ui/package.json`](ui/package.json)).
5. **[`README.md`](README.md)** — operator documentation: auth headers, permission names, per-endpoint request bodies, env vars, setup flows. Does not prove a command still works.
6. **[`ROADMAP.md`](ROADMAP.md)** — planned work in numbered "Paths"; `Done:` items are history, `Next:` items are NOT implemented.
7. [`docs/notes/`](docs/notes/) and commit messages — historical notes only.

## Collaboration and Maintenance Rules

- **Documentation sync:** any change to routes, permissions, request bodies, env vars, CLI commands, or persisted paths MUST update, in the same change: this file, [`README.md`](README.md) (API Reference + env vars), and [`api-v1.yaml`](api-v1.yaml). New or deferred work goes into [`ROADMAP.md`](ROADMAP.md) under the matching Path as a `Next:` item.
- **Roadmap discipline:** when implementing roadmap work, move the item to `Done:` only after implementation and tests. Append any not-yet-implemented follow-ups as `Next:` bullets.
- **Tests:** add or update focused tests under [`tests/`](tests/) (Python `unittest`) or [`ui/tests/`](ui/tests/) (`node:test` + optional Puppeteer) with every behavior change. Mock `subprocess`/`run_command`; tests MUST NOT require a real LXD, nginx, firewall, or root.
- **Runtime state is never committed:** everything under `/var/lib/fortress`, `/etc/fortress`, `/etc/nginx`, `.venv/`, `ui/node_modules/`, `ui/.env.local`, `.restart-*.log`, `.update-reload.log` is host state. [`schemas/*.json`](schemas/) are *schema definitions*, not data stores.
- **Visual baselines:** [`ui/tests/fixtures/*.json`](ui/tests/fixtures/) hold screenshot/CSS hashes. Regenerate only intentionally (`UPDATE_VISUAL_BASELINES=1` / `UPDATE_DARK_SURFACE_BASELINES=1`) and say so in the commit.
- **Dirty tree:** preserve unrelated user changes; never `git reset --hard`/`clean` to simplify work. Note that `/system/update-reload` itself auto-stashes on the server host — don't rely on it in development.
- **Commits:** plain descriptive messages on `main` (no enforced convention). Commit only when asked.
- **Never** put real tokens, API keys, passwords, or private keys in code, tests, docs, or examples; tests use obvious placeholders such as `integration-master-key`.

## Essential Project Principles

### Assume a capable adversary; least privilege by default

- Every API route MUST call `authorize(endpoint, permission, ...)` in [`py/server.py`](py/server.py) (or the injected `authorize` in the container router) before doing anything, with the narrowest permission that fits. A new capability gets a new permission name rather than reusing a broad one.
- Any route that touches a container MUST pass the container name(s) to `authorize(..., containers=...)` or call `enforce_container_scope` so `allowed_containers` is honored.
- The master key (`FORTRESS_API_KEY`/`API_SECRET_KEY`) is a bootstrap tool. Long-term access uses delegated tokens. Do not add features that only work with the master key.

### Everything is audited

- Every mutating route MUST call `audit_api(...)` on success *and* on failure (`status="error"`). Request middleware records HTTP outcomes, including failures before route execution, with an `X-Fortress-Request-ID`. The shared `run_command` wrapper and existing container audit callbacks produce correlated command and operation events.
- Audit details MUST be sanitized: `sanitize_payload`, `sanitize_payload_fuzzy(..., SENSITIVE_KEYWORDS)`, `sanitize_command_details`, `mask_token`. Never log raw tokens, passwords, or DB credentials.

### Changes to the host roll back on failure

- Multi-step host mutations (nginx configs, LXD proxy devices, firewall rules, migrations, site deploys) MUST restore the previous state when a later step fails. Patterns to copy: `_apply_nginx_config`/`_restore_nginx_config` (routing), `expose_ports` cleanup loop (containers), `MigrationEngine.apply` backups + ledger (migrations).
- Destructive or broad operations offer `dry_run` (recipes, firewall, migrations, system upgrade).

### The API is the security boundary; the UI is a convenience

- Lizard UI MUST NOT store delegated tokens in the browser; tokens live in server-side session maps in [`ui/server.js`](ui/server.js). UI admin login is an *additional* gate, never a replacement for API permission checks.
- No permission logic may exist only in `ui/` or `fortress-cli.py`.

### Commands are argument lists, not shell strings

- Host commands go through `run_command(list)` in [`py/fortress/system.py`](py/fortress/system.py) (`subprocess.run` without a shell). Shell strings are only acceptable for scripts executed *inside* containers/remote hosts (`bash -lc` in recipes, `bash -s` over SSH) and every interpolated value there MUST be `shlex.quote`d or validated first.

## Critical Implementation Contracts

- **Auth resolution:** `verify_token` in [`py/fortress/auth.py`](py/fortress/auth.py) accepts `X-API-Key` or `X-User-Token`, either optionally typed (`api-key:…`, `user-token:…`, aliases in `TOKEN_TYPE_ALIASES`). Master key wins when both are present (compared with `hmac.compare_digest`). The master key is disabled when unset *or equal to* `DEFAULT_API_SECRET`. **401** (+ `WWW-Authenticate`) = no credential, unknown credential, or expired token; **403** = valid credential lacking the permission or container scope. Tests: [`tests/test_auth_tokens.py`](tests/test_auth_tokens.py), [`tests/test_auth_audit.py`](tests/test_auth_audit.py), [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py).
- **Token expiry:** a delegated record may carry `expires_at` (ISO-8601 UTC, written by `format_expiry`); `is_token_expired` treats `now >= expires_at` *and* an unparseable value as expired (fail closed). `null`/missing = never expires (legacy records). Set via `ttl_seconds` or `expires_at` on `POST`/`PUT /api-users` (mutually exclusive; past → 400; `PUT {"expires_at": null}` clears).
- **Token expiry views:** `GET /status` returns the authenticated credential's expiry metadata. Settings uses `GET /api-users?expiry_summary=true` behind the UI proxy. Return only username, public token ID and its short hint, UTC expiry, and expired flag in the summary. Settings shows the request ID for inventory reads. Keep browser-session credentials in the UI server session map.
- **Wildcard permission:** a token with `"*"` in `permissions` passes every permission check, and `_terminal_admin_access` lets it read/write *any user's* terminal sessions.
- **Empty scope means unrestricted:** `enforce_container_scope` only restricts when `allowed_containers` is a **non-empty** list. `null` *and* `[]` both grant every container. Never treat `[]` as "no containers".
- **Container-terminal exception:** `_require_terminal_permission` accepts `terminal_container` **or** `manage_containers` for container shells. Host shells require `terminal_host`. Root shells require `terminal_root` (or policy `allow_root`); OS-user override requires `terminal_impersonate` (or `allow_user_override`). A token with no `terminal_*.os_user` mapping falls back to its username if that is a valid unix name, else 403.
- **Terminal session ownership:** sessions are bound to `owner_id` = `subject_id` (`user:<sha256-prefix>` or `master`). `TerminalSessionManager` enforces owner checks, shell allowlist (`FORTRESS_TERMINAL_ALLOWED_SHELLS`), size limits, idle timeout, and max sessions. Tests: [`tests/test_terminal.py`](tests/test_terminal.py), permission matrix.
- **Terminal recordings:** [`fortress.terminal_recording`](py/fortress/terminal_recording.py) writes redacted asciicast files when `FORTRESS_TERMINAL_RECORDING` or the token's `record_sessions` policy asks for it. Record output only, because input contains passwords typed at hidden prompts. Redact a line before it reaches the disk, and hold an unfinished line in memory. Shell users control every line, so keep each redaction and alert pattern bounded (`test_hostile_lines_take_little_time`). A session that must be recorded ends when recording fails. A background thread drains recorded PTYs, so output is saved and idle sessions expire without a polling client. Alerts and audits name the rule and recording, never the command. Reading requires `terminal_recording_read`, container scope, and unrestricted scope for host recordings. The CLI prints recordings without control codes. Tests: [`tests/test_terminal_recording.py`](tests/test_terminal_recording.py).
- **Terminal streams:** [`fortress.terminal_stream`](py/fortress/terminal_stream.py) carries a session over `/terminal/sessions/{id}/stream`. It authorizes like the HTTP routes, and again before every client message and every two seconds. A newer stream replaces an older one, and a lost stream leaves the session open. Recorded sessions still pass through the recorder before the stream sends them. The UI relay in [`ui/terminal-stream.js`](ui/terminal-stream.js) runs each handshake through the Express app so that the admin gate applies. It requires the same origin, keeps the token on the server, and closes the stream when the UI session ends. Keep polling working, because proxies can block WebSockets and `ws` may not be installed yet after an update. Tests: [`tests/test_terminal_stream.py`](tests/test_terminal_stream.py), [`ui/tests/terminal_stream.test.js`](ui/tests/terminal_stream.test.js).
- **Terminal shells:** `_spawn_pty` makes the PTY the controlling terminal and restores default handling of Ctrl-C and hangups. Without this, Ctrl-C and resizes do not reach commands on Linux, and an API started with `nohup` passes its ignored signals on to the shell.
- **Delegated token storage and management:** The API and bootstrap write SHA-256 verifiers through `fortress.api_tokens` under the JSON store lock with mode `0600`. The bearer is returned once at creation. Use public `token_id` for inventory, audit, and `PUT/DELETE /api-users/{token}`. Those paths still accept bearer values for older clients. Inventory and mutations require `api_user_admin` and unrestricted container scope. Authentication accepts legacy stores until the v3 migration converts them, and preserves existing subject IDs. Private migration backups can contain plaintext legacy credentials. Rollback checks for a later store change before restoring any files in the patch.
- **Routing domain conflicts:** `/routing/add` MUST call `find_domain_conflicts` (primary, aliases, and wildcard overlap via `domains_conflict`) and return **409** on conflict. Tests: [`tests/test_routing.py`](tests/test_routing.py).
- **Routing changes:** replacing a domain requires container scope for its current and new target. Hold the routes JSON lock across manual and scheduled nginx mutations, including site routing changes. When a site operation also holds a site lock, acquire that lock first.
- **Scheduled routing refresh:** `fortress.routing_schedule` checks enabled generated nginx files against an exact-name LXD inventory. Require allowed CIDRs in `FORTRESS_ROUTING_REFRESH_NETWORKS`. Keep custom configurations and addresses that remain eligible. Publish only validated IP changes, reload once per batch, and restore previous files after failure. The unrestricted `manage_routing` view receives only aggregate status counts and the run ID under `/routing`'s `scheduled_refresh` field.
- **Let's Encrypt bootstrap order:** for `tls.mode=letsencrypt` the route first writes an HTTP-only config with the ACME location (`_build_acme_location`), then runs certbot, then writes the TLS config; a certbot failure restores the previous nginx config. Do not reorder.
- **DNS-01:** routes and sites with `tls.challenge=dns-01` require `tls_dns_issue` besides `manage_routing` or `sites_manage`, because the provider credential can validate any name in its zone. The operator selects the Certbot plugin and credentials file through `FORTRESS_ACME_DNS_*`; never accept either from a request. `DnsChallenge.certbot_options` checks the plugin allowlist and that only the owner can access the credentials file. DNS validation writes no bootstrap config. Site creation checks the permission up front. Site updates check it against the merged TLS record whenever routing is reapplied. Tests: [`tests/test_remote_tls.py`](tests/test_remote_tls.py), permission matrix.
- **TLS renewal:** `renew_letsencrypt` always passes `--no-random-sleep-on-renew`, because Certbot otherwise sleeps for up to eight minutes without a terminal. `POST /tls/renew` tests and reloads nginx after a renewal, also when Certbot fails partway, and reports a failed reload as an error. Dry runs never reload. Tests: [`tests/test_remote_tls.py`](tests/test_remote_tls.py), permission matrix.
- **Scheduled TLS:** the opt-in systemd timer runs `fortress.tls_schedule` locally without API credentials. Certbot may renew some certificates before exiting with an error, so test and reload nginx even after a Certbot failure. Only unrestricted `read_status` callers see the latest aggregate outcome under `scheduled_tls_renewal`. Site history remains scoped to named API attempts.
- **Scheduled host backup:** the opt-in timer runs [`fortress.backup_schedule`](py/fortress/backup_schedule.py), which copies the live SQLite register with the backup API and then calls `scripts/host-recovery.sh backup`. Repository credentials stay in `/etc/fortress/recovery.env` and out of the API environment. The API computes `overdue` from the last recorded success and `FORTRESS_HOST_BACKUP_MAX_AGE_HOURS`, so a dead timer still alerts. Expose only the known steps, reasons, and a validated snapshot ID, and only to unrestricted `read_status` callers. Retention runs from an operator machine with `host-recovery.sh retain`, which uses `--keep-within` and previews by default. Do not add deletion credentials or count-based policies to the host job. Tests: [`tests/test_backup_schedule.py`](tests/test_backup_schedule.py).
- **Recipe bundles:** export/import use format `fortress.recipe-bundle.v1` with SHA-256 checksum and optional HMAC-SHA256 signature. Verification tries the active key `FORTRESS_RECIPE_BUNDLE_SIGNING_KEY` then every key in `FORTRESS_RECIPE_BUNDLE_SIGNING_KEYS`. Unsigned import requires explicit `require_signature=false` (CLI `--allow-unsigned`). Tests: [`tests/test_recipes.py`](tests/test_recipes.py), permission matrix.
- **Recipe key identifiers:** `FORTRESS_RECIPE_BUNDLE_SIGNING_KEY_IDS` supplies public labels in normalized signing-key order. The export's optional `key_id` is advisory and excluded from the v1 digest. Import results and audits use the local identifier for the key that matched the signature.
- **Container recipes:** `GET /recipes?container_name=…` requires `recipes_catalog_read` or `recipes_manage` and scope for the named container. Plan and apply require `recipes_apply`; host operations require unrestricted scope. The container Recipes wizard keeps the target fixed, reviews an ordered plan, and discards that review when inputs change or the wizard resumes. Audit recipe step failures without rendered commands or parameter values.
- **Container access and links:** SSH/FTP gates require `access_control`. Port exposure and links require `connectivity`. Link creation checks both containers and opens a host listener through a proxy device owned by the source container. The Lizard UI network wizard fixes the source container, defaults to loopback with firewall opening off, and requires review before submitting. Show request IDs from the API on receipts and retryable errors.
- **Proxy inventory:** `GET /containers/{name}/proxies` requires `connectivity_read` and scope for the named container. Read effective LXD device configuration in one query and return only proxy names, origin, listener location, and endpoint summaries. Omit Unix socket paths. The Network app uses `/status` capability metadata, clears the view on sign-out, and shows request IDs. The CLI uses `containers proxies`.
- `GET /containers/{name}/mounts` requires `shared_mount_read` and container scope. Return only local managed attachments with their share name, device name, and guest mount path. The CLI uses `containers mounts`. Attach and detach require `connectivity` and unrestricted container scope because managed directories are shared across containers. Explicit host paths also require `shared_mount_host_path`. Serialize mount mutations, preflight each target, and compensate earlier changes on failure. Detach retains host files. The Network wizard keeps the selected container fixed, requires review, and shows request IDs.
- **Container accounts:** `GET /containers/{name}/accounts` requires `user_inventory_read` and container scope. Account changes require `user_management`; authorize before acquiring the per-container lock. Read local account files and return names, numeric IDs, and supplementary members. Send passwords to `chpasswd` on stdin and omit command errors that might contain the password. If initial password setup fails, attempt to remove the new user and retain the home directory. The Accounts wizard fixes the container, requires review, and keeps progress only in memory.
- **Container deletion routes:** Lizard UI and `fortress-cli containers delete` use `DELETE /containers/{name}`. Register account deletions before the legacy singular container deletion alias so `/container/users` and `/container/groups` dispatch to the account handlers.
- **Recipe templating:** `{{param}}` placeholders (`PLACEHOLDER_PATTERN`) are rendered by `render_template`; a missing parameter is a `ValueError` → HTTP 400. Recipe dependency cycles are rejected by `resolve_recipe_plan`.
- **Migrations:** every JSON store registered in `MIGRATION_ENGINE` (server.py) MUST have a matching `schemas/<store>.json`, and its `fields` MUST list every key the code writes — otherwise `migrate_record` parks it under `_legacy` (this silently revoked terminal policies and recipe history before schema v2; guarded by `SchemaFieldCoverageTests`). `_promote_legacy_fields` moves now-known fields back out of `_legacy` on the next apply. `apply` takes a file lock (`migrations.lock`), backs up each store, appends to `ledger.jsonl`, and updates `versions.json`. Unknown fields are preserved under `_legacy` unless `prune_unknown`. Tests: [`tests/test_migrations.py`](tests/test_migrations.py).
- **Backups:** `perform_encrypted_backup` writes v2 archives using [`fortress.backups`](py/fortress/backups.py). API and CLI readers also support legacy SHA-256-derived Fernet. The complete archive must authenticate before LXD import or local output publication. Stored restores check scope for both source and destination. Uploaded restores require `restore_container`, `restore_external_backup`, and unrestricted container scope. Keep the backup directory writable only by trusted operators.
- **Update-reload:** `/system/update-reload` runs `git pull --ff-only` in the repo root, auto-stashes local changes by default, applies pending migrations only when HEAD changed, then schedules `restart.sh --no-pull --mode <mode>` in a detached process. It refuses to restart if the stash could not be restored cleanly. [`fortress.updates`](py/fortress/updates.py) performs the pull for both the API and `restart.sh`. `FORTRESS_UPDATE_BRANCH` pins the branch and `FORTRESS_UPDATE_SIGNERS_FILE` requires an SSH signature on the fetched tip. Verify and merge the same resolved commit ID. Override every git verifier setting on the command line because repository configuration is not trusted for this check. Policy errors raise `UpdateRefused` (409) and must leave the checkout unchanged. Tests: [`tests/test_updates.py`](tests/test_updates.py).
- **Package inventory:** `GET /packages/installed` requires `package_read` and scope for a named container or unrestricted scope for the host. Read the local dpkg/RPM database, preserve multiple installed versions and architectures, and limit the response page. The CLI uses `packages list`. The UI uses `/status` metadata to show eligible inventory panels.
- **Upgrade history:** `/system/upgrade/history` and `fortress-cli system upgrade-history` read up to ten preflight and execution outcomes with request IDs. Require `upgrade_history_read` and unrestricted container scope. Audit the authorized upgrade attempt with option booleans on success and failure. Settings uses `/status` credential metadata to show the history panel and the API independently checks access.
- **Firewall anti-DDoS ordering:** allowlist ACCEPT rules MUST be inserted *before* conn-limit DROP rules. iptables is preferred; nftables fallback uses table `inet fortress`, chain `input`, and comment tags from `_build_nft_rule_tag`. Tests: [`tests/test_firewall.py`](tests/test_firewall.py).
- **Container image canonicalization:** popular image lists merge discovered LXD images, saved presets (`/var/lib/fortress/container_images.json`, legacy bare-list and `alias` key supported), and fallbacks; stale aliases (`ubuntu:lts`, `debian:12`) are resolved via the public simplestream index (`FORTRESS_PUBLIC_IMAGE_INDEX_URL`). `_run_lxc_image_list_json` retries without `--limit` for old LXD CLIs. Tests: [`tests/test_container_images.py`](tests/test_container_images.py).
- **Image preset editor:** Catalog responses include a separate `presets` list with live availability and `can_manage_presets`. The API requires unrestricted container scope for shared writes and uses one locked `update_json` operation per write. Settings and the create-container wizard show shared edits only when the API returns `can_manage_presets: true`. Render remote names and errors as text. Close the create wizard on catalog access loss.
- **Public image health:** Use one lazy `CatalogLookup` per catalog request. [`fortress.image_index`](py/fortress/image_index.py) shares a single in-flight download per worker. The default cache lifetime is 300 seconds (`FORTRESS_PUBLIC_IMAGE_INDEX_CACHE_SECONDS`, 30–86400), with a 15-minute grace period and 30-second failure cooldown. Cold waits use `FORTRESS_PUBLIC_IMAGE_INDEX_TIMEOUT_SECONDS` (default 4, range 1–30). Use direct HTTPS or literal loopback HTTP. Reject redirects and bound the response. Confirm exact cloud aliases with LXD. Expose only state, refreshing, age and count under `public_index`. Keep URLs and upstream errors out of logs. Containers and Settings show the request ID and clear results on sign-out or access loss.
- **Recipe health alerts:** `FORTRESS_RECIPE_HEALTH_ALERT_FAILURE_STREAK` defaults to `0`. When enabled, Monitoring returns active streaks per recipe and container from retained health-check runs. Require `read_status` and `recipes_apply`, and filter by container scope. Passing runs clear the streak and all-skipped runs leave it intact.
- **Alert webhook:** [`fortress.webhooks`](py/fortress/webhooks.py) sends one signed event and [`fortress.alerts`](py/fortress/alerts.py) keeps the queue in `alerts.json`. Decide recipe health transitions inside the locked history append so parallel runs report them once. Save alert state and the event it produces in one store update. Deliver outside the store lock, under the separate delivery lock, and keep the delivery ID across retries and restarts. Hold back later events of an alert while an earlier one waits. Audit `alert_webhook` under the request or run that raised the alert. Keep the URL, secret, and health-check output out of the queue, logs, audits, and error text. Tests: [`tests/test_webhooks.py`](tests/test_webhooks.py), [`tests/test_alerts.py`](tests/test_alerts.py).
- **Alert timer:** the opt-in timer runs [`fortress.alert_schedule`](py/fortress/alert_schedule.py) every minute with thresholds from `FORTRESS_ALERT_HOST_*` and `FORTRESS_ALERT_CONTAINER_*`. Never raise a webhook alert from `GET /monitoring/resources`, because its caller chooses the thresholds. Pass metrics that could not be read to `AlertStore.observe` as `unknown` so that an outage does not look like a recovery. The unit removes the API's credentials from its environment. Expose only the aggregate `alert_webhook` summary, and only to unrestricted `read_status` callers.
- **Audit export:** the opt-in timer runs [`fortress.audit_export`](py/fortress/audit_export.py), which copies register rows to the systemd journal and looks them up again before it moves on. `systemd-journal-upload` sends the journal to the collector and saves its position only after the collector answers, so count events as delivered only when that position has passed them. Keep one checkpoint until it is confirmed. If journald dropped the entries first, export them again from the register. Encode every field length-prefixed. Record a result in the register only when it changes, because each entry is exported too. Expose only `audit_export_report`, and only to unrestricted `read_status` callers. Tests: [`tests/test_audit_export.py`](tests/test_audit_export.py).
- **Log collector:** nginx in [`scripts/collector/`](scripts/collector/) verifies client certificates and maps the certificate name to one receiver socket per source. `systemd-journal-remote` built without GnuTLS (AlmaLinux 10) accepts any client, so never expose it directly. SELinux dictates port 19532 for the uploader, `/run/nginx*` for the sockets, and group-readable key files instead of systemd credentials.
- **Lizard UI admin gate:** with `FORTRESS_UI_ADMIN_ENABLED` on (default), every `/api/*` request except `/api/admin/*` and `/api/health` needs an admin session — except while no admin exists, when `/api/session` and token-session requests are allowed (bootstrap window). Tests: [`ui/tests/admin_bootstrap.test.js`](ui/tests/admin_bootstrap.test.js).
- **Lizard UI browser requests:** mark `/api` responses `Cache-Control: no-store`. Check write requests before parsing JSON or loading admin state. Require same-origin Fetch Metadata when present. For browsers sending `Origin` without Fetch Metadata, require the `X-Fortress-UI-Request: 1` header that `apiRequest` supplies. The UI API stays same-origin behind reverse proxies.
- **Lizard UI admin MFA:** Settings manages TOTP and recovery codes. Generate ten random 96-bit codes, return them once, and store only their SHA-256 digests in `ui_admins.json`. Consume a code under the same serialized store write as login, then revoke prior admin sessions. Code rotation and peer resets require the acting admin's password and a fresh TOTP. An admin can clear their own MFA with a password and an unused recovery code. A peer reset clears the target's factors and revokes their sessions. Protect admin-account routes even when the proxy gate is disabled. Browser secrets stay in the open dialog or login form. Tests: [`ui/tests/admin_mfa.test.js`](ui/tests/admin_mfa.test.js).
- **Lizard UI admin activity:** `GET /api/admin/sessions` lists the signed-in admin's own sessions with random references separate from cookie credentials. `DELETE /api/admin/sessions/{reference}` revokes a single other session owned by the acting admin and audits the outcome. `DELETE /api/admin/sessions/others` revokes all other sessions for that admin and audits the count. `GET /api/admin/audit` projects at most 30 events from a bounded tail of the UI-local log. Keep credentials, session references, and unknown failed-login usernames out of the audit view. With the admin gate enabled, bind each UI token session to the exact admin session that created it. Remove paired token sessions when admin sessions end. Bootstrap token sessions work only during bootstrap.

## Architecture and Data/Control Flow

**API request:**
`uvicorn` (`py/server.py __main__`, TLS from `/etc/fortress/ssl/{key,cert}.pem`) → FastAPI route (`@app.*` in server.py, or `build_container_router` in `fortress/api/containers.py`) → `authorize` → `verify_token` + `enforce_container_scope` → domain module (`fortress/*.py`) → `run_command` / `subprocess` (`lxc`, `nginx`, `certbot`, `ufw`/`firewall-cmd`/`iptables`/`nft`, `apt`/`dnf`, `qemu`/`VBoxManage`, `ssh`) and/or JSON store (`fortress.storage`) → `audit_api` → `CommandLogger` (SQLite).

**CLI:** `fortress-cli.py <cmd>` → `FortressClient.request` (credentials decrypted with the local RSA private key) → HTTPS API.

**Lizard UI:** browser (`ui/public/js/app.js`, no tokens) → `ui/server.js` `/api/*` (admin gate → session token lookup) → `fortressRequest` (adds `X-API-Key`/`X-User-Token`) → Fortress API. The UI app graph comes from `ui/apps/*/app.json` manifests combined with live container data (`buildAppGraph`).

**Process/trust boundaries:** the API runs as root or a sudo-scoped service user ([`scripts/fortress-sudoers.template`](scripts/fortress-sudoers.template)); containers and remote hosts are untrusted; the UI server is a separate Node process with its own admin store (`ui_admins.json`) that is **local to the UI host**, not the API host.

**Persistence (all runtime, untracked):**

| Path | Owner | Notes |
| --- | --- | --- |
| `/var/lib/fortress/api_users.json` | server.py `load_api_users`, `fortress.api_tokens` | SHA-256 verifier → record after v3 migration, `0600` |
| `/var/lib/fortress/recipes.json` | `fortress.recipes` | with version + history |
| `/var/lib/fortress/recipe_health_history.json` | server.py | capped by `FORTRESS_RECIPE_HEALTH_HISTORY_MAX` |
| `/var/lib/fortress/routes.json` | server.py routing | + nginx files in `/etc/nginx/sites-{available,enabled}` |
| `/var/lib/fortress/sites.json`, `sites.json.locks/`, `site_backups/` | `fortress.sites` + server.py | Per-site mutation locks and owner-only backup archives with ownership metadata |
| `/var/lib/fortress/sites.json.operations/` | `fortress.site_operations` | One owner-only progress record per site with an active or unfinished deploy or rollback |
| `/var/tmp/fortress-site-…/` inside a target container | server.py site operations | Private staging, document-root checkpoint, and `previous-database.sql` for DB-bearing rollbacks. Retained when recovery fails. |
| `/var/lib/fortress/hosts.json`, `vms.json`, `vms/` | `fortress.hosts`, `fortress.vms` | SSH passwords stored; redacted on output |
| `FORTRESS_VM_ROOT/.fortress-qmp/` | `fortress.vms` | Owner-only directory of per-launch Unix monitor sockets; registry basenames are private |
| `/var/lib/fortress/alerts.json` | `fortress.alerts` | `0600`. Open alerts, undelivered webhook events, and the last timer check. A `.delivery.lock` sidecar lets one process deliver at a time. |
| `/var/lib/fortress/audit_export.json` | `fortress.audit_export` | `0600`. Register ID, exported and confirmed positions, and the last result. Deleting it exports the whole register again. |
| `/var/lib/fortress/monitoring_history.json` | `fortress.monitoring` | ring buffer (`history_limit`) |
| `/var/lib/fortress/terminal-recordings/` | `fortress.terminal_recording` | `0700`. One `.cast` and one `.json` file per recorded session. Expired ones are deleted when a recorded session starts or the list is read. |
| `/var/lib/fortress/container_images.json` | container router | popular image presets |
| `/var/lib/fortress/firewall/{rollbacks/,ddos_policy.json}` | `fortress.firewall` | The DDoS policy is migration-managed. A policy edit after migration blocks rollback of that patch. |
| `/var/lib/fortress/migrations/{versions.json,ledger.jsonl,migrations.lock}` | `fortress.migrations` | |
| `/var/lib/fortress/backups/*.enc` | server.py backup | Encrypted `lxc export`, `<container>_<ts>-<uuidhex>.tar.gz.enc`, `0600`. Readers accept the legacy name without a UUID suffix. Private export/restore staging is transient. |
| `/var/lib/fortress/command_log.db` | `fortress.audit` | `0600`, includes indexed request IDs. Override with `FORTRESS_COMMAND_LOG_DB`. |
| `/var/lib/fortress/host-backup/command_log.db` | `fortress.backup_schedule` | Consistent `0600` copy of the register, replaced before each scheduled host backup |
| `/var/lib/fortress/shares/`, `/var/lib/fortress/.shared-mounts.lock` | container router | Managed mount directories and a cross-worker mutation lock. Keep the root under trusted operator control. |
| `/var/lib/fortress/acme-challenges/` | `fortress.tls` | |
| `/var/lib/fortress/account-locks/` | container router | Per-container lock files serialize account reads and mutations across API workers. |
| `/etc/fortress/fortress.env` | `run-server.sh` | env for service/screen modes |
| `~/.fortress-cli/` | `fortress-cli.py` | config + RSA keypair (`FORTRESS_HOME`) |
| `ui_admins.json` (`/var/lib/fortress` as root, else `~/.fortress-ui`) | `ui/server.js` | UI admins, PBKDF2 hashes, TOTP and optional recovery-code digests. UI-local writes are serialized within one process and published atomically with mode `0600`. |

## Linked Source Tree and File Reference

### [`py/server.py`](py/server.py)

The FastAPI application and the owner of most routes, configuration constants, auth glue, audit glue, and orchestration that spans modules. Domain logic that can be unit-tested without FastAPI belongs in `py/fortress/*`; keep this file as route wiring and cross-module orchestration.

- **Key functions and subparts:**
  - Module constants (lines ~183–216) — all runtime paths (`API_USERS_DB`, `ROUTING_DB`, `BACKUP_DIR`, …) and env-driven settings (`FORTRESS_API_KEY`, `FORTRESS_BACKUP_PASSWORD`, `FORTRESS_HOST_INTERFACE`/`PORT`, `FORTRESS_SCHEMA_DIR`, `FORTRESS_ACME_CHALLENGE_DIR`, `FORTRESS_RECIPE_BUNDLE_SIGNING_KEY(S)`, `FORTRESS_LOG_PATH`, `FORTRESS_COMMAND_LOG_DB`, `FORTRESS_UPDATE_RELOAD_LOG`, `FORTRESS_RECIPE_HEALTH_HISTORY_MAX`, `FORTRESS_RESTORE_MAX_BYTES`). Evaluated at import time.
  - `MIGRATION_ENGINE` — registry of store name → path; add new JSON stores here *and* in `schemas/`.
  - `authorize` — the single entry point for permission + scope checks; sets `REQUEST_CONTEXT` so audits carry the actor.
  - `RequestAuditMiddleware`, `audit_event` / `audit_api` / `audit_internal`, `sanitize_payload`, `sanitize_payload_fuzzy` — audit glue. Request rows use route templates and omit the raw URL, headers and body. Use the route's audit helpers for sanitized operation details.
  - Terminal policy helpers: `_resolve_terminal_policy`, `_resolve_terminal_os_user`, `_require_terminal_permission`, `_authorize_terminal_session_access`, `_serialize_terminal_policy`.
  - Request models (`DomainRoute`, `DomainRouteTLS`, `APIUserCreate`, `TerminalAccessPolicy`, `Firewall*Request`, `SystemUpgradeRequest`, `SystemUpdateReloadRequest`, `Migration*Request`, `Package*Request`).
  - Update-reload: `_run_system_update_reload`, `_launch_restart_script`, `_git_*` helpers, `_restore_stashed_changes`.
  - Routing: `add_domain_routing`, `refresh_domain_routing`, `remove_domain_routing`, `_apply_nginx_config`, `_restore_nginx_config`, `_apply_nginx_route`.
  - Recipes: `LAMP_RECIPE_BUNDLE` + `FILEMANAGER_COMMAND` (seed data), `_collect_lamp_health_report` and probe builders, health-history store helpers (`_append_recipe_health_history_entry`, `_build_recipe_health_trend`).
  - Sites: `_resolve_site_tls_status`, `_apply_php_ini_overrides`, `_normalize_fpm_pool_tuning`, `_apply_php_fpm_pool_tuning`, `_apply_site_routing`, `_backup_site_files`, `_site_docroot_change`, `_restore_site_db`, `_restart_site_services`.
  - Backups: `perform_encrypted_backup` (background task, private staging, atomic publication), `CONTAINER_NAME_PATTERN`, `BACKUP_FILENAME_PATTERN` (used to check scope), `restore_stored_backup` (supports verification-only dry run), `restore_container` (privileged uploads, `RESTORE_MAX_BYTES`).
  - `/status` scoping: `_filter_status_containers`.
  - Store locking: `_holds_store_lock(path_getter)` (decorator for recipe writers and site creation), `_site_mutation` (per-site locks for deploy, backup, rollback, update, delete, and restart), `_locked_store_operation` (hosts/VMs: locked load → mutate → save, error-path audit, nothing saved on failure), `_long_store_operation` (SSH provision/probe: run unlocked, merge changed fields under the lock).
- **Called by / depends on:** started by [`run-server.sh`](run-server.sh) / [`restart.sh`](restart.sh) as `.venv/bin/python py/server.py` (the script dir `py/` is on `sys.path`, which is how `import fortress` resolves). Imports every module in [`py/fortress/`](py/fortress/).
- **Tests:** [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py) loads this file with `importlib` into a temp sandbox; [`tests/test_container_images.py`](tests/test_container_images.py) for popular-image endpoints.
- **Common mistakes:** path constants are read at import, so tests reassign `module.API_USERS_DB` etc. after loading — helpers MUST read the module global at call time (don't capture paths in default args). Use `.dict()` on models consistently (Pydantic v1-style API is used throughout). Don't forget the error-path `audit_api(..., status="error")`.

### [`py/fortress/api/containers.py`](py/fortress/api/containers.py)

`build_container_router` returns the `APIRouter` for all container routes. Dependencies are injected so the module never imports `server.py`. The shares and account lock directories are resolved at request time.

- **Key functions and subparts:**
  - Pydantic models: `ContainerCreate`, `PopularImage`, `ExternalAccessRule`, `ContainerUser*`, `ContainerLinkRequest`, `SharedMountRequest`, `PortRange`, `InterfaceExposure`, `MultiInterfaceExposeRequest`, `ContainerLifecycle`, `ContainerSnapshot*`, `ContainerExecRequest`.
  - `_list_popular_entries` / `_list_custom_popular_entries` / `_extract_popular_store_entries` — merge discovered, saved, and fallback images; tolerate legacy store shapes.
  - `/containers/expose` handler — creates proxy devices per interface and optional firewall allowlist rules, removing both on failure.
- **Called by / depends on:** included via `app.include_router(...)` in [`py/server.py`](py/server.py); uses [`py/fortress/containers.py`](py/fortress/containers.py) (`container_ops`) and [`py/fortress/firewall.py`](py/fortress/firewall.py).
- **Tests:** [`tests/test_container_images.py`](tests/test_container_images.py) (`PopularImageEndpointTests`).
- **Common mistakes:** every handler must pass the container name(s) into `authorize(..., containers=...)`. Image-preset endpoints reuse the audit endpoint name `container_create`; keep permission `manage_containers`.

### [`py/fortress/containers.py`](py/fortress/containers.py)

LXC/LXD operations and image discovery. Owns everything that shells out to `lxc`; owns no HTTP models.

- **Key functions and subparts:**
  - `configure_audit` / `_audit` / `sanitize_command_details` — audit hook set by server.py; redacts arguments matching `SENSITIVE_KEYWORDS`.
  - `exec_in_container`, `exec_in_container_advanced` — `lxc exec` wrappers (user/workdir/env).
  - Lifecycle: `create_container` (storage-pool selection via `list_storage_pools`/`_select_launch_storage_pool`, root-disk retry on `MISSING_ROOT_DEVICE_MARKERS`, `_set_root_disk_limit`), `start/stop/restart/delete_container`, snapshot helpers, `get_container_logs`.
  - Networking: `add_proxy_device`, `remove_device`, `open_external_access`, `connect_containers_network`, `expose_ports` (rolls back created devices), `_expand_port_inputs` (caps at `MAX_PROXY_DEVICES_PER_REQUEST`).
  - Shared mounts: `create_shared_mount`, `remove_shared_mount`, disk device helpers.
  - Services: `probe_container_services` (`CONTAINER_SERVICE_PROBES`), `set_container_services_label` (writes `user.lizard.services`).
  - Packages: `detect_package_manager`, `list_installed_packages`, `run_package_command`, `update_package_index`.
  - Images: `discover_popular_images`, `ensure_image_available`, `resolve_image_alias`, `resolve_alias_via_public_catalog`, `find_latest_ubuntu_lts_alias`, codename maps (`UBUNTU_VERSION_TO_CODENAME`, `DEBIAN_VERSION_TO_CODENAME`).
- **Called by / depends on:** [`py/fortress/api/containers.py`](py/fortress/api/containers.py), [`py/server.py`](py/server.py) (recipes, sites, packages, routing IP lookup via `get_container_ip`).
- **Tests:** [`tests/test_container_images.py`](tests/test_container_images.py).
- **Common mistakes:** update the Ubuntu LTS map in release order and explicitly set `DEBIAN_STABLE_VERSION` when stable changes. Mock `fortress.image_index.fetch_products` or the HTTP connection in tests. See [`tests/test_image_index.py`](tests/test_image_index.py). Pass commands as lists to `lxc exec … --`.

### [`py/fortress/auth.py`](py/fortress/auth.py)

Master-key resolution, typed-token parsing, delegated-token verification, and container scope enforcement. No storage access of its own (users are injected via `load_users`).

- **Key functions and subparts:** `resolve_master_key`, `parse_prefixed_token` + `TOKEN_TYPE_ALIASES`, `normalize_auth_headers`, expiry helpers `parse_expiry` / `format_expiry` / `is_token_expired`, `AUTH_CHALLENGE_HEADERS`, `verify_token` (optional `now` callable for tests; returns `auth_context` with `actor`, `permissions`, `allowed_containers`, `is_master`, `subject_id`, `user_record`), `token_fingerprint`, `mask_token`, `enforce_container_scope(s)`.
- **Called by / depends on:** `authorize` in [`py/server.py`](py/server.py).
- **Tests:** [`tests/test_auth_audit.py`](tests/test_auth_audit.py), [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py).
- **Common mistakes:** empty `allowed_containers` is unrestricted. `*` satisfies permission checks and container scope still applies. `fortress.api_tokens` resolves the bearer verifier and reserves the public ID and verifier key formats. Return `401` for invalid or expired credentials and `403` for missing permissions or scope.

### [`py/fortress/audit.py`](py/fortress/audit.py)

`CommandLogger` — thread-locked SQLite writer for the `command_log` table (`timestamp, actor, endpoint, category, action, target, details, status, request_id`). Failures are logged and the request continues.

- **Called by / depends on:** instantiated once in [`py/server.py`](py/server.py) with `COMMAND_LOG_DB`.
- **Tests:** [`tests/test_auth_audit.py`](tests/test_auth_audit.py) (`AuditLoggingTests`).
- **Compatibility:** startup adds and indexes the nullable `request_id` column under a SQLite write transaction. Older records remain queryable. The table is append-only by convention. `tls_renewal_history` reads up to ten recent named `tls_renew` outcomes using a partial index by certificate target, returning only timestamp, status, dry-run flag, and request ID.

### [`py/fortress/backups.py`](py/fortress/backups.py)

Archive v2 uses a random salt and Scrypt-derived AES-GCM key per archive. Ordered 1 MiB records authenticate the header and length. An authenticated empty record marks the end. Keep magic, salt, KDF settings and framing compatible with shipped v2 archives. The reader falls back to the original Fernet format. An API import or local publication must wait for successful authentication of the complete archive.

### [`py/fortress/storage.py`](py/fortress/storage.py)

JSON helpers: `load_json` (default on missing/corrupt), `load_json_dict` (resets non-dict to `{}`), `save_json` (creates parent dir; atomic + locked), `update_json`, `json_store_lock`, `ensure_parent_dir`.

- `save_json` is atomic (temp file in the same dir + fsync + `os.replace`) and holds `json_store_lock(path)` (in-process `RLock` + `flock` on a hidden `.<name>.lock` sidecar). New files are created `0600`; existing files keep their mode. `update_json(path, default, mutate)` does a locked read-modify-write. `json_store_lock` is re-entrant per thread (a per-thread hold count; nested acquires skip the second `flock`, which would otherwise deadlock because `flock` belongs to the open file description), so a route can hold it across load → mutate → `save_json`.
- **Tests:** [`tests/test_storage.py`](tests/test_storage.py).
- **Common mistakes:** a plain `load_json` → modify → `save_json` sequence is still racy across writers; use `update_json`, or hold `json_store_lock(path)` around the whole sequence (server.py `_holds_store_lock` / `_locked_store_operation`). Don't hold a store lock across slow remote work (SSH) — use `_long_store_operation`'s run-then-merge pattern. A corrupt store silently loads as empty — and a subsequent save overwrites it.

### [`py/fortress/system.py`](py/fortress/system.py)

`run_command(cmd_list, input_text=None)` uses `subprocess.run(check=True)` without a shell. The request-local audit callback records the executable and exit status or OS error number. On nonzero exit the caller gets `HTTPException(500, "System Error: <stderr>")`.

### [`py/fortress/routing.py`](py/fortress/routing.py)

Pure helpers for nginx reverse-proxy configs and domain rules; owns no persistence (routes.json is handled in server.py).

- **Key functions and subparts:** `validate_domain` / `_validate_domain_name` (`*.` wildcard allowed, label/length limits), `normalize_domains`, `validate_tls_paths`, `build_nginx_proxy_config` (HTTP, TLS, redirect, ACME location, `PROXY_HEADERS`), `domains_conflict` / `find_domain_conflicts`, `write_nginx_config`, `ensure_nginx_site`, `remove_nginx_site`, `test_nginx_config` (`nginx -t`), `reload_nginx`.
- **Tests:** [`tests/test_routing.py`](tests/test_routing.py).
- **Common mistakes:** always `test_nginx_config` before `reload_nginx` and restore the previous file on failure (server.py `_apply_nginx_config` does this — reuse it).

### [`py/fortress/tls.py`](py/fortress/tls.py)

Certbot HTTP-01 and DNS-01 integration: `ensure_certbot_available`, `ensure_acme_challenge_dir`, `build_certificate_paths` (`/etc/letsencrypt/live/<name>`), `validate_letsencrypt_domains` (rejects wildcards for HTTP-01), `DnsChallenge` (operator DNS-01 settings), `issue_letsencrypt_certificate`, `renew_letsencrypt`.

- **Called by:** routing and sites flows plus `POST /tls/renew` in [`py/server.py`](py/server.py).
- **Tests:** [`tests/test_remote_tls.py`](tests/test_remote_tls.py) (certbot mocked).

### [`py/fortress/tls_schedule.py`](py/fortress/tls_schedule.py) and [`scripts/systemd/`](scripts/systemd/)

Opt-in host-wide TLS renewal. The persistent, randomized timer starts a oneshot service twice daily. It uses the API's `FORTRESS_COMMAND_LOG_DB` setting or the default shared register. The `tls_renew_scheduled` audit result and sanitized command events use a generated run ID in the existing request ID column. Failures leave the unit in failed state. [`tests/test_tls_schedule.py`](tests/test_tls_schedule.py) mocks host commands and verifies audit correlation and reload behavior.

### [`py/fortress/firewall.py`](py/fortress/firewall.py)

Firewall driver abstraction over ufw and firewalld plus anti-DDoS conn-limit rules via iptables or nftables.

- **Key functions and subparts:** `detect_firewall_backend`, `apply_firewall_rule` (single open/close incl. firewalld rich rules), parsers `_parse_ufw_status`, `_parse_ufw_rules`, `_parse_firewalld_ports`, `_parse_firewalld_rich_rules`, `get_firewall_status`, `list_firewall_rules`, `apply_firewall_rules` (merge/replace diff + rollback file), `rollback_firewall_rules`, DDoS policy `get/update/apply/remove_ddos_policy`, conn-limit backends `detect_connlimit_backend`, `_apply_connlimit_rule` (iptables), `_apply_nft_connlimit_rule` + `_ensure_nft_ddos_chain` (nftables). `inspect_connlimit_policy` reports the backend preference and live rule checks without modifying either backend.
- **Called by:** firewall routes in [`py/server.py`](py/server.py); `/containers/expose` allowlists.
- **Tests:** [`tests/test_firewall.py`](tests/test_firewall.py).
- **Common mistakes:** parser changes must keep both ufw and firewalld output shapes working, including firewalld attribute order differences (`port port=".." protocol=".."` on firewalld 2.x / AlmaLinux 10) — `_parse_firewalld_rich_rules` parses attributes order-independently and skips `forward-port`/`source-port`. `apply_firewall_rules` reverts already-applied changes (reverse order, via `_revert_firewall_changes`) when a later rule fails and raises `HTTPException(500)` with a structured `detail`; keep that contract when adding new rule actions.

### [`py/fortress/monitoring.py`](py/fortress/monitoring.py)

Host (`/proc/meminfo`, `/proc/stat`, `/proc/net/dev`, `df`) and container (`lxc list` state) metrics, threshold alerts, and history-based rate anomaly detection.

- **Key functions and subparts:** `collect_host_metrics`, `collect_container_metrics`, `gather_resource_snapshot`, `evaluate_host_alerts`, `evaluate_container_alerts`, `detect_rate_anomalies`, `record_resource_snapshot` (appends to history, trims to `history_limit`), defaults `DEFAULT_HOST_THRESHOLDS`, `DEFAULT_CONTAINER_THRESHOLDS`, `DEFAULT_ANOMALY_THRESHOLDS`.
- **Called by:** `GET /monitoring/resources` in [`py/server.py`](py/server.py) (thresholds are query parameters).
- **Tests:** [`tests/test_monitoring.py`](tests/test_monitoring.py) (`/proc` readers mocked). Linux-only at runtime (`/proc`). `record_resource_snapshot` computes anomalies and appends inside one locked `update_json`.

### [`py/fortress/recipes.py`](py/fortress/recipes.py)

Recipe models, dependency resolution, template rendering, versioning/history, bundle export/import, and LAMP health-target definitions.

- **Key functions and subparts:** models `RecipeDefinition`, `RecipeUpdate`, `RecipeApplyRequest`, `RecipeExportRequest`, `RecipeImportRequest`; `resolve_recipe_plan` (topological, cycle detection), `build_recipe_execution`, `render_template`, `normalize_parameters`/`merge_parameters`; lifecycle `normalize_semver`, `bump_semver`, `create_recipe_record`, `update_recipe_record`, `build_recipe_history_entry`, `merge_recipe_histories`; bundles `build_recipe_export_bundle`, `verify_recipe_bundle`, `extract_recipe_bundle`, `prepare_import_recipe_record`; LAMP `LAMP_STACK_EXPANSION`, `collect_lamp_health_targets`, config-check constants.
- **Called by:** recipe routes in [`py/server.py`](py/server.py).
- **Tests:** [`tests/test_recipes.py`](tests/test_recipes.py), [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py).
- **Common mistakes:** changing the digest payload (`_bundle_payload_for_digest`) invalidates all existing signed bundles. LAMP recipe content lives in server.py (`LAMP_RECIPE_BUNDLE`) and is mirrored in `ui/public/js/app.js` (`RECIPE_CATALOG`, `LAMP_STACK_DEPENDENCIES`) — keep all three in sync.

### [`py/fortress/sites.py`](py/fortress/sites.py)

Website (PHP site) Pydantic models and record helpers; execution lives in server.py.

- **Key functions and subparts:** `SiteRecord`, `SiteRuntime`, `SiteFpmPoolTuning`, `SiteDatabase`, `SiteTls`, `SiteRouting`, request models (`SiteCreateRequest`, `SiteUpdateRequest`, `SiteDeployRequest`, `SiteBackupRequest`, `SiteRollbackRequest`, `SiteServiceActionRequest`); `create_site_record` (generates DB password), `update_site_record`, `delete_site_record`, `sanitize_site_record` (masks `*password*` keys), `local_site_database_name`, `build_database_provisioning_sql`, `build_service_names`, `build_site_backup_id`.
- **Tests:** [`tests/test_sites.py`](tests/test_sites.py), [`tests/test_site_recovery.py`](tests/test_site_recovery.py).
- **Database operations:** use the container's local socket and stream credentials and provisioning SQL through the LXD file API to an owner-only staging file. Unlink the input before starting the client. Do not expose SQL client stderr through the API or audit log. During rollback, the database must be dedicated to the site and quiescent. Database and document-root recovery are attempted independently.
- **Common mistakes:** always return `sanitize_site_record(...)` from routes, never the raw record.

- **Unfinished site operations:** [`fortress.site_operations`](py/fortress/site_operations.py) persists one record per site before a deploy or rollback stages files. Call `changing(...)` before modifying live files or the database and stop if it raises. A record whose site lock is free belongs to a worker that died, because the kernel releases its `flock`. `_site_mutation` returns 409 while a record exists unless the caller passes `allow_pending=True`. A rollback registers its database while holding the site store lock, and site creation and updates check those records under the same lock. `GET/POST /sites/{site_id}/recovery` requires `sites_manage` and container scope. Restore checks for a leftover guest command and a complete checkpoint before clearing live files, and replays the database and files independently. Listings expose only `pending_recovery` state, without guest paths.
- **Site rollback plans:** `GET /sites/{site_id}/rollback/plan` requires `sites_manage` and container scope. Share metadata and database-binding checks with apply. Return only the destination, backup size, action flags, and an opaque revision. Never run guest commands for a plan. The wizard requires a fresh plan after Back or resume and submits `plan_revision`; return 409 before staging if it no longer matches.

- **Sites Home health:** The Sites app uses the existing scoped health endpoint for its on-demand check. Keep receipts in memory, clear them on access loss, omit raw command output, and relay the API request ID through the UI proxy.

### [`py/fortress/migrations.py`](py/fortress/migrations.py)

Schema-registry migrations for JSON stores.

- **Key functions and subparts:** `load_schema_registry`, `migrate_record` (`_apply_aliases`, `_apply_defaults`, `_preserve_unknown_fields`), `migrate_store_payload`, `MigrationEngine.status/plan/apply/rollback`, `load_ledger_entries`, lock helpers `_acquire_lock`/`_release_lock`.
- **Called by:** migration routes, `/system/upgrade`, `/system/update-reload` in [`py/server.py`](py/server.py).
- **Tests:** [`tests/test_migrations.py`](tests/test_migrations.py).
- **Common mistakes:** bump `schema_version` in `schemas/<store>.json` whenever fields, defaults, or aliases change; otherwise `status()` reports nothing pending.

### [`py/fortress/terminal.py`](py/fortress/terminal.py)

PTY-backed host and container shell sessions with resource limits and owner binding. Policy (who may open what) is decided in server.py; this module enforces mechanics.

- **Key functions and subparts:** `TerminalSession` dataclass; `TerminalSessionManager` (`create_host_session` demotes to the target OS user via `pwd` + `setuid` in a preexec, `create_container_session` uses `lxc exec`, `read`/`write`/`resize`/`close`/`describe`, `_sweep_locked` idle cleanup, `_assert_owner_locked`); `normalize_shell_path`, `normalize_unix_username`; env limits `FORTRESS_TERMINAL_MAX_SESSIONS` (24), `_IDLE_TIMEOUT_SECONDS` (900), `_READ_CHUNK_BYTES`, `_READ_LIMIT_BYTES`, `_WRITE_LIMIT_BYTES`, `_ALLOWED_SHELLS`.
- **Tests:** [`tests/test_terminal.py`](tests/test_terminal.py) (helpers only); route policy in the permission matrix.
- **Common mistakes:** sessions are in-process memory — they vanish on restart and do not work with multiple uvicorn workers. Polled output is base64 (`output_b64`); streamed output is raw bytes.

### [`py/fortress/hosts.py`](py/fortress/hosts.py)

SSH-managed (non-VM) host registry: models `HostCreateRequest`, `HostUpdateRequest`, `HostProvisionRequest`, `HostProbeRequest`, `HostSSHConfig`; `create/update/delete_host`, `provision_host`, `probe_host`, `list_saved_states`, `sanitize_host_record` (masks SSH password).

- **Depends on:** [`py/fortress/remote.py`](py/fortress/remote.py). **Tests:** [`tests/test_hosts_vms.py`](tests/test_hosts_vms.py) (CRUD, probe/provision, routes, concurrent creates); SSH validation in [`tests/test_remote_tls.py`](tests/test_remote_tls.py).

### [`py/fortress/vms.py`](py/fortress/vms.py)

VM registry plus QEMU and VirtualBox lifecycle: models `VMCreateRequest`…`VMProbeRequest`; `create_vm`, `update_vm`, `delete_vm` (`purge`, `force`), `start_vm`, `stop_vm`, `vm_status`, snapshot create/restore/delete/list, `provision_vm`, `probe_vm`; provider internals `_start_qemu_vm`, `_build_qemu_network`, `_create_virtualbox_vm`, etc. Default disk dir `/var/lib/fortress/vms`.

- VM Labs uses `GET /vms` response field `can_manage` and summary fields `memory_mb`, `disk_gb`, `iso_configured`. Keep ISO paths out of summaries. Only `use_iso=true` attaches a raw read-only CD on QEMU start. The UI proxy permits headless starts with saved media and non-forced stops, and relays request IDs. Bind SSH forwards to IPv4 loopback on QEMU user-network launches and VirtualBox NAT creation.
- Validate generated storage paths and resolved paths. Prevent registration, storage changes and QEMU purge across overlapping VM storage. A non-null `disk_path` on update requires `vm_import` in addition to `vm_manage`. Replacement requires stopped QEMU, no registered snapshots and a checked standalone QCOW2 disk. Leave the old disk in place.
- QEMU snapshots default to stopped-disk operations via `qemu-img`. Live create uses `POST /vms/{name}/snapshots` with `live=true` in the JSON body. Restore and delete take `?live=true`. These mutations use `vm_manage`. The CLI uses `vms snapshot … --live`. Reads use `vm_read`. VM list summaries include `snapshots` and a `live_snapshots` monitor-availability hint from the record. `fortress.qmp` uses a bounded, fixed QMP command flow via an owner-only Unix socket, checks the instance name and exact managed QCOW2 disk, and records success after the snapshot job concludes. Live memory snapshots require a compatible running guest to restore.
- **Input hardening:** `validate_vm_record` runs on create, on update (against a candidate copy, so a rejected update leaves the record untouched), and again in `_start_qemu_vm`, so legacy records cannot bypass it. `qemu_binary` must be a bare name in `QEMU_BINARY_ALLOWLIST` (or unset = auto), resolved by `resolve_qemu_executable` via `PATH` plus the fixed `QEMU_KVM_FALLBACK_PATHS` for `qemu-kvm` (AlmaLinux/RHEL); `extra_args` must match `QEMU_EXTRA_ARG_RULES` (option → `fullmatch` regex, `None` = valueless flag; `-M` aliases `-machine`; QEMU only; max `MAX_EXTRA_ARGS`); `bridge_name` matches `BRIDGE_NAME_PATTERN` (blocks `,helper=`); `vm_dir`/`disk_path` must be absolute, comma-free, and strictly inside `get_vm_root()` (`FORTRESS_VM_ROOT`, default `DEFAULT_VM_DIR`, read per call); `iso_path` must be an absolute `.iso`; resource ints are bounded. `delete_vm(purge=True)` refuses paths outside the root before stopping/removing anything.
- **Depends on:** [`py/fortress/remote.py`](py/fortress/remote.py). **Tests:** [`tests/test_hosts_vms.py`](tests/test_hosts_vms.py) (allowlists, injection cases, QEMU/VirtualBox argv, purge confinement, routes); SSH validation in [`tests/test_remote_tls.py`](tests/test_remote_tls.py).
- **Common mistakes:** never add a QEMU option to `QEMU_EXTRA_ARG_RULES` that can name a host path, socket, helper program, or monitor; any new record field that reaches an argv needs a validator in `validate_vm_record`. Use `fullmatch`, not `match` (`$` accepts a trailing newline).

### [`py/fortress/remote.py`](py/fortress/remote.py)

SSH execution shared by hosts and VMs: `SSHConfig`, `validate_ssh_config` (username/host/port/key_path; called on host/VM create/update and inside every `build_ssh_command`), `build_ssh_command` (`StrictHostKeyChecking=accept-new`, `--` before the destination), `run_ssh_script` (pipes script to `bash -s`, quotes env values, uses `sshpass` for passwords), `load_provision_script` (from [`scripts/provision/`](scripts/provision/)), `build_probe_script` (embedded Python probe; its inner `def run` is part of the script string, not a module function).

- **Common mistakes:** `sshpass -p` exposes the password in the process list — prefer key auth; don't add new password flows. Never build the ssh destination from unvalidated input (a `-o…` username/host is an option injection → command execution on the API host). `run_ssh_script` rejects non-identifier env names; `load_provision_script` validates the profile name (`PROVISION_PROFILE_PATTERN`).
- **Tests:** [`tests/test_remote_tls.py`](tests/test_remote_tls.py).

### [`py/fortress/__init__.py`](py/fortress/__init__.py) and [`py/fortress/api/__init__.py`](py/fortress/api/__init__.py)

Package markers only.

### [`fortress-cli.py`](fortress-cli.py)

Standalone client. Stores credentials in `~/.fortress-cli/config.json` encrypted with a passphrase-protected 4096-bit RSA keypair; decrypts backups locally.

- **Credential format:** [`fortress.cli_credentials`](py/fortress/cli_credentials.py) writes scheme 2 (AES-256-GCM with an RSA-OAEP wrapped key, bound to the credential name) and still reads scheme 1 (a bare base64 RSA-OAEP string). A format change needs a new scheme number and a reader for every earlier one. `credentials rotate` writes `*.pem.pending` keys, then commits by saving a config with the new `keys.fingerprint`. `finish_rotation` runs before each config load and settles an interrupted rotation by comparing that fingerprint. Keep the config write as the only commit point.

- **Key functions and subparts:** `setup_command` (keys, server URL, TLS mode/CA bundle), `CredentialContext.get_secret`, `FortressClient.request` / `stream_download` (`FORTRESS_API_KEY` / `FORTRESS_USER_TOKEN` env override stored secrets), `build_parser` (subcommands: `setup`, `credentials status|upgrade|rotate`, `info`, `call`, `status`, `api-users list|create|expire|delete` (`--ttl 30d` / `--expires-at` / `--never`, via `parse_duration_seconds`), `backup list|trigger|download|verify|decrypt`, `recipes`, `firewall`, `sites`, `packages list`, `migrations`, `system upgrade|upgrade-history|update-reload`, `tls renew`, `terminal open|attach|read|write|resize|close|recordings|recording`, `vms`, `hosts`), per-group `*_command` handlers.
- **Tests:** [`tests/test_cli_crypto.py`](tests/test_cli_crypto.py), [`tests/test_cli_terminal.py`](tests/test_cli_terminal.py), [`tests/test_cli_api_users.py`](tests/test_cli_api_users.py).
- **Common mistakes:** a new API route needs a CLI handler and parser entry. Container lifecycle, routing, package mutations, and monitoring use `call`.
- **Client VM recovery:** `vms create --json-file ... --use-existing-disk --disk-path ...` reads configuration on the client and registers an already staged server-side QCOW2 disk. `--disk-path` overrides the JSON path in this mode. The API requires `vm_manage` and `vm_import` and registers the VM stopped after checking its disk.

### [`ui/server.js`](ui/server.js)

Lizard UI Express server: static assets, admin auth (PBKDF2-SHA256 passwords, lockout, audit log, TOTP), delegated-token sessions, app-graph API, and a thin proxy to the Fortress API.

- **Key functions and subparts:** `loadEnvFileSync` (reads `ui/.env.local` or `FORTRESS_UI_ENV_FILE`), config constants (`FORTRESS_UI_*`, `FORTRESS_API_URL`, `FORTRESS_DEBUG`), `/api` admin guard middleware + `ensureAdminAuthorized`, admin store `loadAdminStore`/`saveAdminStore`/`logAdminEvent`, `passwordPolicyErrors`, `hashPassword`/`verifyPassword`, TOTP (`generateTotpSecret`, `verifyTotp`), sessions (`createSession`, `getSessionToken`, `createAdminSession`), `parseTypedToken`, `fortressRequest` / `fortressRequestFor`, `detectApiIdentity`, app graph (`loadModules`, `buildAppGraph`, `resolveContainerStack`), `/api/*` proxy routes, SPA fallback `app.get("*")`.
- **Tests:** [`ui/tests/`](ui/tests/) (spawns this server).
- **Common mistakes:** every `req.params.*` interpolated into an upstream path MUST be wrapped in `encodeURIComponent` (guarded by [`ui/tests/proxy_path_encoding.test.js`](ui/tests/proxy_path_encoding.test.js)). Sessions are in-memory `Map`s; restart logs everyone out.
- **Container backups:** `GET /api/backup/list` forwards an optional container filter. `GET /api/backup/download/:filename` streams an authenticated attachment. `POST /api/backup/restore/:filename` forwards verification (`dry_run`) or restore (`container_name`) to Fortress. The API remains responsible for permission and scope checks.
- **Container network operations:** The UI proxies external access open and close, link creation and removal, port exposure, and shared mount inventory, attach, and detach through the session and forwards the API's request ID on success and error.

### [`ui/public/js/app.js`](ui/public/js/app.js)

Single-file browser app (vanilla JS): app-deck rendering, wizards, previews per app, terminal (xterm.js, WebSocket with polling fallback), debug panel, fast-actions menu.

- **Key functions and subparts:** `apiRequest` (all calls go to the UI server `/api/*`), `loadGraph`, `renderAll`/`renderGrid`/`renderCard`/`renderMoreInfoPanel`/`renderAppHome`, `renderWizard` + `WIZARD_STEP_COUNTS`/`WIZARD_MODE_LABELS`, `render*Preview` per app (routing, recipes, settings, packages, monitoring, firewall, VMs, sites, hosts, terminal), `loadPopularImages`/`renderImageCatalog`, `renderDebugPanel`, fast actions (`FAST_ACTION_OPTIONS`, `FAST_ACTION_PROFILES_STORAGE_KEY` in localStorage, `moveFastAction` for drag/drop + ↑/↓ ordering in Settings), `RECIPE_CATALOG`, `TERMINAL_POLL_INTERVAL_MS`.
  - Fast-action profiles store the active name and each profile's ordered action IDs at `lizard.fast-action-profiles.v1`. Load the legacy `lizard.fast-actions.v1` array as the default profile when needed. Changes apply only to the active profile.
  - Wizard navigation: `bindWizardGestures` (ArrowLeft/ArrowRight outside form fields and the xterm, horizontal swipe on `.wizard-viewport`) → `navigateWizardByGesture`, which only calls `back`/`next` between steps and never submits the final step.
  - Wizard resume: `WIZARD_PROGRESS_STORAGE_KEY` (`lizard.wizard-progress.v1` in **sessionStorage**), `WIZARD_MODE_GROUPS` (mode → wizard state group), `persistWizardProgress` (called from `renderWizard` and the wizard input handler), `normalizeWizardProgressSnapshot` (version, known mode, 12 h max age, clamped steps), `loadPendingWizardResume` at startup, `resumePendingWizard`/`discardPendingWizard` behind the fast-actions **Resume/Discard** banner. `pickPersistableWizardFields` drops keys matching `WIZARD_PROGRESS_SENSITIVE_KEY` (pass/secret/token/credential/private/environment) and drops recipe parameter blocks. `system-upgrade` persists only its option booleans and reruns dry-run preflight before restoring a saved step past Scope. A saved Execute step resumes at Backups with confirmation cleared. A failed preflight leaves the wizard at Scope.
  - Debug export: `state.debug.history` (last `DEBUG_HISTORY_LIMIT` = 20 errors), `buildDebugExport` (format `lizard.debug-export.v1`), `redactDebugValue` (`DEBUG_REDACT_KEY`), `handleDebugAction` (`data-debug-action` = `copy-latest` / `copy-all` / `export` / `clear`).
  - Container backup views share the archive list renderer and restore wizard. The global view can find archives for deleted containers. The restore wizard stays in memory and requires an explicit confirmation before import.
- **Tests:** Puppeteer suites in [`ui/tests/`](ui/tests/).
- **Common mistakes:** never store tokens in `localStorage`/`sessionStorage`; only UI preferences and sanitized wizard progress go there. A new wizard mode needs a `WIZARD_MODE_GROUPS` entry to be resumable, and any new secret-bearing field name must match `WIZARD_PROGRESS_SENSITIVE_KEY` (or the mode must use an allowlist like `system-upgrade`). When a wizard step depends on server results, reload those results before restoring access to the step. Escape dynamic input values, option labels, textarea contents, and summary text with `escapeHtml`. Top-level `const state` is not `window.state`; scripts driving the page use the bare global binding. Compare statuses with `=== "active"`, not `includes("active")` (matches `inactive`). Bridge/card animation geometry is guarded by visual hashes — rerun the visual tests after CSS/layout edits.

### [`ui/public/css/app.css`](ui/public/css/app.css) and [`ui/public/index.html`](ui/public/index.html)

Styles (dark-surface tokens, unibody card/bridge geometry, wizard slide stage) and the SPA shell that loads xterm from `/vendor/xterm/*` (served from `node_modules`). Guarded by [`ui/tests/css_dark_surface_token_regression.test.js`](ui/tests/css_dark_surface_token_regression.test.js) and [`ui/tests/wizard_css_transform_guard.test.js`](ui/tests/wizard_css_transform_guard.test.js).

### [`ui/apps/`](ui/apps/)

One directory per UI app, each containing an `app.json` manifest. The [v1 schema](ui/app-manifest.schema.json) and [README](README.md#lizard-ui-app-manifests) define the authoring format. The [registry](ui/app-manifests.js) validates every deck request, including app ID uniqueness, parent scope, and cycles. It retains the last valid manifest set in memory when an edit fails validation. `GET /api/apps` combines those manifests with live scoped container status and reports `manifest_status`. Browser views must render manifest labels as text.

### [`ui/package.json`](ui/package.json), [`ui/package-lock.json`](ui/package-lock.json), [`ui/run.sh`](ui/run.sh)

Node ESM package `fortress-lizard-ui` with `express`, `undici`, `web-streams-polyfill`, `ws`, `xterm`, and the `puppeteer` dev dependency. Scripts include `npm start`, `npm test`, `npm run screenshots`, and `npm run screenshots:check`. `run.sh` sources `.env.local` then runs `npm start`.

### [`ui/scripts/`](ui/scripts/) and [`docs/screenshots/`](docs/screenshots/)

- [`demo-api.mjs`](ui/scripts/demo-api.mjs) — `startDemoApi(port)`: a deterministic, read-only Fortress API stub with demo data (placeholder domains/IPs; snapshot names as strings like the real API). Non-GET requests are acknowledged without effect; unmatched GETs return 404 and are reported in `unmatched`.
- [`capture-screenshots.mjs`](ui/scripts/capture-screenshots.mjs) — spawns `ui/server.js` against the demo API with a temp admin store, bootstraps a random throwaway UI admin, signs in with a placeholder token, and captures the `SHOTS` list (plus `admin-login`) at 1440×900 (and one 390×844 mobile shot) into `docs/screenshots/*.webp`. Flags: `--only a,b`, `--list`, `--out DIR`, `--format webp|png`, `--offline-fonts`. Clock pinned to `2026-11-11T09:30Z` (UTC).
- [`check-screenshots.mjs`](ui/scripts/check-screenshots.mjs) compares separately captured WebP files to the committed README images. CI captures on macOS arm64 with offline fonts and reports missing, extra, resized, or visibly stale images. Inspect failed captures before updating baselines.
- `docs/screenshots/` holds committed README images. Regenerate with `cd ui && npm run screenshots -- --offline-fonts` after visible UI changes and review them before committing. Add new screens to `SHOTS` and to the README table.

### [`run-server.sh`](run-server.sh)

Host bootstrap and launcher (~1.5k lines bash). Detects apt/dnf/yum, installs missing OS packages every run, creates `.venv`, installs LXD (snap on AlmaLinux), runs `lxd init --auto` and heals the default profile root disk, writes `/etc/fortress/fortress.env`, optionally hardens SSH, opens firewall ports for non-loopback binds, offers relocation to `/opt/linus-fortress` for systemd, and starts API (+ optional UI) in foreground, `screen`, or systemd mode. Flags: `--mode`, `--foreground`, `--screen`, `--service`, `--skip-ui`, `--enable-ui`, `--debug-enable`, `--debug-disable`, `--configure`, `--reset`. **Mutates the host; requires root.**

On AlmaLinux, a Snap SquashFS mount failure with SELinux enabled and the `snappy` policy missing adds guidance for the detected EPEL minor stream. The script preserves Snap's error output and exit status. [`tests/test_run_server.py`](tests/test_run_server.py) exercises this path with mocked commands.

On RPM hosts, `ensure_nginx_sites_include` verifies nginx loads extensionless route files from `sites-enabled`. If needed, it installs `/etc/nginx/conf.d/fortress-sites.conf`, tests it before reloading, and removes the new include on failure. Preserve any existing operator include. [`tests/test_run_server.py`](tests/test_run_server.py) covers verification, reload, and rollback.

### [`restart.sh`](restart.sh)

Restarts API/UI in `auto|service|screen|process` mode, optionally `git pull` first (`--no-pull` to skip), with `--env` and `--dry-run`. Invoked by `/system/update-reload`. Logs to `.restart-api.log`/`.restart-ui.log`.

### [`run-client.sh`](run-client.sh)

Interactive client bootstrap: runs `fortress-cli setup`, TLS pinning (`--pin-cert` → `~/.fortress-cli/api-ca.pem`, `--ca-bundle`, `--insecure`), token issuance (`--issue-token`), key reset, and `--webui` to write `ui/.env.local` and optionally bootstrap a local UI admin.

### [`scripts/setup-service-user.sh`](scripts/setup-service-user.sh) and [`scripts/fortress-sudoers.template`](scripts/fortress-sudoers.template)

Create a non-root service user and install the sudoers entry allowing only `run-server.sh` and `systemctl start|stop|restart|status fortress[-ui]`. Keep the template minimal; adding commands widens privilege.

### [`scripts/host-recovery.sh`](scripts/host-recovery.sh)

Operator commands for restic backup, snapshot listing, verification, age-based retention, and verified restore. Backups include the checkout's `schemas/` or the absolute `FORTRESS_SCHEMA_DIR` override. `restore-ssh` verifies a client-side snapshot before using SSH, and `stage-ssh` transfers an existing client-side directory. Both preserve sparse files and use an owner-only, unique staging directory on the SSH host. Key-based SSH uses the operator's known hosts. Review staged data on a clean system before installing it. See [Host recovery](README.md#host-recovery).

### [`scripts/provision/`](scripts/provision/)

`provision_ubuntu.sh` and `provision_fedora.sh` — scripts piped over SSH by `load_provision_script(profile)` for host/VM provisioning. The profile name selects `provision_<profile>.sh`.

### [`schemas/`](schemas/)

One JSON file per migration-managed store (`alerts`, `api_users`, `audit_export`, `container_images`, `firewall_ddos_policy`, `hosts`, `monitoring_history`, `recipe_health_history`, `recipes`, `routes`, `sites`, `vms`): `store`, `schema_version`, `record_type` (`mapping`/`list`/object), `fields`, `defaults`, `aliases`, `prune_unknown`. Loaded from `FORTRESS_SCHEMA_DIR` (default repo `schemas/`). The firewall policy schema preserves its active settings and leaves missing files absent. Migration writes and policy updates share the JSON store lock.

### [`api-v1.yaml`](api-v1.yaml)

OpenAPI 3.0.3 description of the HTTP API. Update it with every route change.

### [`requirements.txt`](requirements.txt)

Runtime pins for `fastapi`, `uvicorn[standard]`, `pydantic`, `cryptography`, `python-multipart`, and `requests`. [`requirements-constraints.txt`](requirements-constraints.txt) pins the transitive packages used in the Python CI lanes. Keep environment markers aligned across the runtime, constraints, and test files when updating pins.

Install [`requirements-test.txt`](requirements-test.txt) for local tests. It uses the runtime pins and includes the HTTP test client and YAML parser. Run `python -m pip check` after installing the pins in a clean environment.

### [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py)

Route-level integration tests: loads `server.py` with `importlib` into a temp dir, rewires store paths, and drives FastAPI `TestClient` sequences across recipes, system upgrade/update-reload, routing, sites, firewall, and terminal with allowed/denied tokens. The reference pattern for new route tests.

### [`tests/test_auth_audit.py`](tests/test_auth_audit.py)

Container scope enforcement and `CommandLogger` / exec audit redaction.

### [`tests/test_container_images.py`](tests/test_container_images.py)

Image discovery against mocked `lxc` JSON (incl. old-CLI `--limit` retry, Fedora remote shapes), public simplestream fallback, create-container storage-pool/root-disk handling, disk limits, and popular-image endpoints.

### [`tests/test_recipes.py`](tests/test_recipes.py)

Recipe name validation, dependency resolution/cycles, template rendering, LAMP health targets, semver/history lifecycle, bundle signing and key rotation.

### [`tests/test_routing.py`](tests/test_routing.py), [`tests/test_firewall.py`](tests/test_firewall.py), [`tests/test_migrations.py`](tests/test_migrations.py), [`tests/test_sites.py`](tests/test_sites.py), [`tests/test_terminal.py`](tests/test_terminal.py)

Focused unit tests for nginx config rendering + domain conflicts; ufw/firewalld parsing + conn-limit iptables/nft ordering; record migration + engine plan/apply/rollback; site model validation + record helpers; terminal shell/username normalization.

### [`tests/test_cli_crypto.py`](tests/test_cli_crypto.py) and [`tests/test_cli_terminal.py`](tests/test_cli_terminal.py)

CLI secret encrypt/decrypt round-trip and terminal subcommand payload/validation (loads `fortress-cli.py` as a module).

### [`tests/scripts/agent-viewport.js`](tests/scripts/agent-viewport.js) and [`tests/scripts/agent-viewport.md`](tests/scripts/agent-viewport.md)

Standalone Puppeteer helper library (and its design doc) that snapshots visible viewport elements as JSON/text/overlay HTML for agent-driven UI inspection. Not imported by any test suite.

### [`ui/tests/`](ui/tests/)

`node:test` suites that spawn `ui/server.js` against a stub API. Puppeteer-based files skip themselves when Puppeteer/Chromium is unavailable.

- [`admin_bootstrap.test.js`](ui/tests/admin_bootstrap.test.js) — first-admin bootstrap and admin gate.
- [`admin_mfa.test.js`](ui/tests/admin_mfa.test.js) — serialized bootstrap and factor use, recovery-code rotation and replay, lockout, reset authorization, session pairing and revocation, bounded audit activity, and legacy admin-store reads. Chromium covers enrollment, recovery, and session revocation.
- [`api_identity_hint.test.js`](ui/tests/api_identity_hint.test.js) — API identity detection hints.
- [`local_ui_remote_api.test.js`](ui/tests/local_ui_remote_api.test.js) — local UI proxying to a remote API.
- [`ui_token_bootstrap_overlay.test.js`](ui/tests/ui_token_bootstrap_overlay.test.js) — token entry overlay (Puppeteer).
- [`app_home_leaf_render.test.js`](ui/tests/app_home_leaf_render.test.js), [`preview_meta_inheritance.test.js`](ui/tests/preview_meta_inheritance.test.js) — stage/app-home rendering (Puppeteer).
- [`app_bridge_wizard_reload.test.js`](ui/tests/app_bridge_wizard_reload.test.js) — card bridge open/close and alignment at desktop, tablet, and phone widths, wizard flow, update-reload browser reload (Puppeteer).
- [`app_home_visual_regression.test.js`](ui/tests/app_home_visual_regression.test.js), [`css_dark_surface_token_regression.test.js`](ui/tests/css_dark_surface_token_regression.test.js) — screenshot/CSS hash baselines in [`fixtures/`](ui/tests/fixtures/). The update flags write the current OS and architecture variant.
- [`container_backup_browser.test.js`](ui/tests/container_backup_browser.test.js) — real Chromium against the UI server and a stateful API fixture covering export receipts, filtering, verification, binary download, phone layout, restore confirmation and retry, restart failures, and expired credentials.
- [`wizard_css_transform_guard.test.js`](ui/tests/wizard_css_transform_guard.test.js) — static CSS guard for wizard transforms.
- [`proxy_path_encoding.test.js`](ui/tests/proxy_path_encoding.test.js) — proxied path params are URI-encoded upstream.
- [`wizard_nav_resume_debug.test.js`](ui/tests/wizard_nav_resume_debug.test.js) — wizard navigation/resume, literal field rendering, redacted Debug exports, fast-action ordering and profile persistence, and VM configuration flags in Puppeteer.

### [`dev_samples/`](dev_samples/)

Reference material only: `lizardim-main/` (legacy Lizardim PHP/jQuery UI, ~1.4k vendored files) and `sh/almalinux-ssh-and-lxd.md` (manual AlmaLinux SSH/LXD notes automated by `run-server.sh`). Do not edit, lint, or ship.

### [`docs/notes/`](docs/notes/)

`venv-cmd.md` (the unit-test command) and `proceed.md` (a reusable "continue the roadmap" prompt). Historical; not authoritative.

## Features and Recurring Development Pitfalls

### Delegated tokens and permissions — Shipped

- **Behavior:** `/api-users` CRUD issues 64-hex tokens with permission lists, optional `allowed_containers`, and per-target terminal policies. It returns public IDs for subsequent management. Management requires unrestricted container scope.
- **Flow and owners:** route → `authorize` ([`py/server.py`](py/server.py)) → `verify_token` ([`py/fortress/auth.py`](py/fortress/auth.py)) → `api_users.json`.
- **Constraints:** permission names are listed in [README Authentication](README.md#authentication); adding one requires README + `api-v1.yaml` updates.
- **Tests and gaps:** [`tests/test_auth_tokens.py`](tests/test_auth_tokens.py) covers expiry, scope, redaction, and public IDs. [`tests/test_migrations.py`](tests/test_migrations.py) covers legacy token migration. Expired records stay until deleted.

### Container lifecycle, access, and connectivity — Shipped

- **Behavior:** create/delete/start/stop/restart, snapshots, exec, logs, service probes, user/group management, external port access, container↔container TCP links, shared mounts, bulk `/containers/expose`.
- **Flow and owners:** [`py/fortress/api/containers.py`](py/fortress/api/containers.py) → [`py/fortress/containers.py`](py/fortress/containers.py) → `lxc`.
- **Tests:** image/create coverage and [`tests/test_container_routes.py`](tests/test_container_routes.py) for lifecycle, snapshot names, logs, exec audit redaction, two-endpoint scope checks, and port-exposure rollback.

### Domain routing and TLS — Shipped

- **Behavior:** nginx reverse proxy per domain with aliases/wildcards, conflict detection, manual or Let's Encrypt TLS (HTTP-01), `/routing/refresh` to re-resolve container IPs, `/tls/renew`. Renewal by domain checks the scope of the matching container and other managed containers using the certificate. Renewal by certificate name or for all certificates requires unrestricted scope. Named attempts write the certificate target and success/error to the SQLite register.
- **Flow and owners:** `add_domain_routing` ([`py/server.py`](py/server.py)) → [`py/fortress/routing.py`](py/fortress/routing.py) + [`py/fortress/tls.py`](py/fortress/tls.py) → `/etc/nginx`, `routes.json`.
- **Tests and gaps:** [`tests/test_routing.py`](tests/test_routing.py), [`tests/test_routing_schedule.py`](tests/test_routing_schedule.py), the permission matrix, and [`tests/test_tls_schedule.py`](tests/test_tls_schedule.py).

### Recipes (install blueprints) — Shipped

- **Behavior:** CRUD, seed (`lamp`), plan, apply (host or container, `dry_run`), versioned history, signed export/import, LAMP post-apply health checks, persisted health history with trends.
- **Flow and owners:** recipe routes ([`py/server.py`](py/server.py)) → [`py/fortress/recipes.py`](py/fortress/recipes.py) → package manager + `bash -lc` commands (in container via `lxc exec`).
- **Tests and gaps:** [`tests/test_recipes.py`](tests/test_recipes.py) and the permission matrix cover signing-key identifiers and opt-in health alerts. [`tests/test_webhooks.py`](tests/test_webhooks.py) covers alert delivery.

### Sites (PHP website lifecycle) — Shipped

- **Behavior:** site records bound to a container/docroot/runtime/DB/TLS/routing; deploy from archive, backup/rollback (files + DB dump), logs, health, service restart, php.ini overrides, PHP-FPM pool tuning, TLS status.
- **Flow and owners:** site routes + helpers in [`py/server.py`](py/server.py) → models in [`py/fortress/sites.py`](py/fortress/sites.py) → `lxc exec`, routing helpers.
- **Concurrency:** Site mutations lock the site across API threads and processes. Update and delete acquire site locks before the JSON store lock. Check container scope again after acquiring the locks. Each deploy, backup, and rollback that stages files uses a distinct container directory. Site rollback checks backup ownership before touching the container.
- **Rename:** the record's `id` always equals its store key. `_renamed_site_backups` moves `site_id` in the backup metadata before the host changes and restores it if the update fails. Backup IDs and archives keep their names because each database dump is stored as `<backup_id>.sql`. `_renamed_site_php_file` moves the php.ini and FPM pool files named after the site and keeps the originals under a `.saved` suffix that PHP ignores until the update succeeds. Add any new guest file named after the site to `_site_php_files_to_rename`. Tests: [`tests/test_site_recovery.py`](tests/test_site_recovery.py).
- **Recovery:** Deploy and rollback require an absolute document root below `/` without a final symlink or nested mounts. For DB-bearing rollback, checkpoint the site's dedicated local database before replacing its files. The database account must have a direct database-wide grant. Recover database and files independently after an import or restart failure. The site lock covers both checkpoints and recoveries. Keep staging after failed recovery and audit its path. Quiesce database writers before rollback. Side effects of deploy hooks outside the document root have separate recovery requirements.
- **Database credentials:** Use the recorded account for dump and restore. Suppress SQL, client arguments, and client stderr in route errors and argument previews. Site provisioning treats account strings as SQL data, escapes grant patterns, and honors the database and user creation flags. Rollback rejects system databases, remote bindings, shared recorded bindings, and mismatched database names in new backup metadata.
- **Permissions:** Deploys that read any host file require `sites_manage`, `sites_deploy_local` and unrestricted container scope. Git/HTTP(S) sources run inside the guest and their argument previews are omitted from the audit register.
- **TLS history:** Site detail and TLS status expose `tls_status.renewal_history` after the `sites_read` and container-scope checks. Lizard UI shows timestamped outcomes and request IDs for named Certbot attempts recorded by Fortress. History covers the current certificate and includes dry runs. Certbot timers and host-wide runs are tracked separately.
- **Tests:** [`tests/test_sites.py`](tests/test_sites.py), [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py), and [`tests/test_site_recovery.py`](tests/test_site_recovery.py) cover site records, permissions, serialization, TLS history, backup ownership and document-root recovery.

### Firewall and anti-DDoS — Shipped

- **Behavior:** open/close, status, rule inventory, diff, merge/replace apply with rollback IDs, rollback, DDoS policy with conn-limit caps and allowlists.
- **Flow and owners:** firewall routes ([`py/server.py`](py/server.py)) → [`py/fortress/firewall.py`](py/fortress/firewall.py) → `ufw`/`firewall-cmd`, `iptables`/`nft`.
- **Diagnostics:** `GET /firewall/status` includes `connlimit`. For an enabled TCP limit, each available backend reports the expected allowlist and cap rules as present, missing, or unknown when a read fails. nftables includes all matching handles. Lizard UI displays the report and the current backend preference.
- **Tests:** [`tests/test_firewall.py`](tests/test_firewall.py), permission matrix, and [`ui/tests/wizard_nav_resume_debug.test.js`](ui/tests/wizard_nav_resume_debug.test.js).

### Monitoring — Shipped

- **Behavior:** `/monitoring/resources` returns host and container metrics, threshold alerts, and rate anomalies against a persisted baseline. CPU rates use consecutive samples. Filter container telemetry, history, alerts, and anomalies by scope after recording the full sample. Lizard UI renders the API's nested metrics and signal messages. With unrestricted container scope it also shows the latest scheduled TLS outcome.
- **Owners:** [`py/fortress/monitoring.py`](py/fortress/monitoring.py). **Tests:** [`tests/test_monitoring.py`](tests/test_monitoring.py). The alert timer sends resource alerts, anomalies, and overdue host backups to the webhook.

### Encrypted backups and restore — Shipped

- **Behavior:** background `lxc export` and chunked encryption, scoped list/download, scoped stored archive verification/import, and privileged external upload/import. `backup verify` and `backup decrypt` work offline.
- **Owners:** [`py/server.py`](py/server.py), [`py/fortress/backups.py`](py/fortress/backups.py), [`fortress-cli.py`](fortress-cli.py).
- **Tests:** [`tests/test_backups.py`](tests/test_backups.py), [`tests/test_cli_crypto.py`](tests/test_cli_crypto.py). Legacy Fernet decryption still reads the whole archive.

### Migrations, system upgrade, update-reload — Shipped

- **Behavior:** migration status/plan/apply/rollback/ledger; `/system/upgrade` (packages + migrations, `dry_run` preflight; requires `migration_admin` and `package_manage` when updating packages); `/system/upgrade/history` (recent preflight and execution receipts from SQLite); `/system/update-reload` (git pull + migrations + restart).
- **Owners:** [`py/fortress/migrations.py`](py/fortress/migrations.py), [`py/server.py`](py/server.py), [`restart.sh`](restart.sh). **Tests:** [`tests/test_migrations.py`](tests/test_migrations.py), matrix.

### Terminal sessions — Shipped

- **Behavior:** PTY host/container shells over a WebSocket or polling HTTP (`/terminal/sessions*`), used by Lizard UI (xterm.js) and `fortress-cli terminal`.
- **Owners:** policy in [`py/server.py`](py/server.py), mechanics in [`py/fortress/terminal.py`](py/fortress/terminal.py). Opt-in recording lives in [`py/fortress/terminal_recording.py`](py/fortress/terminal_recording.py), with replay in the Terminal apps. **Gaps:** single-process only.

### SSH hosts and test VMs — Shipped

- **Behavior:** registries with provision/probe/saved states. VMs add QEMU/VirtualBox start/stop/status/snapshots. `GET /vms?include_validation=true` uses `check_vm_configuration` to report invalid stored settings without modifying the record or calling the hypervisor. VM Labs requests this report and lists flagged records first.
- **Recovery:** `POST /vms` with `use_existing_disk` requires `vm_manage` and `vm_import`. The explicit path must be a standalone, unencrypted QCOW2 disk under `FORTRESS_VM_ROOT`. Check the header before invoking `qemu-img check`. Register it stopped without creating a disk or persisting the request flag. The runtime directory may differ from the staged disk directory. On start, honor explicit accelerator options before enabling KVM automatically.
- **Owners:** [`py/fortress/hosts.py`](py/fortress/hosts.py), [`py/fortress/vms.py`](py/fortress/vms.py), [`py/fortress/remote.py`](py/fortress/remote.py), [`scripts/provision/`](scripts/provision/). **Tests:** [`tests/test_hosts_vms.py`](tests/test_hosts_vms.py), [`tests/test_qmp.py`](tests/test_qmp.py). Live QEMU snapshot smoke uses a disposable AlmaLinux 10.2 installer guest. **Gaps:** VirtualBox unit tests use mocks; SSH passwords still use `sshpass`.

### Lizard UI — Shipped

- **Behavior:** admin login (password policy, lockout, audit, optional TOTP), token sessions, app deck with wizards (keyboard/swipe step navigation, per-tab resume after refresh), image catalog, Settings (upgrade/update-reload, reorderable fast actions), Debug panel copy/export, Terminal apps, LAMP sub-apps for tagged containers (`user.lizard.stack=lamp`). Screenshots of each screen live in `docs/screenshots/` (README "Screenshots").
- **Owners:** [`ui/server.js`](ui/server.js), [`ui/public/js/app.js`](ui/public/js/app.js), [`ui/apps/`](ui/apps/).
- **Tests and gaps:** [`ui/tests/`](ui/tests/); Access Gates and Network support reviewed SSH/FTP gate, host port exposure, and TCP/UDP link operations. The Accounts sub-app lists local users and groups and reviews scoped account changes. The Recipes sub-app shows a scoped catalog, health history, and plan and apply receipts. The Packages app and sub-app show live installed package inventories. The Backups app and sub-app support real archive operations. [`app_manifests.test.js`](ui/tests/app_manifests.test.js) covers schema validation, reload, and browser rendering.

### Pitfall: forgetting container scope on a new route

- **Symptom / wrong assumption:** "the permission check is enough." A token limited to `web01` can then act on `db01`.
- **Cause and invariant:** scope is a separate check; `authorize(..., containers=...)` or `enforce_container_scope` is mandatory wherever a container name arrives in the path, body, query, *or a stored record* (e.g. `remove_domain_routing` checks the route's stored `container_name`).
- **Risk area:** any new route in [`py/server.py`](py/server.py) / [`py/fortress/api/containers.py`](py/fortress/api/containers.py).
- **Safe pattern / regression check:** add an out-of-scope token case to [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py).
- **Status:** recurring regression risk.

### Pitfall: adding a JSON store without schema registration

- **Symptom:** migrations report the store as unknown, upgrades never transform it.
- **Cause and invariant:** each store needs an entry in `MIGRATION_ENGINE` (server.py) *and* `schemas/<store>.json`.
- **Safe pattern / regression check:** add both plus a case in [`tests/test_migrations.py`](tests/test_migrations.py).
- **Status:** recurring regression risk. The firewall policy is registered. The UI admin store belongs to the separate UI service.

### Pitfall: partial host mutation without rollback

- **Symptom:** nginx, LXD devices, or firewall left half-configured after an error.
- **Cause and invariant:** mutate → verify → persist record; on failure restore the previous state before re-raising, and persist JSON only after the host change succeeded (as `add_domain_routing` does).
- **Safe pattern:** reuse `_apply_nginx_config`, `expose_ports`, and the `/containers/expose` firewall rollback loop.
- **Status:** fixed in `apply_firewall_rules`; regression risk elsewhere.

### Pitfall: tests touching the real host

- **Symptom:** tests fail on macOS/CI or modify `/var/lib/fortress`.
- **Cause and invariant:** server.py constants default to system paths and `run_command` executes real binaries. Tests MUST set `FORTRESS_LOG_PATH` / `FORTRESS_COMMAND_LOG_DB` before import, rewire module path globals after import, and `mock.patch` `run_command`/`subprocess`.
- **Safe pattern:** copy `setUp` from [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py).
- **Status:** regression risk.

### Pitfall: drifting duplicated definitions

- **Symptom:** UI shows recipes/services the API doesn't seed (or vice versa); docs list routes that don't exist.
- **Cause:** LAMP recipe definitions exist in server.py (`LAMP_RECIPE_BUNDLE`), recipes.py (`LAMP_STACK_EXPANSION`), and app.js (`RECIPE_CATALOG`, `FILEMANAGER_COMMAND`); routes are described in code, README, and `api-v1.yaml`.
- **Safe pattern:** change all copies in one commit; diff route registries against `api-v1.yaml` (command in [Validation](#build-run-debug-and-release)).
- **Status:** route drift is caught by `tests/test_api_spec.py`; LAMP definitions remain duplicated.

## Interface Ownership Map

- **HTTP API (authoritative registry: `@app.*` decorators in [`py/server.py`](py/server.py) and `@router.*` in [`py/fortress/api/containers.py`](py/fortress/api/containers.py)):**
  - [`py/fortress/api/containers.py`](py/fortress/api/containers.py): `/container/create`, `DELETE /containers/{name}` (legacy `DELETE /container/{name}`), `/containers/images/popular[/remove]`, `/access/external/{open,close}`, `GET /containers/{name}/accounts`, `/container/users/{create,password,groups}`, `DELETE /container/users`, `POST/DELETE /container/groups`, `/containers/{name}/proxies`, `/containers/{name}/mounts`, `/containers/connect/tcp[/remove]`, `/containers/connect/share[/remove]`, `/containers/expose`, `/containers/probe`, `/containers/{start,stop,restart}`, `/containers/snapshot`, `/containers/snapshots/restore`, `GET /containers/{name}/snapshots`, `DELETE /containers/{name}/snapshots/{snapshot_name}`, `/containers/exec`, `GET /containers/{name}/logs`.
  - [`py/server.py`](py/server.py): `/status`, `/monitoring/resources`, `/routing`, `/routing/add`, `/routing/refresh`, `DELETE /routing/{domain}`, `/tls/renew`, `/api-users[/{token}]`, `/terminal/sessions[/{id}[/output|/input|/resize|/stream]]`, `/terminal/recordings[/{id}/cast]`, `/firewall/{open,close,status,rules,rules/apply,rules/diff,rollback,ddos}`, `/packages/{installed,install,remove,update}`, `/system/upgrade`, `/system/upgrade/history`, `/system/update-reload`, `/vms*`, `/hosts*`, `/recipes`, `/recipes/{name}`, `/recipes/{seed,export,import,apply,plan,health-history}`, `/sites`, `/sites/{site_id}[/tls/status|/backups|/deploy|/backup|/rollback[/plan]|/recovery|/logs|/health|/services/restart]`, `/migrations/{status,plan,apply,rollback,ledger}`, `/backup/{container_name}`, `/backup/list`, `/backup/download/{filename}`, `/backup/restore/{filename}`, `/restore`.
  - Contract document: [`api-v1.yaml`](api-v1.yaml); request bodies and permissions: [README API Reference](README.md#api-reference).
- **CLI:** `build_parser` in [`fortress-cli.py`](fortress-cli.py) is the command registry.
- **Lizard UI HTTP (`/api/*`):** route registrations in [`ui/server.js`](ui/server.js) — `/api/admin/*` (UI-local admin), `/api/session`, `/api/health`, `/api/apps` (app graph), and proxies mirroring Fortress routes.
- **UI screens:** manifests in [`ui/apps/*/app.json`](ui/apps/); renderers `render*Preview`/`renderWizard` in [`ui/public/js/app.js`](ui/public/js/app.js).
- **Operator scripts:** [`run-server.sh`](run-server.sh), [`restart.sh`](restart.sh), [`run-client.sh`](run-client.sh), [`scripts/setup-service-user.sh`](scripts/setup-service-user.sh).

## Build, Run, Debug, and Release

Prerequisites: Linux host with `apt` or `dnf`/`yum`, LXD (`lxc`), nginx, ufw or firewalld, certbot, Python 3 with `venv`; Node.js + npm for the UI. Development of pure modules and tests works on macOS.

Python environment and tests use no root or host mutations. Archive round-trip tests on Linux use GNU tar and gzip.

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements-test.txt
```

```bash
.venv/bin/python -m unittest discover -s tests
```

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_permissions_matrix.py'
```

UI (from `ui/`; Puppeteer suites download Chromium on install and self-skip if unavailable):

```bash
cd ui && npm ci && npm test -- --test-concurrency=1
```

Regenerate README screenshots (demo API only; writes `docs/screenshots/*.webp`):

```bash
cd ui && npm run screenshots -- --offline-fonts
```

```bash
cd ui && UPDATE_VISUAL_BASELINES=1 npm test
```

Run the API on a server host (**root, mutates the host**, installs packages, writes `/etc/fortress/fortress.env`):

```bash
sudo ./run-server.sh --configure
```

```bash
sudo ./restart.sh --mode auto --no-pull
```

Run Lizard UI locally against a remote API (writes `ui/.env.local`; contacts the remote server):

```bash
./run-client.sh --server <host> --webui
```

```bash
cd ui && npm start
```

Debug/inspect: API log `FORTRESS_LOG_PATH` (default `/var/log/fortress.log`, falls back to stderr); audit register `sqlite3 /var/lib/fortress/command_log.db 'select * from command_log order by id desc limit 20;'`; update-reload output in `.update-reload.log`; UI debug responses gated by `FORTRESS_DEBUG` (default on; toggled by `run-server.sh --debug-enable|--debug-disable`).

Validation helpers for docs (run from repo root):

```bash
diff <(grep -hoE '@(app|router)\.(get|post|put|delete|websocket)\("[^"]+"' py/server.py py/fortress/api/containers.py | sed -E 's/.*\("//; s/"$//' | sort -u) <(grep -E '^  /' api-v1.yaml | sed 's/:$//; s/^ *//' | sort -u)
```

```bash
git diff --check
```

The [GitHub Actions workflow](.github/workflows/tests.yml) checks pinned Python 3.9, 3.10, and 3.12 installs, runs Chromium interaction tests, and compares README screenshots on pushes and pull requests targeting `main`. The full local UI command also checks the platform-specific screenshot hashes. The separate [LXD image catalog workflow](.github/workflows/lxd-images.yml) imports and removes a metadata-only image on an ephemeral LXD 5.21 runner and checks Fedora cloud discovery against the public remote.

Release: servers update via `git pull` (`/system/update-reload` or `restart.sh`), followed by `POST /migrations/apply` when schemas change.

## Test Ownership Map

- Auth, scope, audit redaction → [`tests/test_auth_audit.py`](tests/test_auth_audit.py)
- Token expiry, 401-vs-403 route matrix, concurrent `/api-users` writes → [`tests/test_auth_tokens.py`](tests/test_auth_tokens.py)
- SSH command building/validation, provision profiles, certbot wrappers → [`tests/test_remote_tls.py`](tests/test_remote_tls.py)
- Route permissions, scope on recipes/routing/sites/firewall/terminal/system → [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py)
- Container images and create → [`tests/test_container_images.py`](tests/test_container_images.py)
- Recipes (resolution, templating, versioning, bundles, LAMP targets) → [`tests/test_recipes.py`](tests/test_recipes.py)
- Routing configs and conflicts → [`tests/test_routing.py`](tests/test_routing.py)
- Firewall parsing and conn-limit ordering → [`tests/test_firewall.py`](tests/test_firewall.py)
- Package inventory parsing and permissions → [`tests/test_packages.py`](tests/test_packages.py), permission matrix
- Migrations, schema field coverage, `_legacy` promotion → [`tests/test_migrations.py`](tests/test_migrations.py)
- Container lifecycle, snapshots, exec, scope and connectivity → [`tests/test_container_routes.py`](tests/test_container_routes.py)
- Site models and site mutation serialization → [`tests/test_sites.py`](tests/test_sites.py), [`tests/test_permissions_matrix.py`](tests/test_permissions_matrix.py)
- Terminal helpers → [`tests/test_terminal.py`](tests/test_terminal.py)
- Terminal recording, redaction, suspicious commands, and recording routes → [`tests/test_terminal_recording.py`](tests/test_terminal_recording.py)
- Terminal streams, access changes while one is open, Ctrl-C, and CLI attach → [`tests/test_terminal_stream.py`](tests/test_terminal_stream.py)
- CLI credential formats, upgrade, and interrupted key rotation → [`tests/test_cli_credentials.py`](tests/test_cli_credentials.py)
- Update branch pinning and signature policy → [`tests/test_updates.py`](tests/test_updates.py)
- Alert webhook transitions, signing, and retries → [`tests/test_webhooks.py`](tests/test_webhooks.py)
- Alert state, durable queue, and the alert timer → [`tests/test_alerts.py`](tests/test_alerts.py)
- Audit export, collector confirmation, and register changes → [`tests/test_audit_export.py`](tests/test_audit_export.py)
- Unfinished site operations and database binding checks → [`tests/test_site_recovery.py`](tests/test_site_recovery.py)
- CLI crypto, terminal, and api-users expiry commands → [`tests/test_cli_crypto.py`](tests/test_cli_crypto.py), [`tests/test_cli_terminal.py`](tests/test_cli_terminal.py), [`tests/test_cli_api_users.py`](tests/test_cli_api_users.py)
- UI admin gate, proxying, rendering, visuals → [`ui/tests/`](ui/tests/)
- Wizard keyboard/swipe navigation and resume, Debug export, fast-action ordering → [`ui/tests/wizard_nav_resume_debug.test.js`](ui/tests/wizard_nav_resume_debug.test.js)
- Backup/restore routes and `/status` scoping → [`tests/test_backups.py`](tests/test_backups.py)
- Host backup command construction, failure status and private restore staging → [`tests/test_host_recovery.py`](tests/test_host_recovery.py)
- JSON storage atomicity/locking → [`tests/test_storage.py`](tests/test_storage.py)
- Route registry ↔ `api-v1.yaml` parity and `$ref` resolution → [`tests/test_api_spec.py`](tests/test_api_spec.py)
- Monitoring helpers, alerts, anomaly detection, history persistence → [`tests/test_monitoring.py`](tests/test_monitoring.py)
- Hosts/VMs lifecycle, VM input allowlists, re-entrant store lock, host/VM/recipe route locking → [`tests/test_hosts_vms.py`](tests/test_hosts_vms.py)
- **Live integration:** [Image catalog smoke test](tests/integration/lxd_image_catalog.py); separate from the mocked unit suite. Uses a disposable x86-64 runner and the public Fedora image catalog.

## Data, Security, Privacy, and Compatibility Boundaries

- **Canonical data:** JSON stores and SQLite audit DB under `/var/lib/fortress`, nginx files, LXD state. `schemas/` defines shape; it is not data. Monitoring history and recipe health history are derived/trimmed.
- **Secrets:** `FORTRESS_API_KEY`, `FORTRESS_BACKUP_PASSWORD`, and `FORTRESS_RECIPE_BUNDLE_SIGNING_KEY(S)` come from env (`/etc/fortress/fortress.env`). SSH and site database passwords are stored in plaintext JSON on the API host. The live v3 API user store holds delegated-token verifiers. Omit credentials from audit entries and redact secrets in resource views (`sanitize_host_record`, `sanitize_vm_record`, `sanitize_site_record`).
- **CLI secrets:** RSA-encrypted under `~/.fortress-cli`; never print them except via explicit `--show-passphrase`.
- **UI:** admin passwords hashed with PBKDF2-SHA256 (200k iterations, per-user salt); tokens kept server-side only; `FORTRESS_UI_COOKIE_SECURE=1` when served over HTTPS.
- **Trust levels:** containers, remote hosts, uploaded archives/backups, and imported recipe bundles are untrusted. Validate names with the module regexes (`HOST_NAME_PATTERN`, `VM_NAME_PATTERN`, `SITE_NAME_PATTERN`, `RECIPE_NAME_PATTERN`, `validate_domain`, `validate_port`) before they reach commands or paths.
- **Compatibility:** stored JSON shapes evolve only through `schemas/` + migrations (aliases for renames). Backup encryption (`get_fernet_key`) and bundle digest format are compatibility contracts. The API has no versioned prefix; route removals break the CLI and UI.
- **Backup/restore:** new backups require a configured non-placeholder `FORTRESS_BACKUP_PASSWORD`. Keep historical passwords and off-host repository credentials in offline custody. A host recovery stages files for operator review and needs separate LXD configuration/volume and OS recovery plans.

## Current Status and Known Gaps

### Shipped

- All features listed under [Features](#features-and-recurring-development-pitfalls) marked Shipped, verified against route registrations and modules at this revision.

### Experimental / Scaffold

- `run-server.sh` SSH hardening and relocation prompts — interactive, untested.
- [`tests/scripts/agent-viewport.js`](tests/scripts/agent-viewport.js) — helper library, not wired into any suite.

### Known Gaps

- **Legacy restore memory:** v1 Fernet decryption holds the whole archive in memory. Set `FORTRESS_RESTORE_MAX_BYTES` and configure a proxy body limit for uploads.
- **Audit coverage:** the register covers the API and commands run through the shared wrapper. Host and guest system events reach the collector only where the operator sets up [audit log delivery](README.md#audit-log-delivery). The host cannot notice changes to events it exported earlier, except the last one.
- **Auth:** expired tokens are rejected and stay in the store until removed. Legacy stores and pre-v3 backups may still contain plaintext credentials.
- **VM privilege:** `qemu_binary`/`extra_args`/`bridge_name`/paths are now allowlisted, but `vm_manage` still runs QEMU/VirtualBox as the API user and can attach any `.iso` path to a guest; grant it to trusted operators only.
- **Concurrency:** API users, routes, recipe health history, and monitoring history use `update_json`. Recipes and site creation use `_holds_store_lock`. Site deploy, backup, rollback, update, delete, and restart use `_site_mutation`. Hosts and VMs use `_locked_store_operation` and merge provision/probe results through `_long_store_operation`. Terminal sessions and UI sessions are in-process memory.
- **Visual baselines:** screenshot hashes depend on the browser and platform. Tests select a macOS arm64 variant where available and retain the default hashes for other environments.
- **Dependencies:** Python 3.9 and 3.10 select compatible releases where package support has changed. Some legacy pins lack upstream security fixes. Use a maintained interpreter such as Python 3.12 for production. Enumerate routes via `app.openapi()` because FastAPI versions represent included routers differently. Code still uses Pydantic v1-style `.dict()`.
- **LXD coverage:** The CI smoke test covers image discovery only. Live container, storage, and networking workflows still require the QEMU lab.

### Near-Term Priorities

Detailed sequencing lives in [`ROADMAP.md`](ROADMAP.md). Highest-leverage next steps:

1. Close the remaining Known Gaps above (tracked in ROADMAP Path 11).
2. Path 11: retire the legacy Python dependency group after updating the affected launch environments.
3. Path 10.5: keep schema coverage current as more JSON stores are adopted.

## Task Start and Handoff Checklist

1. Read this file fully; run `git status` and preserve unrelated changes.
2. Locate the owning file subsection and its tests above; read the relevant README endpoint section and ROADMAP Path.
3. Verify any claim here against the code before relying on it; fix this file if it is wrong.
4. For route work: `authorize` with the narrowest permission, container scope, `audit_api` on success and error, sanitized details, rollback on partial failure.
5. For persisted-shape work: update `schemas/` + `MIGRATION_ENGINE` + migration tests.
6. Add focused tests that mock host commands; run `.venv/bin/python -m unittest discover -s tests` (and `cd ui && npm test` for UI changes). Report what was not run.
7. Update this file, `README.md`, `api-v1.yaml`, and `ROADMAP.md` (`Done:`/`Next:`) in the same change; run the route-diff helper and `git diff --check`.
