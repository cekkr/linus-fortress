# Roadmap

Security posture: assume capable attackers and prioritize least privilege, auditability, and safe rollback paths.

## Production readiness checklist (current)
- [x] WebUI admin bootstrap form with password policy enforcement and gated sessions.
- [x] Package/firewall support for Ubuntu + AlmaLinux (apt/dnf/yum + ufw/firewalld).
- [x] Let's Encrypt automation (HTTP-01 via certbot) for routes and sites, with ACME challenge location in nginx configs.
- [x] Routing conflict detection across primary/alias/wildcard domains with 409 responses.
- [x] System upgrade endpoint (package updates + migrations) with dry-run planning.
- [x] Scheduled TLS renewals via an opt-in systemd timer, with failure alerts in Lizard UI Monitoring and systemd.
- [x] DNS-01 wildcard support for Let's Encrypt on routes and sites, with operator-selected Certbot plugins and a separate permission.
- [x] Issue and renew a DNS-01 certificate against an ACME test server.
- [x] WebUI surfaces site TLS certificate status and recent named renewal outcomes.

## Path 1: Core auth and storage modularization (short term)
- Done: Extract auth/token utilities into `py/fortress/auth.py`.
- Done: Extract storage helpers into `py/fortress/storage.py`.
- Done: Keep `py/server.py` focused on route wiring and orchestration.

## Path 2: Monitoring baseline and anomaly detection (short term)
- Done: Persist historical resource snapshots for hosts and containers.
- Done: Compare new samples against baselines to flag rate-based anomalies (CPU deltas, network spikes).
- Done: Expose anomaly thresholds and history retention controls via API parameters or config.

## Path 3: Audit and scope enforcement tests (short term)
- Done: Add unit tests for container scope enforcement rules.
- Done: Add unit tests for audit logging behavior (mock LXC subprocess calls).
- Done: Record request outcomes including authorization failures, with request IDs linking route activity, shared subprocess outcomes and background container backups. Upgrade the existing SQLite register in place.
- Done: Copy the audit register to the systemd journal from an opt-in timer, send it with the operating system's audit events to a separate collector over mutual TLS, and report what the collector confirmed in Monitoring and through the alert webhook. Notice a truncated or changed register and export it again under a new ID.
- Done: Validate delivery on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing, including a collector outage, a wiped register, clients without a valid certificate, a booted container with its own certificate, and a flooded source that leaves another source's history intact.
- Next: Test the collector and uploader setup on Debian and Ubuntu, and with a real LXD guest.

## Path 4: Integration tests and permission matrix (mid term)
- Done: Add route-level integration tests for recipes/system-upgrade flows with delegated-token permission matrix coverage.
- Done: Validate container-scope enforcement during recipe applies (`allowed_containers` checks).
- Done: Expand integration coverage to routing/sites/firewall endpoint sequences with fixture-backed state setup.
- Done: Delegated-token expiry (`ttl_seconds`/`expires_at` on create/update, `expired` flag in listings, CLI `api-users create --ttl` / `api-users expire`) and a 401 (missing/unknown/expired credential, with `WWW-Authenticate`) vs 403 (insufficient permission/scope) split, with a route-level status matrix in `tests/test_auth_tokens.py`.
- Done: Lizard UI preserves the expiry reason when prompting for credentials and keeps requests denied with 403 in the operation view.
- Done: Show the current delegated token's expiry in Settings. Authorized operators can review masked token summaries with expired entries first. Verify permission checks and expiry refresh after a token update through desktop and phone Chromium against the AlmaLinux 10.2 QEMU guest.
- Done: List public delegated-token IDs in Settings and show the inventory request ID. Require unrestricted scope for credential administration and cover the 401 and 403 boundaries in the API and UI tests.

## Path 5: Recipes lifecycle management (mid term)
- Done: Add export/import bundles for recipes.
- Done: Track semantic versions and change history for recipe updates.
- Done: Add signed/verified recipe bundles (checksum + optional HMAC signature) before import.
- Done: Add key rotation support (active + previous signing keys) for bundle signature verification.
- Done: Include optional public key labels in signed exports. Imports report and audit the local label of the key that verified the signature. Verify active and retired key labels on the AlmaLinux 10.2 QEMU guest.

## Path 6: External server cloning and migration (mid term)
- Add a secure "clone external server" workflow using FTP/SFTP and database credentials (MySQL, MongoDB, etc.).
- Support read-only migrations, dry-run planning, and checksums to validate transferred assets.
- Store credentials securely and redact them from logs; enforce TLS and least-privilege roles.
- Provide rollback and cleanup steps for partially applied migrations.

## Path 7: Shared hosting routing (short term)
- Done: Support multi-domain routes and wildcard server names for routing entries.
- Done: Add `/routing/refresh` to rebuild nginx configs when container IPs drift.
- Done: Add automatic TLS issuance/renewal (Let's Encrypt) for routing entries.
- Done: Add an opt-in persistent systemd timer for Certbot renewal, validate and reload nginx after each run, and report the latest outcome in Lizard UI Monitoring with its audit run ID.
- Done: Install AlmaLinux 10.2 x86_64 from the minimal ISO in QEMU and boot with SELinux enforcing. Verify the systemd timer, nginx configuration rejection, Certbot lock contention, and matching audit run IDs through desktop and phone Chromium. The browser lab uses an empty LXD inventory fixture.
- Done: Issue and renew wildcard DNS-01 certificates for a route and a site on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing. Use Certbot 4.2 with the rfc2136 plugin, BIND with TSIG updates, and the Pebble ACME test server, and compare the certificate nginx serves with the one on disk.
- Done: Reload nginx after `POST /tls/renew`, skip Certbot's random delay of up to eight minutes, audit every failed `POST /routing/add`, and hold the routes lock again while a site changes its nginx configuration.
- Done: Refresh enabled generated nginx upstreams with an opt-in systemd timer. Require explicitly approved LXD networks, keep working addresses and custom configurations, and restore previous configs on nginx failure.
- Done: Require scope for both targets when replacing a domain. Serialize routing writes and preserve untouched entries when a manual refresh fails partway through.
- Done: Validate the timer with real nginx on AlmaLinux 10.2 x86_64 under QEMU and SELinux enforcing. Use an LXD inventory fixture to test a live address change, an out-of-network address, nginx rejection and recovery, and unchanged custom and disabled files.
- Done: Verify the managed `sites-enabled` include during RPM bootstrap. Install it through nginx's HTTP configuration and roll back if verification or reload fails. Verify that real nginx on AlmaLinux 10.2 QEMU with SELinux enforcing rejects a broken route, then serves an extensionless managed route after recovery.

## Path 8: Lizard UI (app-based web manager) (short term)
- Done: Add UI auth flow with server-side sessions backed by delegated tokens (no tokens in the browser).
- Done: Wire Routing, Recipes, Host Packages, Hosts, Firewall, Monitoring, and VM list views with live API calls and wizards.
- Done: Expand container actions with start/stop/restart, snapshot create/list/restore/delete, exec/logs, and port exposure flows (user/group management still pending).
- Done: Move wizards from the right sidebar into a full-stage horizontal slide flow, with the sidebar reused for current-operation context.
- Done: Add a live image catalog panel on the Containers page with remote filters and direct LXD availability refresh.
- Done: Add a dedicated Settings app for global operations and a customizable fast-actions horizontal menu.
- Done: Add a destination and confirmation wizard for stored container restores. The Backups app lists, verifies, downloads, and restores accessible archives even when the source container has been removed. The per-container view also queues exports and shows request IDs.
- Done: Add searchable and paginated dpkg/RPM inventories to the host and container Packages views and CLI. Require `package_read` and enforce host and container scope in the API.
- Done: Verify host RPM package versions, search, and paging on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing. Check the delegated CLI and desktop Chromium against the live RPM database. Use a dpkg/LXD fixture for the scoped container flow in phone Chromium.
- Done: Wire the container Recipes catalog and health history to a fixed-target plan review and apply workflow. Show audit request IDs, require fresh review after resume, and require unrestricted scope for host recipe operations.
- Done: Validate scoped recipe catalog and apply access on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing. Match desktop preview and phone apply receipts to SQLite and verify execution counts with an LXD transport fixture.
- Done: Wire Access Gates to scoped SSH/FTP open and close actions. In Network, review host port exposure and TCP/UDP link creation and removal with the source container fixed. Default new listeners to loopback and display audited request IDs.
- Done: Validate the Access Gates and Network flows in desktop and phone Chromium against Fortress on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing. Match five successful operations and two permission or scope denials to SQLite request IDs. Use a stateful LXD device fixture.
- Done: Show configured LXD proxy devices in the container Network app and CLI, including profile inheritance and listener placement. Require `connectivity_read` and container scope, omit Unix socket paths, and show request IDs for inventory reads.
- Done: Reinstall AlmaLinux 10.2 x86_64 from the minimal ISO in QEMU and validate the proxy inventory with SELinux enforcing and LXD 5.21.10. Verify the delegated CLI and desktop and phone Chromium, including refresh, permission and scope denials, and matching SQLite request IDs.
- Done: Add a scoped Accounts app and CLI inventory for local users and groups in running containers. Review account changes in Lizard UI and show audit request IDs. Stream passwords to the guest on stdin and serialize account changes per container.
- Done: Resolve the collision between account deletion paths and the singular container deletion route. Use the plural route for whole-container deletion, including containers named `users` and `groups`.
- Done: Validate Accounts on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing and LXD 5.21.10. Exercise all six account changes in desktop and phone Chromium, match eight operation and denial request IDs in SQLite, and verify password failure recovery and home retention in a running Ubuntu container.
- Done: List managed shared mounts in Container Network and the CLI. Review attachments to the selected container and optional peers, and detach without removing host files. Scope inventory reads, restrict writes to unrestricted credentials, and show audit request IDs.
- Done: Validate managed mounts on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing and LXD 5.21.10. Verify shared file access in two running Ubuntu containers, detach from phone Chromium, check the scoped CLI, match browser request IDs in SQLite, and verify rollback after LXD rejects a later attachment.
- Done: Manage saved LXD image presets in Settings, inspect availability, and refresh the latest Ubuntu LTS alias. Validate the browser controls and unrestricted-scope write requirement against the AlmaLinux 10.2 QEMU API with a fixture for LXD remotes.
- Done: Render live host and container metrics, CPU history, threshold alerts, and anomaly details in Monitoring. Filter current and historical container telemetry by token scope, and clear the browser snapshot on sign-out. Validate the dashboard in desktop and phone Chromium against the AlmaLinux QEMU API with live host metrics and an LXD inventory fixture.
- Done: Define the v1 `ui/apps` manifest schema and validate app IDs, scope, and hierarchy. Reload changes on Sync and keep the last valid deck when a manifest is invalid. Verify both behaviors in desktop and phone Chromium against the AlmaLinux 10.2 QEMU guest.
- LAMP module: add opt-in auto-probe toggle, hardening for the file manager credentials flow, and routing wizard validation hints.
- Done: Add keyboard + touch navigation for wizard step transitions (← / → outside form fields, horizontal swipe on the wizard viewport); gestures never submit the final step.
- Done: Add an inline wizard step summary/history strip with breadcrumb quick-jump so users can navigate back to Home/sections and prior wizard steps without losing context.
- Done: Persist wizard progress markers per active flow (sessionStorage, sensitive fields dropped, 12 h expiry) with a Resume/Discard banner after page refresh.
- Done: Add drag/drop (and ↑/↓ button) ordering for the fast-actions menu in Settings.
- Done: Save, switch, and remove named fast-action profiles in Settings. Preserve the legacy selection and order as the default profile.
- Done: Rerun the dry-run preflight when resuming System Upgrade past Scope. Restore saved Execute progress at Backups with fresh confirmation, and allow a retry from Scope after preflight failure.
- Done: Refresh the public LXD simplestream cache in the background on demand. Show health, age, product count and request ID in Containers and Settings. Resolve Ubuntu 26.04 LTS and Debian 13 stable, require exact LXD cloud aliases and clear catalog data on access loss.
- Done: Validate on a fresh AlmaLinux 10.2 x86_64 QEMU installation with SELinux enforcing. Fetch the live HTTPS index and use controlled index responses and an LXD command fixture to check redirect rejection, cached fallback, recovery, scoped access and SQLite request IDs in desktop and phone Chromium.
- Next: Review the alias maps when Ubuntu publishes a new LTS or Debian promotes a new stable release. Keep testing releases out of automatic stable selection.
- Done: Rework app navigation cards into an app-store model where icon click opens directly and title/description toggles an animated more-info panel with deep actions + Open CTA.
- Done: Align app deck UX closer to legacy Lizard: fixed-height rectangular app buttons, row-level dark-fiber more-info expansion, and active-button bottom-extension animation without resizing sibling cards.
- Done: Add stage-level app-home fallbacks for leaf/fullscreen app views so opening main apps without child cards never renders a blank stage.
- Done: Add richer per-item app-home actions for main ops (route refresh/delete, site deploy/backup, VM start/stop/snapshot).
- Done: Show the scheduled upstream refresh status and run ID in Routing Home and wrap long domain names. Check the receipt and scoped visibility in desktop and phone Chromium against the AlmaLinux QEMU guest.
- Done: VM Labs can create live QEMU snapshots, display saved snapshots, and confirm restore and deletion. Puppeteer verifies the wizard and session proxy, including cancellation and refresh after mutations.
- Done: Add Puppeteer-based visual regression coverage for all top-level app homes using deterministic screenshot hashes.
- Done: Add Puppeteer interaction coverage for app-card bridge open/close sequencing, row-edge alignment, and sibling non-interference during collapse.
- Done: Rework bridge/tab/panel animation geometry to use live card coordinates + shared background width/offset variables so the expanded app card, bridge, and info area render as one continuous unibody surface.
- Done: Add create-container wizard step validation (name/image/resources) with unavailable-image blocking and inline debug visibility from image catalog metadata.
- Done: Ensure Check Update + Reload triggers browser reload after successful API completion and cover it with Puppeteer automation.
- Done: Improve browser-side debugging by surfacing backend fortress-status errors (including LXD endpoint mismatch hints) in the Debug panel/event log.
- Done: Harden container image availability discovery for older LXD CLIs by retrying `lxc image list` without `--limit` when unsupported.
- Done: Add copy/export controls for debug payloads in the UI Debug panel (copy latest/all, JSON export with key redaction, last 20 errors, clear).
- Done: Add `npm run screenshots` (`ui/scripts/capture-screenshots.mjs` + read-only demo API) that captures key Lizard UI screens into `docs/screenshots/`, plus a README Screenshots section.
- Done: Fix phone-width horizontal overflow (single grid column is now `minmax(0, 1fr)`) and inactive sites being counted/rendered as active.
- Done: Capture the README views with offline fonts in CI, flag missing images, dimension changes, and large visual diffs, and upload fresh images on failure. Clear open dialogs between captures and refresh stale README images.
- Done: Escape wizard input values, option labels, textarea contents, and summary text. Puppeteer verifies quoted names and literal markup, and recipe parameter blocks are excluded from saved progress.
- Done: Keep the focus and text position in a wizard field when a background refresh redraws the wizard.
- Done: Check app-card bridge and tab alignment with Puppeteer at desktop, tablet, and phone widths.
- Done: Add per-VM status checks, disk and ISO boot choices, and confirmed stops to VM Labs. Show request IDs, hide write controls from viewers and clear VM data on sign-out. Verify the controls and cancellation in Chromium at phone width.
- Next: Continue expanding route and site quick controls, container sub-app homes, and visual regression coverage for stage rendering.
- Done: Verify the real-LXD image catalog workflow on GitHub Actions. The local image metadata and Fedora cloud alias checks passed on main.
- Done: Add read-only, on-demand site health receipts in Sites Home and the site inspector, with per-check outcomes and request IDs.
- Done: Preview site rollback impact in the CLI and Lizard before replacing live files. Bind the reviewed target, archive revision and restart options to the restore; return to review if anything changed.
- Done: Add xterm.js Terminal app (host + recursive container sub-app) backed by server-side `/terminal/sessions*` APIs with delegated-token scope checks and OS-user mapping policies.
- Done: Record terminal sessions on request, per token or for the whole host. Recordings are redacted, limited in size and age, readable with `terminal_recording_read`, and their hashes are kept in the audit register. Replay them in the Terminal apps or the CLI. Suspicious commands raise audited alerts and webhook events. Checked on AlmaLinux 10.2 with SELinux enforcing.
- Next: Test recording, streaming, and resizing in a shell inside a real LXD container. The AlmaLinux checks used a stand-in for `lxc`.
- Done: Add a WebSocket transport for terminal streams, with polling as the fallback. Access is checked again while a stream is open, and recorded sessions stay fully recorded. The CLI can attach a terminal with `terminal attach`.
- Done: Give terminal shells a controlling terminal, so Ctrl-C, job control, and resizes reach the running command on Linux.

## Path 9: Bootstrap and run tooling (short term)
- Done: Document `run-server.sh` usage and supported distro assumptions (apt/dnf, LXD availability).
- Done: Add a least-privilege sudoers template + service-user setup for running without full root.
- Done: Ensure `run-server.sh` installs missing OS packages on subsequent runs, supports AlmaLinux snap-based LXD installs, and offers optional SSH hardening prompts.
- Done: Auto-heal LXD bootstrap in scripts (`lxd init --auto`, storage-pool detection, and default profile root disk device/pool assignment) to prevent `Failed getting root disk` container-launch errors.
- Done: Add `run-client.sh` helper for CLI/WebUI connection setup against remote APIs.
- Done: Add first-run delegated token prompts (server + client) with copy/paste helpers for UI/CLI bootstrap.
- Done: On a freshly installed AlmaLinux 10.2 QEMU guest, initialize LXD 5.21.9 and verify the normal Lizard UI delegated-token sign-in with SELinux enforcing. Use signed snapd RPMs from the 10.2 EPEL stream because the newer policy from the default EPEL stream failed to load.
- Done: Report the detected AlmaLinux minor release when Snap reports a SquashFS mount failure and the SELinux policy is missing. Keep Snap's exit status and direct the operator to matching signed EPEL packages.
- Done: Version the CLI's stored credential format, read older values, and add `credentials status`, `upgrade`, and `rotate`. An interrupted key rotation is completed or undone by the next command.

## Path 10: Production HTTP hosting readiness (near term)
### Path 10.1: Firewall management + anti-DDoS
Milestones:
- Normalize firewall drivers (ufw + firewalld) behind a single policy/rules model with rule inventory and diff support.
- Add WebUI + CLI flows for opening/closing/listing ports, including the WebUI/API listener.
- Add anti-DDoS profiles (rate limits, connection caps, ban lists) with safe rollback and alert hooks.

Acceptance criteria:
- API supports open/close/list/status for host firewall rules with parity across ufw/firewalld, including CIDR allowlists.
- Rule changes are idempotent, auditable, and revert on partial failure.
- Anti-DDoS policies can be enabled/disabled per host with visible effective rules and rollback history.
- WebUI exposes a minimal firewall dashboard and the CLI includes one-command rule operations.
Done:
- Add conn-limit enforcement via iptables when available.
- Add nftables conn-limit fallback with allowlist-aware ordering for anti-DDoS profiles.
- Revert already-applied rules when a later rule in `/firewall/rules/apply` fails (structured 500 + error audit).
- Expose connection-limit backend preference, live rule presence, and matching nftables handles in the firewall API and Lizard UI. Cover permission enforcement, unreadable rules, and status rendering.
- Install AlmaLinux 10.2 x86_64 from its minimal ISO onto a fresh QEMU disk and boot from the installed system. Verify the connection-limit allowlist and cap against real firewalld and nftables, remove the cap to check drift reporting, and confirm the result and request ID in Chromium at desktop and phone widths.

### Path 10.2: LAMP recipes (container-ready)
Milestones:
- Ship a curated LAMP recipe set (Apache + PHP-FPM + MariaDB/MySQL) with dependency wiring and parameter templates.
- Add recipe health checks (service status, ports, config validity) and idempotent re-apply behavior.
- Provide CLI/WebUI helpers to apply LAMP recipes with version parameters (PHP version, DB engine).

Acceptance criteria:
- A fresh container can be turned into a working LAMP stack via a single recipe apply.
- Reapplying recipes is safe (no duplicate users/config, services remain stable).
- Recipe parameters support PHP version selection, DB root password bootstrap, and optional app user creation.
- Success/failure returns a deterministic plan and a post-apply service probe report.
Done:
- LAMP recipes accept `php_version`, `db_root_password`, `db_name`, `db_user`, and `db_password` parameters for PHP/DB bootstrapping.
- `/recipes/apply` now appends LAMP-aware `probe.health_checks` with service/process checks, port probes, and config validations.
- Lizard UI recipe apply flow now surfaces `probe.health_checks` with pass/fail/skipped severity badges and check summaries.
- Add persisted recipe health history storage (`/var/lib/fortress/recipe_health_history.json`) and `/recipes/health-history` trend endpoint.
- Surface recipe health history trend cards in Lizard UI (run totals, pass rate, failure trend sparkline, recent runs).
- Add opt-in recipe health failure streak alerts in Monitoring. Apply recipe permissions and container scope, and show failures per recipe and container. Verify scoped alert display in Chromium against the AlmaLinux QEMU API.
- Send optional signed webhooks when a recipe health failure streak starts and when it clears, with bounded retries and audited outcomes.
- Send resource alerts, anomalies, and overdue host backups to the webhook from an opt-in systemd timer with operator-set thresholds. Keep undelivered alerts in a migration-managed queue with stable delivery IDs across API restarts, and show the queue in Monitoring.
- Validate the alert timer on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing. Queue alerts while the receiver is down and send them after an API restart, keep container alerts open while LXD is unreadable, and match signatures, delivery IDs, and audit request IDs. Use an LXD inventory fixture.

### Path 10.3: WebUI admin authentication hardening
Milestones:
- Introduce a dedicated admin identity store with strong password hashing and policy enforcement.
- Add lockout, throttling, and audit logging for failed logins; expose audit views to admins.
- Optional second factor (TOTP) and recovery flow if feasible without UI bloat.

Acceptance criteria:
- WebUI requires admin login even when the API is reachable; no direct access to privileged pages without a session.
- Password policy (length, complexity, rotation hints) is enforced and configurable.
- Failed login attempts are rate-limited and recorded in the audit log with source IP and user agent.
- Admin sessions can be revoked and have explicit TTLs.
Done:
- Add optional TOTP MFA enrollment and verification for admin accounts.
- Manage TOTP and one-time recovery codes in Lizard UI Settings. Support replacing a lost authenticator with a password and an unused recovery code, and let another TOTP-enabled admin reset MFA with fresh proof. Revoke affected sessions and audit the change.
- Serialize UI admin-store writes and publish them atomically. Cover concurrent code use, replay after restart, lockout, malformed-store redaction, and bootstrap and session safeguards.
- Verify desktop enrollment and phone recovery, code replacement, and MFA reset on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing. Use the real Fortress API and scoped LXD inventory.
- Show active sessions and recent admin audit events in Lizard UI Settings. Let an admin sign out their other sessions and retain the current session. Bind delegated UI token sessions to the exact admin session when the gate is enabled. Cover expiry, account isolation, audit redaction, and sign-out in API and browser tests.
- Validate Admin activity in desktop and phone Chromium against the installed AlmaLinux 10.2 x86_64 QEMU guest with SELinux enforcing and LXD 5.21.10. Verify that phone sign-out ends the desktop admin and delegated sessions while keeping the phone and a peer admin active. Check the revocation and failed sign-in in the UI audit log and correlate the scoped Fortress status request in SQLite.
- Let admins sign out one other session from Settings, retain bulk sign-out, and audit the outcome. Keep session references separate from cookie credentials, reject references outside the acting admin's other sessions, and end the paired delegated session. Cover concurrent revocation and phone confirmation.
- Check browser request metadata before processing Lizard UI API writes, including bootstrap and sign-out. Serve UI API responses with `Cache-Control: no-store`. Cover same-origin writes, rejected browser metadata, and the CORS preflight boundary in the UI tests.
- Install and boot AlmaLinux 10.2 x86_64 from the minimal ISO under QEMU with SELinux enforcing. Verify scoped inventory, single-session sign-out, surviving sessions, and audit outcomes in desktop and phone Chromium against the guest's Fortress and Lizard UI services. Use a scoped LXD inventory fixture and match a browser scope denial to its SQLite request ID.

### Path 10.4: Website lifecycle management for PHP sites
Milestones:
- Define a first-class website model (domain(s), container, docroot, runtime, TLS, DB bindings).
- Add create/deploy/update/backup/rollback/logs/health endpoints plus WebUI flows.
- Provide PHP runtime controls (FPM pools, php.ini overrides), log tailing, and config validation checks.

Acceptance criteria:
- A site can be created, bound to routing, deployed, and verified via health check in one workflow.
- Backups and rollbacks are one-click and leave the site in a consistent state.
- Logs (web + PHP-FPM) are retrievable via API with bounded output and permissions.
- Routing, TLS, and service restarts are coordinated and rollback-safe.
Done:
- Add Let's Encrypt automation to site TLS workflows.
- Support php.ini override injection during site updates.
- Carry the site ID, existing backups, and PHP settings files over when a site is renamed, and restore the backups and files if the update fails.
- Show failed service restarts in the Lizard UI wizard and preserve structured site operation error messages from Fortress.
- Show per-certificate TLS renewal history in Lizard UI. Record successful and failed named Certbot attempts in the audit register with request IDs and dry-run flags. Enforce container scope when renewing by domain.
- Validate TLS history on AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing. Check a current certificate and a failed dry run with real Certbot, then match the audit request IDs to the Sites preview in desktop and phone Chromium.
Progress:
- WebUI surfaces per-site routing/TLS/runtime/database details and backup lists with rollback triggers.
- Add TLS status/renewal state in WebUI (`tls_status` + `/sites/{site_id}/tls/status`).
- Add PHP-FPM pool tuning during site updates (runtime `fpm_pool` controls in API + WebUI wizard).

### Path 10.5: Auto-upgrade + migrations
Milestones:
- Add a schema registry for all JSON-backed stores with versioned definitions and default/alias metadata.
- Implement a patch ledger and migration runner (plan/apply/rollback) with dry-run support.
- Provide CLI/WebUI upgrade workflows with preflight checks and backup verification.

Acceptance criteria:
- Every JSON store carries a schema version and can be migrated forward in a dry-run that reports all changes.
- Applying a migration creates a backup and writes a patch ledger entry with checksums and timestamps.
- Rollback restores from the last known-good backup and replays integrity checks before unblocking the API.
Next:
Done: Add `/system/upgrade` API + CLI hook for package updates and migrations.
Done: Add WebUI upgrade wizard with preflight checks and backup confirmation.
Done: Add `/system/update-reload` API + CLI/WebUI action to pull git updates, run migrations if needed, and restart API/UI via `restart.sh`.
Done: Auto-stash/restore local changes in `/system/update-reload` (default enabled) to avoid dirty-tree failures in Settings/CLI update flows.
Done:
- Extend schema coverage to monitoring history.
- Extend schema coverage to container image presets (`/var/lib/fortress/container_images.json`).
- Register the saved firewall DDoS policy as a v1 object store. Test plan, backup, apply, and rollback, preserve unknown fields, and block rollback if the policy changed after migration. Verify the migration and its permission checks with a temporary policy file on AlmaLinux 10.2 under QEMU.
- Show the ten latest System Upgrade preflight and execution outcomes in Lizard UI Settings and the CLI. Use the SQLite audit register, include request IDs, and limit access to unrestricted credentials with `upgrade_history_read`.
- On AlmaLinux 10.2 x86_64 under QEMU with SELinux enforcing, verify DNF preflight, migration execution and lock failure, matching SQLite request IDs in the CLI and desktop and phone Chromium, and scoped access denial. The UI lab uses an empty LXD inventory fixture.
- Pin the update branch and require an SSH signature on the fetched commit when the operator sets a policy. Apply the same policy in update-reload and `restart.sh`, and keep the settings when `run-server.sh --configure` rewrites the environment file.
Next:
- Extend schema and migration test coverage to new JSON stores, including the UI admin store if adopted server-side.

Design: migration engine (schema registry + patch tracking)
- Registry: keep `schemas/*.json` with `schema_version`, `schema_hash`, defaults, and `aliases` for renamed fields.
- Auto-transform: on upgrade, fill missing fields with defaults, rename alias keys, coerce common type changes, and preserve unknown fields under `_legacy` unless `prune_unknown` is set.
- Patch ledger: append to `/var/lib/fortress/migrations/ledger.jsonl` with `patch_id`, `store`, `from_schema`, `to_schema`, `checksum_before`, `checksum_after`, `backup_path`, and `applied_at`.
- Dry-run: compute a change plan per store, emit a preview (added/renamed/removed fields) without writing files.
- Rollback: restore backups for each store, verify checksums, and record a rollback entry; lock migrations with a file lock to prevent concurrent runs.

## Path 11: Known gaps from the AGENTS.md audit (short term)
Discovered while rebuilding `AGENTS.md` against the code.
- Done: Sync `api-v1.yaml` with the route registry (container lifecycle/snapshot/exec/logs, `/firewall/rules/diff`, `/sites/{site_id}/backups`, missing `ErrorResponse` schema) and enforce method+path parity and `$ref` resolution in `tests/test_api_spec.py`.
- Done: `GET /backup/download/{filename}` returns a `FileResponse` with filename-pattern validation; `/backup/list` and downloads are scoped by `allowed_containers`; `BACKUP_DIR` is created on demand; backups are written `0600` via `.partial` + rename.
- Done: `POST /restore` streams uploads into a per-request staging dir (no concurrent-restore collisions), validates container names, and supports `FORTRESS_RESTORE_MAX_BYTES`.
- Done: `apply_firewall_rules` reverts already-applied changes when a later rule fails, and the route audits the failure (Path 10.1 acceptance criteria).
- Done: Atomic writes + file locking in `fortress.storage.save_json`, plus `update_json` for locked read-modify-write.
- Done: `encodeURIComponent` all path params proxied by `ui/server.js` (covered by `ui/tests/proxy_path_encoding.test.js`).
- Done: Filter `/status` container output by `allowed_containers`.
- Done: Store new delegated credentials as SHA-256 verifiers in API and bootstrap flows. Migrate legacy keys with `api_users` v3 and preserve authentication and terminal ownership. Use stable public IDs to manage credentials through the API and CLI, with legacy path compatibility and private migration backups.
- Done: Verify the credential migration on the installed AlmaLinux 10.2 x86_64 QEMU guest with SELinux enforcing. Check hashes and backup modes on disk, update and revoke by CLI public ID, and match desktop and phone Chromium inventory requests and scoped denials to SQLite. The inventory uses a scoped LXD fixture.
- Done: Moved `/api-users` writes, route persistence (routing add/remove, site routing/delete), and recipe health history appends onto locked `update_json` helpers.
- Done: Serialized the remaining read-modify-write stores: `json_store_lock` is re-entrant per thread; recipes and site create/update/delete hold the store lock (`_holds_store_lock`), hosts/VMs use `_locked_store_operation` (with the error-path audits they were missing), and SSH provision/probe run unlocked then merge changed fields.
- Done: Serialize site deploy, backup, rollback, update, delete, and restart per site across API workers. Use isolated staging directories, publish unique owner-only backup archives, and verify site ownership before rollback.
- Done: Passed the full Python suite on AlmaLinux 10.2 x86_64 under QEMU (Python 3.12.13). A three-worker smoke test verified same-site serialization, independent site progress, backup ownership, and a GNU tar round trip with stubbed LXD transport.
- Done: Checkpoint and recover the previous document root when a deploy or rollback fails. Include dotfiles, symlinks and permissions, retain the private checkpoint after failed compensation, and audit recovery outcomes. Report genuine service restart failures.
- Done: Require a separate trusted host-file permission for local site deploy sources. Omit source URLs and post-deploy command arguments from audit previews.
- Done: Booted the supplied AlmaLinux 10.2 ISO kernel and installer initramfs in QEMU. Verified checkpoint recovery, bind-mounted document roots, nested mount protection, and GNU tar's database dump exclusion.
- Done: Checkpoint the site database before rollback and recover it independently of the files after a partial SQL import or required restart failure. Preserve the private recovery artifact if database compensation fails. Verify the database binding for new backups and use the site account for imports.
- Done: Fix site routing defaults for omitted fields and quote database provisioning inputs. Verify real deployment, backup, and recovery with nginx, LXD, and MariaDB on the AlmaLinux 10.2 QEMU guest, including successful restoration of a missing database and cleanup when that restoration fails.
- Done: Persist site deploy and rollback progress, block further changes to a site with an interrupted operation, and let operators find it and restore or keep the result through the API, CLI, and Sites. Refuse a database binding that another site's unfinished rollback is using.
- Done: On the AlmaLinux 10.2 x86_64 QEMU guest with SELinux enforcing, kill the API workers during file replacement and database import, and hard-reset the guest during an import. Recovery restored the live files and MariaDB data each time, refused to start while a leftover guest command was running, and matched its request ID in SQLite. LXD commands ran through a fixture on the guest.
- Done: Fixed schema registry gaps that made migrations park live fields under `_legacy` (api_users `terminal_host`/`terminal_container`, recipes `version`/`history`/timestamps, VM lifecycle fields); schemas bumped to v2, `_promote_legacy_fields` restores already-parked fields, and `SchemaFieldCoverageTests` guards new fields.
- Done: Validate SSH host/username/port/key_path (ssh option-injection → host command execution), add `--` before the ssh destination, and validate env names and provision profile names in `fortress.remote`.
- Done: Constrained VM inputs so `vm_manage` no longer implies command execution: `qemu_binary` allowlist (bare names), `extra_args` option/value allowlist, `bridge_name` pattern (no `,helper=`), `vm_dir`/`disk_path` confined to `FORTRESS_VM_ROOT` (purge refuses paths outside it), `.iso`-only `iso_path`, bounded resources; re-validated before start so legacy records can't bypass it.
- Done: QEMU snapshot create/restore/delete return 409 while the VM is running (found on AlmaLinux: `qemu-img` can't take the write lock and restore would corrupt a live disk).
- Done: Opt-in live QEMU snapshot creation, restore, and deletion through a private per-launch QMP socket, with managed disk verification, job outcome checks, and audited API and CLI operations. Stopped QEMU disk snapshots still use `qemu-img`.
- Done: Booted the supplied AlmaLinux 10.2 ISO in QEMU and verified that a live snapshot restored the installer boot menu to its saved selection. Ran the same operations from Chromium through Lizard UI and the real Fortress API, then matched the browser request IDs to their SQLite audit entries.
- Done: Add an opt-in configuration report to the VM list and surface invalid stored settings in VM Labs. Check the records without executing a hypervisor or modifying the VM store.
- Done: Make QEMU ISO attachment explicit and read-only. Confine SSH forwarding to loopback for QEMU user networking and new VirtualBox NAT rules. Validate generated and resolved paths, check for overlapping VM storage, and enforce import permission and QCOW2 checks on replacement disks.
- Done: Launch the supplied AlmaLinux 10.2 x86_64 minimal ISO through Chromium and Fortress in a disposable QEMU guest. Verify Anaconda startup, loopback SSH binding, read-only media and a separate disk-only launch through the private monitor. Match power and status receipts to SQLite. Check denial and success for a real QCOW2 replacement. The UI lab uses fixture host metrics and an empty LXD inventory.
- Done: Write authenticated chunked container backups with private staging and collision-resistant filenames. Read legacy Fernet archives, support offline verification and scoped stored restores, and restrict uploaded archives to trusted recovery operators.
- Done: Add a local restic workflow for off-host snapshots of Fortress host state and verified staged recovery, including a rebuild and isolation runbook.
- Done: Include migration schema definitions in host snapshots. Restore a verified snapshot from a client-held restic repository into SSH staging, or transfer an existing local recovery directory. Register a checked, restored QEMU disk from a client-held VM configuration with `vm_import` permission.
- Done: Add an opt-in daily host backup timer with a consistent audit register copy, backup failure and age alerts in Monitoring, and age-based retention that runs from the operator computer. On the AlmaLinux 10.2 x86_64 QEMU guest with SELinux enforcing, verify the units, a backup taken while the API writes audit rows, failure reasons, the age alert, the restored register copy, and retention with restic 0.19.1 and a local repository.
- Next: Run a clean-host recovery drill with real LXD and a stopped VM disk.
- Done: Record separate macOS arm64 Chromium visual baselines for the app homes and dark surfaces while retaining the existing default baselines.
- Done: Validated the Python suite, cross-process `update_json` locking, and real firewalld partial-failure revert on an AlmaLinux 10.2 x86_64 QEMU VM; fixed firewalld 2.x rich-rule parsing (attribute order) found there.
- Done: Validated token expiry, the 401/403 split, cross-process `update_json` locking (4 uvicorn workers, 40 concurrent `/api-users` creates), the api_users v1→v2 migration with `_legacy` promotion, SSH option-injection rejection, and a real-ssh host probe on an AlmaLinux 10.2 x86_64 QEMU VM (FastAPI 0.162 / Starlette 1.10 / Pydantic 2.14 / Python 3.12).
- Done: Validated VM hardening and store locking on an AlmaLinux 10.2 x86_64 QEMU VM (Python 3.12, FastAPI 0.162 / Starlette 1.10 / Pydantic 2.14): full suite green; via the real API under 4 uvicorn workers, injection attempts (`qemu_binary` path, `-netdev …script=`, `-monitor`, `bridge_name ,helper=`, disks outside the VM root) are rejected and audited, a VM is created with real `qemu-img` and started through auto-detected `/usr/libexec/qemu-kvm` (RHEL has no `qemu-system-*` on PATH — `qemu-kvm` support was added because of this), legacy unsafe records are refused at start/purge, and 40 concurrent `/hosts` creates all persist.
- Done: Add GitHub Actions jobs for Python 3.9 and 3.12 and for Lizard UI on Node 24 with Chromium. Keep platform screenshot hash comparisons in the full local suite.
- Done: Pin Python runtime and test dependencies and constrain their transitive versions. Check clean installs on Python 3.9, 3.10, and 3.12 in CI. Validate the Python 3.12 pins on AlmaLinux 10.2 x86_64 under QEMU.
- Next: Retire the legacy Python dependency group after updating the affected launch environments so production installs can receive upstream dependency fixes.
- Done: Focused tests for `fortress.tls` and `fortress.remote` (`tests/test_remote_tls.py`) and `fortress.monitoring` (`tests/test_monitoring.py`); monitoring history appends moved onto locked `update_json` (concurrent samples were being dropped).
- Done: Focused tests for `fortress.hosts`/`fortress.vms` lifecycle and VM hardening (`tests/test_hosts_vms.py`).
- Done: Add focused HTTP tests for scoped container lifecycle, snapshots, logs, exec, and connectivity, with coverage of audit redaction and port-exposure rollback. Use LXD's restart command and snapshot API for those operations.
- Done: Run mocked update-reload tests against a temporary source directory so they also work from an exported checkout. Document GNU tar and gzip as prerequisites for archive round-trip tests on minimal Linux installations.
