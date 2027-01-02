const state = {
  nodes: [],
  nodesById: new Map(),
  rootId: "home",
  selectedId: null,
  containers: [],
  containerIndex: new Map(),
  monitoring: null,
  monitoringRequest: null,
  firewall: { backend: null, rules: [] },
  firewallLoading: false,
  firewallPreviousRules: [],
  vms: [],
  vmsLoading: false,
  vmCanManage: false,
  vmReceipts: new Map(),
  vmListRequest: null,
  containerSnapshots: new Map(),
  containerSnapshotLoading: new Set(),
  containerBackups: new Map(),
  networkReceipts: new Map(),
  proxyInventory: null,
  sharedMounts: null,
  accountInventory: null,
  accountReceipt: null,
  packageInventories: new Map(),
  siteDetails: new Map(),
  siteDetailsLoading: new Set(),
  siteBackups: new Map(),
  siteBackupsLoading: new Set(),
  siteHealth: new Map(),
  siteRecoveryBusy: new Set(),
  sites: [],
  sitesLoading: false,
  routes: [],
  routesLoading: false,
  routingRequest: null,
  scheduledRoutingRefresh: null,
  recipes: [],
  recipesLoading: false,
  containerRecipeCatalogs: new Map(),
  recipeReports: new Map(),
  recipeReportOrder: [],
  recipeHealthHistory: new Map(),
  recipeHealthHistoryLoading: new Map(),
  recipeHealthHistoryErrors: new Map(),
  hosts: [],
  hostsLoading: false,
  terminal: {
    nodeId: null,
    sessionId: null,
    target: null,
    container: null,
    shell: "/bin/bash",
    requestedOsUser: "",
    connecting: false,
    connected: false,
    running: false,
    exitCode: null,
    lastCols: null,
    lastRows: null,
    error: null,
    recorded: false,
    recordings: null,
  },
  systemUpgrade: {
    lastPreflight: null,
    lastExecution: null,
    lastUpdateReload: null,
    history: null,
  },
  fortress: { status: "unknown" },
  manifestStatus: "ready",
  auth: {
    active: false,
    mode: "none",
    session: false,
    credential: null,
  },
  tokenInventory: null,
  admin: {
    active: false,
    username: null,
    bootstrapRequired: false,
    tokenSession: false,
    bootstrapNotified: false,
    storePath: null,
    error: null,
  },
  events: [],
  debug: {
    lastError: null,
    history: [],
    lastFortressErrorSignature: null,
    notice: null,
  },
  probedContainers: new Set(),
  probeInFlight: false,
  images: {
    popular: [],
    publicIndex: null,
    requestId: null,
    refreshCheck: null,
    presets: null,
    canManagePresets: false,
    presetEditor: { name: "", label: "", busy: false, message: "", error: false },
    request: null,
    remotes: [],
    latest: null,
    refreshedAt: null,
    loading: false,
    error: null,
    remoteFilter: "all",
    hideUnavailable: false,
  },
  ui: {
    fastActionPreferences: null,
    expandedCardId: null,
    cardsAnimated: false,
    pendingWizardResume: null,
    draggingFastActionId: null,
  },
  wizard: {
    active: false,
    mode: null,
    step: 0,
    prevStep: 0,
    maxStep: 0,
    busy: false,
    error: null,
    context: {
      container: null,
    },
    form: {
      name: "",
      distro: "ubuntu:lts",
      cpu_limit: "1",
      ram_limit: "512MB",
      disk_limit: "10GB",
    },
    imagePreset: {
      alias: "",
      label: "",
    },
    routing: {
      domain: "",
      container_name: "",
      container_port: "80",
      container_interface: "eth0",
      listen_address: "0.0.0.0",
      listen_port: "80",
      tls_mode: "manual",
      cert_path: "",
      key_path: "",
      chain_path: "",
      tls_port: "443",
      redirect_http: true,
      tls_email: "",
      tls_staging: false,
    },
    packages: {
      mode: "install",
      target: "",
      packages: "",
      update_index: true,
      full_upgrade: false,
    },
    upgrade: {
      update_packages: true,
      full_upgrade: false,
      apply_migrations: true,
      preflight: null,
      migration_status: null,
      backups: [],
      backup_confirmation: false,
      preflight_at: null,
    },
    recipe: {
      name: "",
      target: "",
      parameters: "",
      dry_run: false,
      include_dependencies: true,
      update_index: true,
    },
    network: null,
    accounts: null,
    firewall: {
      mode: "open",
      port: "",
      protocol: "tcp",
      source: "",
    },
    vmSnapshot: {
      name: "",
      live: false,
    },
    containerSnapshot: {
      name: "",
      stateful: false,
    },
    exec: {
      command: "",
      user: "",
      workdir: "",
      environment: "",
    },
    siteCreate: {
      name: "",
      primary_domain: "",
      domains: "",
      container_name: "",
      docroot: "/var/www/html",
      php_version: "",
      create_database: true,
      create_user: true,
    },
    siteDeploy: {
      site_id: "",
      source_type: "git",
      source: "",
      ref: "",
      subdir: "",
      strip_components: 0,
      post_deploy_commands: "",
      restart_services: true,
    },
    siteBackup: {
      site_id: "",
      include_database: true,
      label: "",
    },
    siteRollback: {
      site_id: "",
      backup_id: "",
      restart_services: true,
    },
    siteServices: {
      site_id: "",
      services: "",
      update_runtime: false,
      fpm_pool_name: "www",
      fpm_pm: "dynamic",
      fpm_max_children: "",
      fpm_start_servers: "",
      fpm_min_spare_servers: "",
      fpm_max_spare_servers: "",
      fpm_max_requests: "",
      fpm_process_idle_timeout: "",
      fpm_request_terminate_timeout: "",
      fpm_overrides: "",
      restart_services: true,
    },
    host: {
      name: "",
      host: "",
      username: "",
      port: "22",
      key_path: "",
      password: "",
      os_type: "",
      notes: "",
    },
    filemanager: {
      username: "",
      password: "",
      install_path: "/var/www/html/filemanager",
    },
  },
};

const elements = {
  layout: document.getElementById("layout"),
  tree: document.getElementById("tree"),
  fastActions: document.getElementById("fast-actions"),
  grid: document.getElementById("app-grid"),
  imageCatalog: document.getElementById("image-catalog"),
  wizardStage: document.getElementById("wizard-stage"),
  preview: document.getElementById("preview"),
  wizard: document.getElementById("wizard"),
  operation: document.getElementById("operation"),
  eventLog: document.getElementById("event-log"),
  debugPanel: document.getElementById("debug-panel"),
  breadcrumb: document.getElementById("breadcrumb"),
  statusLine: document.getElementById("status-line"),
  fortressStatus: document.getElementById("fortress-status"),
  authOverlay: document.getElementById("auth-overlay"),
  authForm: document.getElementById("auth-form"),
  authToken: document.getElementById("auth-token"),
  authMessage: document.getElementById("auth-message"),
  adminOverlay: document.getElementById("admin-overlay"),
  adminSubtitle: document.getElementById("admin-subtitle"),
  adminForm: document.getElementById("admin-form"),
  adminUsername: document.getElementById("admin-username"),
  adminPassword: document.getElementById("admin-password"),
  adminTotp: document.getElementById("admin-totp"),
  adminBootstrapForm: document.getElementById("admin-bootstrap-form"),
  adminBootstrapUsername: document.getElementById("admin-bootstrap-username"),
  adminBootstrapPassword: document.getElementById("admin-bootstrap-password"),
  adminBootstrapConfirm: document.getElementById("admin-bootstrap-confirm"),
  adminMessage: document.getElementById("admin-message"),
  adminBootstrapButton: document.getElementById("admin-bootstrap"),
  adminSecurity: document.getElementById("admin-security"),
  adminSecurityContent: document.getElementById("admin-security-content"),
  adminSecurityMessage: document.getElementById("admin-security-message"),
  adminActivity: document.getElementById("admin-activity"),
  adminActivityContent: document.getElementById("admin-activity-content"),
  adminActivityMessage: document.getElementById("admin-activity-message"),
  logoutButton: document.getElementById("logout"),
};

const LEGACY_FAST_ACTION_STORAGE_KEY = "lizard.fast-actions.v1";
const FAST_ACTION_PROFILES_STORAGE_KEY = "lizard.fast-action-profiles.v1";
const DEFAULT_FAST_ACTION_PROFILE = "Default";
const FAST_ACTION_PROFILE_NAME_LIMIT = 48;
const IMAGE_CATALOG_REFRESH_INTERVAL_MS = 10 * 60 * 1000;
const PACKAGE_INVENTORY_PAGE_SIZE = 20;
let imageCatalogRefreshTimer = null;
let gridResizeTimer = null;
const CARD_SWITCH_SEQUENCE_MS = 500;
const CARD_OPEN_SEQUENCE_MS = 420;
let cardTransitionTimer = null;
let cardTransitionBusy = false;
let queuedExpandNodeId = null;
let bridgeSyncRafId = null;
let bridgeSyncLoopUntil = 0;
let layoutGuardRafId = null;
let layoutGuardLastCardHeight = 0;
let layoutGuardResizeObserver = null;
let layoutGuardMutationObserver = null;
const TERMINAL_POLL_INTERVAL_MS = 120;
const TERMINAL_INPUT_FLUSH_MS = 20;
const TERMINAL_STREAM_TIMEOUT_MS = 5000;
const TERMINAL_STREAM_CHUNK_BYTES = 16 * 1024;
const TERMINAL_RESIZE_DEBOUNCE_MS = 140;
let terminalPollTimer = null;
let terminalPollInFlight = false;
let terminalInputBuffer = "";
let terminalInputFlushTimer = null;
let terminalInputInFlight = false;
let terminalResizeTimer = null;
let terminalResizeObserver = null;
const terminalRuntime = {
  term: null,
  stream: null,
  replay: null,
};
const REPLAY_MAX_PAUSE_MS = 1000;
const FAST_ACTION_OPTIONS = [
  {
    id: "refresh",
    label: "Sync Deck",
    variant: "ghost",
    description: "Reload cards and latest API state.",
  },
  {
    id: "create-container",
    label: "New Container",
    variant: "primary",
    description: "Open the container creation wizard.",
  },
  {
    id: "system-update-reload",
    label: "Check Update + Reload",
    variant: "primary",
    description: "Pull latest git changes, run migrations, and reload services.",
  },
  {
    id: "system-upgrade",
    label: "System Upgrade",
    variant: "ghost",
    description: "Run guided package + migration host upgrade.",
  },
  {
    id: "monitoring-refresh",
    label: "Refresh Monitoring",
    variant: "ghost",
    description: "Fetch latest host/container resource telemetry.",
  },
  {
    id: "routing-refresh",
    label: "Refresh Routes",
    variant: "ghost",
    description: "Reload current routing records from API.",
  },
  {
    id: "firewall-refresh",
    label: "Refresh Firewall",
    variant: "ghost",
    description: "Reload firewall rules and diff view.",
  },
  {
    id: "recipes-refresh",
    label: "Refresh Recipes",
    variant: "ghost",
    description: "Reload the recipe catalog.",
  },
  {
    id: "hosts-refresh",
    label: "Refresh Hosts",
    variant: "ghost",
    description: "Reload SSH-managed host inventory.",
  },
  {
    id: "vms-refresh",
    label: "Refresh VMs",
    variant: "ghost",
    description: "Reload VM lab list and statuses.",
  },
  {
    id: "sites-refresh",
    label: "Refresh Sites",
    variant: "ghost",
    description: "Reload sites and backup metadata.",
  },
];
const FAST_ACTION_DEFAULT_IDS = [
  "refresh",
  "create-container",
  "system-update-reload",
  "system-upgrade",
  "monitoring-refresh",
];

const WIZARD_STEP_COUNTS = {
  "create-container": 3,
  routing: 3,
  filemanager: 2,
  packages: 2,
  "system-upgrade": 4,
  "recipe-apply": 3,
  "host-create": 3,
  network: 2,
  accounts: 2,
  firewall: 2,
  "vm-snapshot": 2,
  "container-snapshot": 2,
  "container-restore": 2,
  exec: 2,
  "site-create": 3,
  "site-deploy": 3,
  "site-backup": 2,
  "site-rollback": 2,
  "site-services": 2,
};

const WIZARD_MODE_LABELS = {
  "create-container": "Create Container",
  routing: "Configure Routing",
  filemanager: "Install File Manager",
  packages: "Package Operation",
  "system-upgrade": "System Upgrade",
  "recipe-apply": "Apply Recipe",
  "host-create": "Add Host",
  network: "Container Network",
  accounts: "Container Accounts",
  firewall: "Firewall Rule",
  "vm-snapshot": "VM Snapshot",
  "container-snapshot": "Container Snapshot",
  "container-restore": "Restore Container Backup",
  exec: "Container Exec",
  "site-create": "Create Site",
  "site-deploy": "Deploy Site",
  "site-backup": "Site Backup",
  "site-rollback": "Site Rollback",
  "site-services": "Site Runtime & Services",
};

const CONTAINER_NETWORK_ACTIONS = {
  "access-open": { label: "Open Gate", path: "/access/external/open" },
  "access-close": { label: "Close Gate", path: "/access/external/close" },
  "network-expose": { label: "Expose Port", path: "/containers/expose" },
  "network-link-create": { label: "Create Link", path: "/containers/connect/tcp" },
  "network-link-remove": { label: "Remove Link", path: "/containers/connect/tcp/remove" },
  "mount-attach": { label: "Attach Shared Mount", submitLabel: "Attach Mount", path: "/containers/connect/share" },
  "mount-detach": { label: "Detach Shared Mount", submitLabel: "Detach Mount", path: "/containers/connect/share/remove" },
};

const SHARE_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/;

const CONTAINER_ACCOUNT_ACTIONS = {
  "account-user-create": { label: "Create User", path: "/container/users/create", method: "POST" },
  "account-user-password": { label: "Set Password", path: "/container/users/password", method: "POST" },
  "account-user-groups": { label: "Replace Groups", path: "/container/users/groups", method: "POST" },
  "account-user-delete": { label: "Delete User", path: "/container/users", method: "DELETE" },
  "account-group-create": { label: "Create Group", path: "/container/groups", method: "POST", group: true },
  "account-group-delete": { label: "Delete Group", path: "/container/groups", method: "DELETE", group: true },
};

const ACCOUNT_NAME_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}\$?$/;

const CREATE_WIZARD_FALLBACK_IMAGES = [
  { name: "ubuntu:lts", resolved_name: "ubuntu:lts", label: "Ubuntu (latest LTS)", available: true },
  { name: "debian:13", resolved_name: "debian:13", label: "Debian 13", available: true },
  {
    name: "images:almalinux/9/cloud",
    resolved_name: "images:almalinux/9/cloud",
    label: "AlmaLinux 9 (cloud)",
    available: true,
  },
];

const iconMap = {
  compass: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="9"></circle>
      <path d="M9 15l6-6"></path>
      <path d="M10 10l4 4"></path>
    </svg>
  `,
  cube: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z"></path>
      <path d="M12 12l8-4.5"></path>
      <path d="M12 12L4 7.5"></path>
    </svg>
  `,
  crate: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <rect x="4" y="4" width="16" height="16" rx="2"></rect>
      <path d="M4 9h16"></path>
      <path d="M9 4v16"></path>
    </svg>
  `,
  terminal: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <rect x="3" y="4" width="18" height="15" rx="2"></rect>
      <path d="M7 9l3 3-3 3"></path>
      <path d="M12 15h5"></path>
    </svg>
  `,
  pulse: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M3 12h4l2-5 4 10 2-5h4"></path>
    </svg>
  `,
  link: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M9 7h-2a4 4 0 000 8h2"></path>
      <path d="M15 7h2a4 4 0 010 8h-2"></path>
      <path d="M8 12h8"></path>
    </svg>
  `,
  radar: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="8"></circle>
      <path d="M12 12l5-5"></path>
      <path d="M12 4v8"></path>
    </svg>
  `,
  stack: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M4 7l8-4 8 4-8 4-8-4z"></path>
      <path d="M4 12l8 4 8-4"></path>
      <path d="M4 16l8 4 8-4"></path>
    </svg>
  `,
  wand: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M4 20l10-10"></path>
      <path d="M15 5l2-2"></path>
      <path d="M18 8l2-2"></path>
      <path d="M12 2l2 2"></path>
    </svg>
  `,
  vault: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <rect x="3" y="3" width="18" height="18" rx="2"></rect>
      <circle cx="12" cy="12" r="3"></circle>
      <path d="M12 9v6"></path>
    </svg>
  `,
  shield: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 3l7 4v5c0 4.2-3 7.6-7 9-4-1.4-7-4.8-7-9V7l7-4z"></path>
    </svg>
  `,
  route: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="6" cy="6" r="2"></circle>
      <circle cx="18" cy="18" r="2"></circle>
      <path d="M7.5 7.5c3 3 6 6 8.5 8.5"></path>
    </svg>
  `,
  tower: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <rect x="8" y="3" width="8" height="18"></rect>
      <path d="M5 21h14"></path>
    </svg>
  `,
  hex: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M7 4h10l5 8-5 8H7l-5-8 5-8z"></path>
    </svg>
  `,
  lamp: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M8 18h8"></path>
      <path d="M9 21h6"></path>
      <path d="M6 10a6 6 0 0112 0c0 2-1 3-2 4-1 1-1 2-1 3H9c0-1 0-2-1-3-1-1-2-2-2-4z"></path>
    </svg>
  `,
  server: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <rect x="4" y="4" width="16" height="6" rx="2"></rect>
      <rect x="4" y="14" width="16" height="6" rx="2"></rect>
      <path d="M8 7h.01"></path>
      <path d="M8 17h.01"></path>
    </svg>
  `,
  globe: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="9"></circle>
      <path d="M3 12h18"></path>
      <path d="M12 3c2.8 3 2.8 15 0 18"></path>
      <path d="M12 3c-2.8 3-2.8 15 0 18"></path>
    </svg>
  `,
  database: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <ellipse cx="12" cy="5" rx="7" ry="3"></ellipse>
      <path d="M5 5v10c0 1.7 3.1 3 7 3s7-1.3 7-3V5"></path>
      <path d="M5 10c0 1.7 3.1 3 7 3s7-1.3 7-3"></path>
    </svg>
  `,
  transfer: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M7 7h8"></path>
      <path d="M7 7l3-3"></path>
      <path d="M7 7l3 3"></path>
      <path d="M17 17h-8"></path>
      <path d="M17 17l-3-3"></path>
      <path d="M17 17l-3 3"></path>
    </svg>
  `,
  folder: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <path d="M3 7h7l2 2h9v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z"></path>
    </svg>
  `,
  lock: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <rect x="6" y="11" width="12" height="9" rx="2"></rect>
      <path d="M8 11V8a4 4 0 018 0v3"></path>
    </svg>
  `,
  gear: `
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="3"></circle>
      <path d="M19.4 15a1 1 0 00.2 1.1l.1.1a1 1 0 01-1.4 1.4l-.1-.1a1 1 0 00-1.1-.2 1 1 0 00-.6.9V20a1 1 0 01-2 0v-.2a1 1 0 00-.6-.9 1 1 0 00-1.1.2l-.1.1a1 1 0 01-1.4-1.4l.1-.1a1 1 0 00.2-1.1 1 1 0 00-.9-.6H8a1 1 0 010-2h.2a1 1 0 00.9-.6 1 1 0 00-.2-1.1l-.1-.1a1 1 0 011.4-1.4l.1.1a1 1 0 001.1.2 1 1 0 00.6-.9V8a1 1 0 012 0v.2a1 1 0 00.6.9 1 1 0 001.1-.2l.1-.1a1 1 0 011.4 1.4l-.1.1a1 1 0 00-.2 1.1 1 1 0 00.9.6H20a1 1 0 010 2h-.2a1 1 0 00-.4.1z"></path>
    </svg>
  `,
};

function fastActionOptionById(id) {
  return FAST_ACTION_OPTIONS.find((item) => item.id === id) || null;
}

function normalizeFastActions(rawActions) {
  const source = Array.isArray(rawActions) ? rawActions : [];
  const knownIds = new Set(FAST_ACTION_OPTIONS.map((item) => item.id));
  const normalized = [];
  for (const raw of source) {
    const id = String(raw || "").trim();
    if (!id || !knownIds.has(id) || normalized.includes(id)) {
      continue;
    }
    normalized.push(id);
  }
  return normalized.length ? normalized : FAST_ACTION_DEFAULT_IDS.slice();
}

function readFastActionStorage(key) {
  try {
    return JSON.parse(window.localStorage.getItem(key));
  } catch {
    return null;
  }
}

function normalizeFastActionProfileName(value) {
  const name = typeof value === "string" ? value.trim().normalize("NFC") : "";
  return name.length <= FAST_ACTION_PROFILE_NAME_LIMIT && !/[\u0000-\u001f\u007f-\u009f]/u.test(name) ? name : "";
}

function loadFastActionsPreference() {
  const saved = readFastActionStorage(FAST_ACTION_PROFILES_STORAGE_KEY);
  const profiles = new Map();
  for (const profile of Array.isArray(saved?.profiles) ? saved.profiles : []) {
    const name = normalizeFastActionProfileName(profile?.name);
    const key = name.toLowerCase();
    if (name && !profiles.has(key)) {
      profiles.set(key, {
        name: key === "default" ? DEFAULT_FAST_ACTION_PROFILE : name,
        actions: normalizeFastActions(profile.actions),
      });
    }
  }
  const defaultProfile = profiles.get("default") || {
    name: DEFAULT_FAST_ACTION_PROFILE,
    actions: normalizeFastActions(readFastActionStorage(LEGACY_FAST_ACTION_STORAGE_KEY)),
  };
  profiles.delete("default");
  const available = [defaultProfile, ...profiles.values()];
  state.ui.fastActionPreferences = {
    active: available.find((profile) => profile.name === saved?.active)?.name || DEFAULT_FAST_ACTION_PROFILE,
    profiles: available,
  };
}

function persistFastActionsPreference() {
  try {
    window.localStorage.setItem(FAST_ACTION_PROFILES_STORAGE_KEY, JSON.stringify(state.ui.fastActionPreferences));
  } catch {
    logEvent("error", "Fast-action profiles could not be saved in this browser.");
  }
}

function activeFastActionProfile() {
  const preferences = state.ui.fastActionPreferences;
  return preferences.profiles.find((profile) => profile.name === preferences.active);
}

function updateFastActions(nextActions) {
  activeFastActionProfile().actions = normalizeFastActions(nextActions);
  persistFastActionsPreference();
  renderFastActionSettings();
}

function selectFastActionProfile(name) {
  const preferences = state.ui.fastActionPreferences;
  if (preferences.profiles.some((profile) => profile.name === name)) {
    preferences.active = name;
    persistFastActionsPreference();
    renderFastActionSettings();
  }
}

function renderFastActionSettings() {
  renderFastActions();
  renderPreview();
  if (state.selectedId === "settings") refreshSelectedLeafHome();
}

function moveFastAction(actions, id, targetIndex) {
  const list = normalizeFastActions(actions);
  const fromIndex = list.indexOf(id);
  if (fromIndex < 0) {
    return list;
  }
  const parsed = Number.parseInt(String(targetIndex), 10);
  if (!Number.isFinite(parsed)) {
    return list;
  }
  const bounded = Math.max(0, Math.min(list.length - 1, parsed));
  if (bounded === fromIndex) {
    return list;
  }
  list.splice(fromIndex, 1);
  list.splice(bounded, 0, id);
  return list;
}

// Wizard progress persistence (sessionStorage, per tab). Only non-sensitive form fields
// are stored: password/secret/token/env fields and recipe parameter blocks are dropped.
const WIZARD_PROGRESS_STORAGE_KEY = "lizard.wizard-progress.v1";
const WIZARD_PROGRESS_MAX_AGE_MS = 12 * 60 * 60 * 1000;
const WIZARD_PROGRESS_SENSITIVE_KEY = /(pass|secret|token|credential|private|environment|^env)/i;
const WIZARD_MODE_GROUPS = {
  "create-container": "form",
  routing: "routing",
  filemanager: "filemanager",
  packages: "packages",
  "system-upgrade": "upgrade",
  "recipe-apply": "recipe",
  "host-create": "host",
  network: "network",
  firewall: "firewall",
  "vm-snapshot": "vmSnapshot",
  "container-snapshot": "containerSnapshot",
  exec: "exec",
  "site-create": "siteCreate",
  "site-deploy": "siteDeploy",
  "site-backup": "siteBackup",
  "site-rollback": "siteRollback",
  "site-services": "siteServices",
};
const WIZARD_UPGRADE_PERSIST_KEYS = ["update_packages", "full_upgrade", "apply_migrations"];
let wizardProgressOwned = false;

function wizardSessionStorage() {
  try {
    if (typeof window === "undefined" || !window.sessionStorage) {
      return null;
    }
    return window.sessionStorage;
  } catch (err) {
    return null;
  }
}

function pickPersistableWizardFields(mode, group) {
  const source = group && typeof group === "object" ? group : {};
  const allowedKeys = mode === "system-upgrade" ? WIZARD_UPGRADE_PERSIST_KEYS : Object.keys(source);
  const picked = {};
  for (const key of allowedKeys) {
    if (WIZARD_PROGRESS_SENSITIVE_KEY.test(key) || (mode === "recipe-apply" && key === "parameters")) {
      continue;
    }
    const value = source[key];
    if (typeof value === "string" || typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value))) {
      picked[key] = value;
    }
  }
  return picked;
}

function buildWizardProgressSnapshot() {
  const wizard = state.wizard;
  if (!wizard.active || !wizard.mode || !WIZARD_MODE_GROUPS[wizard.mode]) {
    return null;
  }
  if (wizard.mode === "network" && wizard.network.action.startsWith("mount-")) return null;
  const groupKey = WIZARD_MODE_GROUPS[wizard.mode];
  return {
    version: 1,
    mode: wizard.mode,
    step: wizard.step,
    maxStep: wizard.maxStep,
    container: wizard.context && wizard.context.container ? String(wizard.context.container) : null,
    vm: wizard.context && wizard.context.vm ? String(wizard.context.vm) : null,
    selectedId: state.selectedId || null,
    fields: pickPersistableWizardFields(wizard.mode, wizard[groupKey]),
    savedAt: Date.now(),
  };
}

function persistWizardProgress() {
  const storage = wizardSessionStorage();
  const snapshot = buildWizardProgressSnapshot();
  if (!storage || !snapshot) {
    return;
  }
  try {
    storage.setItem(WIZARD_PROGRESS_STORAGE_KEY, JSON.stringify(snapshot));
    wizardProgressOwned = true;
    state.ui.pendingWizardResume = null;
  } catch (err) {
    // Ignore storage errors.
  }
}

function clearWizardProgress() {
  const storage = wizardSessionStorage();
  if (storage) {
    try {
      storage.removeItem(WIZARD_PROGRESS_STORAGE_KEY);
    } catch (err) {
      // Ignore storage errors.
    }
  }
  wizardProgressOwned = false;
}

function normalizeWizardProgressSnapshot(raw, now = Date.now()) {
  if (!raw || typeof raw !== "object" || raw.version !== 1) {
    return null;
  }
  const mode = String(raw.mode || "");
  if (!WIZARD_MODE_GROUPS[mode] || !WIZARD_STEP_COUNTS[mode]) {
    return null;
  }
  const savedAt = Number(raw.savedAt);
  if (!Number.isFinite(savedAt) || now - savedAt > WIZARD_PROGRESS_MAX_AGE_MS || savedAt - now > 60 * 1000) {
    return null;
  }
  const total = WIZARD_STEP_COUNTS[mode];
  const clamp = (value) => {
    const parsed = Number.parseInt(String(value), 10);
    return Number.isFinite(parsed) ? Math.max(0, Math.min(total - 1, parsed)) : 0;
  };
  const step = clamp(raw.step);
  const maxStep = Math.max(step, clamp(raw.maxStep));
  const fields = pickPersistableWizardFields(mode, raw.fields);
  if (mode === "network" && String(fields.action).startsWith("mount-")) return null;
  let container = typeof raw.container === "string" && raw.container ? raw.container : null;
  let selectedId = typeof raw.selectedId === "string" && raw.selectedId ? raw.selectedId : null;
  if (mode === "network" && !fields.action && typeof fields.container_name === "string" && fields.container_name) {
    container = fields.container_name;
    selectedId = `container:${container}:container-network`;
  }
  return {
    mode,
    step,
    maxStep,
    container,
    vm: typeof raw.vm === "string" && raw.vm ? raw.vm : null,
    selectedId,
    fields,
    savedAt,
  };
}

function loadPendingWizardResume() {
  const storage = wizardSessionStorage();
  state.ui.pendingWizardResume = null;
  if (!storage) {
    return;
  }
  try {
    const raw = storage.getItem(WIZARD_PROGRESS_STORAGE_KEY);
    if (!raw) {
      return;
    }
    const snapshot = normalizeWizardProgressSnapshot(JSON.parse(raw));
    if (snapshot) {
      state.ui.pendingWizardResume = snapshot;
    } else {
      storage.removeItem(WIZARD_PROGRESS_STORAGE_KEY);
    }
  } catch (err) {
    state.ui.pendingWizardResume = null;
  }
}

async function resumePendingWizard() {
  const snapshot = state.ui.pendingWizardResume;
  if (!snapshot) {
    return false;
  }
  if (snapshot.mode === "network" && !state.containerIndex.has(snapshot.container)) {
    discardPendingWizard();
    logEvent("error", "The saved container is unavailable.");
    return true;
  }
  const scopedRecipe = snapshot.mode === "recipe-apply" && Boolean(snapshot.container);
  if (scopedRecipe) {
    const catalog = await loadContainerRecipes(snapshot.container);
    if (!catalog?.canApply) {
      logEvent("error", catalog?.error || "Recipe application is unavailable for this container.");
      return true;
    }
  }
  state.ui.pendingWizardResume = null;
  if (snapshot.selectedId && state.nodesById.has(snapshot.selectedId) && state.selectedId !== snapshot.selectedId) {
    selectNode(snapshot.selectedId);
  }
  const fields = snapshot.fields || {};
  openWizard(snapshot.mode, snapshot.container, {
    packageMode: fields.mode,
    firewallMode: fields.mode,
    vmName: snapshot.vm,
    siteId: fields.site_id,
    networkAction: fields.action,
  });
  const groupKey = WIZARD_MODE_GROUPS[snapshot.mode];
  const group = state.wizard[groupKey];
  if (group && typeof group === "object") {
    for (const [key, value] of Object.entries(fields)) {
      if (
        !(snapshot.mode === "network" && key === "action") &&
        Object.prototype.hasOwnProperty.call(group, key) && typeof group[key] === typeof value
      ) {
        group[key] = value;
      }
    }
  }
  if (snapshot.container) {
    state.wizard.context.container = snapshot.container;
  }
  if (scopedRecipe) state.wizard.recipe.target = snapshot.container;
  if (snapshot.mode !== "system-upgrade") {
    const maxRestoredStep = ["network", "site-rollback"].includes(snapshot.mode) ? 0 : scopedRecipe ? 1 : snapshot.maxStep;
    state.wizard.maxStep = Math.min(snapshot.maxStep, maxRestoredStep);
    state.wizard.step = Math.min(snapshot.step, maxRestoredStep);
    state.wizard.prevStep = state.wizard.step;
  }
  renderWizard();
  renderFastActions();
  if (snapshot.mode === "system-upgrade" && snapshot.step > 0) {
    // Execute always requires a fresh backup confirmation after resume.
    await runSystemUpgradePreflight(Math.min(snapshot.step, 2));
  } else {
    logEvent("success", `Resumed ${wizardModeLabel(snapshot.mode)} at step ${state.wizard.step + 1}`);
  }
  return true;
}

function discardPendingWizard() {
  state.ui.pendingWizardResume = null;
  clearWizardProgress();
  renderFastActions();
}

function isEditableKeyTarget(target) {
  if (!target || typeof target !== "object") {
    return false;
  }
  const tag = String(target.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") {
    return true;
  }
  if (target.isContentEditable) {
    return true;
  }
  return Boolean(target.closest && target.closest(".xterm"));
}

// Keyboard/touch navigation never submits a wizard: forward moves only between steps,
// and the final step still needs an explicit click on the submit button.
function navigateWizardByGesture(direction) {
  const wizard = state.wizard;
  if (!wizard.active || !wizard.mode || wizard.busy) {
    return false;
  }
  if (direction < 0) {
    if (wizard.step <= 0) {
      return false;
    }
    handleWizardAction("back");
    return true;
  }
  const total = wizardStepTotal(wizard.mode);
  if (wizard.step >= total - 1) {
    return false;
  }
  handleWizardAction("next");
  return true;
}

const WIZARD_SWIPE_MIN_DISTANCE_PX = 60;
const WIZARD_SWIPE_MAX_DRIFT_RATIO = 0.6;
let wizardSwipeStart = null;

function bindWizardGestures() {
  document.addEventListener("keydown", (event) => {
    if (!state.wizard.active || event.defaultPrevented) {
      return;
    }
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) {
      return;
    }
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") {
      return;
    }
    if (isEditableKeyTarget(event.target)) {
      return;
    }
    if (elements.authOverlay && !elements.authOverlay.hidden) {
      return;
    }
    if (elements.adminOverlay && !elements.adminOverlay.hidden) {
      return;
    }
    if (navigateWizardByGesture(event.key === "ArrowLeft" ? -1 : 1)) {
      event.preventDefault();
    }
  });

  if (!elements.wizard) {
    return;
  }
  elements.wizard.addEventListener(
    "touchstart",
    (event) => {
      if (!state.wizard.active || !event.touches || event.touches.length !== 1) {
        wizardSwipeStart = null;
        return;
      }
      if (!event.target.closest || !event.target.closest(".wizard-viewport")) {
        wizardSwipeStart = null;
        return;
      }
      const touch = event.touches[0];
      wizardSwipeStart = { x: touch.clientX, y: touch.clientY };
    },
    { passive: true }
  );
  elements.wizard.addEventListener(
    "touchend",
    (event) => {
      const start = wizardSwipeStart;
      wizardSwipeStart = null;
      if (!start || !event.changedTouches || !event.changedTouches.length) {
        return;
      }
      const touch = event.changedTouches[0];
      const dx = touch.clientX - start.x;
      const dy = touch.clientY - start.y;
      if (Math.abs(dx) < WIZARD_SWIPE_MIN_DISTANCE_PX || Math.abs(dy) > Math.abs(dx) * WIZARD_SWIPE_MAX_DRIFT_RATIO) {
        return;
      }
      // Swipe left = forward, swipe right = back (content follows the finger).
      navigateWizardByGesture(dx < 0 ? 1 : -1);
    },
    { passive: true }
  );
  elements.wizard.addEventListener(
    "touchcancel",
    () => {
      wizardSwipeStart = null;
    },
    { passive: true }
  );
}

function buildRecipeDefinition(name, description, commands, dependencies = []) {
  return {
    name,
    description,
    dependencies,
    packages: [],
    commands,
    parameters: {},
    required_parameters: [],
  };
}

const FILEMANAGER_COMMAND = [
  "FM_DIR=\"/var/www/html/filemanager\"",
  "FM_FILE=\"$FM_DIR/index.php\"",
  "mkdir -p \"$FM_DIR\"",
  "curl -fsSL https://raw.githubusercontent.com/prasathmani/tinyfilemanager/master/tinyfilemanager.php -o \"$FM_FILE\"",
  "FM_USER=\"{{fm_user}}\" FM_PASS=\"{{fm_password}}\" FM_FILE=\"$FM_FILE\" php -r '$file=getenv(\"FM_FILE\"); $user=getenv(\"FM_USER\"); $pass=getenv(\"FM_PASS\"); $hash=password_hash($pass, PASSWORD_DEFAULT); $u=addcslashes($user, \"\\\\\\\"\\\\$\"); $h=addcslashes($hash, \"\\\\\\\"\\\\$\"); $replacement=\"\\$auth_users = array(\\\"{$u}\\\" => \\\"{$h}\\\");\"; $pattern=\"/\\\\\\$auth_users\\\\s*=\\\\s*array\\\\(.*?\\\\);/s\"; $content=file_get_contents($file); $content=preg_replace_callback($pattern, function() use ($replacement) { return $replacement; }, $content, 1, $count); if ($count===0){$content=\"<?php\\\\n\".$replacement.\"\\\\n?>\\\\n\".$content;} file_put_contents($file, $content);'",
].join(" && ");

const LAMP_STACK_NAME = "lamp-stack";
const LAMP_STACK_DEPENDENCIES = ["lamp-apache", "lamp-mysql", "lamp-ftp", "lamp-filemanager"];

const RECIPE_CATALOG = {
  "lamp-apache": buildRecipeDefinition(
    "lamp-apache",
    "Install Apache and PHP runtime.",
    [
      "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y apache2 apache2-utils libapache2-mod-php php php-cli php-mysql php-curl php-xml php-zip php-mbstring; systemctl enable --now apache2 >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y httpd httpd-tools php php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now httpd >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y httpd httpd-tools php php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now httpd >/dev/null 2>&1 || true; fi",
    ]
  ),
  "lamp-nginx": buildRecipeDefinition(
    "lamp-nginx",
    "Install Nginx with PHP-FPM.",
    [
      "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y nginx php-fpm php-cli php-mysql php-curl php-xml php-zip php-mbstring; systemctl enable --now nginx php-fpm >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y nginx php-fpm php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now nginx php-fpm >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y nginx php-fpm php-cli php-mysqlnd php-xml php-gd php-mbstring; systemctl enable --now nginx php-fpm >/dev/null 2>&1 || true; fi",
    ]
  ),
  "lamp-mysql": buildRecipeDefinition(
    "lamp-mysql",
    "Install MariaDB or MySQL engine.",
    [
      "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y mariadb-server mariadb-client; systemctl enable --now mariadb >/dev/null 2>&1 || systemctl enable --now mysql >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y mariadb-server mariadb; systemctl enable --now mariadb >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y mariadb-server mariadb; systemctl enable --now mariadb >/dev/null 2>&1 || true; fi",
    ]
  ),
  "lamp-ftp": buildRecipeDefinition(
    "lamp-ftp",
    "Install vsftpd for legacy FTP.",
    [
      "if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y vsftpd; systemctl enable --now vsftpd >/dev/null 2>&1 || true; elif command -v dnf >/dev/null 2>&1; then dnf makecache && dnf install -y vsftpd; systemctl enable --now vsftpd >/dev/null 2>&1 || true; elif command -v yum >/dev/null 2>&1; then yum makecache && yum install -y vsftpd; systemctl enable --now vsftpd >/dev/null 2>&1 || true; fi",
    ]
  ),
  "lamp-filemanager": buildRecipeDefinition(
    "lamp-filemanager",
    "Install Tiny File Manager web panel.",
    [FILEMANAGER_COMMAND]
  ),
  [LAMP_STACK_NAME]: buildRecipeDefinition(
    LAMP_STACK_NAME,
    "Install Apache, database, FTP, and file manager tools.",
    [],
    LAMP_STACK_DEPENDENCIES
  ),
};

RECIPE_CATALOG["lamp-filemanager"].packages = ["curl", "php", "php-cli"];
RECIPE_CATALOG["lamp-filemanager"].parameters = { "fm_user": "", "fm_password": "" };
RECIPE_CATALOG["lamp-filemanager"].required_parameters = ["fm_user", "fm_password"];

const SERVICE_PROBE_LIST = ["apache", "nginx", "mysql", "ftp", "filemanager"];

const SERVICE_ACTIONS = {
  "install-apache": "lamp-apache",
  "install-nginx": "lamp-nginx",
  "install-mysql": "lamp-mysql",
  "install-ftp": "lamp-ftp",
  "install-filemanager": "lamp-filemanager",
};

function iconFor(name) {
  return Object.hasOwn(iconMap, name) ? iconMap[name] : iconMap.compass;
}

function buildNodeIndex(nodes) {
  state.nodesById = new Map(nodes.map((node) => [node.id, node]));
  state.containerIndex = new Map(state.containers.map((container) => [container.name, container]));
}

function getNode(id) {
  return state.nodesById.get(id) || null;
}

function getChildren(parentId) {
  return state.nodes
    .filter((node) => node.parent === parentId)
    .sort((a, b) => {
      const order = (a.order || 0) - (b.order || 0);
      if (order !== 0) {
        return order;
      }
      return a.title.localeCompare(b.title);
    });
}

function buildPath(id) {
  const path = [];
  let current = getNode(id);
  while (current) {
    path.unshift(current);
    if (!current.parent) {
      break;
    }
    current = getNode(current.parent);
  }
  return path;
}

function normalizeStatus(status) {
  if (!status) {
    return "unknown";
  }
  const lowered = status.toLowerCase();
  if (lowered.includes("running")) {
    return "running";
  }
  if (lowered.includes("stopped") || lowered.includes("stop")) {
    return "stopped";
  }
  return "unknown";
}

function resolveServiceState(service, containerMeta) {
  if (!service || !containerMeta) {
    return null;
  }
  const services = Array.isArray(containerMeta.services) ? containerMeta.services : [];
  if (!services.length) {
    return "unknown";
  }
  return services.includes(service) ? "available" : "missing";
}

function resetCreateWizard() {
  const latest = state.images && state.images.latest && state.images.latest.ubuntu_lts ? state.images.latest.ubuntu_lts : "ubuntu:lts";
  state.wizard.form = {
    name: "",
    distro: latest,
    cpu_limit: "1",
    ram_limit: "512MB",
    disk_limit: "10GB",
  };
  state.wizard.imagePreset = { alias: "", label: "" };
}

function resetRoutingWizard(containerName) {
  state.wizard.routing = {
    domain: "",
    container_name: containerName || (state.containers[0] ? state.containers[0].name : ""),
    container_port: "80",
    container_interface: "eth0",
    listen_address: "0.0.0.0",
    listen_port: "80",
    tls_mode: "manual",
    cert_path: "",
    key_path: "",
    chain_path: "",
    tls_port: "443",
    redirect_http: true,
    tls_email: "",
    tls_staging: false,
  };
  state.wizard.context.container = containerName || null;
}

function resetFilemanagerWizard() {
  state.wizard.filemanager = {
    username: "",
    password: "",
    install_path: "/var/www/html/filemanager",
  };
}

function resetPackagesWizard(mode, targetContainer) {
  state.wizard.packages = {
    mode: mode || "install",
    target: targetContainer || "",
    packages: "",
    update_index: true,
    full_upgrade: false,
  };
  state.wizard.context.container = targetContainer || null;
}

function resetUpgradeWizard() {
  state.wizard.upgrade = {
    update_packages: true,
    full_upgrade: false,
    apply_migrations: true,
    preflight: null,
    migration_status: null,
    backups: [],
    backup_confirmation: false,
    preflight_at: null,
  };
  state.wizard.context.container = null;
}

function resetRecipeWizard(targetContainer) {
  state.wizard.recipe = {
    name: state.containerRecipeCatalogs.get(targetContainer)?.recipes[0]?.name || "",
    target: targetContainer || "",
    parameters: "",
    dry_run: false,
    include_dependencies: true,
    update_index: true,
    review: null,
  };
  state.wizard.context.container = targetContainer || null;
}

function resetHostWizard() {
  state.wizard.host = {
    name: "",
    host: "",
    username: "",
    port: "22",
    key_path: "",
    password: "",
    os_type: "",
    notes: "",
  };
  state.wizard.context.container = null;
}

function resetNetworkWizard(containerName, { networkAction, networkService = "ssh" }) {
  state.wizard.network = {
    action: Object.hasOwn(CONTAINER_NETWORK_ACTIONS, networkAction) ? networkAction : "network-expose",
    service: networkService,
    protocol: "tcp",
    bind_address: "127.0.0.1",
    host_port: "",
    container_port: "",
    target_interface: "eth0",
    target_address: "",
    target_container: "",
    device_name: "",
    open_firewall: false,
    share_name: "",
    mount_path: "/mnt/share",
    share_peers: [],
  };
  state.wizard.context.container = containerName || null;
}

function resetFirewallWizard(mode = "open") {
  state.wizard.firewall = {
    mode,
    port: "",
    protocol: "tcp",
    source: "",
  };
  state.wizard.context.container = null;
}

function resetVmSnapshotWizard(vmName) {
  state.wizard.vmSnapshot = {
    name: "",
    live: false,
  };
  state.wizard.context.vm = vmName || null;
}

function resetContainerSnapshotWizard(containerName) {
  state.wizard.containerSnapshot = {
    name: "",
    stateful: false,
  };
  state.wizard.context.container = containerName || null;
}

function resetExecWizard(containerName) {
  state.wizard.exec = {
    command: "",
    user: "",
    workdir: "",
    environment: "",
  };
  state.wizard.context.container = containerName || null;
}

function resetSiteCreateWizard() {
  state.wizard.siteCreate = {
    name: "",
    primary_domain: "",
    domains: "",
    container_name: state.containers[0] ? state.containers[0].name : "",
    docroot: "/var/www/html",
    php_version: "",
    create_database: true,
    create_user: true,
  };
  state.wizard.context.container = null;
}

function resetSiteDeployWizard(siteId) {
  state.wizard.siteDeploy = {
    site_id: siteId || "",
    source_type: "git",
    source: "",
    ref: "",
    subdir: "",
    strip_components: 0,
    post_deploy_commands: "",
    restart_services: true,
  };
}

function resetSiteBackupWizard(siteId) {
  state.wizard.siteBackup = {
    site_id: siteId || "",
    include_database: true,
    label: "",
  };
}

function resetSiteRollbackWizard(siteId) {
  state.wizard.siteRollback = {
    site_id: siteId || "",
    backup_id: "",
    restart_services: true,
    review: null,
  };
}

function resetSiteServicesWizard(siteId) {
  const detail = siteId ? state.siteDetails.get(siteId) || null : null;
  const runtime = detail && detail.runtime && typeof detail.runtime === "object" ? detail.runtime : {};
  const rawFpmPool = runtime && runtime.fpm_pool !== undefined ? runtime.fpm_pool : null;
  const fpmPool =
    rawFpmPool && typeof rawFpmPool === "object" ? rawFpmPool : {};
  const fpmPoolName =
    rawFpmPool && typeof rawFpmPool === "string"
      ? rawFpmPool
      : fpmPool.name || "www";
  const additionalOverrides =
    fpmPool && typeof fpmPool.additional_overrides === "object" ? fpmPool.additional_overrides : {};
  const overridesBlock = Object.entries(additionalOverrides)
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");
  state.wizard.siteServices = {
    site_id: siteId || "",
    services: "",
    update_runtime: false,
    fpm_pool_name: fpmPoolName,
    fpm_pm: fpmPool.pm || "dynamic",
    fpm_max_children: fpmPool.max_children !== undefined && fpmPool.max_children !== null ? String(fpmPool.max_children) : "",
    fpm_start_servers: fpmPool.start_servers !== undefined && fpmPool.start_servers !== null ? String(fpmPool.start_servers) : "",
    fpm_min_spare_servers:
      fpmPool.min_spare_servers !== undefined && fpmPool.min_spare_servers !== null ? String(fpmPool.min_spare_servers) : "",
    fpm_max_spare_servers:
      fpmPool.max_spare_servers !== undefined && fpmPool.max_spare_servers !== null ? String(fpmPool.max_spare_servers) : "",
    fpm_max_requests: fpmPool.max_requests !== undefined && fpmPool.max_requests !== null ? String(fpmPool.max_requests) : "",
    fpm_process_idle_timeout: fpmPool.process_idle_timeout || "",
    fpm_request_terminate_timeout: fpmPool.request_terminate_timeout || "",
    fpm_overrides: overridesBlock,
    restart_services: true,
  };
}

function openWizard(mode, contextContainer, options = {}) {
  state.wizard.accounts = null;
  state.wizard.active = true;
  state.wizard.mode = mode;
  state.wizard.step = 0;
  state.wizard.prevStep = 0;
  state.wizard.maxStep = 0;
  state.wizard.busy = false;
  state.wizard.error = null;
  if (mode === "create-container") {
    resetCreateWizard();
    state.wizard.context.container = null;
    loadPopularImages().catch(() => {});
  } else if (mode === "routing") {
    resetRoutingWizard(contextContainer);
  } else if (mode === "filemanager") {
    resetFilemanagerWizard();
    state.wizard.context.container = contextContainer || null;
  } else if (mode === "packages") {
    resetPackagesWizard(options.packageMode || "install", contextContainer || null);
  } else if (mode === "system-upgrade") {
    resetUpgradeWizard();
  } else if (mode === "recipe-apply") {
    resetRecipeWizard(contextContainer || null);
  } else if (mode === "host-create") {
    resetHostWizard();
  } else if (mode === "network") {
    resetNetworkWizard(contextContainer || null, options);
  } else if (mode === "accounts") {
    state.wizard.context.container = contextContainer;
    state.wizard.accounts = { action: options.accountAction, name: "", password: "", groups: "", remove_home: false };
  } else if (mode === "firewall") {
    resetFirewallWizard(options.firewallMode || "open");
  } else if (mode === "vm-snapshot") {
    resetVmSnapshotWizard(options.vmName || null);
  } else if (mode === "container-snapshot") {
    resetContainerSnapshotWizard(contextContainer || null);
  } else if (mode === "container-restore") {
    state.wizard.context.container = contextContainer || null;
    state.wizard.containerRestore = {
      filename: options.filename,
      destination: state.containerIndex.has(contextContainer) ? "" : contextContainer,
      listContainer: options.listContainer || null,
    };
  } else if (mode === "exec") {
    resetExecWizard(contextContainer || null);
  } else if (mode === "site-create") {
    resetSiteCreateWizard();
  } else if (mode === "site-deploy") {
    resetSiteDeployWizard(options.siteId || "");
  } else if (mode === "site-backup") {
    resetSiteBackupWizard(options.siteId || "");
  } else if (mode === "site-rollback") {
    resetSiteRollbackWizard(options.siteId || "");
  } else if (mode === "site-services") {
    resetSiteServicesWizard(options.siteId || "");
  }
  renderWizard();
}

function setWizardStep(nextStep) {
  const total = Math.max(1, wizardStepTotal(state.wizard.mode));
  const parsed = Number.parseInt(String(nextStep), 10);
  const target = Number.isFinite(parsed) ? parsed : 0;
  const bounded = Math.max(0, Math.min(total - 1, target));
  state.wizard.prevStep = state.wizard.step;
  state.wizard.step = bounded;
  state.wizard.maxStep =
    state.wizard.mode === "system-upgrade" && bounded === 0 ? 0 : Math.max(state.wizard.maxStep || 0, bounded);
  if (state.wizard.mode === "recipe-apply" && state.wizard.context.container && bounded < 2) {
    state.wizard.recipe.review = null;
    state.wizard.maxStep = Math.min(state.wizard.maxStep, 1);
  }
  if ((state.wizard.mode === "network" || state.wizard.mode === "accounts") && bounded === 0) state.wizard.maxStep = 0;
  if (state.wizard.mode === "site-rollback" && bounded === 0) {
    state.wizard.siteRollback.review = null;
    state.wizard.maxStep = 0;
  }
}

function closeWizardState() {
  state.wizard.accounts = null;
  if (state.wizard.mode === "site-rollback") state.wizard.siteRollback.review = null;
  if (state.wizard.mode === "recipe-apply") resetRecipeWizard();
  if (state.wizard.mode === "network") state.wizard.network = null;
  state.wizard.active = false;
  state.wizard.error = null;
  state.wizard.mode = null;
  state.wizard.busy = false;
}

function renderBreadcrumb(wizardSteps = []) {
  const path = buildPath(state.selectedId || state.rootId);
  const pathMarkup = path
    .map((node, index) => {
      const active = index === path.length - 1;
      const activeClass = active ? "active" : "";
      const disabled = active ? "disabled" : "";
      const separator = index < path.length - 1 ? `<span class="breadcrumb-sep">/</span>` : "";
      return `
        <button class="breadcrumb-node ${activeClass}" data-nav-node-id="${node.id}" ${disabled}>${escapeHtml(node.title)}</button>
        ${separator}
      `;
    })
    .join("");

  const wizard = state.wizard;
  let wizardMarkup = "";
  if (wizard.active && wizard.mode) {
    const fallbackSteps = Array.from({ length: wizardStepTotal(wizard.mode) }, (_, index) => `Step ${index + 1}`);
    const stepTitles = Array.isArray(wizardSteps) && wizardSteps.length ? wizardSteps : fallbackSteps;
    const totalSteps = Math.max(stepTitles.length, 1);
    const stepMarkup = stepTitles
      .map((title, index) => {
        const active = index === wizard.step ? "active" : "";
        const done = index <= wizard.maxStep ? "done" : "";
        const locked = index > wizard.maxStep ? "locked" : "";
        const disabled = wizard.busy || index > wizard.maxStep ? "disabled" : "";
        return `<button class="wizard-crumb-step ${active} ${done} ${locked}" data-wizard-action="goto-step" data-step-index="${index}" ${disabled}>${
          index + 1
        }. ${escapeHtml(title)}</button>`;
      })
      .join("");
    wizardMarkup = `
      <div class="wizard-crumb-box">
        <div class="wizard-crumb-head">
          <div class="wizard-crumb-title">${escapeHtml(wizardModeLabel(wizard.mode))}</div>
          <span class="pill">${wizard.step + 1}/${totalSteps}</span>
        </div>
        <div class="wizard-crumb-steps">${stepMarkup}</div>
      </div>
    `;
  }

  elements.breadcrumb.innerHTML = `
    <div class="breadcrumb-path">${pathMarkup}</div>
    ${wizardMarkup}
  `;
}

function renderTree() {
  const path = buildPath(state.selectedId || state.rootId);
  elements.tree.innerHTML = path
    .map((node, index) => {
      const active = index === path.length - 1 ? "active" : "";
      return `
        <button class="tree-item ${active}" data-node-id="${node.id}">
          <span class="tree-index">${index + 1}</span>
          <span>${escapeHtml(node.title)}</span>
        </button>
      `;
    })
    .join("");
  renderBreadcrumb();
}

function renderStatusLine() {
  const count = state.containers.length;
  const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const authLabel = state.auth.mode === "none" ? "Auth: locked" : `Auth: ${state.auth.mode}`;
  const manifestLabel = {
    stale: " | Showing last valid app deck",
    unavailable: " | App manifests unavailable",
  }[state.manifestStatus] || "";
  elements.statusLine.textContent = `Containers: ${count} | ${authLabel} | Last sync: ${time}${manifestLabel}`;
  if (state.fortress.status === "error") {
    elements.fortressStatus.textContent = `Fortress: offline`;
    elements.fortressStatus.classList.add("error");
  } else {
    elements.fortressStatus.textContent = `Fortress: online`;
    elements.fortressStatus.classList.remove("error");
  }
}

function renderFastActions() {
  if (!elements.fastActions) {
    return;
  }
  const configured = activeFastActionProfile().actions;
  const settingsAvailable = state.nodesById.has("settings");
  const buttonsMarkup = configured
    .map((id) => {
      const option = fastActionOptionById(id);
      if (!option) {
        return "";
      }
      return `<button class="action ${option.variant || "ghost"}" data-action-id="${option.id}">${escapeHtml(
        option.label
      )}</button>`;
    })
    .join("");
  const pendingResume = state.ui.pendingWizardResume;
  const resumeMarkup =
    pendingResume && !state.wizard.active
      ? `
    <div class="wizard-resume" role="status">
      <span class="wizard-resume-text">
        Unfinished <strong>${escapeHtml(wizardModeLabel(pendingResume.mode))}</strong> wizard
        (step ${pendingResume.step + 1}/${wizardStepTotal(pendingResume.mode)}${
          pendingResume.container ? `, ${escapeHtml(pendingResume.container)}` : ""
        })
      </span>
      <button class="action mini" data-action-id="wizard-resume">Resume</button>
      <button class="action ghost mini" data-action-id="wizard-resume-discard">Discard</button>
    </div>
  `
      : "";
  elements.fastActions.hidden = false;
  elements.fastActions.innerHTML = `
    ${resumeMarkup}
    <div class="fast-actions-head">
      <div class="fast-actions-title">Fast Actions</div>
      ${
        settingsAvailable
          ? `<button class="action ghost mini" data-action-id="open-settings">Customize</button>`
          : ""
      }
    </div>
    <div class="fast-actions-row">
      ${buttonsMarkup}
    </div>
  `;
}

function renderCard(node, index, useIntroAnimation = false) {
  const status = node.meta && node.meta.status ? normalizeStatus(node.meta.status) : null;
  const badgeClass = node.badge ? node.badge.toLowerCase().replace(/[^a-z0-9]+/g, "-") : null;
  const expanded = node.id === state.ui.expandedCardId ? "expanded" : "";
  const selected = node.id === state.selectedId ? "selected" : "";
  const delay = `${index * 0.05}s`;
  const introClass = useIntroAnimation ? "intro" : "steady";
  const delayStyle = useIntroAnimation ? `style="animation-delay: ${delay}"` : "";
  return `
    <article class="app-card ${introClass} ${selected} ${expanded}" data-node-id="${node.id}" ${delayStyle}>
      <div class="app-card-frame">
        <div class="card-head">
          <button
            class="card-icon-button"
            data-card-open-node="${node.id}"
            title="Open ${escapeHtml(node.title || node.id)}"
            aria-label="Open ${escapeHtml(node.title || node.id)}"
          >
            <span class="card-icon">${iconFor(node.icon)}</span>
          </button>
          <button
            class="card-summary"
            data-card-expand-node="${node.id}"
            aria-expanded="${expanded ? "true" : "false"}"
            aria-label="More info for ${escapeHtml(node.title || node.id)}"
          >
            <span class="card-title">${escapeHtml(node.title || "")}</span>
            <span class="card-desc">${escapeHtml(node.description || "")}</span>
          </button>
        </div>
        <div class="card-meta">
          ${status ? `<span class="pill ${status}">${status}</span>` : ""}
          ${badgeClass ? `<span class="pill ${badgeClass}">${escapeHtml(node.badge)}</span>` : ""}
          ${node.meta && node.meta.ip ? `<span class="pill">${node.meta.ip}</span>` : ""}
        </div>
      </div>
      <div class="app-card-tab" aria-hidden="true"></div>
    </article>
  `;
}

function appCardsPerRow() {
  const width = elements.grid ? elements.grid.clientWidth : window.innerWidth;
  if (width < 680) {
    return 1;
  }
  if (width < 1024) {
    return 2;
  }
  if (width < 1400) {
    return 3;
  }
  return 4;
}

function stableHash(text) {
  let hash = 0;
  const value = String(text || "");
  for (let i = 0; i < value.length; i += 1) {
    hash = (hash << 5) - hash + value.charCodeAt(i);
    hash |= 0;
  }
  return Math.abs(hash);
}

function renderNodeGraphBars(node) {
  const base = stableHash(node && (node.id || node.title || "app"));
  const cpu = 24 + (base % 62);
  const mem = 28 + (Math.floor(base / 7) % 58);
  const io = 20 + (Math.floor(base / 13) % 66);
  const lanes = [
    { label: "cpu", value: cpu },
    { label: "ram", value: mem },
    { label: "io", value: io },
  ];
  return lanes
    .map(
      (lane) => `
        <div class="row-graph-lane">
          <span class="row-graph-label">${escapeHtml(lane.label)}</span>
          <span class="row-graph-meter"><span class="row-graph-fill" style="width:${lane.value}%"></span></span>
          <span class="row-graph-value">${lane.value}%</span>
        </div>
      `
    )
    .join("");
}

function renderMoreInfoPanel(node) {
  if (!node) {
    return "";
  }
  const path = buildPath(state.selectedId || state.rootId);
  const pathMarkup = path
    .map(
      (entry) =>
        `<button class="row-more-nav-link" data-nav-node-id="${entry.id}" title="Go to ${escapeHtml(entry.title)}">${escapeHtml(
          entry.title
        )}</button>`
    )
    .join('<span class="row-more-nav-sep">/</span>');
  const status = node.meta && node.meta.status ? normalizeStatus(node.meta.status) : null;
  const actions = Array.isArray(node.actions) ? node.actions.slice(0, 8) : [];
  const quickActions = actions.length ? actions : [{ id: "refresh", label: "Sync Deck", variant: "ghost" }];
  const badges = [
    status ? `<span class="pill ${status}">${escapeHtml(status)}</span>` : "",
    node.badge ? `<span class="pill">${escapeHtml(node.badge)}</span>` : "",
    node.meta && node.meta.ip ? `<span class="pill">${escapeHtml(node.meta.ip)}</span>` : "",
  ]
    .filter(Boolean)
    .join("");
  return `
    <div class="row-more-content">
      <div class="row-more-nav">
        ${pathMarkup}
        <span class="row-more-nav-sep">/</span>
        <span class="row-more-nav-current">${escapeHtml(node.title || "App")}</span>
      </div>
      <div class="row-more-layout">
        <aside class="row-more-side">
          <div class="row-more-head">
            <div class="row-more-icon">${iconFor(node.icon)}</div>
            <div class="row-more-copy">
              <div class="row-more-title">${escapeHtml(node.title || "App")}</div>
              <div class="row-more-desc">${escapeHtml(node.description || "Open this app to inspect and execute actions.")}</div>
              <div class="card-meta">${badges}</div>
            </div>
          </div>
          <div class="row-more-side-actions">
            <button class="action" data-card-open-node="${node.id}" data-open-mode="expanded">Open</button>
            <button class="action ghost" data-card-expand-node="${node.id}">Close</button>
          </div>
        </aside>
        <section class="row-more-main">
          <div class="row-more-main-title">Live Signals</div>
          <div class="row-more-graphs">
            ${renderNodeGraphBars(node)}
          </div>
          <div class="row-more-main-title">Fast Actions</div>
          <div class="row-more-actions">
            ${
              quickActions
                .map(
                  (action) =>
                    `<button class="action ${action.variant || "ghost"}" data-action-id="${action.id}" data-node-id="${node.id}">${escapeHtml(
                      action.label || action.id
                    )}</button>`
                )
                .join("")
            }
          </div>
        </section>
      </div>
      <div class="row-more-foot">
        <div class="row-more-foot-note">Action surface expanded from this app button.</div>
        <div class="row-more-foot-rule"></div>
      </div>
    </div>
  `;
}

function formatPercentValue(value) {
  if (!Number.isFinite(value)) {
    return "n/a";
  }
  return `${Math.round(value)}%`;
}

function monitoringHostMetrics(host) {
  return {
    cpu_percent: host?.cpu?.used_percent ?? host?.cpu_percent,
    memory_percent: host?.memory?.used_percent ?? host?.memory_percent,
    disk_percent: host?.disk?.used_percent ?? host?.disk_percent,
  };
}

function normalizeMonitoringSnapshot(snapshot) {
  const entries = Array.isArray(snapshot.containers)
    ? snapshot.containers.filter((entry) => entry?.name).map((entry) => [entry.name, entry])
    : Object.entries(snapshot.containers || {});
  return {
    ...snapshot,
    host: monitoringHostMetrics(snapshot.host),
    containers: Object.fromEntries(entries.filter(([, data]) => data).map(([name, data]) => [name, {
      cpu_percent: data.cpu_percent,
      cpu_cores: data.cpu?.usage_cores,
      memory_percent: data.memory?.used_percent ?? data.memory_percent,
      disk_percent: data.disk?.used_percent ?? data.disk_percent,
      process_count: data.processes ?? data.process_count,
    }])),
    history_samples: Array.isArray(snapshot.history_samples)
      ? snapshot.history_samples.map((sample) => ({ host: monitoringHostMetrics(sample?.host) }))
      : [],
  };
}

function formatContainerCpu(data) {
  return Number.isFinite(data.cpu_cores)
    ? `${Number(data.cpu_cores.toFixed(2))} cores`
    : formatPercentValue(data.cpu_percent);
}

function routeUsesTls(route) {
  const mode = route && route.tls && route.tls.mode ? String(route.tls.mode).toLowerCase() : "http";
  return mode !== "disabled" && mode !== "http" && mode !== "off";
}

function normalizeHomeActions(node, extraActions = []) {
  const source = [
    ...(Array.isArray(node && node.actions) ? node.actions : []),
    ...(Array.isArray(extraActions) ? extraActions : []),
  ];
  const seen = new Set();
  const actions = [];
  for (const action of source) {
    const id = action && action.id ? String(action.id).trim() : "";
    if (!id || seen.has(id)) {
      continue;
    }
    seen.add(id);
    actions.push({
      id,
      label: action.label || id,
      variant: action.variant || "ghost",
      nodeId: action.nodeId || null,
    });
  }
  return actions;
}

function renderHomeActionButtons(actions, nodeId) {
  const list = Array.isArray(actions) ? actions : [];
  if (!list.length) {
    return "";
  }
  return list
    .map((action) => {
      const targetNodeId = action.nodeId || nodeId || "";
      return `<button class="action ${escapeHtml(action.variant || "ghost")}" data-action-id="${escapeHtml(action.id)}" data-node-id="${escapeHtml(
        targetNodeId
      )}">${escapeHtml(action.label || action.id)}</button>`;
    })
    .join("");
}

function serializeHomeActionDataAttrs(params = {}) {
  if (!params || typeof params !== "object") {
    return "";
  }
  return Object.entries(params)
    .map(([key, value]) => {
      const normalizedKey = String(key || "")
        .trim()
        .replace(/[^a-zA-Z0-9_-]+/g, "");
      if (!normalizedKey || value === null || value === undefined) {
        return "";
      }
      return `data-${normalizedKey}="${escapeHtml(String(value))}"`;
    })
    .filter(Boolean)
    .join(" ");
}

function renderHomeMetricCards(metrics) {
  const list = Array.isArray(metrics) ? metrics : [];
  if (!list.length) {
    return "";
  }
  return `
    <div class="app-home-metrics">
      ${list
        .map(
          (metric) => `
            <div class="app-home-metric ${escapeHtml(metric && metric.tone ? metric.tone : "")}">
              <span class="app-home-metric-label">${escapeHtml(metric && metric.label ? metric.label : "")}</span>
              <span class="app-home-metric-value">${escapeHtml(metric && metric.value !== undefined ? metric.value : "n/a")}</span>
            </div>
          `
        )
        .join("")}
    </div>
  `;
}

function renderHomeItemCards(items, emptyText, fallbackNodeId = "") {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) {
    return `<div class="app-home-empty">${escapeHtml(emptyText || "No records available for this app.")}</div>`;
  }
  return `
    <div class="app-home-items">
      ${list
        .map((item) => {
          const pills = Array.isArray(item.pills) ? item.pills : [];
          const pillMarkup = pills
            .map((pill) => {
              if (!pill) {
                return "";
              }
              if (typeof pill === "string") {
                return `<span class="pill">${escapeHtml(pill)}</span>`;
              }
              const tone = pill.tone ? ` ${escapeHtml(pill.tone)}` : "";
              return `<span class="pill${tone}">${escapeHtml(pill.label || "")}</span>`;
            })
            .join("");
          const itemActions = Array.isArray(item.actions) ? item.actions : [];
          const actionMarkup = itemActions
            .map((action) => {
              if (!action) {
                return "";
              }
              if (action.href) {
                return `<a class="action ghost backup-download" href="${escapeHtml(action.href)}" download>${escapeHtml(action.label)}</a>`;
              }
              if (!action.id) return "";
              const targetNodeId = action.nodeId || item.nodeId || fallbackNodeId || "";
              const paramsMarkup = serializeHomeActionDataAttrs(action.params || {});
              return `<button class="action ${escapeHtml(action.variant || "ghost")}" data-action-id="${escapeHtml(
                action.id
              )}" data-node-id="${escapeHtml(targetNodeId)}" ${paramsMarkup} ${action.disabled ? "disabled" : ""}>${escapeHtml(action.label || action.id)}</button>`;
            })
            .join("");
          return `
            <article class="app-home-item">
              <div class="app-home-item-head">
                <div class="app-home-item-title">${escapeHtml(item.title || "Untitled")}</div>
                ${
                  item.navNodeId
                    ? `<button class="action ghost mini" data-nav-node-id="${escapeHtml(item.navNodeId)}">Open</button>`
                    : ""
                }
              </div>
              ${item.detail ? `<div class="app-home-item-detail">${escapeHtml(item.detail)}</div>` : ""}
              ${pillMarkup ? `<div class="card-meta">${pillMarkup}</div>` : ""}
              ${actionMarkup ? `<div class="card-actions app-home-item-actions">${actionMarkup}</div>` : ""}
              ${item.siteHealth ? renderSiteHealth(item.siteHealth) : ""}
            </article>
          `;
        })
        .join("")}
    </div>
  `;
}

function buildAppHomeModel(node) {
  const defaultNode = node || {};
  const model = {
    kicker: "App Home",
    title: defaultNode.title ? `${defaultNode.title} Home` : "App Home",
    description:
      defaultNode.description || "No sub-apps are available here yet. Use these actions and summaries to operate this section.",
    metrics: [],
    actions: normalizeHomeActions(defaultNode, [{ id: "refresh", label: "Sync Deck", variant: "ghost" }]),
    itemsTitle: "Latest Signals",
    items: [],
    emptyText: "No records available for this app yet.",
  };

  const nodeId = defaultNode.id || "";
  if (isBackupNode(defaultNode)) {
    const container = defaultNode.context?.container;
    const view = backupView(container);
    model.kicker = container || "Containers";
    model.title = container ? "Container Backups" : "Backups";
    model.itemsTitle = "Stored archives";
    model.actions = normalizeHomeActions(defaultNode, [{ id: "container-backups-refresh", label: "Refresh archives" }]);
    model.notice = view.error ? { message: view.error, error: true } : view.notice;
    model.emptyText = view.loading || !view.loaded
      ? "Loading backups…"
      : view.error ? "Archive list unavailable." : "No stored archives.";
    model.items = view.items.map((item) => {
      const archiveUrl = `/api/backup/download/${encodeURIComponent(item.filename)}`;
      const params = { filename: item.filename };
      return {
        title: item.container,
        detail: item.filename,
        pills: [
          item.timestamp,
          formatBackupSize(item.sizeBytes),
          view.verified.has(item.filename) ? { label: "Verified", tone: "running" } : null,
        ],
        actions: [
          { label: "Download", href: archiveUrl },
          { id: "container-backup-verify", label: view.verifying === item.filename ? "Verifying…" : "Verify", params, disabled: Boolean(view.verifying) },
          { id: "container-backup-restore", label: "Restore", params },
        ],
      };
    });
    return model;
  }
  if (nodeId === "containers") {
    const running = state.containers.filter((container) => normalizeStatus(container.status) === "running").length;
    const stopped = state.containers.filter((container) => normalizeStatus(container.status) === "stopped").length;
    const lamp = state.containers.filter((container) => String(container.stack || "").toLowerCase() === "lamp").length;
    model.kicker = "Main App";
    model.metrics = [
      { label: "Total", value: String(state.containers.length) },
      { label: "Running", value: String(running), tone: "running" },
      { label: "Stopped", value: String(stopped), tone: "stopped" },
      { label: "LAMP", value: String(lamp), tone: "soon" },
    ];
    model.itemsTitle = "Container Inventory";
    model.items = state.containers.slice(0, 8).map((container) => {
      const status = normalizeStatus(container.status);
      return {
        title: container.name || "container",
        detail: `${container.ip || "IP pending"} • ${container.architecture || "unknown arch"}`,
        navNodeId: `container:${container.name}`,
        pills: [
          { label: status, tone: status === "running" ? "running" : status === "stopped" ? "stopped" : "" },
          container.stack ? { label: String(container.stack).toUpperCase() } : null,
        ].filter(Boolean),
      };
    });
    model.emptyText = "No containers found. Use New Container to get started.";
    model.actions = normalizeHomeActions(defaultNode, [{ id: "refresh", label: "Sync Deck", variant: "ghost" }]);
    return model;
  }

  if (nodeId === "routing") {
    const routes = Array.isArray(state.routes) ? state.routes : [];
    const enabled = routes.filter((route) => route.enabled !== false).length;
    const tls = routes.filter((route) => routeUsesTls(route)).length;
    const wildcard = routes.filter((route) => String(route.domain || "").startsWith("*.")).length;
    model.kicker = "Main App";
    model.metrics = [
      { label: "Routes", value: state.routesLoading ? "loading..." : String(routes.length) },
      { label: "Enabled", value: String(enabled), tone: "running" },
      { label: "TLS", value: String(tls), tone: "soon" },
      { label: "Wildcard", value: String(wildcard) },
    ];
    model.itemsTitle = "Domain Map";
    model.items = routes.slice(0, 8).map((route) => {
      const target = route.container_name
        ? `${route.container_name}:${route.container_port || 80}`
        : `host:${route.container_port || 80}`;
      const listen = `${route.listen_address || "0.0.0.0"}:${route.listen_port || 80}`;
      return {
        title: route.domain || "route",
        detail: `${listen} -> ${target}`,
        nodeId: nodeId,
        pills: [
          { label: route.enabled === false ? "disabled" : "enabled", tone: route.enabled === false ? "stopped" : "running" },
          { label: routeUsesTls(route) ? (route.tls && route.tls.mode ? route.tls.mode : "tls") : "http" },
        ],
        actions:
          route.domain && route.domain.trim()
            ? [
                {
                  id: "route-refresh",
                  label: "Refresh",
                  variant: "ghost",
                  params: { domain: route.domain },
                },
                {
                  id: "route-delete",
                  label: "Delete",
                  variant: "danger ghost",
                  params: { domain: route.domain },
                },
              ]
            : [],
      };
    });
    model.emptyText = state.routesLoading
      ? "Loading routes..."
      : "No routes configured. Use Add Route to publish a container.";
    return model;
  }

  if (nodeId === "recipes") {
    const recipes = Array.isArray(state.recipes) ? state.recipes : [];
    const deps = recipes.filter((recipe) => {
      const count = Array.isArray(recipe.dependencies) ? recipe.dependencies.length : recipe.dependencies_count || 0;
      return count > 0;
    }).length;
    const withParams = recipes.filter((recipe) => {
      const keys = Array.isArray(recipe.parameter_keys) ? recipe.parameter_keys.length : 0;
      return keys > 0;
    }).length;
    const latest = getLatestRecipeApplyReport();
    model.kicker = "Main App";
    model.metrics = [
      { label: "Recipes", value: state.recipesLoading ? "loading..." : String(recipes.length) },
      { label: "With Deps", value: String(deps) },
      { label: "With Params", value: String(withParams) },
      { label: "Last Apply", value: latest ? latest.recipe : "none" },
    ];
    model.itemsTitle = "Recipe Catalog";
    model.items = recipes.slice(0, 8).map((recipe) => {
      const depsCount = Array.isArray(recipe.dependencies) ? recipe.dependencies.length : recipe.dependencies_count || 0;
      return {
        title: recipe.name || "recipe",
        detail: recipe.description || "No description",
        pills: [
          { label: `${depsCount} deps` },
          { label: `${recipe.packages_count || 0} pkg` },
          { label: `${recipe.commands_count || 0} cmd` },
        ],
      };
    });
    model.emptyText = state.recipesLoading
      ? "Loading recipes..."
      : "No recipes found. Seed LAMP to create starter recipes.";
    return model;
  }

  if (nodeId === "monitoring") {
    const snapshot = state.monitoring || null;
    const host = snapshot && snapshot.host ? snapshot.host : {};
    const alerts = snapshot && snapshot.alerts ? snapshot.alerts : {};
    const hostAlerts = (Array.isArray(alerts.host) ? alerts.host.length : 0)
      + Number(snapshot?.scheduled_tls_renewal?.status === "error")
      + Number(hostBackupNeedsAttention(snapshot?.scheduled_host_backup))
      + Number(auditExportNeedsAttention(snapshot?.audit_export));
    const containerAlerts = alerts.containers && typeof alerts.containers === "object" ? alerts.containers : {};
    const containerAnomalies = snapshot?.anomalies?.containers || {};
    const containerAlertCount = Object.values(containerAlerts).reduce(
      (sum, value) => sum + (Array.isArray(value) ? value.length : 0),
      0
    );
    const alertCount = hostAlerts + containerAlertCount + (snapshot?.recipe_health_alerts?.length || 0);
    model.kicker = "Main App";
    model.metrics = [
      { label: "CPU", value: snapshot ? formatPercentValue(host.cpu_percent) : state.monitoringRequest ? "loading..." : "n/a" },
      { label: "RAM", value: snapshot ? formatPercentValue(host.memory_percent) : "n/a" },
      { label: "Disk", value: snapshot ? formatPercentValue(host.disk_percent) : "n/a" },
      {
        label: "Alerts",
        value: snapshot ? String(alertCount) : "0",
        tone: alertCount > 0 ? "stopped" : "running",
      },
    ];
    model.itemsTitle = "Container Telemetry";
    const containerEntries = snapshot && snapshot.containers ? Object.entries(snapshot.containers) : [];
    containerEntries.sort((a, b) => {
      const aData = a[1] || {};
      const bData = b[1] || {};
      const aPeak = Math.max(Number(aData.cpu_percent) || 0, Number(aData.memory_percent) || 0, Number(aData.disk_percent) || 0);
      const bPeak = Math.max(Number(bData.cpu_percent) || 0, Number(bData.memory_percent) || 0, Number(bData.disk_percent) || 0);
      return bPeak - aPeak;
    });
    model.items = containerEntries.slice(0, 8).map(([name, data]) => {
      const containerAlertList = Array.isArray(containerAlerts[name]) ? containerAlerts[name] : [];
      return {
        title: name,
        detail: `CPU ${formatContainerCpu(data)} • RAM ${formatPercentValue(data.memory_percent)} • Disk ${formatPercentValue(
          data.disk_percent
        )}`,
        pills: [
          containerAlertList.length
              ? { label: `${containerAlertList.length} alerts`, tone: "stopped" }
            : { label: "ok", tone: "running" },
          containerAnomalies[name]?.length ? {
            label: `${containerAnomalies[name].length} ${containerAnomalies[name].length === 1 ? "anomaly" : "anomalies"}`,
            tone: "soon",
          } : null,
          Number.isFinite(data.process_count) ? { label: `${data.process_count} procs` } : null,
        ].filter(Boolean),
      };
    });
    model.emptyText = state.monitoringRequest
      ? "Loading monitoring snapshot..."
      : snapshot ? "No containers to display." : "No monitoring snapshot loaded yet. Refresh to fetch current metrics.";
    return model;
  }

  if (nodeId === "firewall") {
    const fw = state.firewall || {};
    const rules = Array.isArray(fw.rules) ? fw.rules : [];
    const allow = rules.filter((rule) => {
      const action = String(rule.action || "allow").toLowerCase();
      return action.includes("allow") || action.includes("accept");
    }).length;
    const blocked = rules.filter((rule) => {
      const action = String(rule.action || "").toLowerCase();
      return action.includes("deny") || action.includes("reject") || action.includes("drop");
    }).length;
    model.kicker = "Main App";
    model.metrics = [
      { label: "Backend", value: fw.backend || (state.firewallLoading ? "loading..." : "unknown") },
      { label: "Rules", value: String(rules.length) },
      { label: "Allow", value: String(allow), tone: "running" },
      { label: "Block", value: String(blocked), tone: blocked > 0 ? "stopped" : "" },
    ];
    model.itemsTitle = "Rule Snapshot";
    model.items = rules.slice(0, 8).map((rule) => ({
      title: `${rule.port || "?"}/${rule.protocol || "tcp"}`,
      detail: `${rule.source || "any source"} • ${rule.interface || "all interfaces"}`,
      pills: [{ label: rule.action || "allow" }],
    }));
    model.emptyText = state.firewallLoading
      ? "Loading firewall rules..."
      : "No firewall rules loaded yet. Use Open Port or Refresh Rules.";
    return model;
  }

  if (nodeId === "packages") {
    const lastPreflight = state.systemUpgrade.lastPreflight;
    const lastExecution = state.systemUpgrade.lastExecution;
    const lastUpdateReload = state.systemUpgrade.lastUpdateReload;
    model.kicker = "Main App";
    model.metrics = [
      { label: "Preflight", value: lastPreflight ? "ready" : "none" },
      { label: "Upgrade", value: lastExecution ? "run" : "never" },
      { label: "Update+Reload", value: lastUpdateReload ? "run" : "never" },
    ];
    model.itemsTitle = "Recent Operations";
    model.items = [
      lastPreflight
        ? {
            title: "Last preflight",
            detail: new Date(lastPreflight.at).toLocaleString(),
            pills: [
              {
                label: `${Array.isArray(lastPreflight.preflight && lastPreflight.preflight.migrations ? lastPreflight.preflight.migrations : [])
                  .length} migration changes`,
              },
            ],
          }
        : null,
      lastExecution
        ? {
            title: "Last upgrade",
            detail: new Date(lastExecution.at).toLocaleString(),
            pills: [{ label: (lastExecution.result && lastExecution.result.message) || "completed", tone: "running" }],
          }
        : null,
      lastUpdateReload
        ? {
            title: "Last update check",
            detail: new Date(lastUpdateReload.at).toLocaleString(),
            pills: [
              {
                label: lastUpdateReload.result && lastUpdateReload.result.updated ? "updated" : "no changes",
                tone: lastUpdateReload.result && lastUpdateReload.result.updated ? "running" : "soon",
              },
            ],
          }
        : null,
    ].filter(Boolean);
    model.emptyText = "No package operations recorded in this session yet.";
    return model;
  }

  if (nodeId === "hosts") {
    const hosts = Array.isArray(state.hosts) ? state.hosts : [];
    const installed = hosts.filter((host) => Boolean(host.installed)).length;
    model.kicker = "Main App";
    model.metrics = [
      { label: "Hosts", value: state.hostsLoading ? "loading..." : String(hosts.length) },
      { label: "Installed", value: String(installed), tone: "running" },
      { label: "Pending", value: String(Math.max(hosts.length - installed, 0)), tone: "soon" },
    ];
    model.itemsTitle = "Host Inventory";
    model.items = hosts.slice(0, 8).map((host) => ({
      title: host.name || "host",
      detail: host.ssh_host ? `${host.ssh_host}${host.ssh_port ? `:${host.ssh_port}` : ""}` : "SSH endpoint missing",
      pills: [
        { label: host.installed ? "installed" : "new", tone: host.installed ? "running" : "soon" },
        host.os_type ? { label: host.os_type } : null,
      ].filter(Boolean),
    }));
    model.emptyText = state.hostsLoading ? "Loading hosts..." : "No hosts registered yet. Add a host to start.";
    return model;
  }

  if (nodeId === "vms") {
    const vms = Array.isArray(state.vms) ? state.vms : [];
    const running = vms.filter((vm) => String(vm.status || vm.state || "").toLowerCase() === "running").length;
    const snapshots = vms.reduce((sum, vm) => sum + (Array.isArray(vm.snapshots) ? vm.snapshots.length : 0), 0);
    const invalid = vms.filter((vm) => vm.validation?.valid === false);
    model.kicker = "Main App";
    model.metrics = [
      { label: "VMs", value: state.vmsLoading ? "loading..." : String(vms.length) },
      { label: "Running", value: String(running), tone: "running" },
      { label: "Snapshots", value: String(snapshots) },
    ];
    if (invalid.length) {
      model.metrics.push({ label: "Configuration issues", value: String(invalid.length), tone: "stopped" });
    }
    model.itemsTitle = "VM Lab Status";
    const orderedVms = invalid.concat(vms.filter((vm) => vm.validation?.valid !== false));
    model.items = orderedVms.slice(0, 8).map((vm) => {
      const status = String(vm.status || vm.state || "unknown");
      const configurationIssue = vm.validation?.valid === false;
      const details = `${vm.profile || vm.provider || "vm"} • ${vm.memory_mb ? `${vm.memory_mb}MB` : "memory ?"} • ${
        vm.disk_gb ? `${vm.disk_gb}GB` : "disk ?"
      }`;
      return {
        title: vm.name || "vm",
        detail: [configurationIssue ? vm.validation.message : details, state.vmReceipts.get(vm.name)].filter(Boolean).join(" • "),
        nodeId: nodeId,
        pills: [
          { label: status, tone: status.toLowerCase() === "running" ? "running" : "stopped" },
          configurationIssue ? { label: "Configuration issue", tone: "danger" } : null,
        ],
        actions: vmControls(vm),
      };
    });
    model.emptyText = state.vmsLoading ? "Loading VMs..." : "No VMs defined yet.";
    return model;
  }

  if (nodeId === "sites") {
    const sites = Array.isArray(state.sites) ? state.sites : [];
    const active = sites.filter((site) => String(site.status || "").trim().toLowerCase() === "active").length;
    let backups = 0;
    for (const list of state.siteBackups.values()) {
      backups += Array.isArray(list) ? list.length : 0;
    }
    model.kicker = "Main App";
    model.metrics = [
      { label: "Sites", value: state.sitesLoading ? "loading..." : String(sites.length) },
      { label: "Active", value: String(active), tone: "running" },
      { label: "Backups", value: String(backups) },
    ];
    model.itemsTitle = "Site Inventory";
    model.items = sites.slice(0, 8).map((site) => {
      const siteId = site.id || site.name;
      const detail = state.siteDetails.get(siteId) || site;
      const domain = detail.primary_domain || site.primary_domain || "domain pending";
      const container = detail.container_name || site.container_name || "container ?";
      const status = String(site.status || "unknown");
      const recoveryActions = siteRecoveryActions(siteId, site.pending_recovery);
      return {
        title: siteId || "site",
        detail: `${domain} • ${container}`,
        siteHealth: state.siteHealth.get(siteId),
        nodeId: nodeId,
        pills: [
          { label: status, tone: status.trim().toLowerCase() === "active" ? "running" : "stopped" },
          siteRecoveryPill(site.pending_recovery),
          detail.runtime && detail.runtime.php_version ? { label: `PHP ${detail.runtime.php_version}` } : null,
        ].filter(Boolean),
        actions:
          siteId && String(siteId).trim()
            ? [
                ...(recoveryActions.length
                  ? recoveryActions
                  : [
                      { id: "site-deploy", label: "Deploy", variant: "ghost", params: { site: siteId } },
                      { id: "site-backup", label: "Backup", variant: "ghost", params: { site: siteId } },
                    ]),
                { id: "site-health", label: "Check health", variant: "ghost", params: { site: siteId }, disabled: state.siteHealth.get(siteId)?.loading },
              ]
            : [],
      };
    });
    model.emptyText = state.sitesLoading ? "Loading sites..." : "No sites yet. Create one to begin.";
    return model;
  }

  if (nodeId === "settings") {
    const selectedFastActions = activeFastActionProfile().actions;
    const latestUpdateReload = state.systemUpgrade.lastUpdateReload;
    const latestStatus = latestUpdateReload
      ? latestUpdateReload.result && latestUpdateReload.result.updated
        ? "updated"
        : "no changes"
      : "never";
    model.kicker = "Main App";
    model.metrics = [
      { label: "Fast Actions", value: String(selectedFastActions.length) },
      { label: "Update Check", value: latestStatus, tone: latestStatus === "updated" ? "running" : "soon" },
      { label: "Session", value: state.auth.mode || "none" },
    ];
    model.itemsTitle = "Current Fast Actions";
    model.items = selectedFastActions
      .map((id) => fastActionOptionById(id))
      .filter(Boolean)
      .map((option) => ({
        title: option.label,
        detail: option.description,
        pills: [{ label: option.variant || "action" }],
      }));
    model.emptyText = "No fast actions selected.";
    model.actions = normalizeHomeActions(defaultNode, [
      { id: "settings-fast-actions-default", label: "Reset Fast Actions", variant: "ghost" },
      ...(state.admin.active && state.admin.username ? [
        { id: "admin-security", label: "Admin security", variant: "ghost" },
        { id: "admin-activity", label: "Admin activity", variant: "ghost" },
      ] : []),
    ]);
    return model;
  }

  if (nodeId.endsWith(":container-packages")) {
    model.kicker = defaultNode.context.container;
    return model;
  }

  if (nodeId.endsWith(":container-recipes")) {
    const target = defaultNode.context.container;
    const catalog = state.containerRecipeCatalogs.get(target);
    model.kicker = target;
    model.itemsTitle = "Available recipes";
    model.notice = catalog?.error ? { message: catalog.error, error: true } : null;
    model.actions = model.actions.filter((action) => action.id !== "recipes-apply" || (catalog?.canApply && catalog.recipes.length));
    model.items = (catalog?.recipes || []).map((recipe) => ({
      title: recipe.name,
      detail: recipe.description || "",
      pills: [
        recipe.version,
        `${Number(recipe.packages_count) || 0} packages`,
        `${Number(recipe.commands_count) || 0} commands`,
      ],
      actions: catalog.canApply ? [{ id: "recipes-apply", label: "Review plan", params: { recipe: recipe.name } }] : [],
    }));
    model.emptyText = catalog?.loading ? "Loading recipes…" : catalog?.error ? "Recipe catalog unavailable." : "No recipes are available.";
    return model;
  }

  if (isContainerNetworkNode(defaultNode) || isContainerAccountsNode(defaultNode)) {
    model.kicker = defaultNode.context.container;
    return model;
  }

  if (defaultNode.context && defaultNode.context.container) {
    const containerName = String(defaultNode.context.container);
    const container = state.containerIndex.get(containerName);
    const status = container ? normalizeStatus(container.status) : "unknown";
    model.kicker = "Container App";
    model.metrics = [
      { label: "Container", value: containerName },
      { label: "Status", value: status, tone: status === "running" ? "running" : status === "stopped" ? "stopped" : "" },
      { label: "IP", value: container && container.ip ? container.ip : "n/a" },
    ];
    model.itemsTitle = "Detected Services";
    const services = container && Array.isArray(container.services) ? container.services : [];
    model.items = services.slice(0, 8).map((service) => ({
      title: service,
      detail: `${containerName} service`,
      pills: [{ label: "available", tone: "running" }],
    }));
    model.emptyText = services.length
      ? model.emptyText
      : "No detected services yet. Use Detect Services or app actions to install components.";
    model.actions = normalizeHomeActions(defaultNode, [
      { id: "refresh", label: "Sync Deck", variant: "ghost" },
      { id: "probe-services", label: "Detect Services", variant: "ghost" },
    ]);
    return model;
  }

  return model;
}

function renderAppHome(node) {
  const model = buildAppHomeModel(node);
  const metricsMarkup = renderHomeMetricCards(model.metrics);
  const actionsMarkup = renderHomeActionButtons(model.actions, node ? node.id : state.rootId);
  const itemsMarkup = renderHomeItemCards(model.items, model.emptyText, node && node.id ? node.id : state.rootId);
  const variant = isBackupNode(node) ? " app-home-backups" : node?.id === "routing" ? " app-home-routing" : "";
  return `
    <section class="app-home-shell${variant}">
      <header class="app-home-head">
        <div class="app-home-icon">${iconFor(node && node.icon)}</div>
        <div class="app-home-copy">
          <div class="app-home-kicker">${escapeHtml(model.kicker || "App Home")}</div>
          <div class="app-home-title">${escapeHtml(model.title || "App Home")}</div>
          <div class="app-home-desc">${escapeHtml(model.description || "")}</div>
        </div>
      </header>
      ${metricsMarkup}
      ${actionsMarkup ? `<div class="app-home-actions">${actionsMarkup}</div>` : ""}
      ${model.notice ? `<div class="event-item${model.notice.error ? " error" : ""}" role="${model.notice.error ? "alert" : "status"}" ${isBackupNode(node) ? "data-backup-notice" : ""}>${escapeHtml(model.notice.message)}</div>` : ""}
      ${node?.id === "routing" ? renderScheduledRoutingRefresh() : ""}
      ${node?.id === "monitoring" && !state.monitoringRequest ? renderScheduledTlsRenewal(state.monitoring?.scheduled_tls_renewal) : ""}
      ${node?.id === "monitoring" && !state.monitoringRequest ? renderScheduledHostBackup(state.monitoring?.scheduled_host_backup) : ""}
      ${node?.id === "monitoring" && !state.monitoringRequest ? renderAuditExport(state.monitoring?.audit_export) : ""}
      ${node?.id === "monitoring" && !state.monitoringRequest ? renderAlertDelivery(state.monitoring?.alert_webhook) : ""}
      ${node?.id === "monitoring" && !state.monitoringRequest ? renderMonitoringSignals(state.monitoring) : ""}
      ${node?.id === "settings" ? renderUpgradeHistory() : ""}
      ${renderTerminalRecordings(node)}
      ${node?.id === "settings" ? renderImagePresetSettings() : ""}
      ${node?.id === "settings" ? renderTokenSettings() : ""}
      ${renderPackageInventory(node)}
      ${node?.id.endsWith(":container-recipes") ? renderContainerRecipeActivity(node.context.container) : ""}
      ${isContainerNetworkNode(node) ? renderContainerNetworkReceipt(state.networkReceipts.get(node.id)) : ""}
      ${renderProxyInventory(node)}
      ${renderSharedMounts(node)}
      ${isContainerAccountsNode(node) ? renderContainerAccounts(node) : ""}
      ${node?.id.endsWith(":container-packages") || isContainerNetworkNode(node) || isContainerAccountsNode(node) ? "" : `<section class="app-home-section">
        <div class="app-home-section-title">${escapeHtml(model.itemsTitle || "Latest Signals")}</div>
        ${itemsMarkup}
      </section>`}
    </section>
  `;
}

function isContainerNetworkNode(node) {
  return node?.id.endsWith(":container-access") || node?.id.endsWith(":container-network");
}

function isContainerAccountsNode(node) {
  return node?.id.endsWith(":container-accounts");
}

function renderContainerAccounts(node) {
  const { can_read_container_accounts: canRead, can_manage_container_accounts: canManage } = state.auth.credential || {};
  const target = node.context.container;
  const view = state.accountInventory?.target === target ? state.accountInventory : null;
  const receipt = state.accountReceipt?.target === target ? state.accountReceipt : null;
  const requestId = (id) => id ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(id)}</code></div>` : "";
  const actions = Object.entries(CONTAINER_ACCOUNT_ACTIONS).map(([id, action]) => ({
    id, label: action.label, variant: action.method === "DELETE" ? "danger" : "ghost",
  }));
  const table = (label, rows, renderRow) => `<details class="event-item">
    <summary>${label} (${rows.length})</summary>
    ${rows.length ? `<ul>${rows.map(renderRow).join("")}</ul>` : "<p>No entries.</p>"}
  </details>`;
  if (!canRead && !canManage) return '<div class="event-item">An account inventory or management permission is required.</div>';
  return `<section class="app-home-section" aria-label="Container accounts" aria-busy="${Boolean(view?.loading)}">
    ${canManage ? `<div class="app-home-actions">${renderHomeActionButtons(actions, node.id)}</div>` : ""}
    ${receipt && canManage ? `<div class="event-item" role="status" data-account-receipt>${escapeHtml(receipt.message)}${requestId(receipt.requestId)}</div>` : ""}
    ${canRead ? `<div class="app-home-section-title">Local users and groups</div>
      <button class="action ghost" type="button" data-action-id="account-refresh" ${view?.loading ? "disabled" : ""}>
        ${view?.loading ? "Reading accounts…" : "Refresh accounts"}
      </button>
      ${view?.error ? `<div class="event-item error" role="alert">${escapeHtml(view.error)}</div>` : ""}
      ${view?.data ? table("Users", view.data.users, ({ name, uid, gid }) =>
        `<li data-account-user><strong>${escapeHtml(name)}</strong> <span class="catalog-item-code">UID ${escapeHtml(uid)} · GID ${escapeHtml(gid)}</span></li>`) : ""}
      ${view?.data ? table("Groups", view.data.groups, ({ name, gid, members }) =>
        `<li data-account-group><strong>${escapeHtml(name)}</strong> <span class="catalog-item-code">GID ${escapeHtml(gid)} · Supplementary members ${escapeHtml(members.join(", ") || "none")}</span></li>`) : ""}
      ${requestId(view?.requestId)}` : ""}
  </section>`;
}

function renderContainerNetworkReceipt(receipt) {
  if (!receipt) return "";
  return `<section class="app-home-section" aria-label="Latest network operation">
    <div class="event-item" role="status" data-network-receipt>
      <strong>${escapeHtml(receipt.message)}</strong>
      ${receipt.devices.length ? `<div class="catalog-item-code">Device <code>${escapeHtml(receipt.devices.join(", "))}</code></div>` : ""}
      ${receipt.requestId ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(receipt.requestId)}</code></div>` : ""}
    </div>
  </section>`;
}

function proxyInventoryTarget(node) {
  return state.auth.credential?.can_read_proxy_inventory && node?.id.endsWith(":container-network")
    ? node.context.container : null;
}

function renderProxyInventory(node) {
  const target = proxyInventoryTarget(node);
  if (!target) return "";
  const view = state.proxyInventory?.target === target ? state.proxyInventory : null;
  const devices = view?.data?.devices || [];
  const endpointLabel = (value) => value === "unix" ? "Unix socket" : value || "Unavailable";
  return `<section class="app-home-section" aria-label="Proxy devices" aria-busy="${Boolean(view?.loading)}">
    <div class="app-home-section-title">Configured proxy devices</div>
    <button class="action ghost" type="button" data-action-id="network-proxies-refresh" ${view?.loading ? "disabled" : ""}>
      ${view?.loading ? "Refreshing…" : "Refresh proxy devices"}
    </button>
    ${view?.loading ? '<div class="event-item" role="status">Reading LXD proxy devices…</div>' : ""}
    ${view?.error ? `<div class="event-item error" role="alert">${escapeHtml(view.error)}</div>` : ""}
    ${view?.data && !devices.length ? '<div class="event-item">No proxy devices configured.</div>' : ""}
    ${devices.map((device) => `<div class="event-item" data-proxy-device>
      <strong>${escapeHtml(device.name)}</strong>
      <div>${device.source === "profile" ? "Inherited from profile" : "Configured on container"}</div>
      <div class="catalog-item-code">${device.bind === "instance" ? "Container" : "Host"} listener <code>${escapeHtml(endpointLabel(device.listen))}</code></div>
      <div class="catalog-item-code">Destination <code>${escapeHtml(endpointLabel(device.connect))}</code></div>
    </div>`).join("")}
    ${view?.requestId ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(view.requestId)}</code></div>` : ""}
  </section>`;
}

function isSharedMountNode(node) {
  return node?.id.endsWith(":container-network") && state.containerIndex.get(node.context.container)?.type === "container";
}

function sharedMountTarget(node) {
  return state.auth.credential?.can_read_shared_mounts && isSharedMountNode(node) ? node.context.container : null;
}

function renderSharedMounts(node) {
  if (!isSharedMountNode(node)) return "";
  const { can_read_shared_mounts: canRead, can_manage_shared_mounts: canManage } = state.auth.credential || {};
  if (!canRead && !canManage) return "";
  const view = state.sharedMounts?.target === node.context.container ? state.sharedMounts : null;
  const attach = { id: "mount-attach", label: "Attach shared mount", variant: "ghost" };
  const detach = { id: "mount-detach", label: "Detach shared mount", variant: "danger" };
  return `<section class="app-home-section" aria-label="Managed shared mounts" aria-busy="${Boolean(view?.loading)}">
    <div class="app-home-section-title">Managed shared mounts</div>
    <div class="app-home-actions">
      ${canManage ? renderHomeActionButtons(canRead ? [attach] : [attach, detach], node.id) : ""}
      ${canRead ? `<button class="action ghost" type="button" data-action-id="mount-refresh" ${view?.loading ? "disabled" : ""}>
        ${view?.loading ? "Reading mounts…" : "Refresh mounts"}
      </button>` : ""}
    </div>
    ${canRead && view?.error ? `<div class="event-item error" role="alert">${escapeHtml(view.error)}</div>` : ""}
    ${canRead && view?.data ? view.data.mounts.map((mount) => `<div class="event-item" data-shared-mount>
      <strong>${escapeHtml(mount.share_name)}</strong>
      <div class="catalog-item-code"><code>${escapeHtml(mount.mount_path)}</code> · ${escapeHtml(mount.device_name)}</div>
      ${canManage ? `<div class="card-actions"><button type="button" class="action danger ghost mini"
        data-action-id="mount-detach" data-share-name="${escapeHtml(mount.share_name)}">Detach</button></div>` : ""}
    </div>`).join("") || '<div class="event-item">No managed shared mounts.</div>' : ""}
    ${canRead && view?.requestId ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(view.requestId)}</code></div>` : ""}
  </section>`;
}

function renderContainerRecipeActivity(target) {
  if (!state.containerRecipeCatalogs.get(target)?.canApply) return "";
  const key = recipeHealthHistoryKey(target);
  const error = state.recipeHealthHistoryErrors.get(key);
  return `<section class="app-home-section" aria-label="Container recipe activity">
    ${renderRecipeApplyReport(getLatestRecipeApplyReport(target), target)}
    ${error ? `<div class="event-item error" role="alert">${escapeHtml(error)}</div>` :
      renderRecipeHealthHistory(state.recipeHealthHistory.get(key), target, state.recipeHealthHistoryLoading.has(key))}
  </section>`;
}

function packageInventoryTarget(node) {
  if (node?.id === "packages") return "";
  if (node?.id.endsWith(":container-packages")) return node.context?.container ?? null;
  return null;
}

function packageInventoryView(target) {
  if (!state.packageInventories.has(target)) {
    state.packageInventories.set(target, { search: "", draft: "", offset: 0 });
  }
  return state.packageInventories.get(target);
}

function renderPackageInventory(node) {
  const target = packageInventoryTarget(node);
  const access = state.auth.credential?.package_inventory;
  if (target === null || (access !== "host_and_containers" && !(target && access === "containers"))) return "";

  const view = packageInventoryView(target);
  const { data, loading, offset, error, draft } = view;
  const end = offset + (data?.packages.length || 0);
  const rows = data?.packages.map((item) => `
    <div class="event-item" data-package-row>
      <strong>${escapeHtml(item.name)}</strong>
      <div class="catalog-item-code">${escapeHtml(item.version)} · ${escapeHtml(item.architecture)}</div>
    </div>`).join("");
  const range = data ? `${data.packages.length ? offset + 1 : 0}–${data.packages.length ? end : 0} of ${data.total}` : "";
  return `<section class="app-home-section" aria-label="Installed packages" aria-busy="${Boolean(loading)}">
    <div class="app-home-section-title">Installed packages</div>
    <form id="package-inventory-form">
      <label for="package-inventory-search">Search package names</label>
      <div class="settings-fast-profile-controls">
        <input id="package-inventory-search" name="search" type="search" maxlength="128" value="${escapeHtml(draft)}" ${loading ? "disabled" : ""} />
        <button type="submit" class="action ghost" ${loading ? "disabled" : ""}>
          ${loading ? "Loading…" : data ? "Search" : "Load packages"}
        </button>
      </div>
    </form>
    ${error ? `<div class="event-item error" role="alert">${escapeHtml(error)}</div>` : ""}
    ${data ? `<div class="card-actions" data-package-pagination>
      <span class="pill">${escapeHtml(data.manager)}</span>
      <span role="status">${escapeHtml(range)}</span>
      <button class="action ghost mini" data-action-id="packages-inventory-page" data-offset="${Math.max(0, offset - PACKAGE_INVENTORY_PAGE_SIZE)}" ${offset === 0 ? "disabled" : ""}>Previous</button>
      <button class="action ghost mini" data-action-id="packages-inventory-page" data-offset="${end}" ${end >= data.total || !rows ? "disabled" : ""}>Next</button>
      <button class="action ghost mini" data-action-id="packages-inventory-page" data-offset="${offset}">Refresh</button>
    </div>
    ${rows || '<div class="app-home-empty">No matching installed packages.</div>'}` : ""}
  </section>`;
}

function renderUpgradeHistory() {
  if (!state.auth.credential?.can_read_upgrade_history) return "";
  const history = state.systemUpgrade.history;
  const rows = history?.entries?.map((entry) => {
    const operation = entry.dry_run === true ? "Preflight" : entry.dry_run === false ? "Execution" : "Upgrade attempt";
    const failed = entry.status === "error";
    return `<div class="event-item" data-upgrade-entry>
      <div><strong>${operation}</strong>
        ${entry.timestamp ? `<time datetime="${escapeHtml(entry.timestamp)}">${escapeHtml(new Date(entry.timestamp).toLocaleString())}</time>` : ""}
      </div>
      <div class="card-meta">
        <span class="pill ${failed ? "danger" : "running"}">${failed ? "Failed" : "Succeeded"}</span>
        ${entry.packages === true ? '<span class="pill">Packages requested</span>' : ""}
        ${entry.migrations === true ? '<span class="pill">Migrations requested</span>' : ""}
      </div>
      ${entry.request_id ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(entry.request_id)}</code></div>` : ""}
    </div>`;
  }).join("");
  return `<section class="app-home-section" aria-label="System upgrade history">
    <div class="app-home-section-title">System upgrade history</div>
    <div class="card-actions">
      <button type="button" class="action ghost" data-action-id="settings-upgrade-history" ${history?.loading ? "disabled" : ""}>
        ${history?.loading ? "Loading…" : history?.entries ? "Refresh history" : "Load history"}
      </button>
    </div>
    ${history?.error ? `<div class="event-item error" role="alert">${escapeHtml(history.error)}</div>` : ""}
    ${history?.entries ? rows || '<div class="app-home-empty">No system upgrade attempts recorded.</div>' : ""}
  </section>`;
}

function renderPublicImageIndex() {
  const { publicIndex: index, requestId } = state.images;
  if (!index) return "";
  const states = {
    fresh: ["Fresh", "running", ""],
    stale: ["Cached", "danger", index.refreshing
      ? "Refreshing in the background. Showing the last good index."
      : "The index is out of date. LXD still checks each suggested alias."],
    refreshing: ["Refreshing", "", "Waiting for the public image index. Local remotes are still checked."],
    unavailable: ["Unavailable", "danger", "Check the index URL and network on the API host. Local remotes are still checked."],
    unused: ["Not needed", "", "No public lookup has run on this API worker."],
  };
  if (!Object.hasOwn(states, index.state)) return "";
  const [label, tone, explanation] = states[index.state];
  const count = Number.isSafeInteger(index.product_count) && index.product_count > 0 ? index.product_count : 0;
  const age = Number.isSafeInteger(index.age_seconds) && index.age_seconds >= 0 ? index.age_seconds : null;
  const ageLabel = age === null ? "" : age < 60 ? "under 1 min" : `${Math.floor(age / 60)} min`;
  return `<div class="catalog-health" data-public-index>
    <div class="card-meta" role="status">
      <strong>Public index</strong>
      <span class="pill ${tone}">${label}</span>
      ${count ? `<span>${count} cloud image${count === 1 ? "" : "s"}</span>` : ""}
      ${ageLabel ? `<span>Age at check · ${ageLabel}</span>` : ""}
    </div>
    ${explanation ? `<div>${explanation}</div>` : ""}
    ${requestId ? `<details><summary>Request ID</summary><code>${escapeHtml(requestId)}</code></details>` : ""}
  </div>`;
}

function renderImagePresetSettings() {
  const { presets, presetEditor: editor, canManagePresets, loading, latest, error } = state.images;
  if (!presets) return "";
  const disabled = editor.busy ? "disabled" : "";
  const rows = presets.map((item) => `
    <div class="event-item">
      <strong>${escapeHtml(item.label || item.name)}</strong>
      <div class="catalog-item-code">${escapeHtml(item.name)}${item.resolved_name && item.resolved_name !== item.name
        ? ` → ${escapeHtml(item.resolved_name)}` : ""}</div>
      <div class="card-meta">
        <span class="pill ${item.available ? "running" : "danger"}">${item.available ? "Available" : "Unavailable"}</span>
        ${item.remote ? `<span class="pill">${escapeHtml(item.remote)}</span>` : ""}
      </div>
      ${canManagePresets ? `<div class="card-actions">
        <button class="action ghost mini" data-action-id="settings-image-edit" data-image-name="${escapeHtml(item.name)}" ${disabled}>Edit</button>
        <button class="action danger ghost mini" data-action-id="settings-image-remove" data-image-name="${escapeHtml(item.name)}" ${disabled}>Remove</button>
      </div>` : ""}
    </div>`).join("");
  return `
    <section class="app-home-section" aria-label="Image presets">
      <div class="app-home-section-title">Image presets</div>
      <div class="card-actions">
        <button class="action ghost" data-action-id="image-catalog-refresh" ${loading || editor.busy ? "disabled" : ""}>
          ${loading ? "Checking images…" : "Refresh availability"}
        </button>
        ${latest?.ubuntu_lts ? `<span class="pill">Latest Ubuntu LTS ${escapeHtml(latest.ubuntu_lts)}</span>` : ""}
      </div>
      ${error ? `<div class="event-item error" role="alert">${escapeHtml(error)}</div>` : ""}
      ${renderPublicImageIndex()}
      ${editor.message ? `<div class="event-item${editor.error ? " error" : ""}" role="${editor.error ? "alert" : "status"}">${escapeHtml(editor.message)}</div>` : ""}
      ${canManagePresets ? `<form id="image-preset-form" class="event-item settings-fast-profile">
        <label for="settings-image-alias">LXD image alias</label>
        <div class="settings-fast-profile-controls"><input id="settings-image-alias" name="name" value="${escapeHtml(editor.name)}" required ${disabled}></div>
        <label for="settings-image-label">Label</label>
        <div class="settings-fast-profile-controls"><input id="settings-image-label" name="label" value="${escapeHtml(editor.label)}" ${disabled}></div>
        <div class="card-actions"><button type="submit" class="action" ${disabled}>Save preset</button></div>
      </form>` : ""}
      ${rows || '<div class="app-home-empty">No saved image presets.</div>'}
    </section>`;
}

function renderTokenSettings() {
  const credential = state.auth.credential;
  if (!credential) return "";
  const inventory = state.tokenInventory;
  const expiryTime = (value, fallback) => value
    ? `<time datetime="${escapeHtml(value)}">${escapeHtml(new Date(value).toLocaleString())}</time>`
    : fallback;
  const users = inventory?.users || [];
  const rows = users.map((user) => `
    <div class="event-item">
      <strong>${escapeHtml(user.username)}</strong>
      ${user.token_id ? `<div class="catalog-item-code">Token ID <code>${escapeHtml(user.token_id)}</code></div>`
        : user.token_hint ? `<span class="muted">${escapeHtml(user.token_hint)}</span>` : ""}
      <div class="card-meta">
        <span class="pill ${user.expired ? "danger" : "running"}">${user.expired ? "Expired" : "Active"}</span>
        ${expiryTime(user.expires_at, user.expired ? "Expiry unavailable" : "No expiry")}
      </div>
    </div>
  `).join("");
  return `
    <section class="app-home-section" aria-label="API credentials">
      <div class="app-home-section-title">API credentials</div>
      ${credential.type === "delegated" ? `<div>Current delegated token · Expiry ${expiryTime(credential.expires_at, "None")}</div>` : ""}
      ${credential.can_list_tokens ? `
        <div class="card-actions">
          <button type="button" class="action ghost" data-action-id="settings-token-expiry" ${inventory?.loading ? "disabled" : ""}>
            ${inventory?.loading ? "Loading…" : "Review delegated tokens"}
          </button>
        </div>
        ${inventory?.error ? `<div class="event-item error" role="alert">${escapeHtml(inventory.error)}</div>` : ""}
        ${inventory?.users ? rows || '<div class="app-home-empty">No delegated tokens.</div>' : ""}
        ${inventory?.requestId ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(inventory.requestId)}</code></div>` : ""}
      ` : ""}
    </section>
  `;
}

function renderGrid() {
  const selectedNodeId = state.selectedId || state.rootId;
  const selectedNode = getNode(selectedNodeId);
  const children = getChildren(selectedNodeId);
  if (state.ui.expandedCardId && !children.some((child) => child.id === state.ui.expandedCardId)) {
    state.ui.expandedCardId = null;
  }
  if (!children.length) {
    elements.grid.style.removeProperty("--app-row-cols");
    elements.grid.innerHTML = renderAppHome(selectedNode);
    state.ui.cardsAnimated = true;
    syncBridgeGeometry();
    return;
  }
  const perRow = appCardsPerRow();
  const rows = [];
  for (let index = 0; index < children.length; index += perRow) {
    rows.push(children.slice(index, index + perRow));
  }
  const useIntroAnimation = !state.ui.cardsAnimated;
  elements.grid.style.setProperty("--app-row-cols", String(perRow));
  elements.grid.innerHTML = rows
    .map((rowNodes, rowIndex) => {
      const expandedNode = rowNodes.find((node) => node.id === state.ui.expandedCardId) || null;
      return `
        <section class="app-row" data-row-index="${rowIndex}">
          <div class="app-row-cards">
            ${rowNodes.map((node, offset) => renderCard(node, rowIndex * perRow + offset, useIntroAnimation)).join("")}
          </div>
          <div class="app-row-bridge ${expandedNode ? "open" : ""}" aria-hidden="true"></div>
          <div class="app-row-more ${expandedNode ? "open" : ""}">
            ${expandedNode ? renderMoreInfoPanel(expandedNode) : ""}
          </div>
        </section>
      `;
    })
    .join("");
  state.ui.cardsAnimated = true;
  syncBridgeGeometry();
}

function scheduleGridRelayout() {
  if (cardTransitionBusy) {
    return;
  }
  if (gridResizeTimer) {
    window.clearTimeout(gridResizeTimer);
  }
  gridResizeTimer = window.setTimeout(() => {
    gridResizeTimer = null;
    renderGrid();
  }, 120);
}

function parsePx(raw, fallback = 0) {
  const value = typeof raw === "string" ? raw.trim() : "";
  const num = Number.parseFloat(value.endsWith("px") ? value.slice(0, -2) : value);
  return Number.isFinite(num) ? num : fallback;
}

function currentGridCardHeightPx() {
  if (!elements.grid) {
    return 86;
  }
  const fromStyle = getComputedStyle(elements.grid).getPropertyValue("--app-card-height");
  if (fromStyle && fromStyle.trim()) {
    return parsePx(fromStyle, 86);
  }
  const fromRoot = getComputedStyle(document.documentElement).getPropertyValue("--app-card-height");
  return parsePx(fromRoot, 86) || 86;
}

function measureRequiredGridCardHeightPx() {
  if (!elements.grid) {
    return 0;
  }
  const frames = Array.from(elements.grid.querySelectorAll(".app-card-frame"));
  if (!frames.length) {
    return 0;
  }
  let required = currentGridCardHeightPx();
  // Avoid runaway growth if a bad render creates extreme scroll heights.
  const cap = 140;

  for (const frame of frames) {
    const style = getComputedStyle(frame);
    const borderY = parsePx(style.borderTopWidth) + parsePx(style.borderBottomWidth);
    const scroll = frame.scrollHeight;
    const client = frame.clientHeight;
    if (scroll > client + 1) {
      required = Math.max(required, scroll + borderY);
    }
  }

  return Math.min(cap, Math.ceil(required));
}

function applyGridCardHeightPx(nextHeight) {
  if (!elements.grid) {
    return;
  }
  const baseline = 86;
  const target = Math.max(baseline, Math.ceil(Number(nextHeight) || baseline));
  const current = currentGridCardHeightPx();
  if (target <= current + 0.5 || target === layoutGuardLastCardHeight) {
    return;
  }
  layoutGuardLastCardHeight = target;
  elements.grid.style.setProperty("--app-card-height", `${target}px`);
  // Card heights change row geometry; keep connectors/background alignment in sync.
  window.requestAnimationFrame(() => {
    syncBridgeGeometry();
  });
}

function scheduleLayoutGuardCheck() {
  if (layoutGuardRafId) {
    return;
  }
  layoutGuardRafId = window.requestAnimationFrame(() => {
    layoutGuardRafId = null;
    const required = measureRequiredGridCardHeightPx();
    if (required) {
      applyGridCardHeightPx(required);
    }
  });
}

function startLayoutGuard() {
  if (!elements.grid) {
    return;
  }
  scheduleLayoutGuardCheck();

  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => scheduleLayoutGuardCheck()).catch(() => {});
  }

  try {
    layoutGuardResizeObserver = new ResizeObserver(() => scheduleLayoutGuardCheck());
    layoutGuardResizeObserver.observe(elements.grid);
  } catch {
    // ResizeObserver may be unavailable in older browsers.
  }

  layoutGuardMutationObserver = new MutationObserver(() => scheduleLayoutGuardCheck());
  layoutGuardMutationObserver.observe(elements.grid, { childList: true, subtree: true });
}

function safeNodeSelectorValue(nodeId) {
  return String(nodeId || "")
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"');
}

function cardElementByNodeId(nodeId) {
  if (!elements.grid || !nodeId) {
    return null;
  }
  return elements.grid.querySelector(`.app-card[data-node-id="${safeNodeSelectorValue(nodeId)}"]`);
}

function rowMoreElementFromCard(cardElement) {
  if (!cardElement) {
    return null;
  }
  const row = cardElement.closest(".app-row");
  if (!row) {
    return null;
  }
  return row.querySelector(".app-row-more");
}

function rowBridgeElementFromCard(cardElement) {
  if (!cardElement) {
    return null;
  }
  const row = cardElement.closest(".app-row");
  if (!row) {
    return null;
  }
  return row.querySelector(".app-row-bridge");
}

function stopBridgeSyncLoop() {
  if (bridgeSyncRafId) {
    window.cancelAnimationFrame(bridgeSyncRafId);
    bridgeSyncRafId = null;
  }
  bridgeSyncLoopUntil = 0;
}

function startBridgeSyncLoop(durationMs = CARD_OPEN_SEQUENCE_MS + 160) {
  const now = window.performance ? window.performance.now() : Date.now();
  bridgeSyncLoopUntil = Math.max(bridgeSyncLoopUntil, now + Math.max(durationMs, 120));
  if (bridgeSyncRafId) {
    return;
  }
  const tick = () => {
    syncBridgeGeometry();
    const ts = window.performance ? window.performance.now() : Date.now();
    if (ts < bridgeSyncLoopUntil) {
      bridgeSyncRafId = window.requestAnimationFrame(tick);
      return;
    }
    bridgeSyncRafId = null;
    bridgeSyncLoopUntil = 0;
  };
  bridgeSyncRafId = window.requestAnimationFrame(tick);
}

function syncBridgeGeometry() {
  if (!elements.grid) {
    return;
  }
  const rows = Array.from(elements.grid.querySelectorAll(".app-row"));
  for (const row of rows) {
    const rowRect = row.getBoundingClientRect();
    row.style.setProperty("--unibody-bg-width", `${Math.max(1, rowRect.width).toFixed(2)}px`);
    const bridge = row.querySelector(".app-row-bridge");
    if (!bridge) {
      continue;
    }
    bridge.style.removeProperty("--connector-left-px");
    bridge.style.removeProperty("--connector-width-px");
    const expandedCard = row.querySelector(".app-card.expanded");
    if (!expandedCard) {
      continue;
    }
    const frame = expandedCard.querySelector(".app-card-frame") || expandedCard;
    const tab = expandedCard.querySelector(".app-card-tab");
    const panel = row.querySelector(".app-row-more .row-more-content");
    const frameRect = frame.getBoundingClientRect();
    const bridgeRect = bridge.getBoundingClientRect();
    let left = frameRect.left - rowRect.left;
    let width = frameRect.width;
    if (!Number.isFinite(left) || !Number.isFinite(width)) {
      continue;
    }
    left = Math.max(0, left);
    width = Math.max(0, Math.min(width, Math.max(0, rowRect.width - left)));
    bridge.style.setProperty("--connector-left-px", `${left.toFixed(2)}px`);
    bridge.style.setProperty("--connector-width-px", `${width.toFixed(2)}px`);

    // Anchor unibody background to the row coordinate system so the gradient layer always
    // fills the whole row-more panel (even when the expanded card is not the first column).
    const anchorX = rowRect.left;
    const anchorY = rowRect.top;
    const applyUnibodyOffset = (element, rect) => {
      if (!element || !rect) {
        return;
      }
      element.style.setProperty("--unibody-bg-x", `${(anchorX - rect.left).toFixed(2)}px`);
      element.style.setProperty("--unibody-bg-y", `${(anchorY - rect.top).toFixed(2)}px`);
    };
    applyUnibodyOffset(frame, frameRect);
    if (tab) {
      applyUnibodyOffset(tab, tab.getBoundingClientRect());
    }
    // Bridge background is rendered via ::before which is positioned at the expanded
    // card's left edge, so use the expanded card X coordinate for proper alignment.
    applyUnibodyOffset(bridge, { left: frameRect.left, top: bridgeRect.top });
    if (panel) {
      applyUnibodyOffset(panel, panel.getBoundingClientRect());
    }
  }
}

function clearCardTransitionTimer() {
  if (cardTransitionTimer) {
    window.clearTimeout(cardTransitionTimer);
    cardTransitionTimer = null;
  }
}

function runQueuedCardToggleIfNeeded() {
  if (!queuedExpandNodeId) {
    return;
  }
  const nextNodeId = queuedExpandNodeId;
  queuedExpandNodeId = null;
  if (nextNodeId === state.ui.expandedCardId) {
    return;
  }
  toggleAppCardDetails(nextNodeId);
}

function markCardOpeningSequence(nodeId) {
  const card = cardElementByNodeId(nodeId);
  if (!card) {
    return;
  }
  const rowMore = rowMoreElementFromCard(card);
  const rowBridge = rowBridgeElementFromCard(card);
  card.classList.add("is-expanding");
  if (rowMore) {
    rowMore.classList.add("is-opening");
    rowMore.classList.add("pre-open");
  }
  if (rowBridge) {
    rowBridge.classList.add("is-opening");
    rowBridge.classList.add("pre-open");
  }
  if (rowMore || rowBridge) {
    startBridgeSyncLoop(CARD_OPEN_SEQUENCE_MS + 220);
    // Force the initial collapsed geometry so open transitions are always visible.
    if (rowBridge) {
      void rowBridge.offsetHeight;
    } else if (rowMore) {
      void rowMore.offsetHeight;
    }
    window.setTimeout(() => {
      if (rowMore) {
        rowMore.classList.remove("pre-open");
      }
      if (rowBridge) {
        rowBridge.classList.remove("pre-open");
      }
      syncBridgeGeometry();
    }, 26);
  } else {
    syncBridgeGeometry();
  }
  window.setTimeout(() => {
    stopBridgeSyncLoop();
    card.classList.remove("is-expanding");
    if (rowMore) {
      rowMore.classList.remove("is-opening");
      rowMore.classList.remove("pre-open");
    }
    if (rowBridge) {
      rowBridge.classList.remove("is-opening");
      rowBridge.classList.remove("pre-open");
    }
  }, CARD_OPEN_SEQUENCE_MS);
}

function closeExpandedCardAndMaybeOpen(nextNodeId) {
  const currentNodeId = state.ui.expandedCardId;
  if (!currentNodeId) {
    if (nextNodeId) {
      state.ui.expandedCardId = nextNodeId;
      renderGrid();
      markCardOpeningSequence(nextNodeId);
    }
    cardTransitionBusy = false;
    runQueuedCardToggleIfNeeded();
    return;
  }

  const card = cardElementByNodeId(currentNodeId);
  const rowMore = rowMoreElementFromCard(card);
  const rowBridge = rowBridgeElementFromCard(card);
  if (card) {
    card.classList.add("is-collapsing");
  }
  if (rowMore) {
    rowMore.classList.add("is-closing");
  }
  if (rowBridge) {
    rowBridge.classList.add("is-closing");
  }
  startBridgeSyncLoop(CARD_SWITCH_SEQUENCE_MS + 220);
  syncBridgeGeometry();

  clearCardTransitionTimer();
  cardTransitionTimer = window.setTimeout(() => {
    cardTransitionTimer = null;
    state.ui.expandedCardId = nextNodeId || null;
    renderGrid();
    if (nextNodeId) {
      markCardOpeningSequence(nextNodeId);
    } else {
      stopBridgeSyncLoop();
    }
    cardTransitionBusy = false;
    runQueuedCardToggleIfNeeded();
  }, CARD_SWITCH_SEQUENCE_MS);
}

function shouldShowImageCatalog() {
  const selected = state.selectedId || state.rootId;
  return selected === "containers";
}

function filteredImageEntries() {
  const entries = Array.isArray(state.images.popular) ? state.images.popular.slice() : [];
  const remoteFilter = state.images.remoteFilter || "all";
  const hideUnavailable = Boolean(state.images.hideUnavailable);
  return entries
    .filter((item) => {
      if (!item || typeof item !== "object") {
        return false;
      }
      if (remoteFilter !== "all" && (item.remote || "") !== remoteFilter) {
        return false;
      }
      if (hideUnavailable && item.available === false) {
        return false;
      }
      return true;
    })
    .sort((a, b) => {
      const aAvailable = a.available === false ? 1 : 0;
      const bAvailable = b.available === false ? 1 : 0;
      if (aAvailable !== bAvailable) {
        return aAvailable - bAvailable;
      }
      const aLabel = String(a.label || a.name || "").toLowerCase();
      const bLabel = String(b.label || b.name || "").toLowerCase();
      return aLabel.localeCompare(bLabel);
    });
}

function renderImageCatalog() {
  if (!elements.imageCatalog) {
    return;
  }
  const shouldShow = shouldShowImageCatalog() && !state.wizard.active;
  if (!shouldShow) {
    elements.imageCatalog.hidden = true;
    elements.imageCatalog.innerHTML = "";
    return;
  }
  elements.imageCatalog.hidden = false;
  const allEntries = Array.isArray(state.images.popular) ? state.images.popular : [];
  const discoveredRemotes = allEntries
    .map((item) => (item && item.remote ? String(item.remote) : ""))
    .filter(Boolean);
  const remotes = ["all", ...new Set([...(state.images.remotes || []), ...discoveredRemotes])];
  if (!remotes.includes(state.images.remoteFilter)) {
    state.images.remoteFilter = "all";
  }
  const filtered = filteredImageEntries();
  const remoteButtons = remotes
    .map((remote) => {
      const active = remote === state.images.remoteFilter ? "active" : "";
      const label = remote === "all" ? "All Remotes" : remote;
      return `<button class="catalog-filter ${active}" data-image-remote="${escapeHtml(remote)}">${escapeHtml(label)}</button>`;
    })
    .join("");

  const loadingMarkup = state.images.loading ? `<span class="pill">refreshing...</span>` : "";
  const latestLtsMarkup =
    state.images.latest && state.images.latest.ubuntu_lts
      ? `<span class="pill">${escapeHtml(state.images.latest.ubuntu_lts)}</span>`
      : "";
  const refreshedMarkup =
    state.images.refreshedAt
      ? `<span class="pill">${escapeHtml(new Date(state.images.refreshedAt).toLocaleTimeString())}</span>`
      : "";
  const errorMarkup = state.images.error ? `<div class="event-item error">${escapeHtml(state.images.error)}</div>` : "";
  const listMarkup =
    filtered.length === 0
      ? `<div class="event-item">${state.images.loading ? "Checking live image catalog..." : "No images match this filter."}</div>`
      : `
      <div class="catalog-grid">
        ${filtered
          .map((item) => {
            const available = item.available !== false;
            const availability = available
              ? `<span class="pill running">available</span>`
              : `<span class="pill danger">unavailable</span>`;
            const source = item.source ? `<span class="pill">${escapeHtml(item.source)}</span>` : "";
            const remote = item.remote ? `<span class="pill">${escapeHtml(item.remote)}</span>` : "";
            const release = item.release ? `<span class="pill">${escapeHtml(String(item.release))}</span>` : "";
            const os = item.os ? `<span class="pill">${escapeHtml(String(item.os))}</span>` : "";
            const reasonCode =
              !available && item.reason_code ? `<span class="pill danger">code ${escapeHtml(String(item.reason_code))}</span>` : "";
            const reason =
              !available && item.reason
                ? `<div class="catalog-item-code">${escapeHtml(String(item.reason))}</div>`
                : "";
            const debug =
              !available && item.debug
                ? `<details><summary>debug</summary><pre>${escapeHtml(
                    JSON.stringify(item.debug, null, 2)
                  )}</pre></details>`
                : "";
            return `
              <div class="catalog-item ${available ? "" : "unavailable"}">
                <div class="catalog-item-title">${escapeHtml(item.label || item.name || "image")}</div>
                <div class="catalog-item-code">${escapeHtml(item.resolved_name || item.name || "")}</div>
                <div class="catalog-item-meta">${availability}${reasonCode}${source}${remote}${release}${os}</div>
                ${reason}
                ${debug}
              </div>
            `;
          })
          .join("")}
      </div>
    `;

  elements.imageCatalog.innerHTML = `
    <div class="catalog-head">
      <div>
        <div class="catalog-title">Live Image Catalog</div>
        <div class="catalog-sub">LXD checks configured remotes at sign-in and every 10 minutes.</div>
      </div>
      <button class="action ghost mini" data-action-id="image-catalog-refresh">Refresh</button>
    </div>
    ${renderPublicImageIndex()}
    <div class="catalog-controls">
      <div class="catalog-remotes">${remoteButtons}</div>
      <label class="catalog-toggle" for="image-hide-unavailable">
        <input id="image-hide-unavailable" type="checkbox" ${state.images.hideUnavailable ? "checked" : ""} />
        Hide unavailable
      </label>
      ${refreshedMarkup}
      ${latestLtsMarkup}
      ${loadingMarkup}
    </div>
    ${errorMarkup}
    ${listMarkup}
  `;
}

function renderRoutingPreview(node) {
  let body = "";
  if (state.routesLoading) {
    body = `<div>Loading routes...</div>`;
  } else if (!state.routes.length) {
    body = `<div>No routes configured yet. Use Add Route to create one.</div>`;
  } else {
    body = state.routes
      .map((route) => {
        const enabledPill = route.enabled ? `<span class="pill running">enabled</span>` : `<span class="pill stopped">disabled</span>`;
        const tlsMode = route.tls && route.tls.mode ? route.tls.mode : "http";
        const tlsPill = `<span class="pill">${escapeHtml(tlsMode)}</span>`;
        const targetLabel = route.container_name
          ? `${route.container_name}:${route.container_port}`
          : `host:${route.container_port || 80}`;
        const listenLabel = `${route.listen_address || "0.0.0.0"}:${route.listen_port || 80}`;
        return `
          <div class="event-item route-preview-item">
            <div><strong>${escapeHtml(route.domain)}</strong> → ${escapeHtml(targetLabel)}</div>
            <div class="card-meta">
              ${enabledPill}
              ${tlsPill}
              <span class="pill">${escapeHtml(listenLabel)}</span>
            </div>
            <div class="card-actions">
              <button class="action ghost" data-action-id="route-refresh" data-domain="${escapeHtml(route.domain)}" data-node-id="${escapeHtml(node.id)}">Refresh</button>
              <button class="action danger ghost" data-action-id="route-delete" data-domain="${escapeHtml(route.domain)}" data-node-id="${escapeHtml(node.id)}">Delete</button>
            </div>
          </div>
        `;
      })
      .join("");
  }
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    ${body}
  `;
}

function renderScheduledRoutingRefresh() {
  const run = state.scheduledRoutingRefresh;
  if (!run || run.status === "never_run" || state.routesLoading) return "";
  const messages = {
    success: "Latest check completed",
    error: "Latest check needs attention",
    pending: "Update awaiting confirmation",
    unavailable: "Audit register unavailable",
  };
  const failures = {
    policy: "Check the allowed network configuration.",
    inventory: "Could not read the route configuration or LXD inventory.",
    nginx: "nginx rejected the update. Previous configurations were restored.",
    rollback: "nginx recovery needs operator attention.",
    audit: "Could not record the start of the update.",
  };
  const failed = run.status === "error";
  const tone = failed ? "danger" : run.status === "success" ? "running" : "soon";
  return `
    <section class="event-item${failed ? " error" : ""}" aria-label="Scheduled routing refresh">
      <strong>Scheduled routing refresh</strong>
      <div class="card-meta">
        <span class="pill ${tone}">${escapeHtml(messages[run.status] || "Unknown status")}</span>
        ${run.timestamp ? `<time datetime="${escapeHtml(run.timestamp)}">${escapeHtml(run.timestamp)}</time>` : ""}
      </div>
      ${Number.isInteger(run.updated) ? `<div>Updated ${run.updated} · Unavailable ${Number(run.unavailable) || 0} · Custom ${Number(run.custom) || 0}</div>` : ""}
      ${Object.hasOwn(failures, run.failure) ? `<div>${escapeHtml(failures[run.failure])}</div>` : ""}
      ${run.run_id ? `<div class="muted">Run ID ${escapeHtml(run.run_id)}</div>` : ""}
    </section>`;
}

function renderRecipesPreview(node) {
  const scopedContainer =
    node && node.context && node.context.container ? String(node.context.container) : "";
  if (scopedContainer) {
    elements.preview.innerHTML = `
      <div class="preview-title">${escapeHtml(node.title)}</div>
      <div>${escapeHtml(node.description || "")}</div>
      <div class="card-meta"><span class="pill">${escapeHtml(scopedContainer)}</span></div>`;
    return;
  }
  const historyKey = recipeHealthHistoryKey(scopedContainer);
  const healthHistory = state.recipeHealthHistory.get(historyKey) || null;
  const healthHistoryLoading = state.recipeHealthHistoryLoading.has(historyKey);
  const latestReport = getLatestRecipeApplyReport(scopedContainer || null);
  const reportMarkup = renderRecipeApplyReport(latestReport, scopedContainer);
  const trendMarkup = renderRecipeHealthHistory(healthHistory, scopedContainer, healthHistoryLoading);
  let body = "";
  if (state.recipesLoading) {
    body = `<div>Loading recipes...</div>`;
  } else if (!state.recipes.length) {
    body = `<div>No recipes found. Use Seed LAMP to populate defaults.</div>`;
  } else {
    body = state.recipes
      .map((recipe) => {
        const deps = Array.isArray(recipe.dependencies) ? recipe.dependencies.length : recipe.dependencies_count || 0;
        const packagesCount = recipe.packages_count || 0;
        const commandsCount = recipe.commands_count || 0;
        const paramsCount = Array.isArray(recipe.parameter_keys) ? recipe.parameter_keys.length : 0;
        return `
          <div class="event-item">
            <div><strong>${escapeHtml(recipe.name)}</strong> — ${escapeHtml(recipe.description || "No description")}</div>
            <div class="card-meta">
              <span class="pill">${deps} deps</span>
              <span class="pill">${packagesCount} packages</span>
              <span class="pill">${commandsCount} commands</span>
              <span class="pill">${paramsCount} params</span>
            </div>
            <div class="card-actions">
              <button class="action ghost" data-action-id="recipes-apply" data-recipe="${escapeHtml(recipe.name)}" data-node-id="${escapeHtml(node.id)}">Apply</button>
            </div>
          </div>
        `;
      })
      .join("");
  }
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    ${reportMarkup}
    ${trendMarkup}
    ${body}
  `;
}

function renderSettingsPreview(node) {
  const currentProfile = activeFastActionProfile();
  const selectedSet = new Set(currentProfile.actions);
  const profileOptions = state.ui.fastActionPreferences.profiles.map(({ name }) =>
    `<option value="${escapeHtml(name)}" ${name === currentProfile.name ? "selected" : ""}>${escapeHtml(name)}</option>`
  ).join("");
  const optionsMarkup = FAST_ACTION_OPTIONS.map((option) => {
    const checked = selectedSet.has(option.id) ? "checked" : "";
    return `
      <div class="settings-fast-item">
        <label>
          <input type="checkbox" data-setting-fast-action="${option.id}" ${checked} />
          ${escapeHtml(option.label)}
        </label>
        <div class="settings-fast-desc">${escapeHtml(option.description || "")}</div>
      </div>
    `;
  }).join("");
  const orderedFastActions = currentProfile.actions
    .map((id) => fastActionOptionById(id))
    .filter(Boolean);
  const currentFastActions = orderedFastActions
    .map((item, index) => {
      const upDisabled = index === 0 ? "disabled" : "";
      const downDisabled = index === orderedFastActions.length - 1 ? "disabled" : "";
      return `
        <li class="fast-order-item" draggable="true" data-fast-order-id="${escapeHtml(item.id)}">
          <span class="fast-order-handle" aria-hidden="true">⋮⋮</span>
          <span class="fast-order-index">${index + 1}</span>
          <span class="fast-order-label">${escapeHtml(item.label)}</span>
          <button class="action ghost mini" data-action-id="settings-fast-action-move" data-fast-id="${escapeHtml(
            item.id
          )}" data-direction="up" aria-label="Move ${escapeHtml(item.label)} left" ${upDisabled}>↑</button>
          <button class="action ghost mini" data-action-id="settings-fast-action-move" data-fast-id="${escapeHtml(
            item.id
          )}" data-direction="down" aria-label="Move ${escapeHtml(item.label)} right" ${downDisabled}>↓</button>
        </li>
      `;
    })
    .join("");
  const systemSummary = (() => {
    const latestUpdateReload = state.systemUpgrade.lastUpdateReload;
    if (!latestUpdateReload || !latestUpdateReload.result) {
      return `<div class="event-item">No update/reload run recorded yet in this session.</div>`;
    }
    const result = latestUpdateReload.result;
    const updated = Boolean(result.updated);
    const reloadScheduled = Boolean(result.reload && result.reload.scheduled);
    const stashUsed = Boolean(result.stash && result.stash.used);
    const stashConflict = Boolean(result.stash && result.stash.restore_conflict);
    return `
      <div class="event-item">
        <div><strong>Last update check</strong> — ${escapeHtml(
          new Date(latestUpdateReload.at).toLocaleString()
        )}</div>
        <div class="card-meta">
          <span class="pill ${updated ? "running" : "soon"}">${updated ? "updated" : "no changes"}</span>
          <span class="pill">${reloadScheduled ? "reload scheduled" : "reload skipped"}</span>
          ${stashUsed ? `<span class="pill">auto-stashed</span>` : ""}
          ${stashConflict ? `<span class="pill danger">stash conflict</span>` : ""}
        </div>
      </div>
    `;
  })();
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    <div class="event-item">
      Use this page for global operations like <strong>Check Update + Reload</strong>, system upgrade, and dashboard quick-action preferences.
    </div>
    <div class="card-actions">
      <button class="action" data-action-id="system-update-reload" data-node-id="${node.id}">Check Update + Reload</button>
      <button class="action ghost" data-action-id="system-upgrade" data-node-id="${node.id}">System Upgrade</button>
      <button class="action ghost" data-action-id="refresh" data-node-id="${node.id}">Sync Deck</button>
    </div>
    ${systemSummary}
    <div class="event-item">
      <div><strong>Fast Actions Menu</strong> (top horizontal bar)</div>
      <div class="settings-fast-profile">
        <label for="fast-action-profile">Active profile</label>
        <div class="settings-fast-profile-controls">
          <select id="fast-action-profile">${profileOptions}</select>
          <button type="button" class="action ghost" data-action-id="settings-fast-profile-delete"
                  ${currentProfile.name === DEFAULT_FAST_ACTION_PROFILE ? "disabled" : ""}>Remove profile</button>
        </div>
        <form id="fast-action-profile-form">
          <label for="fast-action-profile-name">New profile</label>
          <div class="settings-fast-profile-controls">
            <input id="fast-action-profile-name" name="profileName" maxlength="${FAST_ACTION_PROFILE_NAME_LIMIT}" required />
            <button type="submit" class="action ghost">Save a copy</button>
          </div>
          <div id="fast-action-profile-error" class="event-item error" role="alert" hidden></div>
        </form>
      </div>
      <div class="settings-fast-desc">Choose which actions stay one click away.</div>
      <div class="settings-fast-actions">
        ${optionsMarkup}
      </div>
      <div class="card-actions">
        <button class="action ghost" data-action-id="settings-fast-actions-default" data-node-id="${node.id}">Reset Defaults</button>
      </div>
      <div class="settings-fast-desc">Drag to reorder (or use the arrows); the top bar follows this order.</div>
      <ol class="fast-order-list" id="fast-order-list">${currentFastActions}</ol>
    </div>
  `;
}

function renderPackagesPreview(node) {
  const lastPreflight = state.systemUpgrade.lastPreflight;
  const lastExecution = state.systemUpgrade.lastExecution;
  const lastUpdateReload = state.systemUpgrade.lastUpdateReload;
  const preflightSummary =
    lastPreflight && lastPreflight.preflight
      ? (() => {
          const plan = lastPreflight.preflight;
          const migrations = Array.isArray(plan.migrations) ? plan.migrations : [];
          const packageCommand =
            plan.packages && Array.isArray(plan.packages.command)
              ? plan.packages.command.join(" ")
              : "";
          return `
            <div class="event-item">
              <div><strong>Last preflight</strong> — ${escapeHtml(new Date(lastPreflight.at).toLocaleString())}</div>
              <div class="card-meta">
                <span class="pill">${lastPreflight.options.update_packages ? "packages:on" : "packages:off"}</span>
                <span class="pill">${lastPreflight.options.apply_migrations ? "migrations:on" : "migrations:off"}</span>
                <span class="pill">${migrations.length} migration changes</span>
              </div>
              ${
                packageCommand
                  ? `<pre>${escapeHtml(packageCommand)}</pre>`
                  : ""
              }
            </div>
          `;
        })()
      : "";
  const executionSummary =
    lastExecution && lastExecution.result
      ? (() => {
          const result = lastExecution.result;
          const migrations = result && result.migrations && Array.isArray(result.migrations.applied)
            ? result.migrations.applied
            : [];
          return `
            <div class="event-item">
              <div><strong>Last upgrade run</strong> — ${escapeHtml(new Date(lastExecution.at).toLocaleString())}</div>
              <div class="card-meta">
                <span class="pill running">${escapeHtml(result.message || "completed")}</span>
                <span class="pill">${migrations.length} stores migrated</span>
                <span class="pill">${lastExecution.options.update_packages ? "packages:on" : "packages:off"}</span>
              </div>
            </div>
          `;
        })()
      : "";
  const updateReloadSummary =
    lastUpdateReload && lastUpdateReload.result
      ? (() => {
          const result = lastUpdateReload.result;
          const migrations =
            result && result.migrations && Array.isArray(result.migrations.applied)
              ? result.migrations.applied
              : [];
          const reloadScheduled = Boolean(result && result.reload && result.reload.scheduled);
          const commit = result && result.after_commit ? String(result.after_commit).slice(0, 12) : "";
          return `
            <div class="event-item">
              <div><strong>Last update check</strong> — ${escapeHtml(new Date(lastUpdateReload.at).toLocaleString())}</div>
              <div class="card-meta">
                <span class="pill ${result.updated ? "running" : "soon"}">${result.updated ? "updated" : "no changes"}</span>
                <span class="pill">${migrations.length} stores migrated</span>
                <span class="pill">${reloadScheduled ? "reload:scheduled" : "reload:skipped"}</span>
                ${commit ? `<span class="pill">${escapeHtml(commit)}</span>` : ""}
              </div>
            </div>
          `;
        })()
      : "";
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    <div class="event-item">
      Host-level package management uses apt/dnf/yum. Choose Install, Remove, or Update to run against the host or any container.
    </div>
    <div class="event-item">
      Global update controls moved to <strong>Settings</strong> for consistency: use Settings for <strong>System Upgrade</strong> and <strong>Check Update + Reload</strong>.
    </div>
    ${preflightSummary}
    ${executionSummary}
    ${updateReloadSummary}
  `;
}

function hostBackupNeedsAttention(run) {
  return Boolean(run) && (run.status === "error" || run.overdue === true);
}

function auditExportNeedsAttention(report) {
  return Boolean(report) && (report.status === "error" || report.overdue === true);
}

function renderAuditExport(report, announce = true) {
  // Hosts that never set up the export and have no age limit see nothing.
  if (!report || (!report.overdue && report.status === "never_run")) return "";
  const steps = {
    audit_register: "Audit register unavailable",
    journal: "The journal did not accept the events",
    journal_storage: "The journal is not stored on disk",
  };
  const attention = auditExportNeedsAttention(report);
  const message = report.overdue
    ? `Collector has not confirmed events for over ${report.max_age_minutes} minutes`
    : report.status === "error" ? "Export failed"
      : report.delivered_through ? "Collector is up to date" : "Waiting for the collector";
  const details = [
    ...(report.failed_steps || []).map((step) => steps[step] || ""),
    report.unconfirmed ? `${report.unconfirmed} events not confirmed yet` : "",
  ].filter(Boolean);
  return `
    <section class="event-item audit-export${attention ? " error" : ""}" aria-label="Audit log delivery" ${attention && announce ? 'role="alert"' : ""}>
      <strong>Audit log delivery</strong>
      <div>${escapeHtml(message)}</div>
      ${details.length ? `<div class="card-meta">${escapeHtml(details.join(" · "))}</div>` : ""}
      ${report.delivered_through ? `<div class="card-meta">Delivered through ${escapeHtml(report.delivered_through)}</div>` : ""}
      ${report.register_changed_at ? `<div class="card-meta">Events were changed or removed on this host, noticed ${escapeHtml(report.register_changed_at)}</div>` : ""}
    </section>
  `;
}

function renderAlertDelivery(report, announce = true) {
  // Nothing to report until an operator configures the webhook.
  if (!report?.configured) return "";
  const check = report.last_check;
  const steps = { containers: "Container metrics unavailable", audit_register: "Audit register unavailable" };
  const attention = report.retrying > 0;
  const details = [
    report.pending ? `${report.pending} waiting, oldest from ${report.oldest_pending_at}` : "",
    ...(check?.failed_steps || []).map((step) => steps[step] || ""),
  ].filter(Boolean);
  return `
    <section class="event-item alert-delivery${attention ? " error" : ""}" aria-label="Alert delivery" ${attention && announce ? 'role="alert"' : ""}>
      <strong>Alert delivery</strong>
      <div>${attention ? "Webhook is not accepting alerts" : report.pending ? "Sending alerts" : "No alerts waiting"}</div>
      ${details.length ? `<div class="card-meta">${escapeHtml(details.join(" · "))}</div>` : ""}
      ${check ? `<div class="card-meta">Resources checked ${escapeHtml(check.at)}</div>` : ""}
    </section>
  `;
}

function renderScheduledHostBackup(run, announce = true) {
  // Hosts that never set up scheduled backups and have no age limit see nothing.
  if (!run || (!run.overdue && ["never_run", "unavailable"].includes(run.status))) return "";
  const reasons = {
    incomplete: "Some files could not be read",
    repository_missing: "Repository not found",
    repository_locked: "Repository is locked",
    wrong_password: "Repository password rejected",
    not_started: "Backup could not start",
  };
  const attention = hostBackupNeedsAttention(run);
  const messages = {
    success: "Latest backup succeeded",
    error: "Latest backup failed",
    never_run: "No backups recorded",
    unavailable: "Audit register unavailable",
  };
  const failedCopy = Array.isArray(run.failed_steps) && run.failed_steps.includes("register_copy");
  const details = [
    run.overdue ? `No successful backup within ${run.max_age_hours} hours` : "",
    run.status === "error" ? reasons[run.reason] || "" : "",
    failedCopy ? "Audit register was not copied" : "",
  ].filter(Boolean);
  return `
    <section class="event-item scheduled-host-backup${attention ? " error" : ""}" aria-label="Host backup" ${attention && announce ? 'role="alert"' : ""}>
      <strong>Host backup</strong>
      <div class="card-meta">
        <span class="pill ${attention ? "danger" : "running"}">${escapeHtml(messages[run.status] || "Unknown status")}</span>
        ${run.timestamp ? `<time datetime="${escapeHtml(run.timestamp)}">${escapeHtml(run.timestamp)}</time>` : ""}
      </div>
      ${details.length ? `<div>${escapeHtml(details.join(" · "))}</div>` : ""}
      ${attention && run.last_success_at ? `<div class="muted">Last success ${escapeHtml(run.last_success_at)}</div>` : ""}
      ${run.snapshot_id ? `<div class="muted">Snapshot ${escapeHtml(run.snapshot_id)}</div>` : ""}
      ${run.run_id ? `<div class="muted">Run ID ${escapeHtml(run.run_id)}</div>` : ""}
    </section>
  `;
}

function renderScheduledTlsRenewal(run, announce = true) {
  if (!run) return "";
  const messages = {
    success: "Latest run succeeded",
    error: "Latest run failed",
    never_run: "No runs recorded",
    unavailable: "Audit register unavailable",
  };
  const steps = {
    certbot: "Certbot renewal",
    nginx_config: "nginx configuration check",
    nginx_reload: "nginx reload",
  };
  const failed = run.status === "error";
  const failures = Array.isArray(run.failed_steps)
    ? run.failed_steps.filter((step) => Object.hasOwn(steps, step)).map((step) => steps[step])
    : [];
  const tone = failed ? "danger" : run.status === "success" ? "running" : "soon";
  return `
    <section class="event-item scheduled-tls-renewal${failed ? " error" : ""}" aria-label="Scheduled TLS renewal" ${failed && announce ? 'role="alert"' : ""}>
      <strong>Scheduled TLS renewal</strong>
      <div class="card-meta">
        <span class="pill ${tone}">${escapeHtml(messages[run.status] || "Unknown status")}</span>
        ${run.timestamp ? `<time datetime="${escapeHtml(run.timestamp)}">${escapeHtml(run.timestamp)}</time>` : ""}
      </div>
      ${failures.length ? `<div>${escapeHtml(failures.join(" · "))}</div>` : ""}
      ${run.run_id ? `<div class="muted">Run ID ${escapeHtml(run.run_id)}</div>` : ""}
    </section>
  `;
}

function renderMonitoringSignals(snapshot) {
  const rows = [];
  for (const [kind, group] of [["Threshold alert", snapshot?.alerts], ["Anomaly", snapshot?.anomalies]]) {
    const targets = [["Host", group?.host], ...Object.entries(group?.containers || {})];
    for (const [target, signals] of targets) {
      for (const signal of Array.isArray(signals) ? signals : []) {
        if (!signal?.message) continue;
        rows.push(`
          <div class="event-item">
            <div class="card-meta">
              <span class="pill ${kind === "Anomaly" ? "soon" : "danger"}">${kind}</span>
              <strong>${escapeHtml(target)}</strong>
            </div>
            <div>${escapeHtml(signal.message)}</div>
          </div>`);
      }
    }
  }
  for (const alert of snapshot?.recipe_health_alerts || []) {
    rows.push(`
      <div class="event-item">
        <div class="card-meta">
          <span class="pill danger">Recipe health</span>
          <strong>${escapeHtml(alert.container_name)}</strong>
        </div>
        <div>${escapeHtml(alert.recipe_name)} had ${escapeHtml(alert.failed_runs)} consecutive runs with failed health checks.</div>
      </div>`);
  }
  return rows.length ? `
    <section class="app-home-section" aria-label="Alerts and anomalies">
      <div class="app-home-section-title">Alerts and anomalies</div>
      ${rows.join("")}
    </section>` : "";
}

function renderMonitoringPreview(node) {
  if (state.monitoringRequest) {
    elements.preview.innerHTML = `<div class="preview-title">${escapeHtml(node.title)}</div><div>Loading monitoring snapshot...</div>`;
    return;
  }
  const snapshot = state.monitoring;
  if (!snapshot) {
    elements.preview.innerHTML = `<div class="preview-title">${escapeHtml(node.title)}</div><div>No snapshot yet. Click Refresh.</div>`;
    return;
  }
  const host = snapshot.host || {};
  const alerts = snapshot.alerts || {};
  const hostAlerts = (alerts.host || []).length + Number(snapshot.scheduled_tls_renewal?.status === "error")
    + Number(hostBackupNeedsAttention(snapshot.scheduled_host_backup))
    + Number(auditExportNeedsAttention(snapshot.audit_export));
  const containerAlerts = alerts.containers || {};
  const chartBar = (value, label, max = 100) => {
    const width = Math.max(0, Math.min(100, Math.round((Number(value) || 0) / max * 100)));
    return `
      <div class="meter">
        <div class="meter-fill" style="width:${width}%;"></div>
        <span class="meter-label">${label} ${formatPercentValue(value)}</span>
      </div>
    `;
  };
  const containerRows = Object.entries(snapshot.containers || {}).map(
    ([name, data]) => `
      <div class="event-item">
        <div><strong>${escapeHtml(name)}</strong> · CPU ${formatContainerCpu(data)} / RAM ${formatPercentValue(data.memory_percent)} / Disk ${formatPercentValue(data.disk_percent)}</div>
        <div class="card-meta">
          ${containerAlerts[name] && containerAlerts[name].length ? `<span class="pill danger">${containerAlerts[name].length} alerts</span>` : `<span class="pill running">ok</span>`}
          ${Number.isFinite(data.process_count) ? `<span class="pill">${data.process_count} procs</span>` : ""}
        </div>
      </div>
    `
  );
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>Host CPU ${formatPercentValue(host.cpu_percent)} • RAM ${formatPercentValue(host.memory_percent)} • Disk ${formatPercentValue(host.disk_percent)}</div>
    <div class="card-meta">
      ${hostAlerts ? `<span class="pill danger">${hostAlerts} host alert${hostAlerts === 1 ? "" : "s"}</span>` : `<span class="pill running">host ok</span>`}
      <span class="pill">${Object.keys(containerAlerts).length} container alerts tracked</span>
    </div>
    ${renderScheduledTlsRenewal(snapshot.scheduled_tls_renewal, false)}
    ${renderScheduledHostBackup(snapshot.scheduled_host_backup, false)}
    ${renderAuditExport(snapshot.audit_export, false)}
    ${renderAlertDelivery(snapshot.alert_webhook, false)}
    ${chartBar(host.cpu_percent, "CPU")}
    ${chartBar(host.memory_percent, "RAM")}
    ${chartBar(host.disk_percent, "Disk")}
    ${
      Array.isArray(snapshot.history_samples) && snapshot.history_samples.length
        ? renderSparkline(snapshot.history_samples, "cpu_percent", "Host CPU history")
        : ""
    }
    ${containerRows.join("")}
  `;
}

function renderSparkline(samples, key, label) {
  const values = samples
    .map((item) => {
      const host = item.host || {};
      return typeof host[key] === "number" ? host[key] : null;
    })
    .filter((v) => v !== null);
  if (!values.length) {
    return "";
  }
  const max = Math.max(...values, 1);
  const width = 140;
  const height = 40;
  const step = values.length > 1 ? width / (values.length - 1) : width;
  const points = values
    .map((v, i) => {
      const x = i * step;
      const y = height - (v / max) * height;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  const last = values[values.length - 1];
  return `
    <div class="sparkline">
      <div class="sparkline-label">${label} (${last.toFixed(1)}%)</div>
      <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
        <polyline fill="none" stroke="var(--leaf)" stroke-width="2" points="${points}" />
      </svg>
    </div>
  `;
}

function renderConnlimitDiagnostics(report) {
  if (!report) return "";
  const messages = {
    disabled: "Anti-DDoS policy is disabled.",
    not_configured: "No connection limit is configured.",
    unsupported_protocol: "Connection limits require TCP.",
    unavailable: "iptables and nftables are unavailable.",
    policy_unreadable: "The saved anti-DDoS policy could not be read.",
  };
  const backends = (report.backends || []).map(({ name, rules }) => `
    <div class="event-item">
      <strong>${escapeHtml(name)}</strong>
      ${rules.map((rule) => {
        const label = rule.kind === "allow"
          ? `Allow ${rule.source} on ${rule.port}/tcp`
          : `${rule.port}/tcp · limit ${rule.limit}`;
        const handles = rule.handles?.length
          ? `<span class="pill">Handles ${escapeHtml(rule.handles.join(", "))}</span>`
          : "";
        const badge = rule.status === "present" ? "running" : rule.status === "missing" ? "danger" : "soon";
        const status = { present: "Present", missing: "Missing", unknown: "Could not inspect" }[rule.status];
        return `<div class="card-meta">
          <span>${escapeHtml(label)}</span>
          <span class="pill ${badge}">${escapeHtml(status || "Unknown")}</span>
          ${handles}
        </div>`;
      }).join("")}
    </div>
  `).join("");
  const message = messages[report.status];
  return `
    <section class="event-item" aria-label="Connection limit diagnostics">
      <strong>Connection limit diagnostics</strong>
      <div class="card-meta"><span>Preferred backend</span><span class="pill">${escapeHtml(report.preferred_backend || "None")}</span></div>
      ${message ? `<div>${message}</div>` : ""}
      ${backends}
    </section>
  `;
}

function renderFirewallPreview(node) {
  if (state.firewallLoading) {
    elements.preview.innerHTML = `<div class="preview-title">${escapeHtml(node.title)}</div><div>Loading firewall...</div>`;
    return;
  }
  const fw = state.firewall || {};
  const rules = Array.isArray(fw.rules) ? fw.rules : [];
  const prevCount = Array.isArray(state.firewallPreviousRules) ? state.firewallPreviousRules.length : 0;
  const diffAdded = fw.added || [];
  const diffRemoved = fw.removed || [];
  const body =
    rules.length === 0
      ? `<div>No firewall rules loaded. Use Open Port to add one.</div>`
      : rules
          .map(
            (rule) => `
      <div class="event-item">
        <div><strong>${rule.port}/${rule.protocol}</strong> — ${rule.source || "any"}</div>
        <div class="card-meta">
          <span class="pill">${rule.action || "allow"}</span>
          <span class="pill">${rule.interface || "all ifaces"}</span>
        </div>
        <div class="card-actions">
          <button class="action danger ghost" data-action-id="firewall-close" data-port="${rule.port}" data-protocol="${rule.protocol}" data-source="${rule.source || ""}" data-node-id="${node.id}">Close</button>
        </div>
      </div>
    `
          )
          .join("");
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>Backend: ${fw.backend || "unknown"} • Active: ${fw.active ? "yes" : "no"}</div>
    <div class="card-meta">
      <span class="pill">${rules.length} rules</span>
      <span class="pill">${Math.max(rules.length - prevCount, 0)} new since last refresh</span>
    </div>
    ${renderConnlimitDiagnostics(fw.connlimit)}
    ${
      diffAdded.length || diffRemoved.length
        ? `
      <div class="event-item">
        <div><strong>Diff vs baseline</strong></div>
        <div class="card-meta">
          <span class="pill running">${diffAdded.length} added</span>
          <span class="pill danger">${diffRemoved.length} removed</span>
        </div>
      </div>
    `
        : ""
    }
    ${body}
  `;
}

function vmControls(vm) {
  if (!vm.name) return [];
  const status = String(vm.status || vm.state).toLowerCase();
  const actions = [];
  if (state.vmCanManage) {
    if (status === "stopped" && vm.validation?.valid !== false) {
      actions.push(["vm-start", vm.iso_configured ? "Start from disk" : "Start"]);
      if (vm.iso_configured) actions.push(["vm-start-iso", "Boot ISO"]);
    } else if (status === "running") {
      actions.push(["vm-stop", "Stop"]);
    }
  }
  actions.push(["vm-status", "Check status"]);
  if (state.vmCanManage && vm.validation?.valid !== false && (status === "stopped" || vmCanTakeLiveSnapshot(vm) || vm.provider === "virtualbox")) {
    actions.push(["vm-snapshot", "Snapshot"]);
  }
  return actions.map(([id, label]) => ({ id, label, params: { vm: vm.name } }));
}

function vmSnapshotEntries(vm) {
  return (Array.isArray(vm?.snapshots) ? vm.snapshots : [])
    .map((snapshot) => typeof snapshot === "string" ? { name: snapshot } : snapshot)
    .filter((snapshot) => typeof snapshot?.name === "string" && snapshot.name);
}

function vmCanTakeLiveSnapshot(vm) {
  return vm?.live_snapshots === true && String(vm.status || vm.state).toLowerCase() === "running";
}

function renderVmsPreview(node) {
  if (state.vmsLoading) {
    elements.preview.innerHTML = `<div class="preview-title">${escapeHtml(node.title)}</div><div>Loading VMs...</div>`;
    return;
  }
  const vms = Array.isArray(state.vms) ? state.vms : [];
  const body =
    vms.length === 0
      ? `<div>No VMs defined yet.</div>`
      : vms
          .map((vm) => {
            const status = String(vm.status || vm.state || "unknown");
            const pill = `<span class="pill ${status.toLowerCase() === "running" ? "running" : "stopped"}">${escapeHtml(status)}</span>`;
            const vmName = escapeHtml(vm.name);
            const configurationIssue = vm.validation?.valid === false;
            const nodeId = escapeHtml(node.id);
            const snapshotRows = vmSnapshotEntries(vm).map((snapshot) => {
              const name = escapeHtml(snapshot.name);
              return `
                <div class="card-actions">
                  <span>${name}${snapshot.live ? " (live)" : ""}</span>
                  ${state.vmCanManage && !configurationIssue ? `<button class="action ghost" data-action-id="vm-restore" data-vm="${vmName}" data-snapshot="${name}" data-node-id="${nodeId}">Restore</button>
                  <button class="action danger ghost" data-action-id="vm-snapshot-delete" data-vm="${vmName}" data-snapshot="${name}" data-node-id="${nodeId}">Delete</button>` : ""}
                </div>`;
            }).join("");
            return `
          <div class="event-item">
            <div><strong>${vmName}</strong> — ${escapeHtml(vm.profile || vm.provider || "vm")}</div>
            <div class="card-meta">
              ${pill}
              ${vm.memory_mb ? `<span class="pill">${escapeHtml(vm.memory_mb)} MB</span>` : ""}
              ${vm.disk_gb ? `<span class="pill">${escapeHtml(vm.disk_gb)} GB</span>` : ""}
              ${configurationIssue ? '<span class="pill danger">Configuration issue</span>' : ""}
            </div>
            ${configurationIssue ? `<p>${escapeHtml(vm.validation.message)}</p>` : ""}
            <div class="card-actions">
              ${vmControls(vm).map(({ id, label }) => `<button class="action ghost" data-action-id="${id}" data-vm="${vmName}" data-node-id="${nodeId}">${label}</button>`).join("")}
            </div>
            ${state.vmReceipts.has(vm.name) ? `<div class="catalog-item-code" role="status">${escapeHtml(state.vmReceipts.get(vm.name))}</div>` : ""}
            ${snapshotRows}
          </div>
        `;
          })
          .join("");
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    ${body}
  `;
}

function renderSiteHealth(receipt) {
  const request = receipt.requestId
    ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(receipt.requestId)}</code></div>`
    : "";
  if (receipt.loading) {
    return '<div class="event-item" role="status" data-site-health>Checking site health…</div>';
  }
  if (receipt.unavailable) {
    return `<div class="event-item error" role="alert" data-site-health>${escapeHtml(receipt.unavailable)}${request}</div>`;
  }
  const names = { docroot: "Document root", web: "Web server", "php-fpm": "PHP-FPM", db: "Database service" };
  const failed = receipt.status !== "ok" || receipt.checks.some((check) => check.status !== "ok");
  return `
    <div class="event-item${failed ? " error" : ""}" role="status" aria-label="Site health" data-site-health>
      <strong>${failed ? "Site needs attention" : "All site checks passed"}</strong>
      <div class="card-meta">
        ${receipt.checks.map((check) => `<span class="pill ${check.status === "ok" ? "running" : "danger"}">${escapeHtml(
          Object.hasOwn(names, check.check) ? names[check.check] : check.check
        )}: ${check.status === "ok" ? "OK" : check.status === "error" ? "Failed" : "Unknown"}</span>`).join("")}
      </div>
      ${request}
    </div>
  `;
}

function renderSiteRenewalHistory(history) {
  if (history === undefined) {
    return "";
  }
  if (!Array.isArray(history) || !history.length) {
    const message = Array.isArray(history) ? "No recorded renewal attempts" : "Renewal history unavailable";
    return `<div data-site-renewal-history>${message}</div>`;
  }
  const rows = history.map((attempt) => {
    const failed = attempt.status === "error";
    const date = new Date(attempt.timestamp);
    const timestamp = attempt.timestamp && Number.isFinite(date.getTime()) ? date.toLocaleString() : "Time unavailable";
    return `
      <div class="event-item">
        <div class="card-meta">
          <span class="pill ${failed ? "danger" : "running"}">${failed ? "Failed" : "Completed"}</span>
          <span>${attempt.dry_run ? "Dry run" : "Renewal"}</span>
          <span>${escapeHtml(timestamp)}</span>
        </div>
        ${attempt.request_id ? `<div class="preview-meta site-renewal-receipt"><div><strong>Request ID</strong><span><code>${escapeHtml(attempt.request_id)}</code></span></div></div>` : ""}
      </div>
    `;
  }).join("");
  const failed = history.filter((attempt) => attempt.status === "error").length;
  return `
    <details data-site-renewal-history>
      <summary>Renewal history${failed ? ` · ${failed} failed` : ""}</summary>
      ${rows}
    </details>
  `;
}

function siteRecoveryPill(recovery) {
  if (!recovery || typeof recovery !== "object") return null;
  if (recovery.state === "active") return { label: `${recovery.action || "change"} in progress`, tone: "soon" };
  return { label: "Recovery needed", tone: "danger" };
}

function siteRecoveryActions(siteId, recovery) {
  if (!recovery || !recovery.operation_id || recovery.state === "active") return [];
  const params = { site: siteId, operation: recovery.operation_id };
  const disabled = state.siteRecoveryBusy.has(siteId);
  return [
    { id: "site-recovery-restore", label: "Restore previous", variant: "primary", params, disabled },
    { id: "site-recovery-discard", label: "Keep current", variant: "ghost", params, disabled },
  ];
}

function renderSiteRecovery(siteId, recovery, nodeId) {
  const actions = siteRecoveryActions(siteId, recovery);
  if (!actions.length) return "";
  const started = new Date(recovery.started_at);
  const when = Number.isNaN(started.getTime()) ? "" : ` started ${started.toLocaleString()}`;
  return `
    <div class="event-item" data-site-recovery="${escapeHtml(siteId)}">
      <div><strong>Recovery needed</strong></div>
      <div>The ${escapeHtml(recovery.action || "change")}${escapeHtml(when)} did not finish. Other changes to this site are paused until you restore the previous version or keep the current one.</div>
      <div class="card-actions">
        ${actions.map((action) => `<button class="action ${action.variant}" data-action-id="${action.id}" data-site="${escapeHtml(siteId)}" data-operation="${escapeHtml(recovery.operation_id)}" data-node-id="${escapeHtml(nodeId)}" ${action.disabled ? "disabled" : ""}>${action.label}</button>`).join("")}
      </div>
    </div>
  `;
}

function renderSitesPreview(node) {
  if (state.sitesLoading) {
    elements.preview.innerHTML = `<div class="preview-title">${escapeHtml(node.title)}</div><div>Loading sites...</div>`;
    return;
  }
  if (!state.sites.length) {
    elements.preview.innerHTML = `<div class="preview-title">${escapeHtml(node.title)}</div><div>No sites yet. Create one to begin.</div>`;
    return;
  }
  const rows = state.sites
    .map((site) => {
      const status = site.status || "unknown";
      const pill = `<span class="pill ${status.trim().toLowerCase() === "active" ? "running" : "stopped"}">${status}</span>`;
      const siteId = site.id || site.name;
      const recoveryPill = siteRecoveryPill(site.pending_recovery);
      const detail = siteId ? state.siteDetails.get(siteId) || site : site;
      const runtime = detail.runtime || {};
      const routing = detail.routing || {};
      const tls = detail.tls || {};
      const database = detail.database || {};
      const domains = Array.isArray(detail.domains) ? detail.domains : [];
      const backups = siteId ? state.siteBackups.get(siteId) || [] : [];
      const backupsLoading = siteId ? state.siteBackupsLoading.has(siteId) : false;
      const detailsLoading = siteId ? state.siteDetailsLoading.has(siteId) : false;
      const routingLabel =
        routing.listen_port || routing.container_port
          ? `${routing.listen_address || "0.0.0.0"}:${routing.listen_port || 80} → ${routing.container_interface || "eth0"}:${routing.container_port || 80}`
          : "not set";
      const tlsLabel = tls.mode ? `${tls.mode}${tls.cert_name ? ` (${tls.cert_name})` : ""}` : "disabled";
      const tlsStatus = detail.tls_status && typeof detail.tls_status === "object" ? detail.tls_status : {};
      const tlsState = tlsStatus.status ? String(tlsStatus.status) : "unknown";
      let tlsStateClass = "soon";
      if (tlsState === "valid") {
        tlsStateClass = "running";
      } else if (["missing", "expired", "error"].includes(tlsState)) {
        tlsStateClass = "danger";
      } else if (tlsState === "disabled") {
        tlsStateClass = "stopped";
      }
      const tlsStatusMessage = tlsStatus.message ? String(tlsStatus.message) : "status unavailable";
      const tlsExpiryLabel = tlsStatus.expires_at ? new Date(tlsStatus.expires_at).toLocaleString() : "";
      const tlsRenewalMode = tlsStatus.auto_renewal_supported ? "Via Certbot" : "manual renewal";
      const tlsDaysRemaining =
        tlsStatus.days_remaining !== null && tlsStatus.days_remaining !== undefined
          ? Number(tlsStatus.days_remaining)
          : null;
      const tlsDaysLabel =
        tlsDaysRemaining !== null && Number.isFinite(tlsDaysRemaining)
          ? `${tlsDaysRemaining.toFixed(2)} days`
          : null;
      const dbLabel =
        database && (database.engine || database.name || database.username)
          ? `${database.engine || "db"} ${database.name || ""} ${database.username ? `as ${database.username}` : ""}`
          : "none";
      const backupBlock = siteId
        ? `
        <div class="event-item">
          <div><strong>Backups</strong></div>
          <div class="card-meta">
            <span class="pill">${backups.length} backups</span>
            ${backupsLoading ? `<span class="pill">loading...</span>` : ""}
          </div>
          ${
            backupsLoading
              ? ""
              : backups.length
              ? backups
                  .map(
                    (backup) => `
            <div class="card-meta">
              <span class="pill">${backup.backup_id}</span>
              ${backup.created_at ? `<span class="pill">${backup.created_at}</span>` : ""}
              ${backup.include_database ? `<span class="pill">DB</span>` : ""}
              <button class="action ghost" data-action-id="site-rollback" data-site="${siteId}" data-backup="${backup.backup_id}" data-node-id="${node.id}">Rollback</button>
            </div>
          `
                  )
                  .join("")
              : `<div class="card-meta"><span class="pill">No backups yet</span></div>`
          }
        </div>
      `
        : "";
      return `
        <div class="event-item">
          <div><strong>${site.id || site.name}</strong> — ${site.primary_domain} (${site.container_name})</div>
          <div class="card-meta">
            ${pill}
            ${recoveryPill ? `<span class="pill ${recoveryPill.tone}">${escapeHtml(recoveryPill.label)}</span>` : ""}
            ${detailsLoading ? `<span class="pill">loading...</span>` : ""}
            ${site.runtime && site.runtime.php_version ? `<span class="pill">PHP ${site.runtime.php_version}</span>` : ""}
            <span class="pill">${domains.length ? `${domains.length + 1} domains` : "1 domain"}</span>
            <span class="pill ${tlsStateClass}">TLS ${escapeHtml(tlsState)}</span>
            ${tlsStatus.renewal_due ? `<span class="pill soon">renew soon</span>` : ""}
          </div>
          <div class="preview-meta">
            <div>
              <strong>Routing</strong>
              <span>${routingLabel}</span>
            </div>
            <div>
              <strong>TLS</strong>
              <span>${escapeHtml(tlsLabel)} • ${escapeHtml(tlsStatusMessage)}</span>
            </div>
            <div>
              <strong>TLS renewal</strong>
              <span>${tlsRenewalMode}${tlsDaysLabel ? ` • ${tlsDaysLabel} left` : ""}</span>
            </div>
            <div>
              <strong>TLS expiry</strong>
              <span>${tlsExpiryLabel || "unknown"}</span>
            </div>
            <div>
              <strong>Domains</strong>
              <span>${detail.primary_domain}${domains.length ? `, ${domains.join(", ")}` : ""}</span>
            </div>
            <div>
              <strong>Docroot</strong>
              <span>${detail.docroot || "/var/www/html"}</span>
            </div>
            <div>
              <strong>Runtime</strong>
              <span>${runtime.php_version ? `PHP ${runtime.php_version}` : "n/a"}${runtime.user ? ` • ${runtime.user}` : ""}</span>
            </div>
            <div>
              <strong>Database</strong>
              <span>${dbLabel}</span>
            </div>
          </div>
          ${renderSiteRecovery(siteId, site.pending_recovery, node.id)}
          ${renderSiteRenewalHistory(tlsStatus.renewal_history)}
          ${backupBlock}
          <div class="card-actions">
            <button class="action ghost" data-action-id="site-deploy" data-site="${site.id}" data-node-id="${node.id}">Deploy</button>
            <button class="action ghost" data-action-id="site-backup" data-site="${site.id}" data-node-id="${node.id}">Backup</button>
            <button class="action ghost" data-action-id="site-rollback" data-site="${site.id}" data-node-id="${node.id}">Rollback</button>
            <button class="action ghost" data-action-id="site-services" data-site="${site.id}" data-node-id="${node.id}">Runtime & services</button>
            <button class="action ghost" data-action-id="site-logs" data-site="${site.id}" data-node-id="${node.id}">Logs</button>
            <button class="action ghost" data-action-id="site-health" data-site="${escapeHtml(siteId || "")}" data-node-id="${escapeHtml(node.id)}" ${!siteId || state.siteHealth.get(siteId)?.loading ? "disabled" : ""}>Check health</button>
          </div>
          ${state.siteHealth.has(siteId) ? renderSiteHealth(state.siteHealth.get(siteId)) : ""}
        </div>
      `;
    })
    .join("");
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    ${rows}
  `;
}

function renderHostsPreview(node) {
  let body = "";
  if (state.hostsLoading) {
    body = `<div>Loading hosts...</div>`;
  } else if (!state.hosts.length) {
    body = `<div>No hosts registered yet. Add a host to begin provisioning and probes.</div>`;
  } else {
    body = state.hosts
      .map((host) => {
        const installedPill = host.installed ? `<span class="pill running">installed</span>` : `<span class="pill stopped">new</span>`;
        const osPill = host.os_type ? `<span class="pill">${host.os_type}</span>` : "";
        const updatedPill = host.updated_at ? `<span class="pill">${host.updated_at}</span>` : "";
        const sshLabel = host.ssh_host ? `${host.ssh_host}${host.ssh_port ? `:${host.ssh_port}` : ""}` : "ssh not set";
        return `
          <div class="event-item">
            <div><strong>${host.name}</strong> — ${sshLabel}</div>
            <div class="card-meta">
              ${installedPill}
              ${osPill}
              ${updatedPill}
            </div>
            <div class="card-actions">
              <button class="action ghost" data-action-id="host-probe" data-host="${host.name}" data-node-id="${node.id}">Probe</button>
              <button class="action ghost" data-action-id="host-provision" data-host="${host.name}" data-node-id="${node.id}">Provision</button>
              <button class="action danger ghost" data-action-id="host-delete" data-host="${host.name}" data-node-id="${node.id}">Delete</button>
            </div>
          </div>
        `;
      })
      .join("");
  }
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    ${body}
  `;
}

function renderPreview() {
  const node = getNode(state.selectedId || state.rootId);
  if (!node) {
    elements.preview.textContent = "Select an app to preview.";
    return;
  }

  if (isTerminalNode(node)) {
    renderTerminalPreview(node);
    return;
  }
  if (isBackupNode(node)) {
    elements.preview.innerHTML = `
      <div class="preview-title">Archive recovery</div>
      <div>Verify checks archive integrity. Restore imports the archive under a new or unused container name.</div>
      ${node.context?.container ? '<div class="card-actions"><button class="action ghost" data-nav-node-id="backups">All backups</button></div>' : ""}
    `;
    return;
  }

  if (node.id === "routing") {
    renderRoutingPreview(node);
    return;
  }
  if (node.id === "recipes" || node.id.endsWith(":container-recipes")) {
    renderRecipesPreview(node);
    return;
  }
  if (node.id === "packages") {
    renderPackagesPreview(node);
    return;
  }
  if (node.id === "settings") {
    renderSettingsPreview(node);
    return;
  }
  if (node.id === "hosts") {
    renderHostsPreview(node);
    return;
  }
  if (node.id === "monitoring") {
    renderMonitoringPreview(node);
    return;
  }
  if (node.id === "firewall") {
    renderFirewallPreview(node);
    return;
  }
  if (node.id === "vms") {
    renderVmsPreview(node);
    return;
  }
  if (node.id === "sites") {
    renderSitesPreview(node);
    return;
  }

  const actions = Array.isArray(node.actions) ? node.actions : [];
  const contextContainer = node.context ? node.context.container : null;
  const containerMeta = contextContainer ? state.containerIndex.get(contextContainer) : null;
  const snapshots = contextContainer ? state.containerSnapshots.get(contextContainer) || [] : [];
  const snapshotsLoading = contextContainer ? state.containerSnapshotLoading.has(contextContainer) : false;
  const status = containerMeta ? normalizeStatus(containerMeta.status) : null;
  const badgeClass = node.badge ? node.badge.toLowerCase().replace(/[^a-z0-9]+/g, "-") : null;
  const serviceState = resolveServiceState(node.service, containerMeta);
  const stackLabel = containerMeta && containerMeta.stack ? containerMeta.stack : null;
  const servicesLabel =
    containerMeta && Array.isArray(containerMeta.services) && containerMeta.services.length
      ? containerMeta.services.join(", ")
      : null;

  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    <div class="card-meta">
      ${status ? `<span class="pill ${status}">${status}</span>` : ""}
      ${badgeClass ? `<span class="pill ${badgeClass}">${escapeHtml(node.badge)}</span>` : ""}
      ${contextContainer ? `<span class="pill">${contextContainer}</span>` : ""}
    </div>
    ${
      containerMeta
        ? `
      <div class="preview-meta">
        <div>
          <strong>Status</strong>
          <span>${containerMeta.status || "unknown"}</span>
        </div>
        <div>
          <strong>Primary IP</strong>
          <span>${containerMeta.ip || "n/a"}</span>
        </div>
        <div>
          <strong>Architecture</strong>
          <span>${containerMeta.architecture || "n/a"}</span>
        </div>
        <div>
          <strong>Type</strong>
          <span>${containerMeta.type || "container"}</span>
        </div>
        ${
          stackLabel
            ? `
        <div>
          <strong>Stack</strong>
          <span>${stackLabel}</span>
        </div>
        `
            : ""
        }
        ${
          servicesLabel
            ? `
        <div>
          <strong>Services</strong>
          <span>${servicesLabel}</span>
        </div>
        `
            : ""
        }
        ${
          node.service
            ? `
        <div>
          <strong>Service</strong>
          <span>${node.service}</span>
        </div>
        <div>
          <strong>Detected</strong>
          <span>${serviceState || "unknown"}</span>
        </div>
        `
            : ""
        }
        </div>
      `
        : ""
    }
    ${
      contextContainer
        ? `
      <div class="event-item">
        <div><strong>Snapshots</strong></div>
        <div class="card-meta">
          <span class="pill">${snapshots.length} snapshots</span>
          ${snapshotsLoading ? `<span class="pill">loading...</span>` : ""}
        </div>
        ${
          snapshotsLoading && !snapshots.length
            ? `<div>Loading snapshots...</div>`
            : snapshots.length
            ? snapshots
                .map(
                  (snap) => `
          <div class="card-meta">
            <span class="pill">${snap}</span>
            <button class="action ghost" data-action-id="container-snapshot-restore" data-snapshot="${snap}" data-node-id="${node.id}">Restore</button>
            <button class="action danger ghost" data-action-id="container-snapshot-delete" data-snapshot="${snap}" data-node-id="${node.id}">Delete</button>
          </div>
        `
                )
                .join("")
            : `<div class="card-meta"><span class="pill">No snapshots yet</span></div>`
        }
      </div>
    `
        : ""
    }
    ${
      actions.length
        ? `
      <div class="card-actions">
        ${actions
          .map(
            (action) =>
              `<button class="action ${action.variant || ""}" data-action-id="${action.id}" data-node-id="${node.id}">${escapeHtml(action.label)}</button>`
          )
          .join("")}
      </div>
    `
        : ""
    }
  `;
}

function renderEvents() {
  if (!state.events.length) {
    elements.eventLog.innerHTML = "No actions yet.";
    return;
  }
  elements.eventLog.innerHTML = state.events
    .map(
      (event) => `
      <div class="event-item ${event.type === "error" ? "error" : ""}">
        <div>${event.message}</div>
        <div>${event.time}</div>
      </div>
    `
    )
    .join("");
}

function renderDebugPanel() {
  if (!elements.debugPanel) {
    return;
  }
  const lastError = state.debug.lastError;
  const historyCount = Array.isArray(state.debug.history) ? state.debug.history.length : 0;
  const noticeMarkup = state.debug.notice
    ? `<div class="debug-notice" role="status">${escapeHtml(state.debug.notice)}</div>`
    : "";
  if (!lastError) {
    elements.debugPanel.innerHTML = `
      <div class="event-item">
        No API errors captured in this session.
      </div>
      ${noticeMarkup}
    `;
    return;
  }
  const toolbarMarkup = `
    <div class="debug-toolbar">
      <button class="action ghost mini" data-debug-action="copy-latest">Copy latest</button>
      <button class="action ghost mini" data-debug-action="copy-all">Copy all (${historyCount})</button>
      <button class="action ghost mini" data-debug-action="export">Export JSON</button>
      <button class="action ghost mini" data-debug-action="clear">Clear</button>
    </div>
    ${noticeMarkup}
  `;
  const detailsJson =
    lastError.details && typeof lastError.details === "object"
      ? JSON.stringify(lastError.details, null, 2)
      : lastError.details
      ? String(lastError.details)
      : "";
  const stackJson = lastError.stack ? String(lastError.stack) : "";
  elements.debugPanel.innerHTML = `
    ${toolbarMarkup}
    <div class="event-item error">
      <div><strong>${escapeHtml(lastError.message || "Request failed")}</strong></div>
      <div class="card-meta">
        ${lastError.status ? `<span class="pill danger">HTTP ${lastError.status}</span>` : `<span class="pill danger">network</span>`}
        ${lastError.method ? `<span class="pill">${escapeHtml(lastError.method)}</span>` : ""}
        ${lastError.path ? `<span class="pill">${escapeHtml(lastError.path)}</span>` : ""}
        ${lastError.requestId ? `<span class="pill">Request ID ${escapeHtml(lastError.requestId)}</span>` : ""}
        ${lastError.at ? `<span class="pill">${escapeHtml(lastError.at)}</span>` : ""}
      </div>
      ${
        detailsJson
          ? `<details><summary>Payload</summary><pre>${escapeHtml(detailsJson)}</pre></details>`
          : ""
      }
      ${
        stackJson
          ? `<details><summary>Stack</summary><pre>${escapeHtml(stackJson)}</pre></details>`
          : ""
      }
    </div>
  `;
}

function wizardModeLabel(mode) {
  if (mode === "network" && state.wizard.network) {
    return CONTAINER_NETWORK_ACTIONS[state.wizard.network.action].label;
  }
  if (mode === "accounts" && state.wizard.accounts) return CONTAINER_ACCOUNT_ACTIONS[state.wizard.accounts.action].label;
  return WIZARD_MODE_LABELS[mode] || "Wizard";
}

function wizardStepTotal(mode) {
  return WIZARD_STEP_COUNTS[mode] || 1;
}

function createWizardImageOptions() {
  if (state.images && Array.isArray(state.images.popular) && state.images.popular.length) {
    return state.images.popular;
  }
  return CREATE_WIZARD_FALLBACK_IMAGES;
}

function findImageOption(alias, options = createWizardImageOptions()) {
  const normalized = String(alias || "").trim();
  if (!normalized) {
    return null;
  }
  return (
    options.find((item) => {
      if (!item || typeof item !== "object") {
        return false;
      }
      const resolved = String(item.resolved_name || "").trim();
      const name = String(item.name || "").trim();
      return normalized === resolved || normalized === name;
    }) || null
  );
}

function validateCreateContainerStep(stepIndex) {
  const step = Number.isFinite(stepIndex) ? Number(stepIndex) : Number(state.wizard.step) || 0;
  const form = state.wizard.form || {};
  if (step === 0) {
    const name = String(form.name || "").trim();
    if (!name) {
      return { valid: false, message: "Container name is required" };
    }
    if (/\s/.test(name)) {
      return { valid: false, message: "Container name cannot include spaces" };
    }
    const distro = String(form.distro || "").trim();
    if (!distro) {
      return { valid: false, message: "Container image is required" };
    }
    const options = createWizardImageOptions();
    const option = findImageOption(distro, options);
    if (option && option.available === false) {
      const reason = option.reason ? String(option.reason) : "selected image is unavailable on configured remotes";
      return { valid: false, message: `Image '${distro}' is unavailable: ${reason}` };
    }
    if (!option && Array.isArray(state.images.popular) && state.images.popular.length) {
      return { valid: false, message: `Image '${distro}' is not in the current catalog. Refresh and choose an available image.` };
    }
    return { valid: true, message: "" };
  }
  if (step === 1) {
    const cpu = String(form.cpu_limit || "").trim();
    const ram = String(form.ram_limit || "").trim();
    const disk = String(form.disk_limit || "").trim();
    if (!cpu || !ram || !disk) {
      return { valid: false, message: "CPU, RAM, and disk limits are required" };
    }
    if (/^\d+(\.\d+)?$/.test(cpu) && Number(cpu) <= 0) {
      return { valid: false, message: "CPU limit must be greater than zero" };
    }
    return { valid: true, message: "" };
  }
  return { valid: true, message: "" };
}

function validateWizardStepForAdvance(mode, stepIndex) {
  if (mode === "create-container") {
    return validateCreateContainerStep(stepIndex);
  }
  if (mode === "container-restore") {
    return validateContainerRestore();
  }
  if (mode === "network" || mode === "accounts") {
    try {
      if (mode === "accounts") buildContainerAccountRequest();
      else buildContainerNetworkRequest();
    } catch (err) {
      return { valid: false, message: err.message };
    }
  }
  return { valid: true, message: "" };
}

function validateWizardBeforeSubmit(mode) {
  if (mode === "create-container") {
    for (const step of [0, 1]) {
      const validation = validateCreateContainerStep(step);
      if (!validation.valid) {
        return validation;
      }
    }
  }
  return { valid: true, message: "" };
}

function buildOperationFacts() {
  const wizard = state.wizard;
  if (!wizard.active || !wizard.mode) {
    return [];
  }
  const facts = [];
  if (wizard.mode === "create-container") {
    facts.push(["Name", wizard.form.name || "(pending)"]);
    facts.push(["Image", wizard.form.distro || "ubuntu:lts"]);
  } else if (wizard.mode === "routing") {
    facts.push(["Container", wizard.routing.container_name || wizard.context.container || "(pending)"]);
    facts.push(["Domain", wizard.routing.domain || "(pending)"]);
  } else if (wizard.mode === "packages") {
    facts.push(["Mode", wizard.packages.mode || "install"]);
    facts.push(["Target", wizard.packages.target || "host"]);
  } else if (wizard.mode === "system-upgrade") {
    facts.push(["Packages", wizard.upgrade.update_packages ? "enabled" : "off"]);
    facts.push(["Migrations", wizard.upgrade.apply_migrations ? "enabled" : "off"]);
  } else if (wizard.mode === "recipe-apply") {
    facts.push(["Recipe", wizard.recipe.name || "(pending)"]);
    facts.push(["Target", wizard.recipe.target || "host"]);
  } else if (wizard.mode === "host-create") {
    facts.push(["Host", wizard.host.name || "(pending)"]);
    facts.push(["SSH", wizard.host.host || "(pending)"]);
  } else if (wizard.mode === "network" || wizard.mode === "accounts") {
    facts.push(["Container", wizard.context.container || "(pending)"]);
  } else if (wizard.mode === "firewall") {
    facts.push(["Action", wizard.firewall.mode || "open"]);
    facts.push(["Port", wizard.firewall.port || "(pending)"]);
  } else if (wizard.mode === "vm-snapshot") {
    facts.push(["VM", wizard.context.vm || "(pending)"]);
    facts.push(["Snapshot", wizard.vmSnapshot.name || "(pending)"]);
  } else if (wizard.mode === "container-snapshot") {
    facts.push(["Container", wizard.context.container || "(pending)"]);
    facts.push(["Snapshot", wizard.containerSnapshot.name || "(pending)"]);
  } else if (wizard.mode === "container-restore") {
    facts.push(["Archive", wizard.containerRestore.filename]);
    facts.push(["Destination", wizard.containerRestore.destination || "(pending)"]);
  } else if (wizard.mode === "exec") {
    facts.push(["Container", wizard.context.container || "(pending)"]);
    facts.push(["Command", wizard.exec.command || "(pending)"]);
  } else if (wizard.mode === "site-create") {
    facts.push(["Site", wizard.siteCreate.name || "(pending)"]);
    facts.push(["Domain", wizard.siteCreate.primary_domain || "(pending)"]);
  } else if (wizard.mode === "site-deploy") {
    facts.push(["Site", wizard.siteDeploy.site_id || "(pending)"]);
    facts.push(["Source", wizard.siteDeploy.source || "(pending)"]);
  } else if (wizard.mode === "site-backup") {
    facts.push(["Site", wizard.siteBackup.site_id || "(pending)"]);
    facts.push(["Label", wizard.siteBackup.label || "none"]);
  } else if (wizard.mode === "site-rollback") {
    facts.push(["Site", wizard.siteRollback.site_id || "(pending)"]);
    facts.push(["Backup", wizard.siteRollback.backup_id || "(pending)"]);
  } else if (wizard.mode === "site-services") {
    facts.push(["Site", wizard.siteServices.site_id || "(pending)"]);
    facts.push(["Services", wizard.siteServices.services || "default"]);
    facts.push(["Runtime update", wizard.siteServices.update_runtime ? "yes" : "no"]);
  } else if (wizard.mode === "filemanager") {
    facts.push(["Container", wizard.context.container || "(pending)"]);
    facts.push(["User", wizard.filemanager.username || "(pending)"]);
  }
  return facts;
}

function renderOperationPanel() {
  if (!elements.operation) {
    return;
  }
  const wizard = state.wizard;
  if (!wizard.active || !wizard.mode) {
    elements.operation.innerHTML = `
      <div class="preview-title">Idle</div>
      <div>Pick a card action to start a guided operation.</div>
      <div class="card-meta">
        <span class="pill">Wizard inactive</span>
      </div>
    `;
    return;
  }
  const total = wizardStepTotal(wizard.mode);
  const facts = buildOperationFacts()
    .map(
      ([label, value]) => `
      <div>
        <strong>${escapeHtml(label)}</strong>
        <span>${escapeHtml(value)}</span>
      </div>
    `
    )
    .join("");
  const errorMarkup = wizard.error ? `<div class="event-item error">${escapeHtml(wizard.error)}</div>` : "";
  elements.operation.innerHTML = `
    <div class="preview-title">${escapeHtml(wizardModeLabel(wizard.mode))}</div>
    <div>Step ${wizard.step + 1} of ${total}</div>
    <div class="card-meta">
      <span class="pill">${wizard.busy ? "running" : "ready"}</span>
      <span class="pill">${escapeHtml(wizard.mode)}</span>
    </div>
    <div class="preview-meta">
      ${facts}
    </div>
    ${errorMarkup}
  `;
}

function networkPort(value, label) {
  const port = Number(value);
  if (!/^\d+$/.test(value) || port < 1 || port > 65535) {
    throw new Error(`${label} must be a whole number from 1 to 65535.`);
  }
  return port;
}

function buildContainerNetworkRequest() {
  const { network: net, context: { container } } = state.wizard;
  if (!state.containerIndex.has(container)) throw new Error("The selected container is unavailable.");
  const { path } = CONTAINER_NETWORK_ACTIONS[net.action];
  const facts = [["Container", container]];
  const body = { container_name: container };

  if (net.action.startsWith("mount-")) {
    if (!state.auth.credential?.can_manage_shared_mounts) throw new Error("Shared mount management is unavailable.");
    const shareName = net.share_name.trim();
    if (!SHARE_NAME_PATTERN.test(shareName)) {
      throw new Error("Enter a share name of up to 63 letters, digits, hyphens, or underscores, starting with a letter or digit.");
    }
    if (net.action === "mount-detach") {
      facts.push(["Share", shareName], ["Stored files", "Retained on the host"]);
      return { path, body: { share_name: shareName, containers: [container] }, facts };
    }

    const mountPath = net.mount_path.trim();
    const segments = mountPath.split("/").slice(1);
    if (!mountPath.startsWith("/") || segments.some((part) => !part || part === "." || part === "..") ||
      /[\x00-\x1f\x7f]/.test(mountPath)) {
      throw new Error("Use a normalized absolute mount path below /.");
    }
    const containers = [container, ...net.share_peers];
    if (containers.length > 50 || containers.some((name) => state.containerIndex.get(name)?.type !== "container")) {
      throw new Error("Choose up to 50 available containers.");
    }
    return {
      path,
      body: { share_name: shareName, containers, mount_path: mountPath },
      facts: [["Share", shareName], ["Containers", containers.join(", ")], ["Mount path", mountPath]],
    };
  }

  if (net.action === "network-link-remove") {
    const deviceName = net.device_name.trim();
    if (!/^link-[a-z0-9-]+-\d+$/i.test(deviceName)) {
      throw new Error("Enter a link device name such as link-db01-15432.");
    }
    facts.push(["Device", deviceName]);
    return { path, body: { ...body, device_name: deviceName }, facts };
  }

  if (net.action.startsWith("access-")) {
    const service = net.service === "ftp" ? "ftp" : "ssh";
    const defaultPort = service === "ftp" ? "21" : "22";
    const hostPort = networkPort(net.host_port.trim() || defaultPort, "Host port");
    facts.push(["Service", service.toUpperCase()], ["Device", `${service}-${hostPort}`]);
    Object.assign(body, { service, host_port: hostPort });
    if (net.action === "access-open") {
      const bindAddress = net.bind_address.trim();
      if (!bindAddress) throw new Error("Host bind address is required.");
      const connectPort = networkPort(net.container_port.trim() || defaultPort, "Container port");
      facts.push(["Host listener", `${bindAddress}:${hostPort}`], ["Container service", `127.0.0.1:${connectPort}`]);
      Object.assign(body, { bind_address: bindAddress, connect_port: connectPort });
    }
    return { path, body, facts };
  }

  const bindAddress = net.bind_address.trim();
  if (!bindAddress) throw new Error("Host bind address is required.");
  const protocol = net.protocol === "udp" ? "udp" : "tcp";
  const containerPort = networkPort(net.container_port.trim(), "Container port");
  const targetInterface = net.target_interface.trim() || "eth0";
  if (net.action === "network-link-create") {
    const target = net.target_container;
    if (!state.containerIndex.has(target) || target === container) {
      throw new Error("Select another container as the target.");
    }
    const listenPort = networkPort(net.host_port.trim(), "Host port");
    facts.push(
      ["Host listener", `${protocol.toUpperCase()} ${bindAddress}:${listenPort}`],
      ["Destination", `${target} · ${targetInterface}:${containerPort}`]
    );
    return {
      path,
      body: {
        source_container: container, target_container: target, listen_port: listenPort, target_port: containerPort,
        bind_address: bindAddress, protocol, target_interface: targetInterface,
      },
      facts,
    };
  }

  const hostPort = networkPort(net.host_port.trim() || net.container_port.trim(), "Host port");
  const targetAddress = net.target_address.trim();
  facts.push(
    ["Host listener", `${protocol.toUpperCase()} ${bindAddress}:${hostPort}`],
    ["Destination", `${targetAddress || targetInterface}:${containerPort}`],
    ["Open host firewall", net.open_firewall ? "Yes" : "No"]
  );
  body.exposures = [{
    protocol, bind_address: bindAddress, host_ports: [hostPort], container_port: containerPort,
    target_interface: targetInterface, target_address: targetAddress || undefined, open_firewall: net.open_firewall,
  }];
  return { path, body, facts };
}

function renderContainerNetworkFields(net, container) {
  const field = (name, label, placeholder = "", numeric = false) => `
    <div class="wizard-field">
      <label for="wiz-net-${name}">${label}</label>
      <input id="wiz-net-${name}" name="${name}" data-wizard-group="network"
        ${numeric ? 'inputmode="numeric"' : ""} value="${escapeHtml(net[name])}" placeholder="${placeholder}" />
    </div>
  `;
  if (net.action === "mount-detach") return field("share_name", "Share name");
  if (net.action === "mount-attach") {
    const peers = state.containers.filter(({ name, type }) => name !== container && type === "container");
    return `
      ${field("share_name", "Share name", "project-data")}
      ${field("mount_path", "Mount path in each container")}
      <p>Use a dedicated directory. LXD can hide existing contents or replace a file at this path.</p>
      ${peers.length ? `<div class="wizard-field">
        <label for="wiz-net-share_peers">Additional containers (optional)</label>
        <select id="wiz-net-share_peers" name="share_peers" data-wizard-group="network" multiple size="${Math.min(peers.length + 1, 5)}">
          ${peers.map(({ name }) => `<option value="${escapeHtml(name)}" ${net.share_peers.includes(name) ? "selected" : ""}>${escapeHtml(name)}</option>`).join("")}
        </select>
      </div>` : ""}
    `;
  }
  if (net.action === "network-link-remove") {
    return field("device_name", "Link device name", "link-db01-15432");
  }
  if (net.action.startsWith("access-")) {
    const isOpen = net.action === "access-open";
    return `
      <div class="wizard-field">
        <label for="wiz-net-service">Service</label>
        <select id="wiz-net-service" name="service" data-wizard-group="network">
          <option value="ssh" ${net.service === "ssh" ? "selected" : ""}>SSH</option>
          <option value="ftp" ${net.service === "ftp" ? "selected" : ""}>FTP</option>
        </select>
      </div>
      ${field("host_port", "Host port (optional)", "SSH 22 or FTP 21", true)}
      ${isOpen ? field("container_port", "Container port (optional)", "SSH 22 or FTP 21", true) : ""}
      ${isOpen ? field("bind_address", "Host bind address") : ""}
    `;
  }
  const isLink = net.action === "network-link-create";
  const targets = state.containers.filter((item) => item.name !== container);
  return `
    ${isLink ? `
      <div class="wizard-field">
        <label for="wiz-net-target_container">Target container</label>
        <select id="wiz-net-target_container" name="target_container" data-wizard-group="network">
          <option value="">${targets.length ? "Select a container" : "No other containers are available"}</option>
          ${targets.map(({ name }) => `<option value="${escapeHtml(name)}" ${name === net.target_container ? "selected" : ""}>${escapeHtml(name)}</option>`).join("")}
        </select>
      </div>
    ` : ""}
    <div class="wizard-field">
      <label for="wiz-net-protocol">Protocol</label>
      <select id="wiz-net-protocol" name="protocol" data-wizard-group="network">
        <option value="tcp" ${net.protocol === "tcp" ? "selected" : ""}>TCP</option>
        <option value="udp" ${net.protocol === "udp" ? "selected" : ""}>UDP</option>
      </select>
    </div>
    ${field("container_port", isLink ? "Target port" : "Container port", "80", true)}
    ${field("host_port", isLink ? "Host port" : "Host port (optional)", "8080", true)}
    ${field("bind_address", "Host bind address")}
    ${field("target_interface", "Target interface", "eth0")}
    ${isLink ? "" : `
      ${field("target_address", "Target address (optional)")}
      <div class="wizard-field">
        <label for="wiz-net-fw">Open host firewall</label>
        <input id="wiz-net-fw" type="checkbox" name="open_firewall" data-wizard-group="network" ${net.open_firewall ? "checked" : ""} />
      </div>
    `}
  `;
}

function buildContainerAccountRequest() {
  const { accounts, context: { container } } = state.wizard;
  if (!state.containerIndex.has(container)) throw new Error("The selected container is unavailable.");
  const operation = CONTAINER_ACCOUNT_ACTIONS[accounts.action];
  const name = accounts.name.trim();
  if (!ACCOUNT_NAME_PATTERN.test(name)) throw new Error("Enter a valid Linux user or group name.");
  const facts = [["Container", container], [operation.group ? "Group" : "User", name]];
  const body = { container_name: container, [operation.group ? "group_name" : "username"]: name };
  if (accounts.action === "account-user-create" || accounts.action === "account-user-groups") {
    const groups = accounts.groups.split(",").map((group) => group.trim()).filter(Boolean);
    if (!groups.every((group) => ACCOUNT_NAME_PATTERN.test(group))) throw new Error("Enter valid group names separated by commas.");
    body.groups = groups;
    facts.push(["Supplementary groups", groups.join(", ") || "None"]);
  }
  if (accounts.action === "account-user-create" || accounts.action === "account-user-password") {
    if ((!accounts.password && accounts.action === "account-user-password") || /[\0\r\n]/.test(accounts.password)) {
      throw new Error("Enter a non-empty password without line breaks.");
    }
    if (accounts.password) body.password = accounts.password;
    facts.push(["Password", accounts.password ? "Will be set" : "Leave locked"]);
  }
  if (accounts.action === "account-user-delete") {
    facts.push(["Home directory", accounts.remove_home ? "Delete" : "Keep"]);
    body.remove_home = accounts.remove_home;
  }
  return { ...operation, body, facts };
}

function renderContainerAccountFields(accounts) {
  const operation = CONTAINER_ACCOUNT_ACTIONS[accounts.action];
  const isCreateUser = accounts.action === "account-user-create";
  return `<div class="wizard-field">
      <label for="wiz-account-name">${operation.group ? "Group name" : "Username"}</label>
      <input id="wiz-account-name" name="name" data-wizard-group="accounts" value="${escapeHtml(accounts.name)}" maxlength="256" />
    </div>
    ${isCreateUser || accounts.action === "account-user-groups" ? `<div class="wizard-field">
      <label for="wiz-account-groups">Supplementary groups</label>
      <input id="wiz-account-groups" name="groups" data-wizard-group="accounts" value="${escapeHtml(accounts.groups)}" />
      <small>${isCreateUser ? "Optional. Separate existing group names with commas." : "Separate group names with commas. Leave blank to clear all supplementary groups."}</small>
    </div>` : ""}
    ${isCreateUser || accounts.action === "account-user-password" ? `<div class="wizard-field">
      <label for="wiz-account-password">Password${isCreateUser ? " (optional)" : ""}</label>
      <input id="wiz-account-password" name="password" type="password" autocomplete="new-password" data-wizard-group="accounts" />
    </div>` : ""}
    ${accounts.action === "account-user-delete" ? `<label class="wizard-toggle">
      <input type="checkbox" name="remove_home" data-wizard-group="accounts" ${accounts.remove_home ? "checked" : ""} />
      Delete the home directory and mail spool
    </label>` : ""}`;
}

function renderWizard() {
  const wizard = state.wizard;
  if (!wizard.active || !wizard.mode) {
    elements.wizard.innerHTML = "";
    if (elements.wizardStage) {
      elements.wizardStage.hidden = true;
    }
    if (elements.grid) {
      elements.grid.hidden = false;
    }
    if (elements.layout) {
      elements.layout.classList.remove("wizard-active");
    }
    if (wizardProgressOwned) {
      clearWizardProgress();
    }
    renderBreadcrumb();
    renderImageCatalog();
    renderOperationPanel();
    return;
  }
  const hadPendingResume = Boolean(state.ui.pendingWizardResume);
  persistWizardProgress();
  if (hadPendingResume) {
    renderFastActions();
  }
  if (elements.wizardStage) {
    elements.wizardStage.hidden = false;
  }
  if (elements.grid) {
    elements.grid.hidden = true;
  }
  if (elements.layout) {
    elements.layout.classList.add("wizard-active");
  }
  renderImageCatalog();

  let steps = [];
  let bodyMarkup = "";
  let nextLabel = "Next";
  const directionClass =
    wizard.prevStep === undefined || wizard.prevStep === null || wizard.prevStep === wizard.step
      ? ""
      : wizard.step > wizard.prevStep
      ? "slide-forward"
      : "slide-back";

  if (wizard.mode === "create-container") {
    steps = ["Identity", "Resources", "Confirm"];
    if (wizard.step === 0) {
      const remoteHint = state.images.loading
        ? "Checking LXD images..."
        : state.images.error
        ? `<span class="pill danger">${escapeHtml(state.images.error)}</span>`
        : `Remotes: ${escapeHtml(state.images.remotes.join(", ") || "unknown")}`;
      const optionsSource = createWizardImageOptions();
      const selectedOption = findImageOption(wizard.form.distro, optionsSource);
      const distroOptions = optionsSource
        .map((item) => {
          const value = item.resolved_name || item.name;
          const disabled = item.available === false ? "disabled" : "";
          const suffix = item.available === false ? " (unavailable)" : "";
          const renderedLabel =
            item.resolved_name && item.resolved_name !== item.name
              ? `${item.label || item.name} - ${item.resolved_name}`
              : item.label || item.name;
          return `<option value="${escapeHtml(value)}" ${wizard.form.distro === value ? "selected" : ""} ${disabled}>${escapeHtml(
            renderedLabel
          )}${escapeHtml(suffix)}</option>`;
        })
        .join("");
      const presetsList = optionsSource
        .map((item) => {
          const source = String(item.source || "");
          const removable = state.images.canManagePresets && source === "custom";
          const availability = item.available === false ? `<span class="pill danger">unavailable</span>` : "";
          const sourcePill = source ? `<span class="pill">${escapeHtml(source)}</span>` : "";
          const removeButton = removable
            ? `<button class="tag-remove" data-wizard-action="remove-image" data-image-name="${escapeHtml(item.name)}" title="Remove preset">×</button>`
            : "";
          return `
          <div class="tag">
            <span>${escapeHtml(item.label || item.name)}</span>
            ${sourcePill}
            ${availability}
            ${removeButton}
          </div>
        `;
        })
        .join("");
      const selectedRemote = selectedOption && selectedOption.remote ? `<span class="pill">${escapeHtml(selectedOption.remote)}</span>` : "";
      const selectedSource = selectedOption && selectedOption.source ? `<span class="pill">${escapeHtml(selectedOption.source)}</span>` : "";
      const selectedAvailability =
        selectedOption && selectedOption.available === false
          ? `<span class="pill danger">unavailable</span>`
          : `<span class="pill running">available</span>`;
      const selectedReason =
        selectedOption && selectedOption.available === false && selectedOption.reason
          ? `<div class="event-item error">${escapeHtml(String(selectedOption.reason))}</div>`
          : "";
      const selectedDebug =
        selectedOption && selectedOption.available === false && selectedOption.debug
          ? `<details><summary>Debug details</summary><pre>${escapeHtml(
              JSON.stringify(selectedOption.debug, null, 2)
            )}</pre></details>`
          : "";
      const selectedImageMarkup = selectedOption
        ? `
          <div class="event-item">
            <div><strong>Selected image</strong> ${escapeHtml(selectedOption.resolved_name || selectedOption.name || "")}</div>
            <div class="card-meta">
              ${selectedAvailability}
              ${selectedRemote}
              ${selectedSource}
            </div>
            ${selectedReason}
            ${selectedDebug}
          </div>
        `
        : `<div class="event-item"><strong>Selected image</strong> ${escapeHtml(wizard.form.distro || "(none)")}</div>`;
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-name">Container name</label>
          <input id="wiz-name" name="name" data-wizard-group="form" value="${escapeHtml(wizard.form.name)}" placeholder="web-01" />
        </div>
        <div class="wizard-field">
          <label for="wiz-distro">Image</label>
          <select id="wiz-distro" name="distro" data-wizard-group="form">
            ${distroOptions}
          </select>
          <div class="wizard-hint">
            <span>${remoteHint}</span>
            <button class="action ghost mini" data-wizard-action="refresh-images" type="button">Refresh</button>
          </div>
        </div>
        ${selectedImageMarkup}
        <div class="wizard-field">
          ${state.images.canManagePresets ? `<label for="wiz-image-alias">Add image preset</label>
          <div class="wizard-inline">
            <input id="wiz-image-alias" name="alias" data-wizard-group="imagePreset" value="${escapeHtml(wizard.imagePreset.alias)}" placeholder="images:almalinux/9/cloud" />
            <input id="wiz-image-label" name="label" data-wizard-group="imagePreset" value="${escapeHtml(wizard.imagePreset.label)}" placeholder="Label (optional)" />
            <button class="action ghost" data-wizard-action="add-image" type="button">Add</button>
          </div>` : ""}
          ${
            presetsList
              ? `<div class="wizard-tags">${presetsList}</div>`
              : `<div class="wizard-hint">No presets yet. Refresh to check again.</div>`
          }
        </div>
      `;
    } else if (wizard.step === 1) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-cpu">CPU limit</label>
          <input id="wiz-cpu" name="cpu_limit" data-wizard-group="form" value="${escapeHtml(wizard.form.cpu_limit)}" placeholder="2" />
        </div>
        <div class="wizard-field">
          <label for="wiz-ram">RAM limit</label>
          <input id="wiz-ram" name="ram_limit" data-wizard-group="form" value="${escapeHtml(wizard.form.ram_limit)}" placeholder="1GB" />
        </div>
        <div class="wizard-field">
          <label for="wiz-disk">Disk limit</label>
          <input id="wiz-disk" name="disk_limit" data-wizard-group="form" value="${escapeHtml(wizard.form.disk_limit)}" placeholder="10GB" />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Launching..." : "Launch";
      bodyMarkup = `
        <div>Confirm the container launch profile.</div>
        <div class="preview-meta">
          <div>
            <strong>Name</strong>
            <span>${escapeHtml(wizard.form.name || "(missing)")}</span>
          </div>
          <div>
            <strong>Image</strong>
            <span>${escapeHtml(wizard.form.distro)}</span>
          </div>
          <div>
            <strong>CPU</strong>
            <span>${escapeHtml(wizard.form.cpu_limit)}</span>
          </div>
          <div>
            <strong>RAM</strong>
            <span>${escapeHtml(wizard.form.ram_limit)}</span>
          </div>
          <div>
            <strong>Disk</strong>
            <span>${escapeHtml(wizard.form.disk_limit)}</span>
          </div>
        </div>
      `;
    }
  } else if (wizard.mode === "routing") {
    const routing = wizard.routing;
    const containerName = routing.container_name || wizard.context.container || "";
    const containerSelectDisabled = wizard.context.container ? "disabled" : "";
    const containerOptions = state.containers
      .map(
        (container) =>
          `<option value="${escapeHtml(container.name)}" ${container.name === containerName ? "selected" : ""}>${escapeHtml(container.name)}</option>`
      )
      .join("");
    const containerSelect = containerOptions
      ? `
        <div class="wizard-field">
          <label for="wiz-container-name">Container</label>
          <select id="wiz-container-name" name="container_name" data-wizard-group="routing" ${containerSelectDisabled}>
            ${containerOptions}
          </select>
        </div>
      `
      : `
        <div class="wizard-field">
          <label>Container</label>
          <div class="event-item error">No containers available. Create one first.</div>
        </div>
      `;
    steps = ["Domain", "TLS", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div>Route traffic for ${escapeHtml(containerName || "a container")}.</div>
        ${containerSelect}
        <div class="wizard-field">
          <label for="wiz-domain">Domain</label>
          <input id="wiz-domain" name="domain" data-wizard-group="routing" value="${escapeHtml(routing.domain)}" placeholder="app.example.com" />
        </div>
        <div class="wizard-field">
          <label for="wiz-container-port">Container port</label>
          <input id="wiz-container-port" name="container_port" data-wizard-group="routing" value="${escapeHtml(routing.container_port)}" placeholder="80" />
        </div>
        <div class="wizard-field">
          <label for="wiz-container-iface">Container interface</label>
          <input id="wiz-container-iface" name="container_interface" data-wizard-group="routing" value="${escapeHtml(routing.container_interface)}" placeholder="eth0" />
        </div>
        <div class="wizard-field">
          <label for="wiz-listen-address">Listen address</label>
          <input id="wiz-listen-address" name="listen_address" data-wizard-group="routing" value="${escapeHtml(routing.listen_address)}" placeholder="0.0.0.0" />
        </div>
        <div class="wizard-field">
          <label for="wiz-listen-port">Listen port</label>
          <input id="wiz-listen-port" name="listen_port" data-wizard-group="routing" value="${escapeHtml(routing.listen_port)}" placeholder="80" />
        </div>
      `;
    } else if (wizard.step === 1) {
      const tlsMode = routing.tls_mode || "manual";
      const manualActive = tlsMode === "manual";
      const letsencryptActive = tlsMode === "letsencrypt";
      const tlsDisabled = tlsMode === "disabled" ? "disabled" : "";
      const manualHidden = manualActive ? "" : "hidden";
      const letsencryptHidden = letsencryptActive ? "" : "hidden";
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-tls-mode">TLS mode</label>
          <select id="wiz-tls-mode" name="tls_mode" data-wizard-group="routing">
            <option value="manual" ${tlsMode === "manual" ? "selected" : ""}>Manual cert paths</option>
            <option value="letsencrypt" ${tlsMode === "letsencrypt" ? "selected" : ""}>Let's Encrypt</option>
            <option value="disabled" ${tlsMode === "disabled" ? "selected" : ""}>Disabled</option>
          </select>
        </div>
        <div class="wizard-field" ${manualHidden}>
          <label for="wiz-cert-path">Cert path</label>
          <input id="wiz-cert-path" name="cert_path" data-wizard-group="routing" value="${escapeHtml(routing.cert_path)}" placeholder="/etc/letsencrypt/live/app/fullchain.pem" ${tlsDisabled} />
        </div>
        <div class="wizard-field" ${manualHidden}>
          <label for="wiz-key-path">Key path</label>
          <input id="wiz-key-path" name="key_path" data-wizard-group="routing" value="${escapeHtml(routing.key_path)}" placeholder="/etc/letsencrypt/live/app/privkey.pem" ${tlsDisabled} />
        </div>
        <div class="wizard-field" ${manualHidden}>
          <label for="wiz-chain-path">Chain path (optional)</label>
          <input id="wiz-chain-path" name="chain_path" data-wizard-group="routing" value="${escapeHtml(routing.chain_path)}" placeholder="/etc/letsencrypt/live/app/chain.pem" ${tlsDisabled} />
        </div>
        <div class="wizard-field" ${letsencryptHidden}>
          <label for="wiz-tls-email">Let's Encrypt email</label>
          <input id="wiz-tls-email" name="tls_email" data-wizard-group="routing" value="${escapeHtml(routing.tls_email)}" placeholder="admin@example.com" ${tlsDisabled} />
        </div>
        <div class="wizard-field" ${letsencryptHidden}>
          <label for="wiz-tls-staging">Use Let's Encrypt staging</label>
          <input id="wiz-tls-staging" type="checkbox" name="tls_staging" data-wizard-group="routing" ${routing.tls_staging ? "checked" : ""} ${tlsDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-tls-port">TLS listen port</label>
          <input id="wiz-tls-port" name="tls_port" data-wizard-group="routing" value="${escapeHtml(routing.tls_port)}" placeholder="443" ${tlsDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-redirect">Redirect HTTP to HTTPS</label>
          <input id="wiz-redirect" type="checkbox" name="redirect_http" data-wizard-group="routing" ${routing.redirect_http ? "checked" : ""} ${tlsDisabled} />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Applying..." : "Apply";
      bodyMarkup = `
        <div>Confirm HTTPS routing.</div>
        <div class="preview-meta">
          <div>
            <strong>Container</strong>
            <span>${escapeHtml(containerName || "(missing)")}</span>
          </div>
          <div>
            <strong>Domain</strong>
            <span>${escapeHtml(routing.domain || "(missing)")}</span>
          </div>
          <div>
            <strong>Container Port</strong>
            <span>${escapeHtml(routing.container_port)}</span>
          </div>
          <div>
            <strong>Listen</strong>
            <span>${escapeHtml(routing.listen_address)}:${escapeHtml(routing.listen_port)}</span>
          </div>
          <div>
            <strong>TLS</strong>
            <span>${escapeHtml(routing.tls_mode || "disabled")}</span>
          </div>
          <div>
            <strong>TLS Port</strong>
            <span>${escapeHtml(routing.tls_port)}</span>
          </div>
        </div>
      `;
    }
  } else if (wizard.mode === "packages") {
    const pkg = wizard.packages;
    const actionLabel = pkg.mode === "remove" ? "Remove" : pkg.mode === "update" ? "Update" : "Install";
    steps = ["Details", "Confirm"];
    const targetOptions = [
      `<option value="" ${pkg.target ? "" : "selected"}>Host (this server)</option>`,
      ...state.containers.map(
        (container) =>
          `<option value="${escapeHtml(container.name)}" ${pkg.target === container.name ? "selected" : ""}>${escapeHtml(container.name)}</option>`
      ),
    ].join("");
    if (wizard.step === 0) {
      const packagesField =
        pkg.mode === "update"
          ? ""
          : `
        <div class="wizard-field">
          <label for="wiz-packages">Packages (space or comma separated)</label>
          <input id="wiz-packages" name="packages" data-wizard-group="packages" value="${escapeHtml(pkg.packages)}" placeholder="htop curl" />
        </div>
      `;
      const updateField =
        pkg.mode === "install"
          ? `
        <div class="wizard-field">
          <label for="wiz-update-index">Refresh package index first</label>
          <input id="wiz-update-index" type="checkbox" name="update_index" data-wizard-group="packages" ${pkg.update_index ? "checked" : ""} />
        </div>
      `
          : "";
      const fullUpgradeField =
        pkg.mode === "update"
          ? `
        <div class="wizard-field">
          <label for="wiz-full-upgrade">Full upgrade (dist-upgrade)</label>
          <input id="wiz-full-upgrade" type="checkbox" name="full_upgrade" data-wizard-group="packages" ${pkg.full_upgrade ? "checked" : ""} />
        </div>
      `
          : "";
      bodyMarkup = `
        <div>${actionLabel} packages on host or container.</div>
        <div class="wizard-field">
          <label for="wiz-package-target">Target</label>
          <select id="wiz-package-target" name="target" data-wizard-group="packages">
            ${targetOptions}
          </select>
        </div>
        ${packagesField}
        ${updateField}
        ${fullUpgradeField}
      `;
    } else {
      nextLabel = wizard.busy ? `${actionLabel}...` : actionLabel;
      const targetLabel = pkg.target ? `container ${pkg.target}` : "host";
      const packagesLabel = pkg.mode === "update" ? "(all packages)" : pkg.packages || "(none)";
      bodyMarkup = `
        <div>Confirm package ${escapeHtml(pkg.mode)}.</div>
        <div class="preview-meta">
          <div>
            <strong>Mode</strong>
            <span>${escapeHtml(pkg.mode)}</span>
          </div>
          <div>
            <strong>Target</strong>
            <span>${escapeHtml(targetLabel)}</span>
          </div>
          <div>
            <strong>Packages</strong>
            <span>${escapeHtml(packagesLabel)}</span>
          </div>
          ${
            pkg.mode === "install"
              ? `
          <div>
            <strong>Update index</strong>
            <span>${pkg.update_index ? "yes" : "no"}</span>
          </div>
          `
              : ""
          }
          ${
            pkg.mode === "update"
              ? `
          <div>
            <strong>Full upgrade</strong>
            <span>${pkg.full_upgrade ? "yes" : "no"}</span>
          </div>
          `
              : ""
          }
        </div>
      `;
    }
  } else if (wizard.mode === "system-upgrade") {
    const upgrade = wizard.upgrade;
    const preflight = upgrade.preflight && typeof upgrade.preflight === "object" ? upgrade.preflight : null;
    const migrationStatus =
      upgrade.migration_status && typeof upgrade.migration_status === "object"
        ? upgrade.migration_status
        : null;
    const backups = Array.isArray(upgrade.backups) ? upgrade.backups : [];
    const migrationPlan = preflight && Array.isArray(preflight.migrations) ? preflight.migrations : [];
    const packageCommand =
      preflight &&
      preflight.packages &&
      preflight.packages.command &&
      Array.isArray(preflight.packages.command)
        ? preflight.packages.command.join(" ")
        : "";
    const pendingStores =
      migrationStatus && Array.isArray(migrationStatus.stores)
        ? migrationStatus.stores.filter((store) => store && store.pending).length
        : null;
    steps = ["Scope", "Preflight", "Backups", "Execute"];
    if (wizard.step === 0) {
      const optionsDisabled = wizard.busy ? "disabled" : "";
      bodyMarkup = `
        <div>Plan a controlled host upgrade with dry-run preflight.</div>
        <div class="wizard-field">
          <label for="wiz-upgrade-packages">Update system packages</label>
          <input id="wiz-upgrade-packages" type="checkbox" name="update_packages" data-wizard-group="upgrade" ${
            upgrade.update_packages ? "checked" : ""
          } ${optionsDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-upgrade-full">Full upgrade (dist-upgrade)</label>
          <input id="wiz-upgrade-full" type="checkbox" name="full_upgrade" data-wizard-group="upgrade" ${
            upgrade.full_upgrade ? "checked" : ""
          } ${upgrade.update_packages ? optionsDisabled : "disabled"} />
        </div>
        <div class="wizard-field">
          <label for="wiz-upgrade-migrations">Apply schema migrations</label>
          <input id="wiz-upgrade-migrations" type="checkbox" name="apply_migrations" data-wizard-group="upgrade" ${
            upgrade.apply_migrations ? "checked" : ""
          } ${optionsDisabled} />
        </div>
      `;
    } else if (wizard.step === 1) {
      const preflightMarkup = preflight
        ? `
          <div class="preview-meta">
            <div><strong>Packages</strong><span>${upgrade.update_packages ? "enabled" : "skipped"}</span></div>
            <div><strong>Migrations</strong><span>${upgrade.apply_migrations ? "enabled" : "skipped"}</span></div>
            <div><strong>Migration changes</strong><span>${escapeHtml(migrationPlan.length)}</span></div>
            <div><strong>Pending stores</strong><span>${pendingStores === null ? "n/a" : pendingStores}</span></div>
          </div>
          ${
            packageCommand
              ? `<div class="event-item"><strong>Package command</strong><pre>${escapeHtml(packageCommand)}</pre></div>`
              : ""
          }
          ${
            migrationPlan.length
              ? `
            <div class="event-item">
              <strong>Migration plan</strong>
              <div class="card-meta">${migrationPlan
                .slice(0, 8)
                .map(
                  (entry) =>
                    `<span class="pill">${escapeHtml(entry.store || "store")}:${escapeHtml(
                      entry.to_schema || "?"
                    )}</span>`
                )
                .join("")}</div>
            </div>
          `
              : `<div class="event-item">No migration changes reported by preflight.</div>`
          }
        `
        : `<div class="event-item error">Preflight data unavailable. Go back and retry.</div>`;
      bodyMarkup = `
        <div>Dry-run preflight summary before upgrade.</div>
        ${preflightMarkup}
      `;
    } else if (wizard.step === 2) {
      const backupPills = backups.length
        ? backups
            .slice(0, 8)
            .map((backup) => `<span class="pill">${escapeHtml(backup)}</span>`)
            .join("")
        : `<span class="pill stopped">No backups listed</span>`;
      bodyMarkup = `
        <div>Confirm backup posture before applying system changes.</div>
        <div class="event-item">
          <strong>Detected backups</strong>
          <div class="card-meta">
            <span class="pill">${backups.length} backup archives</span>
          </div>
          <div class="card-meta">${backupPills}</div>
        </div>
        <div class="wizard-field">
          <label for="wiz-upgrade-backup-confirm">I confirmed backup availability and restore readiness</label>
          <input id="wiz-upgrade-backup-confirm" type="checkbox" name="backup_confirmation" data-wizard-group="upgrade" ${
            upgrade.backup_confirmation ? "checked" : ""
          } />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Running..." : "Run Upgrade";
      bodyMarkup = `
        <div>Execute host upgrade with selected options.</div>
        <div class="preview-meta">
          <div><strong>Packages</strong><span>${upgrade.update_packages ? "yes" : "no"}</span></div>
          <div><strong>Full upgrade</strong><span>${upgrade.update_packages && upgrade.full_upgrade ? "yes" : "no"}</span></div>
          <div><strong>Migrations</strong><span>${upgrade.apply_migrations ? "yes" : "no"}</span></div>
          <div><strong>Backups confirmed</strong><span>${upgrade.backup_confirmation ? "yes" : "no"}</span></div>
        </div>
      `;
    }
  } else if (wizard.mode === "filemanager") {
    const filemanager = wizard.filemanager;
    const containerName = wizard.context.container || "container";
    steps = ["Credentials", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div>Install Tiny File Manager on ${escapeHtml(containerName)}.</div>
        <div class="wizard-field">
          <label for="wiz-fm-user">Admin username</label>
          <input id="wiz-fm-user" name="username" data-wizard-group="filemanager" value="${escapeHtml(filemanager.username)}" placeholder="admin" />
        </div>
        <div class="wizard-field">
          <label for="wiz-fm-pass">Admin password</label>
          <input id="wiz-fm-pass" type="password" name="password" data-wizard-group="filemanager" value="${escapeHtml(filemanager.password)}" placeholder="change-me" />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Installing..." : "Install";
      bodyMarkup = `
        <div>Confirm file manager install.</div>
        <div class="preview-meta">
          <div>
            <strong>Container</strong>
            <span>${escapeHtml(containerName)}</span>
          </div>
          <div>
            <strong>Username</strong>
            <span>${escapeHtml(filemanager.username || "(missing)")}</span>
          </div>
          <div>
            <strong>Install Path</strong>
            <span>${escapeHtml(filemanager.install_path)}</span>
          </div>
        </div>
      `;
    }
  } else if (wizard.mode === "recipe-apply") {
    const recipe = wizard.recipe;
    const container = wizard.context.container;
    const catalog = container ? state.containerRecipeCatalogs.get(container)?.recipes || [] : state.recipes;
    const definition = catalog.find((item) => item.name === recipe.name);
    const required = definition?.required_parameters || [];
    const recipeOptions = catalog
      .map((item) => `<option value="${escapeHtml(item.name)}" ${item.name === recipe.name ? "selected" : ""}>${escapeHtml(item.name)}</option>`)
      .join("");
    const targetOptions = container ? `<option>${escapeHtml(container)}</option>` : [
      `<option value="" ${recipe.target ? "" : "selected"}>Host (this server)</option>`,
      ...state.containers.map(
        (container) => `<option value="${escapeHtml(container.name)}" ${recipe.target === container.name ? "selected" : ""}>${escapeHtml(container.name)}</option>`
      ),
    ].join("");
    steps = ["Target", "Parameters", container ? "Review plan" : "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div>Select a recipe and where to run it.</div>
        <div class="wizard-field">
          <label for="wiz-recipe-name">Recipe</label>
          <select id="wiz-recipe-name" name="name" data-wizard-group="recipe">
            ${
              recipeOptions
                ? recipeOptions
                : `<option value="">No recipes are available</option>`
            }
          </select>
        </div>
        <div class="wizard-field">
          <label for="wiz-recipe-target">Target</label>
          <select id="wiz-recipe-target" name="target" data-wizard-group="recipe" ${container ? "disabled" : ""}>
            ${targetOptions}
          </select>
        </div>
        <div class="wizard-field">
          <label for="wiz-recipe-deps">Include dependencies</label>
          <input id="wiz-recipe-deps" type="checkbox" name="include_dependencies" data-wizard-group="recipe" ${
            recipe.include_dependencies ? "checked" : ""
          } />
        </div>
        <div class="wizard-field">
          <label for="wiz-recipe-update-index">Refresh package index</label>
          <input id="wiz-recipe-update-index" type="checkbox" name="update_index" data-wizard-group="recipe" ${
            recipe.update_index ? "checked" : ""
          } />
        </div>
        <div class="wizard-field">
          <label for="wiz-recipe-dry-run">Plan only (dry run)</label>
          <input id="wiz-recipe-dry-run" type="checkbox" name="dry_run" data-wizard-group="recipe" ${
            recipe.dry_run ? "checked" : ""
          } />
        </div>
      `;
    } else if (wizard.step === 1) {
      if (container) nextLabel = wizard.busy ? "Checking plan…" : "Preview plan";
      bodyMarkup = `
        <div>Enter parameters as key=value lines or a JSON object.</div>
        <div class="wizard-field">
          <label for="wiz-recipe-params">Parameters</label>
          ${required.length ? `<div>Required keys ${escapeHtml(required.join(", "))}</div>` : ""}
          <textarea id="wiz-recipe-params" name="parameters" data-wizard-group="recipe" rows="4" placeholder="db_user=app_user" ${container && wizard.busy ? "disabled" : ""}>${escapeHtml(recipe.parameters)}</textarea>
        </div>
      `;
    } else {
      const actionVerb = recipe.dry_run ? (container ? "Done" : "Plan") : "Apply";
      nextLabel = wizard.busy ? `${actionVerb}...` : actionVerb;
      bodyMarkup = `
        ${container ? "<div>Review the steps in execution order.</div>" : `<div>Confirm recipe ${actionVerb.toLowerCase()}.</div>`}
        <div class="preview-meta">
          <div>
            <strong>Recipe</strong>
            <span>${escapeHtml(recipe.name || "(missing)")}</span>
          </div>
          <div>
            <strong>Target</strong>
            <span>${recipe.target ? `container ${escapeHtml(recipe.target)}` : "host"}</span>
          </div>
          <div>
            <strong>Include deps</strong>
            <span>${recipe.include_dependencies ? "yes" : "no"}</span>
          </div>
          <div>
            <strong>Update index</strong>
            <span>${recipe.update_index ? "yes" : "no"}</span>
          </div>
          <div>
            <strong>Dry run</strong>
            <span>${recipe.dry_run ? "yes" : "no"}</span>
          </div>
        </div>
        ${recipe.review ? `<ol aria-label="Recipe plan" data-recipe-plan>${recipe.review.plan.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol>
          ${recipe.review.requestId ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(recipe.review.requestId)}</code></div>` : ""}` : ""}
      `;
    }
  } else if (wizard.mode === "network") {
    const { network, context: { container } } = wizard;
    steps = ["Settings", "Review"];
    if (wizard.step === 0) {
      bodyMarkup = `<div><strong>Container</strong> ${escapeHtml(container || "")}</div>
        ${renderContainerNetworkFields(network, container)}`;
    } else {
      const { label, submitLabel = label } = CONTAINER_NETWORK_ACTIONS[network.action];
      nextLabel = wizard.busy ? "Submitting…" : submitLabel;
      try {
        const { facts } = buildContainerNetworkRequest();
        bodyMarkup = `<div class="preview-meta">${facts.map(([label, value]) =>
          `<div><strong>${escapeHtml(label)}</strong><span>${escapeHtml(value)}</span></div>`
        ).join("")}</div>`;
      } catch (err) {
        bodyMarkup = `<div class="event-item error" role="alert">${escapeHtml(err.message)}</div>`;
      }
    }
  } else if (wizard.mode === "accounts") {
    steps = ["Settings", "Review"];
    if (wizard.step === 0) {
      bodyMarkup = `<div><strong>Container</strong> ${escapeHtml(wizard.context.container)}</div>
        ${renderContainerAccountFields(wizard.accounts)}`;
    } else {
      nextLabel = wizard.busy ? "Submitting…" : wizardModeLabel("accounts");
      try {
        const { facts } = buildContainerAccountRequest();
        bodyMarkup = `<div class="preview-meta">${facts.map(([label, value]) =>
          `<div><strong>${escapeHtml(label)}</strong><span>${escapeHtml(value)}</span></div>`
        ).join("")}</div>`;
      } catch (err) {
        bodyMarkup = `<div class="event-item error" role="alert">${escapeHtml(err.message)}</div>`;
      }
    }
  } else if (wizard.mode === "firewall") {
    const fw = wizard.firewall;
    const actionLabel = fw.mode === "close" ? "Close" : "Open";
    steps = ["Rule", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-fw-mode">Action</label>
          <select id="wiz-fw-mode" name="mode" data-wizard-group="firewall">
            <option value="open" ${fw.mode === "open" ? "selected" : ""}>Open</option>
            <option value="close" ${fw.mode === "close" ? "selected" : ""}>Close</option>
          </select>
        </div>
        <div class="wizard-field">
          <label for="wiz-fw-port">Port</label>
          <input id="wiz-fw-port" name="port" data-wizard-group="firewall" value="${escapeHtml(fw.port)}" placeholder="443" />
        </div>
        <div class="wizard-field">
          <label for="wiz-fw-protocol">Protocol</label>
          <select id="wiz-fw-protocol" name="protocol" data-wizard-group="firewall">
            <option value="tcp" ${fw.protocol === "tcp" ? "selected" : ""}>TCP</option>
            <option value="udp" ${fw.protocol === "udp" ? "selected" : ""}>UDP</option>
          </select>
        </div>
        <div class="wizard-field">
          <label for="wiz-fw-source">Source (CIDR, optional)</label>
          <input id="wiz-fw-source" name="source" data-wizard-group="firewall" value="${escapeHtml(fw.source)}" placeholder="0.0.0.0/0" />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? `${actionLabel}ing...` : actionLabel;
      bodyMarkup = `
        <div>Confirm firewall rule.</div>
        <div class="preview-meta">
          <div>
            <strong>Action</strong>
            <span>${escapeHtml(fw.mode)}</span>
          </div>
          <div>
            <strong>Port</strong>
            <span>${escapeHtml(fw.port)}</span>
          </div>
          <div>
            <strong>Protocol</strong>
            <span>${escapeHtml(fw.protocol)}</span>
          </div>
          <div>
            <strong>Source</strong>
            <span>${escapeHtml(fw.source || "any")}</span>
          </div>
        </div>
      `;
    }
  } else if (wizard.mode === "vm-snapshot") {
    const vmName = wizard.context.vm || "";
    const vm = state.vms.find((entry) => entry.name === vmName);
    const canTakeLiveSnapshot = vmCanTakeLiveSnapshot(vm);
    steps = ["Snapshot", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div>Create a snapshot for ${escapeHtml(vmName || "VM")}.</div>
        <div class="wizard-field">
          <label for="wiz-vm-snap-name">Snapshot name</label>
          <input id="wiz-vm-snap-name" name="name" data-wizard-group="vmSnapshot" value="${escapeHtml(wizard.vmSnapshot.name)}" placeholder="checkpoint-1" />
        </div>
        ${canTakeLiveSnapshot ? `
          <div class="wizard-field">
            <label for="wiz-vm-snap-live">Include running VM memory</label>
            <input id="wiz-vm-snap-live" type="checkbox" name="live" data-wizard-group="vmSnapshot" ${wizard.vmSnapshot.live ? "checked" : ""} />
          </div>
          <div>Stop the VM for a disk-only snapshot.</div>` : ""}
      `;
    } else {
      nextLabel = wizard.busy ? "Creating..." : "Create";
      bodyMarkup = `
        <div>Confirm snapshot.</div>
        <div class="preview-meta">
          <div>
            <strong>VM</strong>
            <span>${escapeHtml(vmName || "(missing)")}</span>
          </div>
          <div>
            <strong>Name</strong>
            <span>${escapeHtml(wizard.vmSnapshot.name || "(missing)")}</span>
          </div>
          ${wizard.vmSnapshot.live ? "<div><strong>Mode</strong><span>Live snapshot including VM memory</span></div>" : ""}
        </div>
      `;
    }
  } else if (wizard.mode === "container-restore") {
    const restore = wizard.containerRestore;
    steps = ["Destination", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-restore-destination">Destination container name</label>
          <input id="wiz-restore-destination" name="destination" data-wizard-group="containerRestore"
                 value="${escapeHtml(restore.destination)}" maxlength="63" autocomplete="off" spellcheck="false" />
        </div>
        <div>Use an unused container name.</div>
      `;
    } else {
      nextLabel = wizard.busy ? "Restoring…" : "Restore";
      bodyMarkup = `
        <div>Import the archive as ${escapeHtml(restore.destination.trim())}?</div>
        <div class="preview-meta">
          <div><strong>Archive</strong><span>${escapeHtml(restore.filename)}</span></div>
        </div>
      `;
    }
  } else if (wizard.mode === "container-snapshot") {
    const containerName = wizard.context.container || "";
    steps = ["Snapshot", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div>Create a snapshot for ${escapeHtml(containerName || "container")}.</div>
        <div class="wizard-field">
          <label for="wiz-ct-snap-name">Snapshot name</label>
          <input id="wiz-ct-snap-name" name="name" data-wizard-group="containerSnapshot" value="${escapeHtml(wizard.containerSnapshot.name)}" placeholder="snap-1" />
        </div>
        <div class="wizard-field">
          <label for="wiz-ct-snap-stateful">Stateful</label>
          <input id="wiz-ct-snap-stateful" type="checkbox" name="stateful" data-wizard-group="containerSnapshot" ${wizard.containerSnapshot.stateful ? "checked" : ""} />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Creating..." : "Create";
      bodyMarkup = `
        <div>Confirm snapshot.</div>
        <div class="preview-meta">
          <div>
            <strong>Container</strong>
            <span>${escapeHtml(containerName || "(missing)")}</span>
          </div>
          <div>
            <strong>Name</strong>
            <span>${escapeHtml(wizard.containerSnapshot.name || "(missing)")}</span>
          </div>
          <div>
            <strong>Stateful</strong>
            <span>${wizard.containerSnapshot.stateful ? "yes" : "no"}</span>
          </div>
        </div>
      `;
    }
  } else if (wizard.mode === "exec") {
    const containerName = wizard.context.container || "";
    steps = ["Command", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div>Run a command inside ${escapeHtml(containerName || "container")}.</div>
        <div class="wizard-field">
          <label for="wiz-exec-cmd">Command (space separated)</label>
          <input id="wiz-exec-cmd" name="command" data-wizard-group="exec" value="${escapeHtml(wizard.exec.command)}" placeholder="ls -la /" />
        </div>
        <div class="wizard-field">
          <label for="wiz-exec-user">User (optional)</label>
          <input id="wiz-exec-user" name="user" data-wizard-group="exec" value="${escapeHtml(wizard.exec.user)}" placeholder="root" />
        </div>
        <div class="wizard-field">
          <label for="wiz-exec-cwd">Workdir (optional)</label>
          <input id="wiz-exec-cwd" name="workdir" data-wizard-group="exec" value="${escapeHtml(wizard.exec.workdir)}" placeholder="/var/www/html" />
        </div>
        <div class="wizard-field">
          <label for="wiz-exec-env">Environment (key=value per line)</label>
          <textarea id="wiz-exec-env" name="environment" data-wizard-group="exec" rows="3" placeholder="APP_ENV=prod&#10;DEBUG=0">${escapeHtml(wizard.exec.environment)}</textarea>
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Running..." : "Run";
      bodyMarkup = `
        <div>Confirm exec.</div>
        <div class="preview-meta">
          <div>
            <strong>Container</strong>
            <span>${escapeHtml(containerName || "(missing)")}</span>
          </div>
          <div>
            <strong>Command</strong>
            <span>${escapeHtml(wizard.exec.command || "(missing)")}</span>
          </div>
          <div>
            <strong>User</strong>
            <span>${escapeHtml(wizard.exec.user || "default")}</span>
          </div>
          <div>
            <strong>Workdir</strong>
            <span>${escapeHtml(wizard.exec.workdir || "default")}</span>
          </div>
        </div>
      `;
    }
  } else if (wizard.mode === "site-create") {
    const containersOptions = state.containers
      .map(
        (c) =>
          `<option value="${escapeHtml(c.name)}" ${c.name === state.wizard.siteCreate.container_name ? "selected" : ""}>${escapeHtml(c.name)}</option>`
      )
      .join("");
    steps = ["Domains", "Container", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-site-name">Site name</label>
          <input id="wiz-site-name" name="name" data-wizard-group="siteCreate" value="${escapeHtml(wizard.siteCreate.name)}" placeholder="app-site" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-primary">Primary domain</label>
          <input id="wiz-site-primary" name="primary_domain" data-wizard-group="siteCreate" value="${escapeHtml(wizard.siteCreate.primary_domain)}" placeholder="app.example.com" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-domains">Additional domains (comma separated)</label>
          <input id="wiz-site-domains" name="domains" data-wizard-group="siteCreate" value="${escapeHtml(wizard.siteCreate.domains)}" placeholder="www.app.example.com" />
        </div>
      `;
    } else if (wizard.step === 1) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-site-container">Container</label>
          <select id="wiz-site-container" name="container_name" data-wizard-group="siteCreate">${containersOptions}</select>
        </div>
        <div class="wizard-field">
          <label for="wiz-site-docroot">Docroot</label>
          <input id="wiz-site-docroot" name="docroot" data-wizard-group="siteCreate" value="${escapeHtml(wizard.siteCreate.docroot)}" placeholder="/var/www/html" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-php">PHP version (optional)</label>
          <input id="wiz-site-php" name="php_version" data-wizard-group="siteCreate" value="${escapeHtml(wizard.siteCreate.php_version)}" placeholder="8.2" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-db">Create database</label>
          <input id="wiz-site-db" type="checkbox" name="create_database" data-wizard-group="siteCreate" ${
            wizard.siteCreate.create_database ? "checked" : ""
          } />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-user">Create app user</label>
          <input id="wiz-site-user" type="checkbox" name="create_user" data-wizard-group="siteCreate" ${
            wizard.siteCreate.create_user ? "checked" : ""
          } />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Creating..." : "Create";
      bodyMarkup = `
        <div>Confirm site.</div>
        <div class="preview-meta">
          <div><strong>Name</strong><span>${escapeHtml(wizard.siteCreate.name || "(missing)")}</span></div>
          <div><strong>Domain</strong><span>${escapeHtml(wizard.siteCreate.primary_domain || "(missing)")}</span></div>
          <div><strong>Container</strong><span>${escapeHtml(wizard.siteCreate.container_name || "(missing)")}</span></div>
          <div><strong>Docroot</strong><span>${escapeHtml(wizard.siteCreate.docroot)}</span></div>
        </div>
      `;
    }
  } else if (wizard.mode === "site-deploy") {
    const siteId = wizard.siteDeploy.site_id;
    steps = ["Source", "Options", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div>Deploy assets to site ${escapeHtml(siteId || "")}.</div>
        <div class="wizard-field">
          <label for="wiz-deploy-type">Source type</label>
          <select id="wiz-deploy-type" name="source_type" data-wizard-group="siteDeploy">
            <option value="git" ${wizard.siteDeploy.source_type === "git" ? "selected" : ""}>Git</option>
            <option value="archive" ${wizard.siteDeploy.source_type === "archive" ? "selected" : ""}>Archive</option>
            <option value="local" ${wizard.siteDeploy.source_type === "local" ? "selected" : ""}>Local path</option>
          </select>
        </div>
        <div class="wizard-field">
          <label for="wiz-deploy-source">Source</label>
          <input id="wiz-deploy-source" name="source" data-wizard-group="siteDeploy" value="${escapeHtml(wizard.siteDeploy.source)}" placeholder="https://github.com/org/repo.git or /path/file.tar.gz" />
        </div>
        <div class="wizard-field">
          <label for="wiz-deploy-ref">Ref (branch/tag)</label>
          <input id="wiz-deploy-ref" name="ref" data-wizard-group="siteDeploy" value="${escapeHtml(wizard.siteDeploy.ref)}" placeholder="main" />
        </div>
      `;
    } else if (wizard.step === 1) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-deploy-subdir">Subdir (optional)</label>
          <input id="wiz-deploy-subdir" name="subdir" data-wizard-group="siteDeploy" value="${escapeHtml(wizard.siteDeploy.subdir)}" placeholder="web" />
        </div>
        <div class="wizard-field">
          <label for="wiz-deploy-strip">Strip components (archives)</label>
          <input id="wiz-deploy-strip" name="strip_components" data-wizard-group="siteDeploy" value="${escapeHtml(wizard.siteDeploy.strip_components)}" placeholder="0" />
        </div>
        <div class="wizard-field">
          <label for="wiz-deploy-commands">Post-deploy commands (one per line)</label>
          <textarea id="wiz-deploy-commands" name="post_deploy_commands" data-wizard-group="siteDeploy" rows="3" placeholder="composer install">${escapeHtml(wizard.siteDeploy.post_deploy_commands)}</textarea>
        </div>
        <div class="wizard-field">
          <label for="wiz-deploy-restart">Restart services after deploy</label>
          <input id="wiz-deploy-restart" type="checkbox" name="restart_services" data-wizard-group="siteDeploy" ${
            wizard.siteDeploy.restart_services ? "checked" : ""
          } />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Deploying..." : "Deploy";
      bodyMarkup = `
        <div>Confirm deploy to ${escapeHtml(siteId || "(missing)")}.</div>
        <div class="preview-meta">
          <div><strong>Source</strong><span>${escapeHtml(wizard.siteDeploy.source)}</span></div>
          <div><strong>Type</strong><span>${escapeHtml(wizard.siteDeploy.source_type)}</span></div>
          <div><strong>Ref</strong><span>${escapeHtml(wizard.siteDeploy.ref || "default")}</span></div>
        </div>
      `;
    }
  } else if (wizard.mode === "site-backup") {
    const siteId = wizard.siteBackup.site_id;
    steps = ["Backup", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-site-backup-id">Site</label>
          <input id="wiz-site-backup-id" name="site_id" data-wizard-group="siteBackup" value="${escapeHtml(siteId)}" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-backup-label">Label</label>
          <input id="wiz-site-backup-label" name="label" data-wizard-group="siteBackup" value="${escapeHtml(wizard.siteBackup.label)}" placeholder="pre-release" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-backup-db">Include database</label>
          <input id="wiz-site-backup-db" type="checkbox" name="include_database" data-wizard-group="siteBackup" ${
            wizard.siteBackup.include_database ? "checked" : ""
          } />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Backing up..." : "Backup";
      bodyMarkup = `
        <div>Backup site ${escapeHtml(siteId || "(missing)")}.</div>
        <div class="preview-meta">
          <div><strong>Label</strong><span>${escapeHtml(wizard.siteBackup.label || "none")}</span></div>
          <div><strong>Include DB</strong><span>${wizard.siteBackup.include_database ? "yes" : "no"}</span></div>
        </div>
      `;
    }
  } else if (wizard.mode === "site-rollback") {
    const siteId = wizard.siteRollback.site_id;
    steps = ["Backup", "Review rollback"];
    if (wizard.step === 0) {
      nextLabel = wizard.busy ? "Checking backup..." : "Check backup";
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-site-rollback-id">Site</label>
          <input id="wiz-site-rollback-id" name="site_id" data-wizard-group="siteRollback" value="${escapeHtml(siteId)}" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-backup-id">Backup ID</label>
          <input id="wiz-site-backup-id" name="backup_id" data-wizard-group="siteRollback" value="${escapeHtml(wizard.siteRollback.backup_id)}" placeholder="backup-uuid" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-rollback-restart">Restart services</label>
          <input id="wiz-site-rollback-restart" type="checkbox" name="restart_services" data-wizard-group="siteRollback" ${
            wizard.siteRollback.restart_services ? "checked" : ""
          } />
        </div>
      `;
    } else {
      const plan = wizard.siteRollback.review;
      nextLabel = wizard.busy ? "Rolling back..." : "Restore backup";
      bodyMarkup = plan ? `
        <div class="event-item" role="status">Compatibility checks passed. Nothing has been restored yet.</div>
        <div class="preview-meta">
          <div><strong>Site</strong><span>${escapeHtml(plan.site_id)}</span></div>
          <div><strong>Container</strong><span>${escapeHtml(plan.container_name)}</span></div>
          <div><strong>Document root to replace</strong><span>${escapeHtml(plan.docroot)}</span></div>
          <div><strong>Backup</strong><span>${escapeHtml(plan.backup_id)} · ${escapeHtml(formatBackupSize(plan.archive_bytes))}</span></div>
          <div><strong>Database</strong><span>${plan.includes_database ? "Replace from this backup" : "Leave unchanged"}</span></div>
          <div><strong>Restart services</strong><span>${plan.restart_services ? "yes" : "no"}</span></div>
          ${plan.requestId ? `<div><strong>Request ID</strong><span><code>${escapeHtml(plan.requestId)}</code></span></div>` : ""}
        </div>
        <p>Stop application writes before restoring. This check does not verify archive contents, guest disk space, or database grants.</p>
      ` : '<div>Go back and check the backup before restoring.</div>';
    }
  } else if (wizard.mode === "site-services") {
    const siteId = wizard.siteServices.site_id;
    steps = ["Services", "Confirm"];
    if (wizard.step === 0) {
      const tuningDisabled = wizard.siteServices.update_runtime ? "" : "disabled";
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-site-services-id">Site</label>
          <input id="wiz-site-services-id" name="site_id" data-wizard-group="siteServices" value="${escapeHtml(siteId)}" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-services-list">Services (comma separated, optional)</label>
          <input id="wiz-site-services-list" name="services" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.services)}" placeholder="php-fpm,nginx" />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-runtime-update">Update PHP-FPM pool tuning</label>
          <input id="wiz-site-runtime-update" type="checkbox" name="update_runtime" data-wizard-group="siteServices" ${
            wizard.siteServices.update_runtime ? "checked" : ""
          } />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-pool">FPM pool name</label>
          <input id="wiz-site-fpm-pool" name="fpm_pool_name" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_pool_name)}" placeholder="www" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-pm">PM mode</label>
          <select id="wiz-site-fpm-pm" name="fpm_pm" data-wizard-group="siteServices" ${tuningDisabled}>
            <option value="dynamic" ${wizard.siteServices.fpm_pm === "dynamic" ? "selected" : ""}>dynamic</option>
            <option value="ondemand" ${wizard.siteServices.fpm_pm === "ondemand" ? "selected" : ""}>ondemand</option>
            <option value="static" ${wizard.siteServices.fpm_pm === "static" ? "selected" : ""}>static</option>
          </select>
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-max-children">pm.max_children</label>
          <input id="wiz-site-fpm-max-children" name="fpm_max_children" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_max_children)}" placeholder="40" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-start-servers">pm.start_servers</label>
          <input id="wiz-site-fpm-start-servers" name="fpm_start_servers" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_start_servers)}" placeholder="8" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-min-spare">pm.min_spare_servers</label>
          <input id="wiz-site-fpm-min-spare" name="fpm_min_spare_servers" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_min_spare_servers)}" placeholder="4" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-max-spare">pm.max_spare_servers</label>
          <input id="wiz-site-fpm-max-spare" name="fpm_max_spare_servers" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_max_spare_servers)}" placeholder="12" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-max-requests">pm.max_requests</label>
          <input id="wiz-site-fpm-max-requests" name="fpm_max_requests" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_max_requests)}" placeholder="1000" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-idle-timeout">pm.process_idle_timeout</label>
          <input id="wiz-site-fpm-idle-timeout" name="fpm_process_idle_timeout" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_process_idle_timeout)}" placeholder="10s" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-terminate-timeout">request_terminate_timeout</label>
          <input id="wiz-site-fpm-terminate-timeout" name="fpm_request_terminate_timeout" data-wizard-group="siteServices" value="${escapeHtml(wizard.siteServices.fpm_request_terminate_timeout)}" placeholder="60s" ${tuningDisabled} />
        </div>
        <div class="wizard-field">
          <label for="wiz-site-fpm-overrides">Additional overrides (key=value per line)</label>
          <textarea id="wiz-site-fpm-overrides" name="fpm_overrides" data-wizard-group="siteServices" rows="3" placeholder="pm.status_path=/fpm-status" ${tuningDisabled}>${escapeHtml(wizard.siteServices.fpm_overrides)}</textarea>
        </div>
        <div class="wizard-field">
          <label for="wiz-site-services-restart">Restart services after update</label>
          <input id="wiz-site-services-restart" type="checkbox" name="restart_services" data-wizard-group="siteServices" ${
            wizard.siteServices.restart_services ? "checked" : ""
          } />
        </div>
      `;
    } else {
      nextLabel = wizard.busy
        ? wizard.siteServices.update_runtime
          ? "Applying..."
          : "Restarting..."
        : wizard.siteServices.update_runtime
        ? "Apply"
        : "Restart";
      bodyMarkup = `
        <div>Apply service/runtime changes for ${escapeHtml(siteId || "(missing)")}.</div>
        <div class="preview-meta">
          <div><strong>Services</strong><span>${escapeHtml(wizard.siteServices.services || "default (web + php-fpm)")}</span></div>
          <div><strong>Runtime tuning</strong><span>${wizard.siteServices.update_runtime ? "enabled" : "off"}</span></div>
          <div><strong>Pool</strong><span>${escapeHtml(wizard.siteServices.fpm_pool_name || "www")}</span></div>
          <div><strong>Restart</strong><span>${wizard.siteServices.restart_services ? "yes" : "no"}</span></div>
        </div>
      `;
    }
  } else if (wizard.mode === "host-create") {
    const host = wizard.host;
    steps = ["Identity", "SSH", "Confirm"];
    if (wizard.step === 0) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-host-name">Host name</label>
          <input id="wiz-host-name" name="name" data-wizard-group="host" value="${escapeHtml(host.name)}" placeholder="edge-01" />
        </div>
        <div class="wizard-field">
          <label for="wiz-host-os">OS type (optional)</label>
          <input id="wiz-host-os" name="os_type" data-wizard-group="host" value="${escapeHtml(host.os_type || "")}" placeholder="ubuntu" />
        </div>
        <div class="wizard-field">
          <label for="wiz-host-notes">Notes</label>
          <input id="wiz-host-notes" name="notes" data-wizard-group="host" value="${escapeHtml(host.notes || "")}" placeholder="ssh user has sudo" />
        </div>
      `;
    } else if (wizard.step === 1) {
      bodyMarkup = `
        <div class="wizard-field">
          <label for="wiz-host-address">SSH host</label>
          <input id="wiz-host-address" name="host" data-wizard-group="host" value="${escapeHtml(host.host)}" placeholder="192.0.2.10" />
        </div>
        <div class="wizard-field">
          <label for="wiz-host-user">SSH username</label>
          <input id="wiz-host-user" name="username" data-wizard-group="host" value="${escapeHtml(host.username)}" placeholder="fortress" />
        </div>
        <div class="wizard-field">
          <label for="wiz-host-port">SSH port</label>
          <input id="wiz-host-port" name="port" data-wizard-group="host" value="${escapeHtml(host.port)}" placeholder="22" />
        </div>
        <div class="wizard-field">
          <label for="wiz-host-key">SSH key path (optional)</label>
          <input id="wiz-host-key" name="key_path" data-wizard-group="host" value="${escapeHtml(host.key_path || "")}" placeholder="/home/user/.ssh/id_rsa" />
        </div>
        <div class="wizard-field">
          <label for="wiz-host-pass">SSH password (optional)</label>
          <input id="wiz-host-pass" type="password" name="password" data-wizard-group="host" value="${escapeHtml(host.password || "")}" placeholder="••••••" />
        </div>
      `;
    } else {
      nextLabel = wizard.busy ? "Creating..." : "Create";
      bodyMarkup = `
        <div>Confirm host record.</div>
        <div class="preview-meta">
          <div>
            <strong>Name</strong>
            <span>${escapeHtml(host.name || "(missing)")}</span>
          </div>
          <div>
            <strong>OS</strong>
            <span>${escapeHtml(host.os_type || "unknown")}</span>
          </div>
          <div>
            <strong>SSH</strong>
            <span>${escapeHtml(host.username || "(user)")}@${escapeHtml(host.host || "(host)")}:${escapeHtml(host.port || "22")}</span>
          </div>
          <div>
            <strong>Key path</strong>
            <span>${escapeHtml(host.key_path || "none")}</span>
          </div>
          <div>
            <strong>Notes</strong>
            <span>${escapeHtml(host.notes || "none")}</span>
          </div>
        </div>
      `;
    }
  }

  const stepMarkup = steps
    .map((title, index) => {
      const active = index === wizard.step ? "active" : "";
      const done = index <= wizard.maxStep ? "done" : "";
      const locked = index > wizard.maxStep ? "locked" : "";
      const disabled = wizard.busy || index > wizard.maxStep ? "disabled" : "";
      return `
        <button class="wizard-step ${active} ${done} ${locked}" data-wizard-action="goto-step" data-step-index="${index}" ${disabled}>
          <span class="wizard-step-index">${index + 1}</span>
          <span class="wizard-step-label">${escapeHtml(title)}</span>
        </button>
      `;
    })
    .join("");

  const errorMarkup = wizard.error ? `<div class="event-item error" role="alert">${escapeHtml(wizard.error)}</div>` : "";
  const backDisabled = wizard.step === 0 || wizard.busy ? "disabled" : "";
  const nextDisabled = wizard.busy ? "disabled" : "";
  const pagesMarkup = steps
    .map((title, index) => {
      const placeholder = `
        <div class="wizard-page-placeholder">
          <div>${escapeHtml(title)}</div>
          <div>Step ${index + 1} of ${steps.length}</div>
        </div>
      `;
      const content = index === wizard.step ? `${bodyMarkup}${errorMarkup}` : placeholder;
      return `<div class="wizard-page">${content}</div>`;
    })
    .join("");
  const progressPercent = steps.length ? Math.round(((wizard.step + 1) / steps.length) * 100) : 0;
  const trackClass = directionClass ? `wizard-track ${directionClass}` : "wizard-track";
  // A background refresh can redraw the wizard while someone is typing. Keep their place.
  const focused = elements.wizard.contains(document.activeElement) ? document.activeElement : null;
  const { id: focusedId, selectionStart, selectionEnd } = focused || {};
  elements.wizard.innerHTML = `
    <div class="wizard-shell">
      <div class="wizard-header">
        <div class="wizard-title">${escapeHtml(wizardModeLabel(wizard.mode))}</div>
        <div class="wizard-nav-hint" aria-hidden="true">← / → keys move between steps</div>
        <div class="wizard-progress-wrap">
          <div class="wizard-progress" style="width:${progressPercent}%;"></div>
        </div>
      </div>
      <div class="wizard-steps">${stepMarkup}</div>
      <div class="wizard-viewport">
        <div class="${trackClass}" style="transform: translateX(-${wizard.step * 100}%);">
          ${pagesMarkup}
        </div>
      </div>
      <div class="wizard-actions">
        <button class="action ghost" data-wizard-action="close" ${wizard.busy && ["container-restore", "recipe-apply", "network", "accounts"].includes(wizard.mode) ? "disabled" : ""}>Close</button>
        <button class="action ghost" data-wizard-action="back" ${backDisabled}>Back</button>
        <button class="action" data-wizard-action="next" ${nextDisabled}>${nextLabel}</button>
      </div>
    </div>
  `;
  const accountPassword = elements.wizard.querySelector("#wiz-account-password");
  if (accountPassword) accountPassword.value = wizard.accounts.password;
  const refocused = focusedId && document.getElementById(focusedId);
  if (refocused && elements.wizard.contains(refocused)) {
    refocused.focus({ preventScroll: true });
    // Fields such as checkboxes and lists have no text position.
    if (typeof selectionStart === "number") refocused.setSelectionRange(selectionStart, selectionEnd);
  }
  renderBreadcrumb(steps);
  wizard.prevStep = wizard.step;
  renderOperationPanel();
}

function renderAll() {
  renderTree();
  renderStatusLine();
  renderFastActions();
  renderImageCatalog();
  renderGrid();
  renderPreview();
  renderWizard();
  renderOperationPanel();
  renderEvents();
  renderDebugPanel();
}

function refreshSelectedLeafHome() {
  if (state.wizard.active) {
    return;
  }
  const selectedId = state.selectedId || state.rootId;
  if (!selectedId || !getNode(selectedId)) {
    return;
  }
  if (getChildren(selectedId).length) {
    return;
  }
  renderGrid();
}

function selectNode(id) {
  const previousId = state.selectedId || state.rootId;
  if (state.terminal.sessionId && state.terminal.nodeId && state.terminal.nodeId !== id) {
    disconnectTerminalSession({ log: false, disposeTerm: true, detachNode: true }).catch(() => {});
  } else {
    const previousNode = getNode(previousId);
    if (previousNode && isTerminalNode(previousNode) && previousNode.id !== id) {
      stopTerminalRuntime({ disposeTerm: true });
      state.terminal.nodeId = null;
      state.terminal.target = null;
      state.terminal.container = null;
    }
  }
  clearCardTransitionTimer();
  cardTransitionBusy = false;
  queuedExpandNodeId = null;
  state.selectedId = id;
  state.ui.expandedCardId = null;
  renderAll();
  hydrateNode(id).catch(() => {});
}

function toggleAppCardDetails(nodeId) {
  if (!nodeId) {
    return;
  }
  if (cardTransitionBusy) {
    queuedExpandNodeId = nodeId;
    return;
  }
  const currentNodeId = state.ui.expandedCardId;
  if (!currentNodeId) {
    state.ui.expandedCardId = nodeId;
    renderGrid();
    markCardOpeningSequence(nodeId);
    return;
  }
  cardTransitionBusy = true;
  if (currentNodeId === nodeId) {
    closeExpandedCardAndMaybeOpen(null);
    return;
  }
  closeExpandedCardAndMaybeOpen(nodeId);
}

let pendingCardOpenTimer = null;

function openAppFromCard(nodeId) {
  if (!nodeId) {
    return;
  }
  clearCardTransitionTimer();
  cardTransitionBusy = false;
  queuedExpandNodeId = null;
  if (pendingCardOpenTimer) {
    window.clearTimeout(pendingCardOpenTimer);
    pendingCardOpenTimer = null;
  }
  const cards = elements.grid ? Array.from(elements.grid.querySelectorAll(".app-card")) : [];
  const card = cards.find((item) => item.getAttribute("data-node-id") === nodeId) || null;
  if (card) {
    card.classList.add("opening");
    pendingCardOpenTimer = window.setTimeout(() => {
      pendingCardOpenTimer = null;
      selectNode(nodeId);
    }, 180);
    return;
  }
  selectNode(nodeId);
}

async function hydrateNode(id) {
  const nodeId = id || state.selectedId;
  if (!nodeId) {
    return;
  }
  const node = getNode(nodeId);
  const scopedRecipeContainer =
    node && node.context && node.context.container ? String(node.context.container) : "";
  try {
    if (nodeId === "containers") {
      await loadPopularImages();
    } else if (nodeId === "routing") {
      await loadRoutes();
    } else if (nodeId === "recipes" || nodeId.endsWith(":container-recipes")) {
      await loadRecipeViews(scopedRecipeContainer);
    } else if (nodeId === "hosts") {
      await loadHosts();
    } else if (nodeId === "monitoring") {
      await loadMonitoring();
    } else if (nodeId === "firewall") {
      await loadFirewall();
    } else if (nodeId === "vms") {
      await loadVms();
    } else if (nodeId === "sites") {
      await loadSites();
    } else if (isBackupNode(node)) {
      await loadContainerBackups(node.context?.container);
    } else if (isContainerAccountsNode(node)) {
      await loadAccountInventory(node.context.container);
    } else if (nodeId && nodeId.startsWith("container:")) {
      const name = nodeId.split(":")[1];
      await Promise.all([
        loadContainerSnapshots(name),
        loadProxyInventory(proxyInventoryTarget(node)),
        loadSharedMounts(sharedMountTarget(node)),
      ]);
    }
  } catch (err) {
    // Errors already logged.
  }
}

function logEvent(type, message) {
  const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  state.events.unshift({ type, message, time });
  state.events = state.events.slice(0, 6);
  renderEvents();
}

function parsePackagesInput(raw) {
  if (!raw) {
    return [];
  }
  return raw
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseParametersInput(raw) {
  if (raw === null || raw === undefined) {
    return {};
  }
  const text = String(raw).trim();
  if (!text) {
    return {};
  }
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch (err) {
    // Fall through to key=value parsing.
  }
  const params = {};
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const idx = trimmed.indexOf("=");
    if (idx === -1) {
      continue;
    }
    const key = trimmed.slice(0, idx).trim();
    const value = trimmed.slice(idx + 1).trim();
    if (key) {
      params[key] = value;
    }
  }
  return params;
}

function parseEnvBlock(raw) {
  const params = parseParametersInput(raw);
  const result = {};
  for (const [key, value] of Object.entries(params)) {
    if (key) {
      result[key] = value;
    }
  }
  return result;
}

function parseCsv(raw) {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseMultiline(raw) {
  if (!raw) {
    return [];
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function parseKeyValueBlock(raw, label = "Values") {
  const overrides = {};
  if (raw === null || raw === undefined) {
    return overrides;
  }
  for (const line of String(raw).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const idx = trimmed.indexOf("=");
    if (idx === -1) {
      throw new Error(`${label} entries must use key=value format`);
    }
    const key = trimmed.slice(0, idx).trim();
    const value = trimmed.slice(idx + 1).trim();
    if (!key) {
      throw new Error(`${label} keys cannot be empty`);
    }
    overrides[key] = value;
  }
  return overrides;
}

function parseIntegerField(raw, label, minValue = 0) {
  const text = raw === null || raw === undefined ? "" : String(raw).trim();
  if (!text) {
    return undefined;
  }
  if (!/^-?\d+$/.test(text)) {
    throw new Error(`${label} must be an integer`);
  }
  const parsed = Number.parseInt(text, 10);
  if (parsed < minValue) {
    throw new Error(`${label} must be >= ${minValue}`);
  }
  return parsed;
}

function isTerminalNode(node) {
  if (!node || !node.id) {
    return false;
  }
  return node.id === "terminal" || node.id.endsWith(":container-terminal");
}

function terminalTargetForNode(node) {
  if (!isTerminalNode(node)) {
    return null;
  }
  if (node.id === "terminal") {
    return { target: "host", containerName: null };
  }
  const containerName = node.context && node.context.container ? String(node.context.container).trim() : "";
  return { target: "container", containerName: containerName || null };
}

function base64FromBytes(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let index = 0; index < bytes.length; index += chunkSize) {
    const slice = bytes.subarray(index, index + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function utf8ToBase64(text) {
  const encoder = new TextEncoder();
  return base64FromBytes(encoder.encode(text));
}

function base64ToBytes(value) {
  return Uint8Array.from(atob(value), (ch) => ch.charCodeAt(0));
}

function estimateTerminalSize(mount) {
  const width = Math.max(320, Number(mount && mount.clientWidth) || 0);
  const height = Math.max(180, Number(mount && mount.clientHeight) || 0);
  const cols = Math.max(40, Math.min(240, Math.floor(width / 9)));
  const rows = Math.max(12, Math.min(120, Math.floor(height / 18)));
  return { cols, rows };
}

function stopTerminalPolling() {
  if (terminalPollTimer) {
    window.clearInterval(terminalPollTimer);
    terminalPollTimer = null;
  }
  terminalPollInFlight = false;
}

function stopTerminalInputFlush() {
  if (terminalInputFlushTimer) {
    window.clearTimeout(terminalInputFlushTimer);
    terminalInputFlushTimer = null;
  }
  terminalInputInFlight = false;
}

function disposeTerminalResizeObserver() {
  if (terminalResizeObserver) {
    terminalResizeObserver.disconnect();
    terminalResizeObserver = null;
  }
  if (terminalResizeTimer) {
    window.clearTimeout(terminalResizeTimer);
    terminalResizeTimer = null;
  }
}

function resetTerminalInstance() {
  if (terminalRuntime.term) {
    terminalRuntime.term.dispose();
    terminalRuntime.term = null;
  }
}

function ensureTerminalInstance(mount) {
  if (!window.Terminal) {
    throw new Error("xterm.js is not loaded. Run npm install and restart the UI service.");
  }
  if (!mount) {
    throw new Error("Terminal mount element not found");
  }
  resetTerminalInstance();
  terminalRuntime.term = new window.Terminal({
    cursorBlink: true,
    convertEol: true,
    scrollback: 4000,
    fontFamily:
      'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace',
    fontSize: 13,
    lineHeight: 1.15,
    theme: {
      background: "#0f1710",
      foreground: "#d6e6c9",
      cursor: "#8ccf55",
      selectionBackground: "rgba(140, 207, 85, 0.28)",
    },
  });
  terminalRuntime.term.open(mount);
  terminalRuntime.term.onData((data) => {
    queueTerminalInput(data);
  });
}

function terminalSessionStatusLine(node) {
  const scope =
    state.terminal.target === "container"
      ? `container:${state.terminal.container || "unknown"}`
      : "host";
  if (state.terminal.connecting) {
    return `Connecting to ${scope}...`;
  }
  if (state.terminal.connected && state.terminal.running) {
    return `Connected to ${scope} • live${state.terminal.recorded ? " • recorded" : ""}`;
  }
  if (state.terminal.connected && !state.terminal.running) {
    const code = state.terminal.exitCode === null || state.terminal.exitCode === undefined ? "unknown" : state.terminal.exitCode;
    return `Session ended • exit ${code}`;
  }
  const target = terminalTargetForNode(node);
  if (target && target.target === "container") {
    return `Disconnected • target container ${target.containerName || "unknown"}`;
  }
  return "Disconnected • target host";
}

function updateTerminalPreviewStatus(node) {
  if (!elements.preview) {
    return;
  }
  const statusEl = elements.preview.querySelector("[data-terminal-status]");
  if (statusEl) {
    const message = state.terminal.error
      ? `${terminalSessionStatusLine(node)} • ${state.terminal.error}`
      : terminalSessionStatusLine(node);
    statusEl.textContent = message;
  }
  const connectBtn = elements.preview.querySelector("[data-action-id='terminal-connect']");
  const disconnectBtn = elements.preview.querySelector("[data-action-id='terminal-disconnect']");
  const clearBtn = elements.preview.querySelector("[data-action-id='terminal-clear']");
  for (const button of elements.grid.querySelectorAll("[data-action-id='terminal-replay']")) {
    button.disabled = state.terminal.connecting || state.terminal.connected;
  }
  if (connectBtn) {
    connectBtn.disabled = state.terminal.connecting || (state.terminal.connected && state.terminal.running);
  }
  if (disconnectBtn) {
    disconnectBtn.disabled = !state.terminal.connecting && !state.terminal.connected;
  }
  if (clearBtn) {
    clearBtn.disabled = !terminalRuntime.term;
  }
}

function scheduleTerminalResize() {
  if (terminalResizeTimer) {
    window.clearTimeout(terminalResizeTimer);
  }
  terminalResizeTimer = window.setTimeout(() => {
    terminalResizeTimer = null;
    terminalResizeSession().catch(() => {});
  }, TERMINAL_RESIZE_DEBOUNCE_MS);
}

async function terminalResizeSession() {
  const mount = document.getElementById("terminal-mount");
  const term = terminalRuntime.term;
  if (!mount || !term || terminalRuntime.replay) {
    return;
  }
  const size = estimateTerminalSize(mount);
  if (term.cols !== size.cols || term.rows !== size.rows) {
    try {
      term.resize(size.cols, size.rows);
    } catch (err) {
      // Ignore local resize glitches.
    }
  }
  if (!state.terminal.sessionId || !state.terminal.connected) {
    return;
  }
  if (state.terminal.lastCols === size.cols && state.terminal.lastRows === size.rows) {
    return;
  }
  if (terminalRuntime.stream?.readyState === WebSocket.OPEN) {
    terminalRuntime.stream.send(JSON.stringify({ type: "resize", cols: size.cols, rows: size.rows }));
  } else {
    await apiRequest(`/api/terminal/sessions/${encodeURIComponent(state.terminal.sessionId)}/resize`, {
      method: "POST",
      body: JSON.stringify({ cols: size.cols, rows: size.rows }),
      suppressAuthOverlay: true,
    });
  }
  state.terminal.lastCols = size.cols;
  state.terminal.lastRows = size.rows;
}

function scheduleTerminalInputFlush() {
  if (terminalInputFlushTimer) {
    return;
  }
  terminalInputFlushTimer = window.setTimeout(() => {
    terminalInputFlushTimer = null;
    flushTerminalInput().catch(() => {});
  }, TERMINAL_INPUT_FLUSH_MS);
}

function queueTerminalInput(data) {
  if (!data || !state.terminal.sessionId || !state.terminal.connected || !state.terminal.running) {
    return;
  }
  terminalInputBuffer += data;
  if (terminalInputBuffer.length > 128 * 1024) {
    terminalInputBuffer = terminalInputBuffer.slice(-64 * 1024);
  }
  scheduleTerminalInputFlush();
}

async function flushTerminalInput() {
  if (terminalInputInFlight) {
    return;
  }
  const sessionId = state.terminal.sessionId;
  if (!sessionId || !state.terminal.connected || !state.terminal.running || !terminalInputBuffer.length) {
    return;
  }
  const stream = terminalRuntime.stream;
  if (stream?.readyState === WebSocket.CONNECTING) {
    return; // Sent when the stream opens, or by polling if it does not.
  }
  const chunk = terminalInputBuffer;
  terminalInputBuffer = "";
  if (stream?.readyState === WebSocket.OPEN) {
    const bytes = new TextEncoder().encode(chunk);
    for (let index = 0; index < bytes.length; index += TERMINAL_STREAM_CHUNK_BYTES) {
      stream.send(bytes.subarray(index, index + TERMINAL_STREAM_CHUNK_BYTES));
    }
    return;
  }
  terminalInputInFlight = true;
  try {
    await apiRequest(`/api/terminal/sessions/${encodeURIComponent(sessionId)}/input`, {
      method: "POST",
      body: JSON.stringify({ data_b64: utf8ToBase64(chunk) }),
      suppressAuthOverlay: true,
    });
  } catch (err) {
    terminalInputBuffer = chunk + terminalInputBuffer;
    state.terminal.error = err.message || "Terminal input failed";
    const selected = getNode(state.selectedId || state.rootId);
    if (selected && isTerminalNode(selected)) {
      updateTerminalPreviewStatus(selected);
    }
  } finally {
    terminalInputInFlight = false;
    if (terminalInputBuffer.length) {
      scheduleTerminalInputFlush();
    }
  }
}

function terminalRecordingScope(node) {
  const target = terminalTargetForNode(node);
  return target && state.auth.credential?.can_read_terminal_recordings ? target : null;
}

function renderTerminalRecordings(node) {
  const target = terminalRecordingScope(node);
  if (!target) return "";
  const view = state.terminal.recordings?.nodeId === node.id ? state.terminal.recordings : null;
  const busy = state.terminal.connecting || state.terminal.connected;
  const statuses = { recording: ["Recording", "running"], complete: ["Complete", ""], interrupted: ["Interrupted", "danger"] };
  const rows = view?.entries?.map((entry) => {
    const [label, tone] = statuses[entry.status] || ["Unknown", ""];
    const replaying = view.replaying === entry.id;
    const place = entry.container_name ? `container ${entry.container_name}` : "host";
    return `<div class="event-item" data-recording-id="${escapeHtml(entry.id)}">
      <div><strong>${escapeHtml(entry.actor)}</strong> as ${escapeHtml(entry.os_user)} on ${escapeHtml(place)}
        <time datetime="${escapeHtml(entry.started_at)}">${escapeHtml(new Date(entry.started_at).toLocaleString())}</time>
      </div>
      <div class="card-meta">
        <span class="pill ${tone}">${label}</span>
        ${entry.duration_seconds === null ? "" : `<span class="pill">${escapeHtml(entry.duration_seconds)} s</span>`}
        ${(entry.alerts || []).map((rule) => `<span class="pill danger">${escapeHtml(rule.replaceAll("_", " "))}</span>`).join("")}
      </div>
      <div class="card-actions">
        ${replaying
          ? '<button type="button" class="action ghost mini" data-action-id="terminal-replay-skip">Skip to end</button>'
          : `<button type="button" class="action ghost mini" data-action-id="terminal-replay" data-recording="${escapeHtml(entry.id)}" ${busy ? "disabled" : ""}>Replay</button>`}
      </div>
    </div>`;
  }).join("");
  return `<section class="app-home-section" aria-label="Terminal recordings">
    <div class="app-home-section-title">Terminal recordings</div>
    <div class="card-actions">
      <button type="button" class="action ghost" data-action-id="terminal-recordings" ${view?.loading ? "disabled" : ""}>
        ${view?.loading ? "Loading…" : view?.entries ? "Refresh recordings" : "Load recordings"}
      </button>
    </div>
    ${view?.error ? `<div class="event-item error" role="alert">${escapeHtml(view.error)}</div>` : ""}
    ${view?.entries ? rows || '<div class="app-home-empty">No terminal recordings.</div>' : ""}
    ${view?.entries && view.total > view.entries.length ? `<div>Showing the latest ${view.entries.length} of ${escapeHtml(view.total)}.</div>` : ""}
  </section>`;
}

async function loadTerminalRecordings(node) {
  const target = terminalRecordingScope(node);
  if (!target) return;
  const view = { nodeId: node.id, loading: true, entries: null, total: 0, error: null, replaying: null };
  state.terminal.recordings = view;
  const render = () => {
    if (state.terminal.recordings === view && state.selectedId === node.id) renderGrid();
  };
  render();
  try {
    const query = target.containerName ? `?${new URLSearchParams({ container_name: target.containerName })}` : "";
    const payload = await apiRequest(`/api/terminal/recordings${query}`);
    view.entries = payload.recordings;
    view.total = payload.total;
  } catch (err) {
    view.error = err.message || "Terminal recordings are unavailable";
  } finally {
    view.loading = false;
    render();
  }
}

function clearTerminalRecordings() {
  if (!state.terminal.recordings) return;
  const nodeId = state.terminal.recordings.nodeId;
  state.terminal.recordings = null;
  if (terminalRuntime.replay) {
    terminalRuntime.replay = null;
    terminalRuntime.term?.reset();
  }
  if (state.selectedId === nodeId) renderGrid();
}

async function replayTerminalRecording(node, recordingId) {
  const view = state.terminal.recordings;
  const term = terminalRuntime.term;
  if (!terminalRecordingScope(node) || view?.nodeId !== node.id || !term) return;
  if (state.terminal.connecting || state.terminal.connected) {
    throw new Error("Disconnect the terminal before you replay a recording.");
  }
  const run = { skip: false, wake: null };
  terminalRuntime.replay = run;
  const current = () => terminalRuntime.replay === run && terminalRuntime.term === term;
  view.replaying = recordingId;
  view.error = null;
  renderGrid();
  try {
    const cast = await apiRequest(`/api/terminal/recordings/${encodeURIComponent(recordingId)}/cast`);
    if (!current()) return;
    // A recording without events is a single JSON line, which apiRequest has already parsed.
    const lines = typeof cast === "string" ? cast.split("\n") : [JSON.stringify(cast)];
    const header = JSON.parse(lines[0]);
    term.reset();
    term.resize(header.width, header.height);
    let previous = 0;
    let batch = "";
    const flush = async () => {
      const data = batch;
      batch = "";
      if (data) await new Promise((resolve) => term.write(data, resolve));
    };
    for (const line of lines.slice(1)) {
      if (!line) continue;
      const [time, kind, data] = JSON.parse(line);
      const pause = Math.min(REPLAY_MAX_PAUSE_MS, (time - previous) * 1000);
      previous = time;
      if ((!run.skip && pause > 0) || batch.length > 65536 || kind === "r") await flush();
      if (!run.skip && pause > 0) {
        await new Promise((resolve) => {
          const timer = window.setTimeout(resolve, pause);
          run.wake = () => {
            window.clearTimeout(timer);
            resolve();
          };
        });
      }
      if (!current()) return;
      if (kind === "o") batch += data;
      if (kind === "r") term.resize(...data.split("x").map(Number));
    }
    await flush();
    if (current()) term.write("\x1b[0m\r\n[end of recording]\r\n");
  } catch (err) {
    if (current()) view.error = err.message || "The recording could not be replayed";
  } finally {
    if (terminalRuntime.replay === run) terminalRuntime.replay = null;
    if (!terminalRuntime.replay) view.replaying = null;
    if (state.terminal.recordings === view && state.selectedId === node.id) renderGrid();
  }
}

function stopTerminalRuntime(options = {}) {
  stopTerminalStream();
  terminalRuntime.replay = null;
  stopTerminalPolling();
  stopTerminalInputFlush();
  disposeTerminalResizeObserver();
  terminalInputBuffer = "";
  if (options.disposeTerm !== false) {
    resetTerminalInstance();
  }
}

async function disconnectTerminalSession(options = {}) {
  const log = options.log !== false;
  const disposeTerm = options.disposeTerm !== false;
  const clearError = options.clearError !== false;
  const detachNode = Boolean(options.detachNode);
  const sessionId = state.terminal.sessionId;
  stopTerminalRuntime({ disposeTerm });
  let closeError = null;
  if (sessionId) {
    try {
      await apiRequest(`/api/terminal/sessions/${encodeURIComponent(sessionId)}`, {
        method: "DELETE",
        suppressAuthOverlay: true,
      });
    } catch (err) {
      closeError = err;
    }
  }
  state.terminal.sessionId = null;
  state.terminal.connected = false;
  state.terminal.connecting = false;
  state.terminal.running = false;
  state.terminal.exitCode = null;
  state.terminal.lastCols = null;
  state.terminal.lastRows = null;
  if (detachNode) {
    state.terminal.nodeId = null;
    state.terminal.target = null;
    state.terminal.container = null;
  }
  if (clearError) {
    state.terminal.error = null;
  }
  const selected = getNode(state.selectedId || state.rootId);
  if (selected && isTerminalNode(selected)) {
    updateTerminalPreviewStatus(selected);
  }
  if (closeError) {
    if (log) {
      logEvent("error", closeError.message || "Failed to close terminal session");
    }
    return;
  }
  if (log && sessionId) {
    logEvent("success", "Terminal session closed");
  }
}

/** Show that the shell has exited or that the terminal was lost. */
function endTerminalSession({ exitCode = null, error = null }) {
  stopTerminalPolling();
  stopTerminalStream();
  state.terminal.connected = false;
  state.terminal.running = false;
  state.terminal.exitCode = exitCode;
  if (error) {
    state.terminal.error = error;
    logEvent("error", error);
  } else {
    terminalRuntime.term?.write(`\r\n[session exited: ${exitCode ?? "unknown"}]\r\n`);
  }
  const selected = getNode(state.selectedId || state.rootId);
  if (selected && isTerminalNode(selected)) {
    updateTerminalPreviewStatus(selected);
  }
}

function stopTerminalStream() {
  const stream = terminalRuntime.stream;
  terminalRuntime.stream = null;
  stream?.close();
}

/** Prefer one WebSocket for the session. Poll if a proxy blocks it or the connection is lost. */
function startTerminalStream(sessionId) {
  stopTerminalStream();
  const url = new URL(`/api/terminal/sessions/${encodeURIComponent(sessionId)}/stream`, window.location.href);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  const stream = new WebSocket(url);
  stream.binaryType = "arraybuffer";
  terminalRuntime.stream = stream;
  const current = () => terminalRuntime.stream === stream;
  const timer = window.setTimeout(() => {
    if (stream.readyState === WebSocket.CONNECTING) stream.close();
  }, TERMINAL_STREAM_TIMEOUT_MS);
  stream.addEventListener("open", () => {
    window.clearTimeout(timer);
    if (current()) flushTerminalInput().catch(() => {});
  });
  stream.addEventListener("message", ({ data }) => {
    if (!current()) return;
    if (typeof data !== "string") {
      terminalRuntime.term?.write(new Uint8Array(data));
      return;
    }
    const message = JSON.parse(data);
    if (message.type === "exit") endTerminalSession({ exitCode: message.exit_code });
  });
  stream.addEventListener("close", ({ code, reason }) => {
    window.clearTimeout(timer);
    if (!current()) return;
    terminalRuntime.stream = null;
    if (code >= 4400 && code < 4500) {
      endTerminalSession({ error: reason || "Terminal access ended" });
    } else {
      startTerminalPolling();
      scheduleTerminalInputFlush();
    }
  });
}

async function pollTerminalOutput() {
  if (terminalPollInFlight) {
    return;
  }
  const sessionId = state.terminal.sessionId;
  if (!sessionId || !state.terminal.connected) {
    return;
  }
  terminalPollInFlight = true;
  try {
    const payload = await apiRequest(`/api/terminal/sessions/${encodeURIComponent(sessionId)}/output`, {
      method: "GET",
      suppressAuthOverlay: true,
    });
    if (state.terminal.sessionId !== sessionId) {
      return;
    }
    // Write bytes, because xterm keeps a character that is split between two reads.
    if (payload?.output_b64 && terminalRuntime.term) {
      terminalRuntime.term.write(base64ToBytes(payload.output_b64));
    }
    if (!payload?.running) {
      endTerminalSession({ exitCode: payload?.exit_code ?? null });
    }
  } catch (err) {
    endTerminalSession({ error: err.message || "Terminal stream failed" });
  } finally {
    terminalPollInFlight = false;
  }
}

function startTerminalPolling() {
  stopTerminalPolling();
  terminalPollTimer = window.setInterval(() => {
    pollTerminalOutput().catch(() => {});
  }, TERMINAL_POLL_INTERVAL_MS);
  pollTerminalOutput().catch(() => {});
}

async function connectTerminalSession(node) {
  const targetInfo = terminalTargetForNode(node);
  if (!targetInfo) {
    throw new Error("Terminal app is not selected");
  }
  if (targetInfo.target === "container" && !targetInfo.containerName) {
    throw new Error("Container terminal requires a container context");
  }
  if (state.terminal.sessionId && state.terminal.nodeId && state.terminal.nodeId !== node.id) {
    await disconnectTerminalSession({ log: false, disposeTerm: true, detachNode: true });
  }
  state.terminal.nodeId = node.id;
  state.terminal.target = targetInfo.target;
  state.terminal.container = targetInfo.containerName;
  state.terminal.error = null;
  state.terminal.connecting = true;
  updateTerminalPreviewStatus(node);

  const shellInput = elements.preview.querySelector("[data-terminal-field='shell']");
  const osUserInput = elements.preview.querySelector("[data-terminal-field='requestedOsUser']");
  const mount = document.getElementById("terminal-mount");
  if (!mount) {
    state.terminal.connecting = false;
    throw new Error("Open the Terminal app before connecting");
  }

  const shellValue = shellInput ? String(shellInput.value || "").trim() : state.terminal.shell || "/bin/bash";
  const requestedOsUser = osUserInput ? String(osUserInput.value || "").trim() : state.terminal.requestedOsUser || "";
  terminalRuntime.replay = null;
  state.terminal.shell = shellValue || "/bin/bash";
  state.terminal.requestedOsUser = requestedOsUser;

  ensureTerminalInstance(mount);
  terminalRuntime.term.write(`[opening ${targetInfo.target}${targetInfo.containerName ? `:${targetInfo.containerName}` : ""}]\r\n`);
  const size = estimateTerminalSize(mount);
  try {
    const payload = await apiRequest("/api/terminal/sessions", {
      method: "POST",
      body: JSON.stringify({
        target: targetInfo.target,
        container_name: targetInfo.containerName || undefined,
        requested_os_user: requestedOsUser || undefined,
        shell: state.terminal.shell || "/bin/bash",
        cols: size.cols,
        rows: size.rows,
      }),
    });
    const session = payload && payload.session ? payload.session : null;
    if (!session || !session.session_id) {
      throw new Error("Terminal session did not return an id");
    }
    state.terminal.sessionId = session.session_id;
    state.terminal.recorded = Boolean(session.recording_id);
    state.terminal.connected = true;
    state.terminal.running = true;
    state.terminal.exitCode = null;
    state.terminal.lastCols = size.cols;
    state.terminal.lastRows = size.rows;
    state.terminal.error = null;
    logEvent(
      "success",
      `Terminal connected (${targetInfo.target}${targetInfo.containerName ? `:${targetInfo.containerName}` : ""})`
    );
    startTerminalStream(session.session_id);
    if (terminalRuntime.term) {
      terminalRuntime.term.focus();
    }
  } catch (err) {
    state.terminal.error = err.message || "Failed to connect terminal";
    state.terminal.connected = false;
    state.terminal.running = false;
    state.terminal.sessionId = null;
    if (terminalRuntime.term) {
      terminalRuntime.term.write(`[connect failed: ${state.terminal.error}]\r\n`);
    }
    throw err;
  } finally {
    state.terminal.connecting = false;
    updateTerminalPreviewStatus(node);
  }
}

function renderTerminalPreview(node) {
  const targetInfo = terminalTargetForNode(node);
  if (!targetInfo) {
    elements.preview.innerHTML = `<div class="preview-title">${escapeHtml(node.title || "Terminal")}</div><div>Terminal target unavailable.</div>`;
    return;
  }
  const currentNodeId = state.selectedId || state.rootId;
  const currentNode = getNode(currentNodeId);
  const reuse =
    currentNode &&
    currentNode.id === node.id &&
    state.terminal.nodeId === node.id &&
    elements.preview.querySelector(".terminal-preview");
  if (reuse) {
    updateTerminalPreviewStatus(node);
    return;
  }

  stopTerminalRuntime({ disposeTerm: true });
  state.terminal.nodeId = node.id;
  state.terminal.target = targetInfo.target;
  state.terminal.container = targetInfo.containerName;
  state.terminal.connected = false;
  state.terminal.running = false;
  state.terminal.sessionId = null;
  state.terminal.exitCode = null;
  state.terminal.lastCols = null;
  state.terminal.lastRows = null;
  state.terminal.error = null;

  const targetLabel = targetInfo.target === "container" ? `Container: ${targetInfo.containerName || "unknown"}` : "Host";
  elements.preview.innerHTML = `
    <div class="preview-title">${escapeHtml(node.title)}</div>
    <div>${escapeHtml(node.description || "")}</div>
    <div class="terminal-preview">
      <div class="terminal-toolbar">
        <div class="terminal-scope">${escapeHtml(targetLabel)}</div>
        <div class="terminal-controls">
          <label>
            <span>Shell</span>
            <input
              type="text"
              value="${escapeHtml(state.terminal.shell || "/bin/bash")}"
              data-terminal-field="shell"
              placeholder="/bin/bash"
              spellcheck="false"
            />
          </label>
          <label>
            <span>OS User (optional)</span>
            <input
              type="text"
              value="${escapeHtml(state.terminal.requestedOsUser || "")}"
              data-terminal-field="requestedOsUser"
              placeholder="mapped user"
              spellcheck="false"
            />
          </label>
          <div class="terminal-actions">
            <button class="action primary" data-action-id="terminal-connect" data-node-id="${escapeHtml(node.id)}">Connect</button>
            <button class="action ghost" data-action-id="terminal-disconnect" data-node-id="${escapeHtml(node.id)}">Disconnect</button>
            <button class="action ghost" data-action-id="terminal-clear" data-node-id="${escapeHtml(node.id)}">Clear</button>
          </div>
        </div>
        <div class="terminal-status" data-terminal-status></div>
      </div>
      <div class="terminal-console-wrap">
        <div class="terminal-console" id="terminal-mount"></div>
      </div>
    </div>
  `;

  const mount = document.getElementById("terminal-mount");
  if (!mount) {
    state.terminal.error = "Terminal mount failed";
    updateTerminalPreviewStatus(node);
    return;
  }
  try {
    ensureTerminalInstance(mount);
    terminalRuntime.term.write("[ready] choose shell/user and click Connect\r\n");
    terminalResizeSession().catch(() => {});
    disposeTerminalResizeObserver();
    if (window.ResizeObserver) {
      terminalResizeObserver = new ResizeObserver(() => {
        scheduleTerminalResize();
      });
      terminalResizeObserver.observe(mount);
    }
  } catch (err) {
    state.terminal.error = err.message || "Failed to initialize terminal";
  }
  updateTerminalPreviewStatus(node);
}

function escapeHtml(value) {
  if (value === null || value === undefined) {
    return "";
  }
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function statusPillClass(status) {
  if (status === "pass") {
    return "running";
  }
  if (status === "skipped") {
    return "soon";
  }
  return "stopped";
}

function normalizeRecipeApplyReport(response, recipeName, target, dryRun = false) {
  const payload = response && typeof response === "object" ? response : {};
  const probe = payload.probe && typeof payload.probe === "object" ? payload.probe : {};
  const healthChecks =
    probe.health_checks && typeof probe.health_checks === "object" ? probe.health_checks : null;
  const healthSummary =
    healthChecks && healthChecks.summary && typeof healthChecks.summary === "object"
      ? healthChecks.summary
      : {};
  const checks = healthChecks && Array.isArray(healthChecks.checks) ? healthChecks.checks : [];
  const serviceProbes = Object.entries(probe).filter(
    ([key, value]) => key !== "health_checks" && key !== "error" && typeof value === "boolean"
  );
  return {
    recipe: payload.recipe || recipeName || "unknown",
    target: target || "host",
    message: payload.message || "",
    requestId: payload.requestId || null,
    dryRun: Boolean(dryRun),
    plan: Array.isArray(payload.plan) ? payload.plan : [],
    applied: Array.isArray(payload.applied) ? payload.applied : [],
    error: probe && typeof probe.error === "string" ? probe.error : "",
    serviceProbes,
    health: {
      recipes:
        healthChecks && Array.isArray(healthChecks.recipes)
          ? healthChecks.recipes.map((item) => String(item))
          : [],
      checks,
      summary: {
        passed: Number(healthSummary.passed) || 0,
        failed: Number(healthSummary.failed) || 0,
        skipped: Number(healthSummary.skipped) || 0,
      },
    },
    at: new Date().toISOString(),
  };
}

function rememberRecipeApplyReport(report) {
  if (!report || !report.target) {
    return;
  }
  const key = report.target;
  state.recipeReports.set(key, report);
  state.recipeReportOrder = [key, ...state.recipeReportOrder.filter((item) => item !== key)];
}

function getLatestRecipeApplyReport(target = null) {
  if (target) {
    return state.recipeReports.get(target) || null;
  }
  const latestKey = state.recipeReportOrder[0];
  return latestKey ? state.recipeReports.get(latestKey) || null : null;
}

function recipeHealthSummaryLabel(report) {
  if (!report || !report.health) {
    return "";
  }
  const summary = report.health.summary || {};
  const passed = Number(summary.passed) || 0;
  const failed = Number(summary.failed) || 0;
  const skipped = Number(summary.skipped) || 0;
  if (passed === 0 && failed === 0 && skipped === 0) {
    return "";
  }
  return `${passed} pass, ${failed} fail, ${skipped} skipped`;
}

function recipeHealthHistoryKey(containerName = "") {
  const normalized = String(containerName || "").trim();
  return normalized || "__all__";
}

function recipeTrendStatusClass(status) {
  const normalized = String(status || "unknown").toLowerCase();
  if (normalized === "valid" || normalized === "pass") {
    return "running";
  }
  if (normalized === "expiring_soon" || normalized === "warning" || normalized === "unknown") {
    return "soon";
  }
  if (normalized === "disabled" || normalized === "skipped") {
    return "stopped";
  }
  return "danger";
}

function renderRecipeTrendSparkline(series, label = "Failure trend") {
  const rows = Array.isArray(series) ? series.slice(-24) : [];
  if (rows.length < 2) {
    return "";
  }
  const values = rows.map((item) => {
    const passed = Number(item && item.passed) || 0;
    const failed = Number(item && item.failed) || 0;
    const skipped = Number(item && item.skipped) || 0;
    const total = passed + failed + skipped;
    if (!total) {
      return 0;
    }
    return (failed / total) * 100;
  });
  const max = Math.max(...values, 1);
  const width = 180;
  const height = 40;
  const step = values.length > 1 ? width / (values.length - 1) : width;
  const points = values
    .map((value, index) => {
      const x = index * step;
      const y = height - (value / max) * height;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  const last = values[values.length - 1];
  return `
    <div class="sparkline">
      <div class="sparkline-label">${escapeHtml(label)} (${last.toFixed(1)}%)</div>
      <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
        <polyline fill="none" stroke="var(--danger)" stroke-width="2" points="${points}" />
      </svg>
    </div>
  `;
}

function renderRecipeHealthHistory(historyPayload, scopedTarget = "", loading = false) {
  if (loading) {
    return `
      <div class="event-item">
        <div><strong>LAMP health trend</strong></div>
        <div class="card-meta"><span class="pill">loading...</span></div>
      </div>
    `;
  }
  const payload = historyPayload && typeof historyPayload === "object" ? historyPayload : {};
  const entries = Array.isArray(payload.entries) ? payload.entries : [];
  const trend = payload.trend && typeof payload.trend === "object" ? payload.trend : {};
  const totals = trend.totals && typeof trend.totals === "object" ? trend.totals : {};
  const runs = Number(trend.runs) || 0;
  if (!runs && !entries.length) {
    return `
      <div class="event-item">
        <div><strong>LAMP health trend</strong> — ${scopedTarget ? `container ${escapeHtml(scopedTarget)}` : "all targets"}</div>
        <div class="card-meta"><span class="pill">no history yet</span></div>
      </div>
    `;
  }
  const failedRuns = Number(trend.failed_runs) || 0;
  const passRate = trend.pass_rate === null || trend.pass_rate === undefined ? null : Number(trend.pass_rate);
  const series = Array.isArray(trend.series) ? trend.series : [];
  const recentEntriesMarkup = entries
    .slice(0, 4)
    .map((entry) => {
      const summary = entry && typeof entry.summary === "object" ? entry.summary : {};
      const failed = Number(summary.failed) || 0;
      const status = failed > 0 ? "fail" : "pass";
      const requested = entry && entry.requested_recipe ? String(entry.requested_recipe) : "recipe";
      const timestamp = entry && entry.timestamp ? String(entry.timestamp) : "";
      return `
        <div class="card-meta">
          <span class="pill ${recipeTrendStatusClass(status)}">${status}</span>
          <span class="pill">${escapeHtml(requested)}</span>
          ${timestamp ? `<span class="pill">${escapeHtml(new Date(timestamp).toLocaleString())}</span>` : ""}
          <span class="pill">p${Number(summary.passed) || 0} / f${failed} / s${Number(summary.skipped) || 0}</span>
        </div>
      `;
    })
    .join("");
  return `
    <div class="event-item">
      <div><strong>LAMP health trend</strong> — ${scopedTarget ? `container ${escapeHtml(scopedTarget)}` : "all targets"}</div>
      <div class="card-meta">
        <span class="pill">${runs} runs</span>
        <span class="pill ${failedRuns ? "danger" : "running"}">${failedRuns} failed runs</span>
        ${passRate !== null && Number.isFinite(passRate) ? `<span class="pill">pass rate ${passRate.toFixed(2)}%</span>` : ""}
        <span class="pill">checks p${Number(totals.passed) || 0} / f${Number(totals.failed) || 0} / s${Number(totals.skipped) || 0}</span>
      </div>
      ${renderRecipeTrendSparkline(series)}
      ${recentEntriesMarkup}
    </div>
  `;
}

function renderRecipeApplyReport(report, scopedTarget = "") {
  if (!report) {
    return "";
  }
  const summary = report.health && report.health.summary ? report.health.summary : {};
  const passed = Number(summary.passed) || 0;
  const failed = Number(summary.failed) || 0;
  const skipped = Number(summary.skipped) || 0;
  const checks = report.health && Array.isArray(report.health.checks) ? report.health.checks : [];
  const serviceProbes = Array.isArray(report.serviceProbes) ? report.serviceProbes : [];
  const scopeLabel = scopedTarget ? `container ${scopedTarget}` : report.target === "host" ? "host" : report.target;
  const checksMarkup = checks.length
    ? checks
        .slice(0, 8)
        .map((check) => {
          const status = String(check.status || "fail").toLowerCase();
          const type = String(check.type || "check");
          const name = check.name || check.id || "unnamed check";
          const details = check.details ? `<pre>${escapeHtml(check.details)}</pre>` : "";
          return `
            <div class="event-item">
              <div class="card-meta">
                <span class="pill ${statusPillClass(status)}">${escapeHtml(status)}</span>
                <span class="pill">${escapeHtml(type)}</span>
                <span>${escapeHtml(name)}</span>
              </div>
              ${details}
            </div>
          `;
        })
        .join("")
    : "";
  const serviceMarkup = serviceProbes.length
    ? serviceProbes
        .map(
          ([service, available]) =>
            `<span class="pill ${available ? "running" : "stopped"}">${escapeHtml(service)}:${available ? "ok" : "missing"}</span>`
        )
        .join("")
    : "";

  return `
    <div class="event-item">
      <div><strong>Last recipe run</strong> — ${escapeHtml(report.recipe)} on ${escapeHtml(scopeLabel)}</div>
      ${report.requestId ? `<div class="catalog-item-code">Request ID <code>${escapeHtml(report.requestId)}</code></div>` : ""}
      <div class="card-meta">
        <span class="pill">${report.dryRun ? "dry-run" : "applied"}</span>
        <span class="pill">${escapeHtml(new Date(report.at).toLocaleString())}</span>
        ${
          passed || failed || skipped
            ? `<span class="pill running">pass ${passed}</span><span class="pill stopped">fail ${failed}</span><span class="pill soon">skipped ${skipped}</span>`
            : ""
        }
      </div>
      ${
        report.plan && report.plan.length
          ? `<div class="card-meta"><span class="pill">${report.plan.length} planned steps</span><span class="pill">${report.applied.length} applied steps</span></div>`
          : ""
      }
      ${report.error ? `<div class="event-item error">${escapeHtml(report.error)}</div>` : ""}
      ${serviceMarkup ? `<div class="card-meta">${serviceMarkup}</div>` : ""}
      ${checksMarkup}
    </div>
  `;
}

function apiErrorMessage(payload, status) {
  if (payload && typeof payload === "object") {
    const primary =
      payload.error ||
      payload.detail ||
      payload.message ||
      (typeof payload.details === "string" ? payload.details : "");
    if (primary) {
      return String(primary);
    }
  }
  if (typeof payload === "string" && payload.trim()) {
    return payload.trim();
  }
  return status ? `Request failed (${status})` : "Request failed";
}

const DEBUG_HISTORY_LIMIT = 20;
const DEBUG_REDACT_KEY = /(pass(word)?|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key)/i;

function redactDebugValue(value, depth = 0) {
  if (depth > 8) {
    return "[truncated]";
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactDebugValue(item, depth + 1));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      out[key] = DEBUG_REDACT_KEY.test(key) ? "[redacted]" : redactDebugValue(item, depth + 1);
    }
    return out;
  }
  return value;
}

function buildDebugExport(scope = "all") {
  const errors = scope === "latest" ? (state.debug.lastError ? [state.debug.lastError] : []) : state.debug.history || [];
  return redactDebugValue({
    format: "lizard.debug-export.v1",
    exported_at: new Date().toISOString(),
    ui_path: typeof window !== "undefined" && window.location ? window.location.pathname : null,
    selected_app: state.selectedId || null,
    wizard: state.wizard.active ? { mode: state.wizard.mode, step: state.wizard.step } : null,
    fortress: state.fortress || null,
    errors,
  });
}

async function copyTextToClipboard(text, container = document.body) {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (err) {
    // Fall back to execCommand below.
  }
  const area = document.createElement("textarea");
  try {
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    container.appendChild(area);
    area.select();
    return Boolean(document.execCommand("copy"));
  } catch (err) {
    return false;
  } finally {
    area.remove();
  }
}

function downloadJsonFile(filename, payload) {
  const blob = new Blob([`${JSON.stringify(payload, null, 2)}\n`], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function handleDebugAction(action) {
  if (action === "copy-latest" || action === "copy-all") {
    const payload = buildDebugExport(action === "copy-latest" ? "latest" : "all");
    const ok = await copyTextToClipboard(JSON.stringify(payload, null, 2));
    state.debug.notice = ok ? "Copied debug payload to clipboard." : "Clipboard unavailable; use Export JSON.";
    renderDebugPanel();
    return;
  }
  if (action === "export") {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    downloadJsonFile(`lizard-debug-${stamp}.json`, buildDebugExport("all"));
    state.debug.notice = "Exported debug payloads as JSON.";
    renderDebugPanel();
    return;
  }
  if (action === "clear") {
    state.debug.lastError = null;
    state.debug.history = [];
    state.debug.notice = "Debug history cleared.";
    renderDebugPanel();
  }
}

function captureDebugError(error, context = {}) {
  const details = error && error.details ? error.details : null;
  const payload = {
    at: new Date().toISOString(),
    message: (error && error.message) || "Request failed",
    status: error && Number.isFinite(error.status) ? error.status : null,
    method: context.method || (error && error.method) || null,
    path: context.path || (error && error.path) || null,
    requestId: error?.requestId || null,
    details,
    stack: error && error.stack ? error.stack : null,
  };
  state.debug.lastError = payload;
  state.debug.history = [payload, ...(state.debug.history || [])].slice(0, DEBUG_HISTORY_LIMIT);
  if (typeof console !== "undefined" && console.error) {
    console.error("[lizard-debug] API error", payload);
  }
  renderDebugPanel();
}

function syncFortressStatusDebug() {
  const fortress = state.fortress && typeof state.fortress === "object" ? state.fortress : {};
  const errorMessage =
    fortress.status === "error" && fortress.error ? String(fortress.error).trim() : "";
  if (!errorMessage) {
    state.debug.lastFortressErrorSignature = null;
    return;
  }
  const signature = `fortress:${errorMessage}`;
  if (signature === state.debug.lastFortressErrorSignature) {
    return;
  }
  state.debug.lastFortressErrorSignature = signature;
  const error = new Error(errorMessage);
  error.details = fortress;
  error.path = "/status";
  error.method = "GET";
  captureDebugError(error, { path: "/status", method: "GET" });
  logEvent("error", errorMessage);
}

async function apiRequest(path, options = {}) {
  const requestOptions = { ...options };
  const suppressAuthOverlay = Boolean(requestOptions.suppressAuthOverlay);
  delete requestOptions.suppressAuthOverlay;
  const withRequestId = Boolean(requestOptions.withRequestId);
  delete requestOptions.withRequestId;
  const method = requestOptions.method || "GET";

  let response;
  try {
    const headers = new Headers({ "Content-Type": "application/json" });
    new Headers(requestOptions.headers).forEach((value, name) => headers.set(name, value));
    if (!["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase())) {
      headers.set("X-Fortress-UI-Request", "1");
    }
    response = await fetch(path, {
      ...requestOptions,
      headers,
    });
  } catch (fetchErr) {
    const error = new Error(`Network request failed: ${(fetchErr && fetchErr.message) || fetchErr}`);
    error.status = 0;
    error.details = {
      error: error.message,
    };
    error.path = path;
    error.method = method;
    captureDebugError(error, { path, method });
    throw error;
  }
  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch (err) {
      data = text;
    }
  }
  if (!response.ok) {
    const message = apiErrorMessage(data, response.status);
    const error = new Error(message);
    error.status = response.status;
    error.details = data;
    error.path = path;
    error.method = method;
    error.requestId = response.headers.get("x-fortress-request-id");
    captureDebugError(error, { path, method });
    if (response.status === 401) {
      const authMessage = apiErrorMessage(data, response.status);
      if (!suppressAuthOverlay) {
        if (authMessage.toLowerCase().includes("admin")) {
          showAdminOverlay(authMessage || "Admin session required.");
        } else {
          showAuthOverlay(authMessage);
        }
      }
    }
    throw error;
  }
  return withRequestId ? { ...data, requestId: response.headers.get("x-fortress-request-id") } : data;
}

function setAdminState(payload) {
  state.admin.active = Boolean(payload && payload.active);
  state.admin.username = payload && payload.username ? payload.username : null;
  state.admin.bootstrapRequired = Boolean(payload && payload.bootstrap_required);
  state.admin.tokenSession = Boolean(payload && payload.token_session);
  state.admin.storePath = payload && payload.admin_db ? payload.admin_db : null;
  state.admin.error = payload && payload.error ? payload.error : null;
  if (!state.admin.active) {
    clearSiteHealth();
    closeAdminSecurity();
    closeAdminActivity();
    clearUpgradeHistory();
    clearTerminalRecordings();
    clearPackageInventories();
    clearRecipeViews();
    clearContainerNetwork();
    clearAccountViews();
  }
  if (!state.admin.bootstrapRequired) {
    state.admin.bootstrapNotified = false;
  }
  updateAdminUI();
  updateAuthUI();
}

function updateAdminUI() {
  const locked = !state.admin.active;
  const bootstrap = state.admin.bootstrapRequired;
  const storeHint = state.admin.storePath ? ` (store: ${state.admin.storePath})` : "";
  const hideForTokenGate = bootstrap && !state.admin.tokenSession;
  if (elements.adminOverlay) {
    elements.adminOverlay.hidden = !locked || hideForTokenGate;
  }
  if (elements.adminForm) {
    elements.adminForm.hidden = bootstrap || Boolean(state.admin.error);
  }
  if (elements.adminBootstrapForm) {
    elements.adminBootstrapForm.hidden = !bootstrap || Boolean(state.admin.error);
  }
  if (elements.adminBootstrapButton) {
    elements.adminBootstrapButton.hidden = !bootstrap || !state.admin.active;
  }
  if (elements.adminSubtitle) {
    if (state.admin.error) {
      elements.adminSubtitle.textContent = "UI admin store error.";
    } else {
      elements.adminSubtitle.textContent = bootstrap
        ? "Create the first UI admin for this UI server to continue."
        : "Sign in with a UI admin account to continue.";
    }
  }
  if (!locked && elements.adminMessage) {
    elements.adminMessage.textContent = "";
  }
  if (state.admin.error && elements.adminMessage) {
    elements.adminMessage.textContent = `${state.admin.error}${storeHint ? ` ${storeHint}` : ""}`;
  } else if (bootstrap && elements.adminMessage) {
    elements.adminMessage.textContent = `No UI admin exists for this UI server${storeHint}. Use the form below to create the first UI admin.`;
  }
  if (bootstrap && state.admin.active && !state.admin.bootstrapNotified) {
    state.admin.bootstrapNotified = true;
    logEvent(
      "error",
      `UI admin not initialized${storeHint}. Click "Create admin" in the header to finish setup.`
    );
  }
}

function showAdminOverlay(message) {
  clearSiteHealth();
  if (state.wizard.mode === "site-rollback") {
    closeWizardState();
    renderWizard();
  }
  state.admin.active = false;
  closeAdminSecurity();
  closeAdminActivity();
  clearUpgradeHistory();
  clearTerminalRecordings();
  clearPackageInventories();
  clearRecipeViews();
  clearContainerNetwork();
  clearAccountViews();
  clearMonitoringSnapshot();
  clearRoutingView();
  clearVms();
  clearImagePresetState();
  const msg = (message || "").toLowerCase();
  state.admin.bootstrapRequired = msg.includes("bootstrap");
  updateAdminUI();
  updateAuthUI();
  if (elements.adminMessage && !state.admin.bootstrapRequired && !state.admin.error) {
    elements.adminMessage.textContent = message || "";
  }
}

function closeAdminSecurity() {
  if (elements.adminSecurity.open) {
    elements.adminSecurity.close();
  }
  elements.adminSecurityContent.replaceChildren();
  elements.adminSecurityMessage.textContent = "";
}

function closeAdminActivity() {
  if (elements.adminActivity.open) {
    elements.adminActivity.close();
  }
  elements.adminActivityContent.replaceChildren();
  elements.adminActivityMessage.textContent = "";
}

function renderAdminActivity(sessions, events, auditError) {
  const actionLabels = {
    bootstrap: "Admin setup",
    login: "Sign-in",
    logout: "Sign-out",
    create_user: "Admin added",
    update_user: "Admin updated",
    delete_user: "Admin removed",
    totp_enroll: "Authenticator setup started",
    totp_verify: "Authenticator enabled",
    totp_disable: "Authenticator disabled",
    recovery_codes_rotate: "Recovery codes replaced",
    mfa_reset: "MFA reset",
    revoke_session: "Session sign-out",
    revoke_other_sessions: "Other sessions signed out",
  };
  const origin = ({ ip, user_agent: agent }) => [ip, agent]
    .filter(Boolean).map(escapeHtml).join(" · ");
  const time = (value) => escapeHtml(new Date(value).toLocaleString());
  const sessionRows = sessions.map((session) => `
    <article class="event-item admin-activity-row">
      <strong>${session.current ? "Current session" : "Other session"}</strong>
      <div>Signed in ${time(session.created_at)}</div>
      <div>${session.expires_at ? `Expires ${time(session.expires_at)}` : "No expiry configured"}</div>
      <div>${origin(session)}</div>
      ${session.current ? "" : `
        <details class="admin-session-revoke">
          <summary>Sign out this session</summary>
          <p>This browser will need to sign in again.</p>
          <button class="action danger ghost" type="button" data-revoke-admin-sessions="${escapeHtml(session.reference)}">Confirm sign-out</button>
        </details>`}
    </article>`).join("");
  const eventRows = events.map((event) => `
    <article class="event-item admin-activity-row${event.status === "error" ? " error" : ""}">
      <strong>${escapeHtml(actionLabels[event.action] || "Admin activity")} · ${event.status === "error" ? "Failed" : "Succeeded"}</strong>
      <div>${[event.username, event.actor ? `by ${event.actor}` : null].filter(Boolean).map(escapeHtml).join(" · ")}</div>
      <div>${time(event.timestamp)}${Number.isInteger(event.revoked) ? ` · ${event.revoked} signed out` : ""}</div>
      <div>${origin(event)}</div>
    </article>`).join("");
  const { adminActivityContent } = elements;
  adminActivityContent.innerHTML = `
    <section aria-labelledby="admin-active-sessions">
      <h3 id="admin-active-sessions">Your active sessions</h3>
      ${sessionRows}
      ${sessions.some(({ current }) => !current) ? `
        <details class="event-item admin-session-revoke">
          <summary>Sign out other sessions</summary>
          <p>Other browsers signed in to your admin account will need to sign in again.</p>
          <button class="action danger ghost" type="button" data-revoke-admin-sessions="others">Confirm sign-out</button>
        </details>` : ""}
    </section>
    <section aria-labelledby="admin-recent-events">
      <h3 id="admin-recent-events">Recent admin activity</h3>
      ${auditError ? `<p>${escapeHtml(auditError)}</p><button class="action ghost" data-retry-admin-activity>Retry</button>` :
        eventRows || "<p>No recent activity recorded.</p>"}
    </section>`;
  adminActivityContent.querySelector("[data-retry-admin-activity]")?.addEventListener("click", () => loadAdminActivity());
  const revokeButtons = adminActivityContent.querySelectorAll("[data-revoke-admin-sessions]");
  for (const button of revokeButtons) {
    button.addEventListener("click", async () => {
      const reference = button.dataset.revokeAdminSessions;
      revokeButtons.forEach((control) => { control.disabled = true; });
      elements.adminActivityMessage.textContent = "";
      try {
        const { revoked } = await apiRequest(`/api/admin/sessions/${encodeURIComponent(reference)}`, { method: "DELETE" });
        if (button.isConnected) {
          await loadAdminActivity(`${revoked} other ${revoked === 1 ? "session" : "sessions"} signed out.`);
        }
      } catch (error) {
        if (button.isConnected) {
          if (error.status === 404) {
            await loadAdminActivity(error.message);
            return;
          }
          elements.adminActivityMessage.textContent = error.message;
          revokeButtons.forEach((control) => { control.disabled = false; });
        }
      }
    });
  }
}

async function loadAdminActivity(message = "") {
  const { adminActivityContent, adminActivityMessage } = elements;
  const loading = document.createElement("p");
  loading.textContent = "Loading admin activity…";
  adminActivityContent.replaceChildren(loading);
  adminActivityMessage.textContent = message;
  try {
    const [{ sessions }, audit] = await Promise.all([
      apiRequest("/api/admin/sessions"),
      apiRequest("/api/admin/audit").catch((error) => ({ events: [], error: error.message })),
    ]);
    if (loading.isConnected) {
      renderAdminActivity(sessions, audit.events, audit.error);
      if (message) {
        elements.adminActivity.querySelector("header button").focus();
      }
    }
  } catch (error) {
    if (loading.isConnected) {
      loading.textContent = error.message;
      const retry = document.createElement("button");
      retry.className = "action ghost";
      retry.textContent = "Retry";
      retry.addEventListener("click", () => loadAdminActivity(message));
      loading.after(retry);
    }
  }
}

function renderAdminSecurity(users, { secret, recoveryCodes } = {}) {
  const self = users.find(({ username }) => username === state.admin.username);
  if (!self) {
    elements.adminSecurityContent.textContent = "Admin account unavailable.";
    return;
  }
  const passwordInput = `<label class="auth-label">Your admin password
    <input class="auth-input" name="password" type="password" autocomplete="current-password" required />
  </label>`;
  const codeInput = `<label class="auth-label">Authenticator code
    <input class="auth-input" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6"
           autocomplete="one-time-code" required />
  </label>`;
  const peers = users.filter((user) => user.username !== self.username && user.totp_enabled);
  const available = self.recovery_codes_remaining || 0;
  const peerReset = self.totp_enabled && peers.length ? `
    <form class="auth-form" data-admin-security-action="reset">
      <label class="auth-label">Admin to reset
        <select class="auth-input" name="username" required>
          <option value="">Select an admin</option>
          ${peers.map(({ username }) => `<option value="${escapeHtml(username)}">${escapeHtml(username)}</option>`).join("")}
        </select>
      </label>
      ${passwordInput}
      ${codeInput}
      <p>Reset removes the selected admin’s authenticator and recovery codes and signs them out.</p>
      <button class="action danger ghost" type="submit">Reset selected admin’s MFA</button>
    </form>` : "";
  const recovery = recoveryCodes ? `
    <section class="event-item" aria-label="New recovery codes">
      <p>Save these codes now. Each code can sign in once with your password.</p>
      <div class="admin-recovery-codes">${recoveryCodes.map((code) => `<code>${escapeHtml(code)}</code>`).join("")}</div>
      <button class="action ghost" type="button" data-copy-admin-recovery>Copy recovery codes</button>
    </section>` : "";
  let controls;
  if (secret) {
    controls = `<form class="auth-form" data-admin-security-action="verify">
      <p>Add this setup key to your authenticator as a time-based account.</p>
      <code class="auth-input" data-admin-setup-key>${escapeHtml(secret)}</code>
      ${codeInput}
      <button class="action" type="submit">Enable authenticator</button>
    </form>`;
  } else if (self.totp_enabled) {
    controls = `<form class="auth-form" data-admin-security-action="rotate">
      ${passwordInput}
      ${codeInput}
      <button class="action" type="submit">Replace recovery codes</button>
    </form>
    <form class="auth-form" data-admin-security-action="disable">
      ${codeInput}
      <button class="action danger ghost" type="submit">Disable authenticator and recovery codes</button>
    </form>
    ${available ? `<details class="event-item admin-lost-authenticator">
      <summary>Lost your authenticator?</summary>
      <p>Use your password and an unused recovery code to remove this authenticator and its recovery codes. Then set up a new authenticator.</p>
      <form class="auth-form" data-admin-security-action="recover">
        ${passwordInput}
        <label class="auth-label">Unused recovery code
          <input class="auth-input" name="recovery_code" autocomplete="off" spellcheck="false" maxlength="27" required />
        </label>
        <button class="action danger ghost" type="submit">Remove lost authenticator</button>
      </form>
    </details>` : ""}`;
  } else {
    controls = `<form class="auth-form" data-admin-security-action="enroll">
      <button class="action" type="submit">Set up authenticator</button>
    </form>`;
  }
  elements.adminSecurityContent.innerHTML = `
    <p>${self.totp_enabled ? `Authenticator enabled · ${available} recovery codes remaining` : "Authenticator disabled"}</p>
    ${recovery}${controls}${peerReset}`;
  // Keep the account list with the open dialog, alongside its short-lived form state.
  elements.adminSecurityContent.querySelectorAll("form").forEach((form) => {
    form.addEventListener("submit", (event) => submitAdminSecurity(event, users));
  });
  elements.adminSecurityContent.querySelector("[data-copy-admin-recovery]")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    const copied = await copyTextToClipboard(recoveryCodes.join("\n"), elements.adminSecurityContent);
    if (button.isConnected) {
      elements.adminSecurityMessage.textContent = copied ? "Recovery codes copied." : "Select and copy the codes above.";
    }
  });
}

async function openAdminSecurity() {
  const { adminSecurity, adminSecurityContent, adminSecurityMessage } = elements;
  if (adminSecurity.open) {
    return;
  }
  const loading = document.createElement("p");
  loading.textContent = "Loading admin security…";
  adminSecurityContent.replaceChildren(loading);
  adminSecurity.showModal();
  try {
    const { users } = await apiRequest("/api/admin/users");
    if (loading.isConnected) {
      renderAdminSecurity(users);
    }
  } catch (error) {
    if (loading.isConnected) {
      loading.remove();
      adminSecurityMessage.textContent = error.message;
    }
  }
}

async function submitAdminSecurity(event, users) {
  event.preventDefault();
  const form = event.currentTarget;
  const action = form.dataset.adminSecurityAction;
  const { username, ...proof } = Object.fromEntries(new FormData(form));
  const paths = { enroll: "enroll", verify: "verify", rotate: "recovery-codes", disable: "disable", recover: "disable" };
  const path = action === "reset" ? `/api/admin/users/${encodeURIComponent(username)}/mfa-reset` :
    `/api/admin/totp/${paths[action]}`;
  const button = form.querySelector('button[type="submit"]');
  if (button.disabled) {
    return;
  }
  const buttons = elements.adminSecurityContent.querySelectorAll('form button[type="submit"]');
  buttons.forEach((item) => { item.disabled = true; });
  form.querySelectorAll("input").forEach((input) => { input.value = ""; });
  elements.adminSecurityMessage.textContent = "";
  try {
    const payload = await apiRequest(path, { method: "POST", body: JSON.stringify(proof) });
    if (form.isConnected) {
      const updated = users.map((user) => payload.user?.username === user.username ? payload.user : user);
      renderAdminSecurity(updated, { secret: payload.secret, recoveryCodes: payload.recovery_codes });
      elements.adminSecurityMessage.textContent = payload.message;
      elements.adminSecurityContent.querySelector(action === "enroll" ? "input" : "button")?.focus();
    }
  } catch (error) {
    if (form.isConnected) {
      elements.adminSecurityMessage.textContent = error.message;
      form.querySelector("input")?.focus();
    }
  } finally {
    buttons.forEach((item) => { item.disabled = false; });
  }
}

function setAuthState(payload) {
  const previousInventoryAccess = state.auth.credential?.package_inventory;
  state.auth.active = Boolean(payload && payload.active);
  state.auth.mode = payload && payload.mode ? payload.mode : "none";
  state.auth.session = Boolean(payload && payload.session);
  state.auth.credential = payload?.credential || null;
  if (!state.auth.credential?.can_read_proxy_inventory) clearProxyInventory();
  if (!state.auth.credential?.can_read_shared_mounts) state.sharedMounts = null;
  reconcileAccountViews();
  if (!state.auth.active || state.auth.credential?.package_inventory !== previousInventoryAccess) clearPackageInventories();
  if (!state.auth.credential?.can_read_upgrade_history) clearUpgradeHistory();
  if (!state.auth.credential?.can_read_terminal_recordings) clearTerminalRecordings();
  if (!state.auth.active) {
    clearSiteHealth();
    clearMonitoringSnapshot();
    clearRoutingView();
    clearVms();
    clearImagePresetState();
    state.tokenInventory = null;
    clearRecipeViews();
    clearContainerNetwork();
    clearAccountViews();
    state.containerBackups.clear();
    stopImageCatalogRefreshLoop();
  }
  updateAuthUI();
}

function updateAuthUI() {
  const locked = state.auth.mode === "none";
  const allowTokenGate = state.admin.bootstrapRequired;
  if (elements.authOverlay) {
    elements.authOverlay.hidden = !locked || (!state.admin.active && !allowTokenGate);
  }
  if (elements.logoutButton) {
    elements.logoutButton.hidden = !state.auth.session;
  }
  if (!locked && elements.authMessage) {
    elements.authMessage.textContent = "";
  }
  if (locked && elements.authMessage && state.admin.active && !elements.authMessage.textContent) {
    elements.authMessage.textContent =
      "No delegated token yet. Ask an API user administrator to issue one with read_status, or configure FORTRESS_UI_API_KEY / FORTRESS_UI_USER_TOKEN for the UI.";
  }
}

function showAuthOverlay(message) {
  clearSiteHealth();
  disconnectTerminalSession({ log: false, disposeTerm: true, detachNode: true }).catch(() => {});
  state.auth.active = false;
  state.auth.mode = "none";
  state.auth.session = false;
  state.auth.credential = null;
  clearUpgradeHistory();
  clearTerminalRecordings();
  clearPackageInventories();
  clearRecipeViews();
  clearContainerNetwork();
  clearAccountViews();
  clearMonitoringSnapshot();
  clearRoutingView();
  clearVms();
  clearImagePresetState();
  state.tokenInventory = null;
  state.containerBackups.clear();
  if (["container-restore", "site-rollback"].includes(state.wizard.mode)) {
    closeWizardState();
    renderWizard();
  }
  stopImageCatalogRefreshLoop();
  updateAuthUI();
  if (elements.authMessage) {
    elements.authMessage.textContent = message || "";
  }
}

function stopImageCatalogRefreshLoop() {
  if (imageCatalogRefreshTimer) {
    window.clearInterval(imageCatalogRefreshTimer);
    imageCatalogRefreshTimer = null;
  }
}

function startImageCatalogRefreshLoop() {
  stopImageCatalogRefreshLoop();
  if (!state.auth.active) {
    return;
  }
  loadPopularImages({ background: true, suppressAuthOverlay: true }).catch(() => {});
  imageCatalogRefreshTimer = window.setInterval(() => {
    if (!state.auth.active) {
      stopImageCatalogRefreshLoop();
      return;
    }
    loadPopularImages({ background: true, suppressAuthOverlay: true }).catch(() => {});
  }, IMAGE_CATALOG_REFRESH_INTERVAL_MS);
}

async function refreshAdminSession() {
  const payload = await apiRequest("/api/admin/session", { method: "GET" });
  setAdminState(payload);
  return payload;
}

async function refreshSession() {
  const payload = await apiRequest("/api/session", { method: "GET" });
  setAuthState(payload);
  return payload;
}

async function handleAdminLogin(event) {
  event.preventDefault();
  if (state.admin.bootstrapRequired) {
    if (elements.adminMessage) {
      elements.adminMessage.textContent = "Admin bootstrap required. Use the Create admin form below.";
    }
    return;
  }
  if (!elements.adminUsername || !elements.adminPassword) {
    return;
  }
  const username = elements.adminUsername.value.trim();
  const password = elements.adminPassword.value;
  const code = elements.adminTotp ? elements.adminTotp.value.trim() : "";
  if (!username || !password) {
    if (elements.adminMessage) {
      elements.adminMessage.textContent = "Username and password are required.";
    }
    return;
  }
  if (elements.adminMessage) {
    elements.adminMessage.textContent = "Authenticating...";
  }
  try {
    const body = { username, password };
    if (code) {
      const field = /^[0-9a-f]{24}$/i.test(code.replaceAll("-", "")) ? "recovery_code" : "totp";
      body[field] = code;
    }
    await apiRequest("/api/admin/login", {
      method: "POST",
      body: JSON.stringify(body),
    });
    elements.adminPassword.value = "";
    if (elements.adminTotp) {
      elements.adminTotp.value = "";
    }
    await refreshAdminSession();
    if (state.admin.active) {
      await refreshSession();
      if (state.auth.active) {
        await loadGraph();
      }
    }
  } catch (err) {
    if (elements.adminMessage) {
      elements.adminMessage.textContent = err.message || "Authentication failed.";
    }
  }
}

async function handleAdminBootstrap(event) {
  event.preventDefault();
  if (!elements.adminBootstrapUsername || !elements.adminBootstrapPassword || !elements.adminBootstrapConfirm) {
    return;
  }
  const username = elements.adminBootstrapUsername.value.trim();
  const password = elements.adminBootstrapPassword.value;
  const confirm = elements.adminBootstrapConfirm.value;
  if (!username || !password) {
    if (elements.adminMessage) {
      elements.adminMessage.textContent = "Username and password are required.";
    }
    return;
  }
  if (password !== confirm) {
    if (elements.adminMessage) {
      elements.adminMessage.textContent = "Passwords do not match.";
    }
    return;
  }
  if (elements.adminMessage) {
    elements.adminMessage.textContent = "Creating admin account...";
  }
  try {
    await apiRequest("/api/admin/bootstrap", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    await apiRequest("/api/admin/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    elements.adminBootstrapUsername.value = "";
    elements.adminBootstrapPassword.value = "";
    elements.adminBootstrapConfirm.value = "";
    await refreshAdminSession();
    if (state.admin.active) {
      await refreshSession();
      if (state.auth.active) {
        await loadGraph();
      }
    }
  } catch (err) {
    if (elements.adminMessage) {
      elements.adminMessage.textContent = err.message || "Admin bootstrap failed.";
    }
  }
}

async function handleLogin(event) {
  event.preventDefault();
  if (!elements.authToken) {
    return;
  }
  const token = elements.authToken.value.trim();
  if (!token) {
    if (elements.authMessage) {
      elements.authMessage.textContent = "Token is required.";
    }
    return;
  }
  if (elements.authMessage) {
    elements.authMessage.textContent = "Authenticating...";
  }
  try {
    await apiRequest("/api/session", {
      method: "POST",
      body: JSON.stringify({ user_token: token }),
    });
    elements.authToken.value = "";
    await refreshAdminSession();
    await refreshSession();
    if (state.auth.active) {
      await loadGraph();
    }
  } catch (err) {
    if (elements.authMessage) {
      elements.authMessage.textContent = err.message || "Authentication failed.";
    }
  }
}

async function handleLogout() {
  clearSiteHealth();
  closeAdminSecurity();
  closeAdminActivity();
  clearUpgradeHistory();
  clearTerminalRecordings();
  clearPackageInventories();
  clearRecipeViews();
  clearContainerNetwork();
  clearAccountViews();
  clearMonitoringSnapshot();
  clearRoutingView();
  clearVms();
  clearImagePresetState();
  stopImageCatalogRefreshLoop();
  await disconnectTerminalSession({ log: false, disposeTerm: true, detachNode: true });
  try {
    await apiRequest("/api/session", { method: "DELETE" });
    await apiRequest("/api/admin/logout", { method: "POST" });
  } catch (err) {
    logEvent("error", err.message || "Failed to sign out");
  }
  await refreshSession();
  await refreshAdminSession();
  if (state.auth.mode === "none") {
    showAuthOverlay("Session cleared. Enter a delegated token.");
  }
}

function clearContainerNetwork() {
  state.networkReceipts.clear();
  state.sharedMounts = null;
  clearProxyInventory();
  if (state.wizard.mode === "network") {
    closeWizardState();
    renderWizard();
  }
  if (isContainerNetworkNode(getNode(state.selectedId))) refreshSelectedLeafHome();
}

function clearAccountViews() {
  state.accountInventory = null;
  state.accountReceipt = null;
  if (state.wizard.mode === "accounts") {
    closeWizardState();
    renderWizard();
  }
  if (isContainerAccountsNode(getNode(state.selectedId))) refreshSelectedLeafHome();
}

function reconcileAccountViews(visibleContainers) {
  const credential = state.auth.active ? state.auth.credential : null;
  const hidden = (target) => visibleContainers && !visibleContainers.has(target);
  if (!credential?.can_read_container_accounts || hidden(state.accountInventory?.target)) state.accountInventory = null;
  if (!credential?.can_manage_container_accounts || hidden(state.accountReceipt?.target)) state.accountReceipt = null;
  if (state.wizard.mode === "accounts" &&
      (!credential?.can_manage_container_accounts || hidden(state.wizard.context.container))) {
    closeWizardState();
    renderWizard();
  }
  if (isContainerAccountsNode(getNode(state.selectedId))) refreshSelectedLeafHome();
}

async function loadAccountInventory(target) {
  if (!target || !state.auth.active || !state.auth.credential?.can_read_container_accounts) return;
  const view = { target, loading: true };
  state.accountInventory = view;
  const isSelected = () => getNode(state.selectedId)?.id === `container:${target}:container-accounts`;
  if (isSelected()) refreshSelectedLeafHome();
  try {
    view.data = await apiRequest(`/api/containers/${encodeURIComponent(target)}/accounts`, { withRequestId: true });
    view.requestId = view.data.requestId;
  } catch (err) {
    view.error = err.message || "Could not read the container accounts.";
    view.requestId = err.requestId;
  } finally {
    view.loading = false;
    if (state.accountInventory === view && isSelected()) refreshSelectedLeafHome();
  }
}

function clearProxyInventory() {
  if (!state.proxyInventory) return;
  state.proxyInventory = null;
  if (state.selectedId?.endsWith(":container-network")) refreshSelectedLeafHome();
}

async function loadProxyInventory(target) {
  if (!target || !state.auth.active || !state.auth.credential?.can_read_proxy_inventory) return;
  const view = { target, loading: true };
  state.proxyInventory = view;
  const isSelected = () => proxyInventoryTarget(getNode(state.selectedId)) === target;
  if (isSelected()) refreshSelectedLeafHome();
  try {
    view.data = await apiRequest(`/api/containers/${encodeURIComponent(target)}/proxies`, { withRequestId: true });
    view.requestId = view.data.requestId;
  } catch (err) {
    view.error = err.message || "Could not read proxy devices.";
    view.requestId = err.requestId;
  } finally {
    view.loading = false;
    if (state.proxyInventory === view && isSelected()) refreshSelectedLeafHome();
  }
}

async function loadSharedMounts(target) {
  if (!target || !state.auth.active || !state.auth.credential?.can_read_shared_mounts) return;
  const view = { target, loading: true };
  state.sharedMounts = view;
  const isSelected = () => sharedMountTarget(getNode(state.selectedId)) === target;
  if (isSelected()) refreshSelectedLeafHome();
  try {
    view.data = await apiRequest(`/api/containers/${encodeURIComponent(target)}/mounts`, { withRequestId: true });
    view.requestId = view.data.requestId;
  } catch (err) {
    view.error = err.message || "Could not read the shared mounts.";
    view.requestId = err.requestId;
  } finally {
    view.loading = false;
    if (state.sharedMounts === view && isSelected()) refreshSelectedLeafHome();
  }
}

async function ensureRecipe(recipe) {
  if (!recipe) {
    throw new Error("Missing recipe definition");
  }
  try {
    await apiRequest(`/api/recipes/${recipe.name}`);
    return false;
  } catch (err) {
    if (err.status === 404) {
      await apiRequest("/api/recipes", {
        method: "POST",
        body: JSON.stringify(recipe),
      });
      return true;
    }
    throw err;
  }
}

function buildRecipeRequest(recipeName, containerName, parameters, options = {}) {
  return {
    recipe_name: recipeName,
    container_name: containerName || options.container_name || undefined,
    parameters: parameters || options.parameters || undefined,
    include_dependencies:
      options.include_dependencies !== undefined ? options.include_dependencies : true,
    update_index: options.update_index !== undefined ? options.update_index : true,
    dry_run: Boolean(options.dry_run),
    probe_services: options.probe_services !== undefined ? options.probe_services : true,
  };
}

async function applyRecipe(recipeName, containerName, parameters, options = {}) {
  const payload = buildRecipeRequest(recipeName, containerName, parameters, options);
  return apiRequest("/api/recipes/apply", {
    method: "POST",
    body: JSON.stringify(payload),
    withRequestId: true,
  });
}

async function reviewContainerRecipe(container) {
  const recipe = state.wizard.recipe;
  const ownsReview = () => state.wizard.mode === "recipe-apply" && state.wizard.recipe === recipe;
  state.wizard.busy = true;
  state.wizard.error = null;
  renderWizard();
  try {
    if (!recipe.name) throw new Error("Select a recipe to preview its plan.");
    const payload = buildRecipeRequest(recipe.name, container, parseParametersInput(recipe.parameters), {
      ...recipe, dry_run: true, probe_services: false,
    });
    const response = await apiRequest("/api/recipes/plan", {
      method: "POST", body: JSON.stringify(payload), withRequestId: true,
    });
    if (!ownsReview()) return;
    if (!Array.isArray(response?.plan) || !response.plan.length) throw new Error("The recipe API returned an empty plan.");
    recipe.review = { plan: response.plan, requestId: response.requestId };
    setWizardStep(2);
  } catch (err) {
    if (ownsReview()) state.wizard.error = err.message || "Could not preview the recipe plan";
  } finally {
    if (ownsReview()) {
      state.wizard.busy = false;
      renderWizard();
    }
  }
}

async function installRecipe(recipeName, containerName, parameters) {
  const recipe = RECIPE_CATALOG[recipeName];
  await ensureRecipe(recipe);
  return applyRecipe(recipeName, containerName, parameters);
}

async function installLampStack(containerName) {
  for (const dependency of LAMP_STACK_DEPENDENCIES) {
    await ensureRecipe(RECIPE_CATALOG[dependency]);
  }
  await ensureRecipe(RECIPE_CATALOG[LAMP_STACK_NAME]);
  return applyRecipe(LAMP_STACK_NAME, containerName);
}

function buildSystemUpgradePayload(upgradeState, dryRun = false) {
  return {
    update_packages: Boolean(upgradeState.update_packages),
    full_upgrade: Boolean(upgradeState.update_packages && upgradeState.full_upgrade),
    apply_migrations: Boolean(upgradeState.apply_migrations),
    dry_run: Boolean(dryRun),
  };
}

async function fetchSystemUpgradePreflight(upgradeState) {
  const payload = buildSystemUpgradePayload(upgradeState, true);
  const [preflight, migrationStatusPayload, backupPayload] = await Promise.all([
    apiRequest("/api/system/upgrade", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
    apiRequest("/api/migrations/status").catch(() => null),
    apiRequest("/api/backup/list").catch(() => ({ backups: [] })),
  ]);
  const migrationStatus =
    migrationStatusPayload && typeof migrationStatusPayload === "object" ? migrationStatusPayload : null;
  const backups =
    backupPayload && Array.isArray(backupPayload.backups) ? backupPayload.backups : [];
  return { preflight, migrationStatus, backups };
}

async function runSystemUpgradePreflight(nextStep = 1) {
  const upgrade = state.wizard.upgrade;
  const isCurrentUpgrade = () => state.wizard.mode === "system-upgrade" && state.wizard.upgrade === upgrade;
  state.wizard.busy = true;
  state.wizard.error = null;
  state.wizard.maxStep = 0;
  renderWizard();
  try {
    const preflightData = await fetchSystemUpgradePreflight(upgrade);
    if (!isCurrentUpgrade()) {
      return;
    }
    const timestamp = new Date().toISOString();
    upgrade.preflight = preflightData.preflight;
    upgrade.migration_status = preflightData.migrationStatus;
    upgrade.backups = preflightData.backups;
    upgrade.preflight_at = timestamp;
    upgrade.backup_confirmation = false;
    state.systemUpgrade.lastPreflight = {
      at: timestamp,
      options: buildSystemUpgradePayload(upgrade, true),
      preflight: preflightData.preflight,
      migration_status: preflightData.migrationStatus,
      backups: preflightData.backups,
    };
    const migrationPlan =
      preflightData.preflight && Array.isArray(preflightData.preflight.migrations)
        ? preflightData.preflight.migrations
        : [];
    logEvent(
      "success",
      `Upgrade preflight ready (${migrationPlan.length} migration changes, ${preflightData.backups.length} backups listed)`
    );
    setWizardStep(nextStep);
    renderPreview();
  } catch (err) {
    if (isCurrentUpgrade()) {
      state.wizard.error = err.message || "Upgrade preflight failed";
    }
  } finally {
    if (state.systemUpgrade.history && state.selectedId === "settings") void loadUpgradeHistory();
    if (isCurrentUpgrade()) {
      state.wizard.busy = false;
      renderWizard();
    }
  }
}

function clearUpgradeHistory() {
  if (!state.systemUpgrade.history) return;
  state.systemUpgrade.history = null;
  if (state.selectedId === "settings") renderGrid();
}

function clearPackageInventories() {
  if (!state.packageInventories.size) return;
  state.packageInventories.clear();
  if (packageInventoryTarget(getNode(state.selectedId)) !== null) renderGrid();
}

async function loadPackageInventory(target, search, offset = 0) {
  if (target === null) return;
  const view = { search, draft: search, offset, loading: true };
  state.packageInventories.set(target, view);
  const isSelected = () => packageInventoryTarget(getNode(state.selectedId)) === target;
  const query = new URLSearchParams({ search, offset, limit: PACKAGE_INVENTORY_PAGE_SIZE });
  if (target) query.set("container_name", target);
  if (isSelected()) renderGrid();
  try {
    view.data = await apiRequest(`/api/packages/installed?${query}`);
  } catch (err) {
    view.error = err.message || "Could not load installed packages";
  } finally {
    view.loading = false;
    if (state.packageInventories.get(target) === view && isSelected()) renderGrid();
  }
}

function refreshLoadedPackageInventory(target) {
  const view = state.packageInventories.get(target);
  if (!view?.data) return;
  if (packageInventoryTarget(getNode(state.selectedId)) === target) {
    void loadPackageInventory(target, view.search);
  } else {
    state.packageInventories.delete(target);
  }
}

async function loadUpgradeHistory() {
  if (!state.auth.credential?.can_read_upgrade_history) return;
  const history = { loading: true, entries: null, error: null };
  state.systemUpgrade.history = history;
  if (state.selectedId === "settings") renderGrid();
  try {
    const payload = await apiRequest("/api/system/upgrade/history");
    history.entries = payload.entries;
  } catch (err) {
    history.error = err.message || "System upgrade history is unavailable";
  } finally {
    history.loading = false;
    if (state.systemUpgrade.history === history && state.selectedId === "settings") renderGrid();
  }
}

async function checkForUpdateAndReload(options = {}) {
  const payload = {
    apply_migrations: options.applyMigrations !== false,
    restart_mode: options.restartMode || "auto",
    auto_stash: options.autoStash !== false,
  };
  return apiRequest("/api/system/update-reload", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

async function probeContainerServices(containerName, options = {}) {
  const response = await apiRequest(`/api/containers/${containerName}/probe`, {
    method: "POST",
    body: JSON.stringify({
      services: SERVICE_PROBE_LIST,
      update_labels: options.updateLabels !== false,
    }),
  });
  state.probedContainers.add(containerName);
  if (options.log) {
    logEvent("success", `Service probe updated for ${containerName}`);
  }
  return response;
}

async function autoProbeContainers() {
  if (state.probeInFlight) {
    return;
  }
  const targets = state.containers.filter(
    (container) =>
      container.stack === "lamp" &&
      (!Array.isArray(container.services) || container.services.length === 0) &&
      !state.probedContainers.has(container.name)
  );
  if (!targets.length) {
    return;
  }
  state.probeInFlight = true;
  for (const container of targets) {
    try {
      await probeContainerServices(container.name, { updateLabels: true, log: false });
      state.probedContainers.add(container.name);
    } catch (err) {
      state.probedContainers.add(container.name);
    }
  }
  state.probeInFlight = false;
  await loadGraph({ skipProbe: true });
}

function clearImagePresetState(error = null) {
  window.clearTimeout(state.images.refreshCheck);
  state.images.refreshCheck = null;
  state.images.popular = [];
  state.images.publicIndex = null;
  state.images.requestId = null;
  state.images.remotes = [];
  state.images.remoteFilter = "all";
  state.images.latest = null;
  state.images.error = error;
  state.images.refreshedAt = null;
  state.images.presets = null;
  state.images.canManagePresets = false;
  state.images.presetEditor = { name: "", label: "", busy: false, message: "", error: false };
  state.images.request = null;
  state.images.loading = false;
  if (state.wizard.mode === "create-container") {
    closeWizardState();
    resetCreateWizard();
    renderWizard();
  }
  renderImageCatalog();
  if (state.selectedId === "settings") refreshSelectedLeafHome();
}

async function saveImagePreset(name, label, remove = false) {
  const editor = state.images.presetEditor;
  if (editor.busy) return;
  editor.busy = true;
  editor.message = "";
  refreshSelectedLeafHome();
  try {
    const path = remove ? "/api/containers/images/popular/remove" : "/api/containers/images/popular";
    const payload = await apiRequest(path, { method: "POST", body: JSON.stringify({ name, label }) });
    if (state.images.presetEditor !== editor) return;
    Object.assign(editor, { name: "", label: "", message: payload.message, error: false });
    await loadPopularImages();
  } catch (err) {
    editor.message = err.message;
    editor.error = true;
  } finally {
    editor.busy = false;
    if (state.images.presetEditor === editor) refreshSelectedLeafHome();
  }
}

async function loadPopularImages(options = {}) {
  const background = Boolean(options.background);
  if (background && state.images.request) return;
  window.clearTimeout(state.images.refreshCheck);
  state.images.refreshCheck = null;
  const request = {};
  state.images.request = request;
  if (!background) {
    state.images.loading = true;
    state.images.error = null;
    renderImageCatalog();
    renderWizard();
  }
  try {
    const payload = await apiRequest("/api/containers/images/popular", {
      withRequestId: true,
      suppressAuthOverlay: options.suppressAuthOverlay === true,
    });
    if (state.images.request !== request) return;
    state.images.publicIndex = payload.public_index || null;
    state.images.requestId = payload.requestId;
    if (payload.public_index?.refreshing === true && !options.followUp) {
      state.images.refreshCheck = window.setTimeout(() => {
        if (state.auth.active && !state.wizard.active) {
          loadPopularImages({ background: true, suppressAuthOverlay: true, followUp: true }).catch(() => {});
        }
      }, 5000);
    }
    state.images.popular = Array.isArray(payload.images) ? payload.images : [];
    state.images.presets = Array.isArray(payload.presets) ? payload.presets : null;
    state.images.canManagePresets = payload.can_manage_presets === true;
    state.images.remotes = Array.isArray(payload.remotes) ? payload.remotes : [];
    state.images.latest = payload.latest || null;
    state.images.refreshedAt = payload && payload.refreshed_at ? payload.refreshed_at : new Date().toISOString();
    state.images.error = null;
    if (state.wizard.active && state.wizard.mode === "create-container") {
      const preferred = state.images.popular[0]
        ? state.images.popular[0].resolved_name || state.images.popular[0].name
        : state.images.latest && state.images.latest.ubuntu_lts
        ? state.images.latest.ubuntu_lts
        : "ubuntu:lts";
      if (!state.wizard.form.distro || state.wizard.form.distro === "ubuntu:lts") {
        state.wizard.form.distro = preferred;
      }
    }
    if (options.log) {
      logEvent("success", "Image catalog refreshed");
    }
  } catch (err) {
    if (state.images.request !== request) return;
    const message = err.message || "Failed to load image catalog";
    const error = err.requestId ? `${message} · Request ID ${err.requestId}` : message;
    if (err.status === 401 || err.status === 403) {
      if (!options.log && state.wizard.mode === "create-container") logEvent("error", error);
      clearImagePresetState(error);
    } else {
      state.images.publicIndex = null;
      state.images.error = error;
    }
    if (options.log) logEvent("error", error);
  } finally {
    if (state.images.request === request) {
      state.images.request = null;
      state.images.loading = false;
      renderImageCatalog();
      renderWizard();
      refreshSelectedLeafHome();
    }
  }
}

async function loadRoutes(options = {}) {
  const request = {};
  state.routingRequest = request;
  state.routesLoading = true;
  renderPreview();
  try {
    const payload = await apiRequest("/api/routing");
    if (state.routingRequest !== request) return state.routes;
    state.routes = payload && Array.isArray(payload.routes) ? payload.routes : [];
    state.scheduledRoutingRefresh = payload?.scheduled_refresh || null;
    if (options.log) {
      logEvent("success", "Routes refreshed");
    }
    return state.routes;
  } catch (err) {
    if (state.routingRequest === request) {
      state.routes = [];
      state.scheduledRoutingRefresh = null;
    }
    logEvent("error", err.message || "Failed to load routes");
    throw err;
  } finally {
    if (state.routingRequest === request) {
      state.routingRequest = null;
      state.routesLoading = false;
      renderPreview();
      refreshSelectedLeafHome();
    }
  }
}

function clearRoutingView() {
  state.routingRequest = null;
  state.routesLoading = false;
  state.routes = [];
  state.scheduledRoutingRefresh = null;
}

async function refreshRoute(domain) {
  const path = domain ? `/api/routing/refresh?domain=${encodeURIComponent(domain)}` : "/api/routing/refresh";
  const response = await apiRequest(path, { method: "POST" });
  logEvent("success", response.message || (domain ? `Route refreshed for ${domain}` : "Routes refreshed"));
  await loadRoutes();
  return response;
}

async function deleteRoute(domain) {
  const response = await apiRequest(`/api/routing/${encodeURIComponent(domain)}`, { method: "DELETE" });
  logEvent("success", response.message || `Route removed for ${domain}`);
  await loadRoutes();
  return response;
}

async function loadRecipes(options = {}) {
  const session = state.containerRecipeCatalogs;
  state.recipesLoading = true;
  renderPreview();
  try {
    const payload = await apiRequest("/api/recipes");
    if (state.containerRecipeCatalogs !== session) return [];
    state.recipes = payload && Array.isArray(payload.recipes) ? payload.recipes : [];
    if (options.log) {
      logEvent("success", "Recipes refreshed");
    }
    return state.recipes;
  } catch (err) {
    if (state.containerRecipeCatalogs !== session) return [];
    logEvent("error", err.message || "Failed to load recipes");
    throw err;
  } finally {
    if (state.containerRecipeCatalogs === session) {
      state.recipesLoading = false;
      renderPreview();
      refreshSelectedLeafHome();
    }
  }
}

function clearRecipeViews() {
  state.recipes = [];
  state.recipesLoading = false;
  state.containerRecipeCatalogs = new Map();
  state.recipeHealthHistory.clear();
  state.recipeHealthHistoryErrors.clear();
  state.recipeHealthHistoryLoading.clear();
  state.recipeReports.clear();
  state.recipeReportOrder = [];
  if (state.wizard.mode === "recipe-apply") {
    closeWizardState();
    renderWizard();
  }
  const selected = state.selectedId || "";
  if (selected === "recipes" || selected.endsWith(":container-recipes")) {
    renderGrid();
    renderPreview();
  }
}

async function loadContainerRecipes(container) {
  const view = { recipes: [], canApply: false, loading: true, error: null };
  state.containerRecipeCatalogs.set(container, view);
  const isCurrent = () => state.containerRecipeCatalogs.get(container) === view;
  refreshSelectedLeafHome();
  try {
    const payload = await apiRequest(`/api/recipes?container_name=${encodeURIComponent(container)}`);
    if (!Array.isArray(payload?.recipes)) throw new Error("The recipe API returned an invalid catalog.");
    view.recipes = payload.recipes;
    view.canApply = payload.can_apply !== false;
  } catch (err) {
    view.error = err.message || "Failed to load recipes";
  } finally {
    view.loading = false;
    if (isCurrent()) refreshSelectedLeafHome();
  }
  return isCurrent() ? view : null;
}

async function loadRecipeViews(container, options = {}) {
  if (container) {
    const catalog = await loadContainerRecipes(container);
    if (!catalog?.canApply) return;
  } else {
    await loadRecipes(options);
  }
  await loadRecipeHealthHistory(container, { silent: true });
}

async function loadRecipeHealthHistory(containerName = "", options = {}) {
  const normalizedContainer = String(containerName || "").trim();
  const key = recipeHealthHistoryKey(normalizedContainer);
  const request = {};
  state.recipeHealthHistoryLoading.set(key, request);
  state.recipeHealthHistoryErrors.delete(key);
  const isCurrent = () => state.recipeHealthHistoryLoading.get(key) === request;
  if (!options.silent) {
    renderPreview();
  }
  try {
    const params = new URLSearchParams();
    if (normalizedContainer) {
      params.set("container_name", normalizedContainer);
    }
    if (options.recipeName) {
      params.set("recipe_name", String(options.recipeName));
    }
    if (options.limit !== undefined && options.limit !== null) {
      params.set("limit", String(options.limit));
    }
    const qs = params.toString();
    const payload = await apiRequest(`/api/recipes/health-history${qs ? `?${qs}` : ""}`);
    if (!isCurrent()) return null;
    state.recipeHealthHistory.set(key, payload || {});
    if (options.log) {
      const runs = payload && payload.trend && payload.trend.runs ? payload.trend.runs : 0;
      logEvent("success", `Recipe health history refreshed (${runs} runs)`);
    }
    return payload || {};
  } catch (err) {
    if (!isCurrent()) return null;
    state.recipeHealthHistoryErrors.set(key, err.message || "Failed to load recipe health history");
    if (!options.silent) {
      logEvent("error", err.message || "Failed to load recipe health history");
    }
    return null;
  } finally {
    if (isCurrent()) {
      state.recipeHealthHistoryLoading.delete(key);
      renderPreview();
      refreshSelectedLeafHome();
    }
  }
}

async function seedRecipes(overwrite = false) {
  const response = await apiRequest("/api/recipes/seed", {
    method: "POST",
    body: JSON.stringify({ bundle: "lamp", overwrite }),
  });
  logEvent("success", response.message || "Recipes seeded");
  await loadRecipes();
  return response;
}

function clearMonitoringSnapshot() {
  if (!state.monitoring && !state.monitoringRequest) return;
  state.monitoring = null;
  state.monitoringRequest = null;
  if (state.selectedId === "monitoring") {
    renderPreview();
    refreshSelectedLeafHome();
  }
}

async function loadMonitoring(options = {}) {
  const request = {};
  state.monitoringRequest = request;
  renderPreview();
  try {
    const payload = await apiRequest("/api/monitoring/resources?include_history=1&history_samples=24");
    if (state.monitoringRequest !== request) return null;
    state.monitoring = payload ? normalizeMonitoringSnapshot(payload) : null;
    if (options.log) {
      logEvent("success", "Monitoring snapshot refreshed");
    }
    return state.monitoring;
  } catch (err) {
    if (state.monitoringRequest !== request) return null;
    logEvent("error", err.message || "Failed to load monitoring");
    throw err;
  } finally {
    if (state.monitoringRequest === request) {
      state.monitoringRequest = null;
      renderPreview();
      refreshSelectedLeafHome();
    }
  }
}

async function loadFirewall(options = {}) {
  state.firewallLoading = true;
  state.firewall.connlimit = null;
  state.firewallPreviousRules = Array.isArray(state.firewall.rules) ? state.firewall.rules.slice() : [];
  renderPreview();
  try {
    const statusPayload = await apiRequest("/api/firewall/status");
    const rulesPayload = await apiRequest("/api/firewall/rules");
    const diffPayload = await apiRequest("/api/firewall/rules/diff", {
      method: "POST",
      body: JSON.stringify({ baseline: state.firewallPreviousRules }),
    });
    state.firewall = {
      backend: statusPayload.backend || null,
      active: statusPayload.active,
      connlimit: statusPayload.connlimit,
      rules: (rulesPayload && rulesPayload.rules) || [],
      added: diffPayload.added || [],
      removed: diffPayload.removed || [],
    };
    if (options.log) {
      logEvent("success", "Firewall status refreshed");
    }
    return state.firewall;
  } catch (err) {
    logEvent("error", err.message || "Failed to load firewall");
    throw err;
  } finally {
    state.firewallLoading = false;
    renderPreview();
    refreshSelectedLeafHome();
  }
}

function clearVms() {
  state.vms = [];
  state.vmListRequest = null;
  state.vmCanManage = false;
  state.vmsLoading = false;
  state.vmReceipts = new Map();
}

async function loadVms(options = {}) {
  const request = {};
  state.vmListRequest = request;
  state.vmsLoading = true;
  renderPreview();
  try {
    const payload = await apiRequest("/api/vms?include_validation=true");
    if (state.vmListRequest !== request) return [];
    state.vms = Array.isArray(payload?.vms) ? payload.vms : [];
    state.vmCanManage = payload?.can_manage === true;
    if (options.log) logEvent("success", "VMs refreshed");
    return state.vms;
  } catch (err) {
    if (state.vmListRequest === request) {
      clearVms();
      renderPreview();
      refreshSelectedLeafHome();
      logEvent("error", err.message || "Failed to load VMs");
    }
    throw err;
  } finally {
    if (state.vmListRequest === request) {
      state.vmsLoading = false;
      renderPreview();
      refreshSelectedLeafHome();
    }
  }
}

async function vmAction(name, actionId) {
  const useIso = actionId === "vm-start-iso";
  const action = actionId === "vm-status" ? "status" : actionId === "vm-stop" ? "stop" : "start";
  if (useIso && !window.confirm(`Boot ${name} from its configured ISO? The installer can overwrite the VM disk.`)) return;
  if (action === "stop" && !window.confirm(`Stop ${name}? Unsaved guest data may be lost.`)) return;
  const receipts = state.vmReceipts;
  const options = { withRequestId: true };
  if (action !== "status") {
    options.method = "POST";
    options.body = JSON.stringify(action === "start" ? { use_iso: useIso } : {});
  }
  try {
    const response = await apiRequest(`/api/vms/${encodeURIComponent(name)}/${action}`, options);
    if (state.vmReceipts !== receipts) return;
    const message = action === "status" ? `Status for ${name}: ${response.state}` : response.message || `VM ${action}: ${name}`;
    receipts.set(name, response.requestId ? `${message} · Request ID ${response.requestId}` : message);
    logEvent("success", message);
  } catch (err) {
    if (state.vmReceipts === receipts) {
      receipts.set(name, err.requestId ? `${err.message} · Request ID ${err.requestId}` : err.message);
      renderPreview();
      refreshSelectedLeafHome();
    }
    throw err;
  }
  await loadVms();
}

function clearSiteHealth() {
  if (!state.siteHealth.size) return;
  state.siteHealth = new Map();
  renderPreview();
  refreshSelectedLeafHome();
}

async function checkSiteHealth(siteId) {
  if (!state.auth.active || !state.sites.some((site) => (site.id || site.name) === siteId)) return;
  const receipts = state.siteHealth;
  if (receipts.get(siteId)?.loading) return;
  const pending = { loading: true };
  receipts.set(siteId, pending);
  renderPreview();
  refreshSelectedLeafHome();
  const current = () => state.siteHealth === receipts && receipts.get(siteId) === pending;
  try {
    const response = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/health`, { withRequestId: true });
    if (!current()) return;
    const checks = Array.isArray(response.checks)
      ? response.checks.filter((check) => check && typeof check.check === "string")
      : [];
    receipts.set(siteId, checks.length
      ? { status: response.status, checks, requestId: response.requestId }
      : { unavailable: "No health results returned. Try again.", requestId: response.requestId });
  } catch (error) {
    if (!current()) return;
    const unavailable = [403, 404].includes(error.status)
      ? "Health check isn’t available for this site."
      : "Could not check site health. Try again.";
    receipts.set(siteId, { unavailable, requestId: error.requestId });
  }
  renderPreview();
  refreshSelectedLeafHome();
}

async function resolveSiteRecovery(siteId, operationId, action) {
  if (!siteId || !operationId || state.siteRecoveryBusy.has(siteId)) return;
  const prompt = action === "restore"
    ? `Restore ${siteId} to the version saved before the unfinished change? Files and database changes made since then will be lost.`
    : `Keep the current files and database for ${siteId}? The saved previous version will be deleted.`;
  if (!window.confirm(prompt)) return;
  const refresh = () => {
    renderPreview();
    refreshSelectedLeafHome();
  };
  state.siteRecoveryBusy.add(siteId);
  refresh();
  try {
    const response = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/recovery`, {
      method: "POST",
      body: JSON.stringify({ operation_id: operationId, action }),
      withRequestId: true,
    });
    const incomplete = response.staging_removed === false || response.restart?.failed?.length;
    const notes = [`${siteId}: ${response.message}`];
    if (response.staging_removed === false) notes.push(`Saved files remain in the container at ${response.staging_path}`);
    if (response.restart?.failed?.length) notes.push(`Restart failed for ${response.restart.failed.join(", ")}`);
    if (response.requestId) notes.push(`Request ID ${response.requestId}`);
    logEvent(incomplete ? "error" : "success", notes.join(". "));
  } catch (error) {
    logEvent("error", `${siteId}: ${error.message}${error.requestId ? ` (Request ID ${error.requestId})` : ""}`);
  } finally {
    state.siteRecoveryBusy.delete(siteId);
  }
  if (state.auth.active) await loadSites();
  refresh();
}

async function loadSites(options = {}) {
  state.sitesLoading = true;
  renderPreview();
  try {
    const payload = await apiRequest("/api/sites");
    state.sites = payload && Array.isArray(payload.sites) ? payload.sites : [];
    const keepIds = new Set(state.sites.map((site) => site.id || site.name).filter(Boolean));
    for (const key of state.siteHealth.keys()) {
      if (!keepIds.has(key)) state.siteHealth.delete(key);
    }
    for (const key of Array.from(state.siteDetails.keys())) {
      if (!keepIds.has(key)) {
        state.siteDetails.delete(key);
        state.siteBackups.delete(key);
      }
    }
    if (options.details !== false && state.sites.length) {
      const detailPromises = state.sites.map((site) =>
        loadSiteDetails(site.id || site.name, { includeBackups: true, silent: !options.log })
      );
      await Promise.allSettled(detailPromises);
    }
    if (options.log) {
      logEvent("success", "Sites refreshed");
    }
    return state.sites;
  } catch (err) {
    clearSiteHealth();
    logEvent("error", err.message || "Failed to load sites");
    throw err;
  } finally {
    state.sitesLoading = false;
    renderPreview();
    refreshSelectedLeafHome();
  }
}

async function loadSiteDetails(siteId, options = {}) {
  if (!siteId) {
    return null;
  }
  const silent = Boolean(options.silent);
  state.siteDetailsLoading.add(siteId);
  renderPreview();
  try {
    const [payload, tlsPayload] = await Promise.all([
      apiRequest(`/api/sites/${encodeURIComponent(siteId)}`),
      apiRequest(`/api/sites/${encodeURIComponent(siteId)}/tls/status`).catch(() => null),
    ]);
    const detail = payload && payload.site ? payload.site : null;
    if (detail) {
      if (tlsPayload && typeof tlsPayload === "object" && tlsPayload.tls_status) {
        detail.tls_status = tlsPayload.tls_status;
      }
      state.siteDetails.set(siteId, detail);
      if (options.includeBackups) {
        await loadSiteBackups(siteId, { silent: true });
      }
    }
    if (options.log) {
      logEvent("success", `Site ${siteId} details refreshed`);
    }
    return detail;
  } catch (err) {
    if (!silent) {
      logEvent("error", err.message || `Failed to load site ${siteId}`);
    }
    return null;
  } finally {
    state.siteDetailsLoading.delete(siteId);
    renderPreview();
    refreshSelectedLeafHome();
  }
}

async function loadSiteBackups(siteId, options = {}) {
  if (!siteId) {
    return [];
  }
  const silent = Boolean(options.silent);
  state.siteBackupsLoading.add(siteId);
  renderPreview();
  try {
    const payload = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/backups`);
    const backups = payload && Array.isArray(payload.backups) ? payload.backups : [];
    state.siteBackups.set(siteId, backups);
    if (options.log) {
      logEvent("success", `Backups refreshed for ${siteId}`);
    }
    renderPreview();
    return backups;
  } catch (err) {
    if (!silent) {
      logEvent("error", err.message || `Failed to load backups for ${siteId}`);
    }
    return [];
  } finally {
    state.siteBackupsLoading.delete(siteId);
    renderPreview();
    refreshSelectedLeafHome();
  }
}

async function loadContainerSnapshots(containerName) {
  if (!containerName) {
    return [];
  }
  state.containerSnapshotLoading.add(containerName);
  renderPreview();
  try {
    const payload = await apiRequest(`/api/containers/${encodeURIComponent(containerName)}/snapshots`);
    const snaps = payload && Array.isArray(payload.snapshots) ? payload.snapshots : [];
    state.containerSnapshots.set(containerName, snaps);
    renderPreview();
    return snaps;
  } catch (err) {
    logEvent("error", err.message || `Failed to load snapshots for ${containerName}`);
    return [];
  } finally {
    state.containerSnapshotLoading.delete(containerName);
    renderPreview();
  }
}

const BACKUP_ARCHIVE_NAME = /^([A-Za-z][A-Za-z0-9-]{0,62})_([0-9]{8})_([0-9]{6})(?:-[0-9a-f]{32})?\.tar\.gz\.enc$/;

function isBackupNode(node) {
  return node?.id === "backups" || Boolean(node?.id?.endsWith(":container-backups"));
}

function backupView(container) {
  const key = container || "";
  if (!state.containerBackups.has(key)) {
    state.containerBackups.set(key, {
      items: [], loaded: false, loading: false, error: null, notice: null,
      creating: false, verifying: null, verified: new Set(),
    });
  }
  return state.containerBackups.get(key);
}

function formatBackupSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return null;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let size = bytes;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit++;
  }
  return `${size.toLocaleString(undefined, { maximumFractionDigits: 1 })} ${units[unit]}`;
}

function refreshBackupHome() {
  if (isBackupNode(getNode(state.selectedId))) {
    refreshSelectedLeafHome();
  }
}

async function loadContainerBackups(container) {
  const view = backupView(container);
  if (view.loading) return;
  view.loading = true;
  view.error = null;
  refreshBackupHome();
  try {
    const query = container ? `?container=${encodeURIComponent(container)}` : "";
    const payload = await apiRequest(`/api/backup/list${query}`);
    const records = Array.isArray(payload?.items)
      ? payload.items
      : (Array.isArray(payload?.backups) ? payload.backups.map((filename) => ({ filename })) : []);
    view.items = records.flatMap((record) => {
      const filename = record?.filename;
      const match = typeof filename === "string" ? filename.match(BACKUP_ARCHIVE_NAME) : null;
      if (!match || (container && match[1] !== container)) return [];
      const [, source, day, time] = match;
      return [{
        filename, container: source, sizeBytes: record.size_bytes, sortKey: day + time,
        timestamp: `${day.slice(0, 4)}-${day.slice(4, 6)}-${day.slice(6)} ${time.slice(0, 2)}:${time.slice(2, 4)}:${time.slice(4)}`,
      }];
    }).sort((a, b) => b.sortKey.localeCompare(a.sortKey) || b.filename.localeCompare(a.filename));
  } catch (err) {
    view.items = [];
    view.verified.clear();
    view.error = err.message || "Could not load backups";
  } finally {
    view.loaded = true;
    view.loading = false;
    refreshBackupHome();
  }
}

function restoreStoredArchive(filename, fields) {
  return apiRequest(`/api/backup/restore/${encodeURIComponent(filename)}`, {
    method: "POST",
    body: JSON.stringify(fields),
    withRequestId: true,
  });
}

function backupMessage(message, requestId) {
  return requestId ? `${message} Request ID: ${requestId}` : message;
}

function validateContainerRestore() {
  const destination = state.wizard.containerRestore.destination.trim();
  if (!/^[A-Za-z][A-Za-z0-9-]{0,62}$/.test(destination)) {
    return { valid: false, message: "Enter a name of 1–63 letters, digits, or hyphens, starting with a letter." };
  }
  return { valid: true };
}

async function loadHosts(options = {}) {
  state.hostsLoading = true;
  renderPreview();
  try {
    const payload = await apiRequest("/api/hosts");
    state.hosts = payload && Array.isArray(payload.hosts) ? payload.hosts : [];
    if (options.log) {
      logEvent("success", "Hosts refreshed");
    }
    return state.hosts;
  } catch (err) {
    logEvent("error", err.message || "Failed to load hosts");
    throw err;
  } finally {
    state.hostsLoading = false;
    renderPreview();
    refreshSelectedLeafHome();
  }
}

async function probeHost(name) {
  const response = await apiRequest(`/api/hosts/${encodeURIComponent(name)}/probe`, {
    method: "POST",
    body: JSON.stringify({}),
  });
  logEvent("success", `Probe updated for ${name}`);
  await loadHosts();
  return response;
}

async function provisionHost(name) {
  const response = await apiRequest(`/api/hosts/${encodeURIComponent(name)}/provision`, {
    method: "POST",
    body: JSON.stringify({ profile: "ubuntu" }),
  });
  logEvent("success", response.message || `Provisioning triggered for ${name}`);
  await loadHosts();
  return response;
}

async function deleteHost(name) {
  const response = await apiRequest(`/api/hosts/${encodeURIComponent(name)}`, { method: "DELETE" });
  logEvent("success", response.message || `Host ${name} removed`);
  await loadHosts();
  return response;
}

async function handleAction(actionId, node, params = {}) {
  if (actionId === "admin-security" && node?.id === "settings") {
    await openAdminSecurity();
    return;
  }
  if (actionId === "admin-activity" && node?.id === "settings") {
    elements.adminActivity.showModal();
    await loadAdminActivity();
    return;
  }
  if (isBackupNode(node) && actionId === "container-backups-refresh") {
    await loadContainerBackups(node.context?.container);
    return;
  }

  if (isBackupNode(node) && ["container-backup-verify", "container-backup-restore"].includes(actionId)) {
    const view = backupView(node.context?.container);
    const archive = view.items.find((item) => item.filename === params.filename);
    if (!archive) return;
    if (actionId === "container-backup-restore") {
      openWizard("container-restore", archive.container, { filename: archive.filename, listContainer: node.context?.container });
      return;
    }
    if (view.verifying) return;
    view.verifying = archive.filename;
    view.verified.delete(archive.filename);
    view.notice = { message: `Verifying ${archive.filename}…` };
    refreshBackupHome();
    try {
      const response = await restoreStoredArchive(archive.filename, { dry_run: true });
      view.verified.add(archive.filename);
      view.notice = { message: backupMessage("Archive integrity verified.", response.requestId) };
    } catch (err) {
      view.notice = { message: backupMessage(err.message || "Archive verification failed", err.requestId), error: true };
    } finally {
      view.verifying = null;
      refreshBackupHome();
    }
    return;
  }

  if (actionId === "refresh") {
    state.probedContainers.clear();
    await loadGraph();
    logEvent("success", "Synced fortress state");
    return;
  }

  if (actionId === "image-catalog-refresh") {
    await loadPopularImages({ log: true });
    return;
  }

  if (actionId === "settings-image-edit" || actionId === "settings-image-remove") {
    const preset = state.images.presets?.find((item) => item.name === params.imageName);
    if (!preset) return;
    if (actionId === "settings-image-edit") {
      Object.assign(state.images.presetEditor, { name: preset.name, label: preset.label || "", message: "" });
      refreshSelectedLeafHome();
      document.getElementById("settings-image-label")?.focus();
    } else if (window.confirm(`Remove the image preset “${preset.name}”?`)) {
      await saveImagePreset(preset.name, undefined, true);
    }
    return;
  }

  if (actionId === "open-settings") {
    if (state.nodesById.has("settings")) {
      selectNode("settings");
    } else {
      logEvent("error", "Settings app is not available");
    }
    return;
  }

  if (actionId === "settings-upgrade-history") {
    await loadUpgradeHistory();
    return;
  }

  if (actionId === "settings-token-expiry") {
    const inventory = { loading: true, users: null, error: null };
    state.tokenInventory = inventory;
    refreshSelectedLeafHome();
    try {
      const payload = await apiRequest("/api/tokens/expiry", { withRequestId: true });
      inventory.users = payload.users.sort((a, b) => Number(b.expired) - Number(a.expired));
      inventory.requestId = payload.requestId;
    } catch (err) {
      inventory.error = err.message || "Could not load delegated token expiry.";
      inventory.requestId = err.requestId;
    } finally {
      inventory.loading = false;
      if (state.tokenInventory === inventory) refreshSelectedLeafHome();
    }
    return;
  }

  if (actionId === "wizard-resume") {
    if (!(await resumePendingWizard())) {
      logEvent("error", "No saved wizard progress to resume");
    }
    return;
  }

  if (actionId === "wizard-resume-discard") {
    discardPendingWizard();
    logEvent("success", "Discarded saved wizard progress");
    return;
  }

  if (actionId === "settings-fast-action-move") {
    const id = String(params.fastId || "");
    const current = activeFastActionProfile().actions;
    const index = current.indexOf(id);
    if (index < 0) {
      return;
    }
    const offset = params.direction === "up" ? -1 : 1;
    updateFastActions(moveFastAction(current, id, index + offset));
    return;
  }

  if (actionId === "settings-fast-actions-default") {
    updateFastActions(FAST_ACTION_DEFAULT_IDS);
    logEvent("success", "Fast actions reset to defaults");
    return;
  }

  if (actionId === "settings-fast-profile-delete") {
    const preferences = state.ui.fastActionPreferences;
    const { active } = preferences;
    if (active !== DEFAULT_FAST_ACTION_PROFILE && window.confirm(`Remove the fast-action profile “${active}”?`)) {
      preferences.profiles = preferences.profiles.filter((profile) => profile.name !== active);
      selectFastActionProfile(DEFAULT_FAST_ACTION_PROFILE);
    }
    return;
  }

  if (actionId === "terminal-connect") {
    let resolvedNode = node;
    if (!resolvedNode || !isTerminalNode(resolvedNode)) {
      resolvedNode = getNode(state.selectedId || state.rootId);
    }
    if (!resolvedNode || !isTerminalNode(resolvedNode)) {
      logEvent("error", "Open a Terminal app before connecting");
      return;
    }
    if (resolvedNode.id !== state.selectedId) {
      selectNode(resolvedNode.id);
    }
    await connectTerminalSession(resolvedNode);
    return;
  }

  if (actionId === "terminal-disconnect") {
    await disconnectTerminalSession({ log: true, disposeTerm: false, detachNode: false });
    const selected = getNode(state.selectedId || state.rootId);
    if (selected && isTerminalNode(selected)) {
      updateTerminalPreviewStatus(selected);
    }
    return;
  }

  if (actionId === "terminal-recordings") {
    await loadTerminalRecordings(getNode(state.selectedId));
    return;
  }

  if (actionId === "terminal-replay") {
    await replayTerminalRecording(getNode(state.selectedId), params.recording);
    return;
  }

  if (actionId === "terminal-replay-skip") {
    if (terminalRuntime.replay) {
      terminalRuntime.replay.skip = true;
      terminalRuntime.replay.wake?.();
    }
    return;
  }

  if (actionId === "terminal-clear") {
    if (terminalRuntime.term) {
      terminalRuntime.term.clear();
      terminalRuntime.term.focus();
    }
    return;
  }

  if (actionId === "container-start" || actionId === "container-stop" || actionId === "container-restart") {
    const containerName = node && node.context ? node.context.container : null;
    if (!containerName) {
      logEvent("error", "No container selected");
      return;
    }
    const path =
      actionId === "container-start"
        ? `/api/containers/${containerName}/start`
        : actionId === "container-stop"
        ? `/api/containers/${containerName}/stop`
        : `/api/containers/${containerName}/restart`;
    const response = await apiRequest(path, { method: "POST" });
    logEvent("success", response.message || `${actionId.replace("container-", "")} sent to ${containerName}`);
    await loadGraph({ skipProbe: true });
    await hydrateNode(node ? node.id : state.selectedId);
    return;
  }

  if (actionId === "container-snapshot") {
    const containerName = node && node.context ? node.context.container : null;
    if (!containerName) {
      logEvent("error", "No container selected");
      return;
    }
    openWizard("container-snapshot", containerName);
    return;
  }

  if (actionId === "container-snapshot-restore") {
    const containerName = node && node.context ? node.context.container : params.container;
    const snapshot = params.snapshot;
    if (!containerName || !snapshot) {
      logEvent("error", "Snapshot and container are required");
      return;
    }
    const response = await apiRequest(
      `/api/containers/${encodeURIComponent(containerName)}/snapshots/${encodeURIComponent(snapshot)}/restore`,
      { method: "POST", body: JSON.stringify({}) }
    );
    logEvent("success", response.message || `Snapshot ${snapshot} restored for ${containerName}`);
    await loadContainerSnapshots(containerName);
    await loadGraph({ skipProbe: true });
    return;
  }

  if (actionId === "container-snapshot-delete") {
    const containerName = node && node.context ? node.context.container : params.container;
    const snapshot = params.snapshot;
    if (!containerName || !snapshot) {
      logEvent("error", "Snapshot and container are required");
      return;
    }
    const confirmed = window.confirm(`Delete snapshot ${snapshot} for ${containerName}?`);
    if (!confirmed) {
      return;
    }
    const response = await apiRequest(
      `/api/containers/${encodeURIComponent(containerName)}/snapshots/${encodeURIComponent(snapshot)}`,
      { method: "DELETE" }
    );
    logEvent("success", response.message || `Snapshot ${snapshot} deleted for ${containerName}`);
    await loadContainerSnapshots(containerName);
    return;
  }

  if (actionId === "container-logs") {
    const containerName = node && node.context ? node.context.container : null;
    if (!containerName) {
      logEvent("error", "No container selected");
      return;
    }
    const response = await apiRequest(`/api/containers/${encodeURIComponent(containerName)}/logs`);
    const snippet = (response.logs || "").split("\n").slice(-20).join("\n");
    logEvent("success", `Logs for ${containerName} (tail):\n${snippet}`);
    return;
  }

  if (actionId === "container-exec") {
    const containerName = node && node.context ? node.context.container : null;
    if (!containerName) {
      logEvent("error", "No container selected");
      return;
    }
    openWizard("exec", containerName);
    return;
  }

  if (actionId === "container-terminal-open") {
    const containerName = node && node.context ? node.context.container : null;
    if (!containerName) {
      logEvent("error", "No container selected");
      return;
    }
    const terminalNodeId = `container:${containerName}:container-terminal`;
    if (!state.nodesById.has(terminalNodeId)) {
      logEvent("error", "Container Terminal app is not available");
      return;
    }
    selectNode(terminalNodeId);
    return;
  }
  if (actionId === "monitoring-refresh") {
    await loadMonitoring({ log: true });
    return;
  }

  if (actionId === "firewall-open") {
    openWizard("firewall", null, { firewallMode: "open" });
    return;
  }
  if (actionId === "firewall-close") {
    const preload = {
      mode: "close",
      port: params.port || "",
      protocol: params.protocol || "tcp",
      source: params.source || "",
    };
    state.wizard.firewall = { ...state.wizard.firewall, ...preload };
    openWizard("firewall", null, { firewallMode: "close" });
    return;
  }

  if (actionId === "firewall-refresh") {
    await loadFirewall({ log: true });
    return;
  }

  if (actionId === "vms-refresh") {
    await loadVms({ log: true });
    return;
  }

  if (actionId === "sites-refresh") {
    await loadSites({ log: true });
    return;
  }

  if (actionId === "site-create") {
    openWizard("site-create");
    return;
  }

  if (actionId === "site-deploy") {
    const siteId = params.site;
    openWizard("site-deploy", null, { siteId });
    return;
  }

  if (actionId === "site-backup") {
    const siteId = params.site;
    openWizard("site-backup", null, { siteId });
    return;
  }

  if (actionId === "site-rollback") {
    const siteId = params.site;
    openWizard("site-rollback", null, { siteId });
    if (params.backup) {
      state.wizard.siteRollback.backup_id = params.backup;
      renderWizard();
    }
    return;
  }

  if (actionId === "site-services") {
    const siteId = params.site;
    openWizard("site-services", null, { siteId });
    return;
  }

  if (actionId === "site-logs") {
    const siteId = params.site;
    if (!siteId) {
      logEvent("error", "Site ID missing");
      return;
    }
    const response = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/logs`);
    const logs = response && response.logs ? String(response.logs).split("\n").slice(-20).join("\n") : "No logs";
    logEvent("success", `Logs for ${siteId}:\n${logs}`);
    return;
  }

  if (actionId === "site-health") {
    await checkSiteHealth(params.site);
    return;
  }

  if (actionId === "site-recovery-restore" || actionId === "site-recovery-discard") {
    await resolveSiteRecovery(params.site, params.operation, actionId.slice("site-recovery-".length));
    return;
  }

  if (["vm-start", "vm-start-iso", "vm-stop", "vm-status"].includes(actionId)) {
    if (params.vm) await vmAction(params.vm, actionId);
    return;
  }

  if (actionId === "vm-snapshot") {
    const name = params.vm || (node && node.context ? node.context.vm : null);
    openWizard("vm-snapshot", null, { vmName: name });
    return;
  }

  if (actionId === "vm-restore" || actionId === "vm-snapshot-delete") {
    const name = params.vm;
    const snapshot = params.snapshot;
    if (!name || !snapshot) {
      logEvent("error", "VM and snapshot are required");
      return;
    }
    const vm = state.vms.find((entry) => entry.name === name);
    const restore = actionId === "vm-restore";
    const savedWithMemory = vmSnapshotEntries(vm).some((entry) => entry.name === snapshot && entry.live === true);
    const live = restore ? savedWithMemory : vmCanTakeLiveSnapshot(vm);
    const prompt = restore
      ? `Restore ${name} to snapshot ${snapshot}? This rewinds the disk${savedWithMemory ? " and VM memory" : ""}.`
      : `Delete snapshot ${snapshot} for ${name}?`;
    if (!window.confirm(prompt)) return;
    const path = `/api/vms/${encodeURIComponent(name)}/snapshots/${encodeURIComponent(snapshot)}`;
    const response = await apiRequest(`${path}${restore ? "/restore" : ""}${live ? "?live=true" : ""}`, {
      method: restore ? "POST" : "DELETE",
    });
    logEvent("success", response.message || `Snapshot ${snapshot} ${restore ? "restored" : "deleted"} for ${name}`);
    await loadVms();
    return;
  }

  if (actionId === "routing-add") {
    openWizard("routing");
    return;
  }

  if (actionId === "routing-refresh") {
    await refreshRoute();
    return;
  }

  if (actionId === "route-refresh") {
    const domain = params.domain;
    if (!domain) {
      logEvent("error", "Route domain missing");
      return;
    }
    await refreshRoute(domain);
    return;
  }

  if (actionId === "route-delete") {
    const domain = params.domain;
    if (!domain) {
      logEvent("error", "Route domain missing");
      return;
    }
    const confirmed = window.confirm(`Remove routing for ${domain}?`);
    if (!confirmed) {
      return;
    }
    await deleteRoute(domain);
    return;
  }

  if (actionId === "recipes-refresh") {
    const scopedContainer = node && node.context && node.context.container ? String(node.context.container) : "";
    await loadRecipeViews(scopedContainer, { log: true });
    return;
  }

  if (actionId === "recipes-seed") {
    await seedRecipes(false);
    return;
  }

  if (actionId === "recipes-apply") {
    const contextContainer = node && node.context ? node.context.container : null;
    if (contextContainer) {
      const current = state.containerRecipeCatalogs.get(contextContainer);
      const catalog = current && !current.loading && !current.error ? current : await loadContainerRecipes(contextContainer);
      if (!catalog?.canApply) {
        logEvent("error", catalog?.error || "Recipe application is unavailable for this container.");
        return;
      }
    } else {
      await loadRecipes();
    }
    openWizard("recipe-apply", contextContainer);
    if (params.recipe) {
      state.wizard.recipe.name = params.recipe;
      renderWizard();
    }
    return;
  }

  if (actionId === "network-proxies-refresh") {
    await loadProxyInventory(proxyInventoryTarget(node));
    return;
  }

  if (actionId === "mount-refresh") {
    await loadSharedMounts(sharedMountTarget(node));
    return;
  }

  if (actionId === "packages-inventory-page") {
    const target = packageInventoryTarget(node);
    const view = state.packageInventories.get(target);
    if (view?.data) await loadPackageInventory(target, view.search, Number(params.offset));
    return;
  }

  if (actionId === "packages-install" || actionId === "packages-remove" || actionId === "packages-update") {
    const mode = actionId === "packages-remove" ? "remove" : actionId === "packages-update" ? "update" : "install";
    const contextContainer = node && node.context ? node.context.container : null;
    openWizard("packages", contextContainer, { packageMode: mode });
    return;
  }

  if (actionId === "system-upgrade") {
    openWizard("system-upgrade");
    return;
  }

  if (actionId === "system-update-reload") {
    const confirmed = window.confirm(
      "Check for repository updates and reload Fortress API/WebUI if new commits are pulled? Local changes are auto-stashed and restored."
    );
    if (!confirmed) {
      return;
    }
    try {
      const response = await checkForUpdateAndReload({ applyMigrations: true, restartMode: "auto", autoStash: true });
      state.systemUpgrade.lastUpdateReload = {
        at: new Date().toISOString(),
        result: response,
      };
      const stashUsed = Boolean(response && response.stash && response.stash.used);
      const stashRestoreConflict = Boolean(response && response.stash && response.stash.restore_conflict);
      const appliedMigrations =
        response &&
        response.migrations &&
        Array.isArray(response.migrations.applied)
          ? response.migrations.applied.length
          : 0;
      if (stashRestoreConflict) {
        logEvent("error", (response && response.message) || "Update pulled but local changes could not be restored");
      } else if (response && response.updated) {
        const reloadScheduled = Boolean(response.reload && response.reload.scheduled);
        const stashSuffix = stashUsed ? ", local changes restored from auto-stash" : "";
        logEvent(
          "success",
          `Update pulled (${appliedMigrations} migrated stores, ${reloadScheduled ? "reload scheduled" : "reload skipped"}${stashSuffix})`
        );
      } else {
        const stashSuffix = stashUsed ? " (local changes auto-stashed/restored)" : "";
        logEvent("success", `${(response && response.message) || "Already up to date"}${stashSuffix}`);
      }
      renderPreview();
      const reloadDelayMs =
        response && response.reload && response.reload.scheduled ? 2600 : 900;
      logEvent("success", `Reloading WebUI in ${Math.max(1, Math.round(reloadDelayMs / 1000))}s...`);
      window.setTimeout(() => {
        window.location.reload();
      }, reloadDelayMs);
    } catch (err) {
      logEvent("error", err.message || "Check update and reload failed");
    }
    return;
  }

  if (actionId === "hosts-refresh") {
    await loadHosts({ log: true });
    return;
  }

  if (actionId === "hosts-create") {
    openWizard("host-create");
    return;
  }

  if (actionId === "host-probe") {
    const hostName = params.host;
    if (!hostName) {
      logEvent("error", "Host name missing");
      return;
    }
    await probeHost(hostName);
    return;
  }

  if (actionId === "host-provision") {
    const hostName = params.host;
    if (!hostName) {
      logEvent("error", "Host name missing");
      return;
    }
    await provisionHost(hostName);
    return;
  }

  if (actionId === "host-delete") {
    const hostName = params.host;
    if (!hostName) {
      logEvent("error", "Host name missing");
      return;
    }
    const confirmed = window.confirm(`Delete host ${hostName}?`);
    if (!confirmed) {
      return;
    }
    await deleteHost(hostName);
    return;
  }

  if (actionId === "open-routing") {
    const contextContainer = node && node.context ? node.context.container : null;
    if (contextContainer) {
      openWizard("routing", contextContainer);
      return;
    }
    if (state.nodesById.has("routing")) {
      selectNode("routing");
    } else {
      logEvent("error", "Routing app not available");
    }
    return;
  }

  if (actionId === "create-container") {
    openWizard("create-container");
    return;
  }

  const contextContainer = node && node.context ? node.context.container : null;
  if (!contextContainer) {
    logEvent("error", "No container selected for this action");
    return;
  }

  if (isContainerAccountsNode(node)) {
    if (actionId === "account-refresh") {
      await loadAccountInventory(contextContainer);
      return;
    }
    if (Object.hasOwn(CONTAINER_ACCOUNT_ACTIONS, actionId)) {
      if (!state.auth.credential?.can_manage_container_accounts || state.wizard.busy) return;
      if (state.selectedId !== node.id) selectNode(node.id);
      openWizard("accounts", contextContainer, { accountAction: actionId });
      return;
    }
  }

  const gateService = actionId === "open-ftp" ? "ftp" : actionId === "open-ssh" ? "ssh" : undefined;
  const networkAction = gateService ? "access-open" : actionId;
  if (Object.hasOwn(CONTAINER_NETWORK_ACTIONS, networkAction)) {
    if (state.wizard.mode === "network" && state.wizard.busy) return;
    if (networkAction.startsWith("mount-") && (!state.auth.credential?.can_manage_shared_mounts || !isSharedMountNode(node))) return;
    const nodeId = gateService ? `container:${contextContainer}:container-access` : node.id;
    if (state.selectedId !== nodeId) selectNode(nodeId);
    openWizard("network", contextContainer, { networkAction, networkService: gateService });
    if (networkAction === "mount-detach" && params.shareName) {
      state.wizard.network.share_name = params.shareName;
      renderWizard();
    }
    return;
  }

  if (actionId === "probe-services") {
    await probeContainerServices(contextContainer, { updateLabels: true, log: true });
    await loadGraph({ skipProbe: true });
    return;
  }

  if (actionId === "install-lamp") {
    const response = await installLampStack(contextContainer);
    logEvent("success", response.message || `LAMP stack applied to ${contextContainer}`);
    await probeContainerServices(contextContainer, { updateLabels: true, log: false });
    await loadGraph({ skipProbe: true });
    return;
  }

  if (actionId === "install-filemanager") {
    openWizard("filemanager", contextContainer);
    return;
  }

  const serviceRecipe = SERVICE_ACTIONS[actionId];
  if (serviceRecipe) {
    const response = await installRecipe(serviceRecipe, contextContainer);
    logEvent("success", response.message || `${serviceRecipe} applied to ${contextContainer}`);
    await probeContainerServices(contextContainer, { updateLabels: true, log: false });
    await loadGraph({ skipProbe: true });
    return;
  }

  if (actionId === "backup-container") {
    const view = backupView(contextContainer);
    if (view.creating) return;
    view.creating = true;
    view.notice = { message: "Submitting backup request…" };
    refreshBackupHome();
    try {
      const response = await apiRequest(`/api/containers/${encodeURIComponent(contextContainer)}/backup`, {
        method: "POST", withRequestId: true,
      });
      const message = backupMessage("Backup queued. Refresh archives to see the completed export.", response.requestId);
      view.notice = { message };
      logEvent("success", message);
    } catch (err) {
      view.notice = { message: backupMessage(err.message || "Backup request failed", err.requestId), error: true };
      throw err;
    } finally {
      view.creating = false;
      refreshBackupHome();
    }
    return;
  }

  if (actionId === "delete-container") {
    const confirmed = window.confirm(`Delete container ${contextContainer}?`);
    if (!confirmed) {
      return;
    }
    const response = await apiRequest(`/api/containers/${contextContainer}`, { method: "DELETE" });
    logEvent("success", response.message || `Deleted ${contextContainer}`);
    await loadGraph();
    return;
  }

  logEvent("error", `Unhandled action: ${actionId}`);
}

function siteRollbackInput(form) {
  return {
    site_id: form.site_id.trim(),
    backup_id: form.backup_id.trim(),
    restart_services: Boolean(form.restart_services),
  };
}

async function reviewSiteRollback() {
  const form = state.wizard.siteRollback;
  const input = siteRollbackInput(form);
  if (!input.site_id || !input.backup_id) {
    state.wizard.error = "Site ID and backup ID are required";
    renderWizard();
    return;
  }
  const ownsWizard = () => state.wizard.mode === "site-rollback" && state.wizard.siteRollback === form;
  state.wizard.busy = true;
  state.wizard.error = null;
  renderWizard();
  try {
    const query = new URLSearchParams({ backup_id: input.backup_id, restart_services: String(input.restart_services) });
    const plan = await apiRequest(`/api/sites/${encodeURIComponent(input.site_id)}/rollback/plan?${query}`, { withRequestId: true });
    if (!ownsWizard()) return;
    if (JSON.stringify(input) !== JSON.stringify(siteRollbackInput(form))) {
      throw new Error("The inputs changed. Check the backup again.");
    }
    if (!plan || plan.site_id !== input.site_id || plan.backup_id !== input.backup_id
      || plan.restart_services !== input.restart_services || typeof plan.includes_database !== "boolean"
      || typeof plan.container_name !== "string" || typeof plan.docroot !== "string"
      || !Number.isSafeInteger(plan.archive_bytes) || plan.archive_bytes <= 0
      || typeof plan.revision !== "string" || !plan.revision) {
      throw new Error("The API did not return a valid rollback plan.");
    }
    form.review = plan;
    setWizardStep(1);
  } catch (error) {
    if (ownsWizard()) state.wizard.error = backupMessage(error.message || "Could not check the backup.", error.requestId);
  } finally {
    if (ownsWizard()) {
      state.wizard.busy = false;
      renderWizard();
    }
  }
}

async function handleWizardAction(action, payload = {}) {
  if (!state.wizard.active || (state.wizard.busy && ["container-restore", "recipe-apply", "network", "site-rollback"].includes(state.wizard.mode))) {
    return;
  }
  if (action === "add-image") {
    const alias = state.wizard.imagePreset.alias.trim();
    const label = state.wizard.imagePreset.label.trim();
    if (!alias) {
      state.wizard.error = "Image alias is required";
      renderWizard();
      return;
    }
    try {
      await apiRequest("/api/containers/images/popular", {
        method: "POST",
        body: JSON.stringify({ name: alias, label: label || undefined }),
      });
      state.wizard.imagePreset = { alias: "", label: "" };
      await loadPopularImages();
      logEvent("success", `Image preset saved (${alias})`);
    } catch (err) {
      state.wizard.error = err.message || "Failed to save image preset";
    }
    renderWizard();
    return;
  }
  if (action === "refresh-images") {
    await loadPopularImages({ log: true });
    return;
  }
  if (action === "remove-image") {
    const alias = payload.imageName || payload.name || "";
    if (!alias) {
      state.wizard.error = "Missing image alias";
      renderWizard();
      return;
    }
    try {
      await apiRequest("/api/containers/images/popular/remove", {
        method: "POST",
        body: JSON.stringify({ name: alias }),
      });
      await loadPopularImages();
      const availableValues = state.images.popular.map((item) => item.resolved_name || item.name);
      if (!availableValues.includes(state.wizard.form.distro)) {
        state.wizard.form.distro = availableValues[0] || "ubuntu:lts";
      }
      logEvent("success", `Image preset removed (${alias})`);
    } catch (err) {
      state.wizard.error = err.message || "Failed to remove image preset";
    }
    renderWizard();
    return;
  }
  if (action === "close") {
    closeWizardState();
    renderWizard();
    return;
  }
  if (action === "back") {
    setWizardStep(state.wizard.step - 1);
    renderWizard();
    return;
  }
  if (action === "goto-step") {
    if (state.wizard.busy) {
      return;
    }
    const requestedStep = Number.parseInt(String(payload.stepIndex || payload.step), 10);
    if (!Number.isFinite(requestedStep)) {
      return;
    }
    if (requestedStep > state.wizard.maxStep || requestedStep < 0) {
      return;
    }
    if (requestedStep === state.wizard.step) {
      return;
    }
    setWizardStep(requestedStep);
    renderWizard();
    return;
  }
  if (action === "next") {
    if (state.wizard.mode === "site-rollback" && state.wizard.step === 0) {
      await reviewSiteRollback();
      return;
    }
    if (state.wizard.mode === "system-upgrade") {
      const upgrade = state.wizard.upgrade;
      if (state.wizard.step === 0) {
        await runSystemUpgradePreflight();
        return;
      }
      if (state.wizard.step === 1) {
        setWizardStep(2);
        renderWizard();
        return;
      }
      if (!upgrade.backup_confirmation) {
        setWizardStep(2);
        state.wizard.error = "Backup confirmation is required before upgrade.";
        renderWizard();
        return;
      }
      if (state.wizard.step === 2) {
        state.wizard.error = null;
        setWizardStep(3);
        renderWizard();
        return;
      }
      state.wizard.busy = true;
      state.wizard.error = null;
      renderWizard();
      try {
        const payload = buildSystemUpgradePayload(upgrade, false);
        const response = await apiRequest("/api/system/upgrade", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        state.systemUpgrade.lastExecution = {
          at: new Date().toISOString(),
          options: payload,
          result: response,
        };
        if (payload.update_packages) refreshLoadedPackageInventory("");
        const appliedMigrations =
          response &&
          response.migrations &&
          Array.isArray(response.migrations.applied)
            ? response.migrations.applied.length
            : 0;
        logEvent(
          "success",
          `System upgrade complete (${appliedMigrations} migrated stores)`
        );
        state.wizard.active = false;
        state.wizard.mode = null;
        renderPreview();
      } catch (err) {
        state.wizard.error = err.message || "System upgrade failed";
      } finally {
        if (state.systemUpgrade.history && state.selectedId === "settings") void loadUpgradeHistory();
        state.wizard.busy = false;
        renderWizard();
      }
      return;
    }
    const recipeContainer = state.wizard.mode === "recipe-apply" ? state.wizard.context.container : null;
    if (recipeContainer && state.wizard.step === 1) {
      await reviewContainerRecipe(recipeContainer);
      return;
    }
    if (recipeContainer && state.wizard.step === 2) {
      const recipe = state.wizard.recipe;
      if (!recipe.review) {
        setWizardStep(1);
        renderWizard();
        return;
      }
      if (recipe.dry_run) {
        rememberRecipeApplyReport(normalizeRecipeApplyReport(recipe.review, recipe.name, recipeContainer, true));
        logEvent("success", `Plan generated for ${recipe.name}`);
        closeWizardState();
        renderWizard();
        refreshSelectedLeafHome();
        return;
      }
    }
    const steps = wizardStepTotal(state.wizard.mode);
    if (state.wizard.step < steps - 1) {
      const validation = validateWizardStepForAdvance(state.wizard.mode, state.wizard.step);
      if (!validation.valid) {
        state.wizard.error = validation.message;
        renderWizard();
        return;
      }
      state.wizard.error = null;
      setWizardStep(state.wizard.step + 1);
      renderWizard();
      return;
    }
    const restoreAttempt = state.wizard.mode === "container-restore" ? state.wizard.containerRestore : null;
    const recipeAttempt = state.wizard.mode === "recipe-apply" ? state.wizard.recipe : null;
    const networkAttempt = state.wizard.mode === "network" ? state.wizard.network : null;
    const accountAttempt = state.wizard.mode === "accounts" ? state.wizard.accounts : null;
    const rollbackAttempt = state.wizard.mode === "site-rollback" ? state.wizard.siteRollback : null;
    const ownsWizard = () =>
      (!restoreAttempt || (state.wizard.mode === "container-restore" && state.wizard.containerRestore === restoreAttempt)) &&
      (!recipeAttempt || (state.wizard.mode === "recipe-apply" && state.wizard.recipe === recipeAttempt)) &&
      (!networkAttempt || (state.wizard.mode === "network" && state.wizard.network === networkAttempt)) &&
      (!accountAttempt || (state.wizard.mode === "accounts" && state.wizard.accounts === accountAttempt)) &&
      (!rollbackAttempt || (state.wizard.mode === "site-rollback" && state.wizard.siteRollback === rollbackAttempt));
    state.wizard.busy = true;
    state.wizard.error = null;
    renderWizard();
    try {
      if (state.wizard.mode === "create-container") {
        const validation = validateWizardBeforeSubmit(state.wizard.mode);
        if (!validation.valid) {
          throw new Error(validation.message);
        }
        const payload = {
          name: state.wizard.form.name.trim(),
          distro: state.wizard.form.distro,
          cpu_limit: state.wizard.form.cpu_limit,
          ram_limit: state.wizard.form.ram_limit,
          disk_limit: state.wizard.form.disk_limit,
        };
        if (!payload.name) {
          throw new Error("Container name is required");
        }
        await apiRequest("/api/containers", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", `Container ${payload.name} created`);
        state.wizard.active = false;
        state.wizard.mode = null;
        await loadGraph();
      } else if (state.wizard.mode === "routing") {
        const routing = state.wizard.routing;
        const containerName = routing.container_name || state.wizard.context.container;
        if (!containerName) {
          throw new Error("Container is required for routing");
        }
        if (!routing.domain.trim()) {
          throw new Error("Domain is required");
        }
        const payload = {
          domain: routing.domain.trim(),
          container_name: containerName,
          container_port: Number.parseInt(routing.container_port, 10) || 80,
          container_interface: routing.container_interface || "eth0",
          listen_address: routing.listen_address || "0.0.0.0",
          listen_port: Number.parseInt(routing.listen_port, 10) || 80,
        };
        const tlsMode = routing.tls_mode || "manual";
        let tlsPayload = null;
        if (tlsMode !== "disabled") {
          tlsPayload = {
            mode: tlsMode,
            listen_port: Number.parseInt(routing.tls_port, 10) || 443,
            redirect_http: Boolean(routing.redirect_http),
          };
          if (tlsMode === "manual") {
            tlsPayload.cert_path = routing.cert_path.trim();
            tlsPayload.key_path = routing.key_path.trim();
            tlsPayload.chain_path = routing.chain_path.trim() || undefined;
          } else if (tlsMode === "letsencrypt") {
            tlsPayload.email = routing.tls_email.trim();
            tlsPayload.staging = Boolean(routing.tls_staging);
          }
        }
        payload.tls = tlsPayload;
        if (tlsMode === "manual" && tlsPayload && (!tlsPayload.cert_path || !tlsPayload.key_path)) {
          throw new Error("TLS cert and key paths are required");
        }
        if (tlsMode === "letsencrypt" && tlsPayload && !tlsPayload.email) {
          throw new Error("Let's Encrypt email is required");
        }
        if (tlsPayload && tlsPayload.listen_port === payload.listen_port) {
          throw new Error("TLS listen port must differ from HTTP listen port");
        }
        await apiRequest("/api/routing", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", `Routing applied for ${payload.domain}`);
        state.wizard.active = false;
        state.wizard.mode = null;
        await loadRoutes();
      } else if (state.wizard.mode === "packages") {
        const pkg = state.wizard.packages;
        const mode = pkg.mode;
        const target = pkg.target && pkg.target.trim() ? pkg.target.trim() : "";
        const packages = pkg.packages ? parsePackagesInput(pkg.packages) : [];
        if (mode !== "update" && packages.length === 0) {
          throw new Error("At least one package is required");
        }
        let response;
        if (mode === "install") {
          response = await apiRequest("/api/packages/install", {
            method: "POST",
            body: JSON.stringify({
              packages,
              container_name: target || undefined,
              update_index: Boolean(pkg.update_index),
            }),
          });
        } else if (mode === "remove") {
          response = await apiRequest("/api/packages/remove", {
            method: "POST",
            body: JSON.stringify({
              packages,
              container_name: target || undefined,
            }),
          });
        } else {
          response = await apiRequest("/api/packages/update", {
            method: "POST",
            body: JSON.stringify({
              container_name: target || undefined,
              full_upgrade: Boolean(pkg.full_upgrade),
            }),
          });
        }
        logEvent("success", response.message || `Packages ${mode} on ${target || "host"}`);
        state.wizard.active = false;
        state.wizard.mode = null;
        refreshLoadedPackageInventory(target);
      } else if (state.wizard.mode === "recipe-apply") {
        const recipe = state.wizard.recipe;
        const recipeName = recipe.name ? recipe.name.trim() : "";
        if (!recipeName) {
          throw new Error("Recipe name is required");
        }
        const target = recipeContainer || recipe.target.trim();
        const parameters = parseParametersInput(recipe.parameters);
        const response = await applyRecipe(recipeName, target || null, parameters, {
          include_dependencies: Boolean(recipe.include_dependencies),
          update_index: Boolean(recipe.update_index),
          dry_run: Boolean(recipe.dry_run),
          probe_services: true,
        });
        if (!ownsWizard()) return;
        const report = normalizeRecipeApplyReport(
          response,
          recipeName,
          target || "host",
          Boolean(recipe.dry_run)
        );
        rememberRecipeApplyReport(report);
        const healthSummary = recipeHealthSummaryLabel(report);
        const baseMessage =
          response.message ||
          (recipe.dry_run ? `Plan generated for ${recipeName}` : `Recipe ${recipeName} applied`);
        const healthRecord =
          response &&
          response.health_history &&
          typeof response.health_history === "object" &&
          response.health_history.id
            ? ` • history ${response.health_history.id}`
            : "";
        logEvent(
          "success",
          healthSummary ? `${baseMessage} • Health: ${healthSummary}${healthRecord}` : `${baseMessage}${healthRecord}`
        );
        if (!recipe.dry_run) {
          await loadRecipeHealthHistory(target || "", { silent: true });
        }
        if (!ownsWizard()) return;
        if (target && !recipeContainer && !recipe.dry_run) {
          await probeContainerServices(target, { updateLabels: true, log: false }).catch(() => {});
          if (ownsWizard()) await loadGraph({ skipProbe: true });
        }
        if (!ownsWizard()) return;
        closeWizardState();
        renderPreview();
        refreshSelectedLeafHome();
      } else if (state.wizard.mode === "host-create") {
        const host = state.wizard.host;
        const payload = {
          name: host.name ? host.name.trim() : "",
          os_type: host.os_type ? host.os_type.trim() : undefined,
          notes: host.notes ? host.notes.trim() : undefined,
        };
        if (!payload.name) {
          throw new Error("Host name is required");
        }
        const sshHost = host.host ? host.host.trim() : "";
        const sshUser = host.username ? host.username.trim() : "";
        if (!sshHost || !sshUser) {
          throw new Error("SSH host and username are required");
        }
        payload.ssh = {
          host: sshHost,
          username: sshUser,
          port: Number.parseInt(host.port, 10) || 22,
          key_path: host.key_path ? host.key_path.trim() : undefined,
          password: host.password || undefined,
        };
        const response = await apiRequest("/api/hosts", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", response.message || `Host ${payload.name} created`);
        state.wizard.active = false;
        state.wizard.mode = null;
        await loadHosts();
      } else if (accountAttempt) {
        const { path, method, body } = buildContainerAccountRequest();
        const response = await apiRequest(`/api${path}`, { method, body: JSON.stringify(body), withRequestId: true });
        if (!ownsWizard()) return;
        const message = response.message || "Account change applied.";
        state.accountReceipt = { target: body.container_name, message, requestId: response.requestId };
        logEvent("success", message);
        closeWizardState();
        refreshSelectedLeafHome();
        void loadAccountInventory(body.container_name);
      } else if (networkAttempt) {
        const subApp = networkAttempt.action.startsWith("access-") ? "container-access" : "container-network";
        const nodeId = `container:${state.wizard.context.container}:${subApp}`;
        const { path, body } = buildContainerNetworkRequest();
        const response = await apiRequest(`/api${path}`, {
          method: "POST",
          body: JSON.stringify(body),
          withRequestId: true,
        });
        if (!ownsWizard()) return;
        const message = response.message || "Network change applied.";
        const devices = response.device_name ? [response.device_name] :
          (response.attachments || response.devices || []).map((device) => device.device_name).filter(Boolean);
        state.networkReceipts.set(nodeId, { message, devices, requestId: response.requestId });
        logEvent("success", message);
        closeWizardState();
        refreshSelectedLeafHome();
        const selected = getNode(state.selectedId);
        if (networkAttempt.action.startsWith("mount-")) {
          void loadSharedMounts(sharedMountTarget(selected));
        } else {
          void loadProxyInventory(proxyInventoryTarget(selected));
        }
      } else if (state.wizard.mode === "firewall") {
        const fw = state.wizard.firewall;
        const port = Number.parseInt(fw.port, 10);
        if (!port) {
          throw new Error("Port is required");
        }
        const payload = {
          port,
          protocol: fw.protocol || "tcp",
          source: fw.source || undefined,
        };
        const path = fw.mode === "close" ? "/api/firewall/close" : "/api/firewall/open";
        const response = await apiRequest(path, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", response.message || `Firewall ${fw.mode} ${port}/${payload.protocol}`);
        state.wizard.active = false;
        state.wizard.mode = null;
        await loadFirewall();
      } else if (state.wizard.mode === "vm-snapshot") {
        const vmName = state.wizard.context.vm;
        const snapName = state.wizard.vmSnapshot.name.trim();
        if (!vmName) {
          throw new Error("VM is required");
        }
        if (!snapName) {
          throw new Error("Snapshot name is required");
        }
        const payload = { name: snapName };
        if (state.wizard.vmSnapshot.live === true) payload.live = true;
        const response = await apiRequest(`/api/vms/${encodeURIComponent(vmName)}/snapshots`, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", response.message || `Snapshot ${snapName} created for ${vmName}`);
        state.wizard.active = false;
        state.wizard.mode = null;
        await loadVms();
      } else if (state.wizard.mode === "container-snapshot") {
        const containerName = state.wizard.context.container;
        const snapName = state.wizard.containerSnapshot.name.trim();
        if (!containerName) {
          throw new Error("Container is required");
        }
        if (!snapName) {
          throw new Error("Snapshot name is required");
        }
        const response = await apiRequest(`/api/containers/${encodeURIComponent(containerName)}/snapshot`, {
          method: "POST",
          body: JSON.stringify({ snapshot_name: snapName, stateful: Boolean(state.wizard.containerSnapshot.stateful) }),
        });
        logEvent("success", response.message || `Snapshot ${snapName} created for ${containerName}`);
        state.wizard.active = false;
        state.wizard.mode = null;
        await loadContainerSnapshots(containerName);
        await loadGraph({ skipProbe: true });
      } else if (state.wizard.mode === "exec") {
        const containerName = state.wizard.context.container;
        if (!containerName) {
          throw new Error("Container is required");
        }
        const commandText = state.wizard.exec.command.trim();
        if (!commandText) {
          throw new Error("Command is required");
        }
        const command = commandText.split(/\s+/);
        const environment = parseEnvBlock(state.wizard.exec.environment);
        const response = await apiRequest(`/api/containers/${encodeURIComponent(containerName)}/exec`, {
          method: "POST",
          body: JSON.stringify({
            command,
            user: state.wizard.exec.user || undefined,
            workdir: state.wizard.exec.workdir || undefined,
            environment: environment && Object.keys(environment).length ? environment : undefined,
          }),
        });
        logEvent("success", response.output ? `Exec output: ${response.output.slice(0, 200)}...` : "Command executed");
        state.wizard.active = false;
        state.wizard.mode = null;
      } else if (state.wizard.mode === "site-create") {
        const payload = {
          name: state.wizard.siteCreate.name.trim(),
          primary_domain: state.wizard.siteCreate.primary_domain.trim(),
          domains: parseCsv(state.wizard.siteCreate.domains),
          container_name: state.wizard.siteCreate.container_name,
          docroot: state.wizard.siteCreate.docroot.trim() || "/var/www/html",
          runtime: state.wizard.siteCreate.php_version
            ? { php_version: state.wizard.siteCreate.php_version.trim() }
            : undefined,
          create_database: Boolean(state.wizard.siteCreate.create_database),
          create_user: Boolean(state.wizard.siteCreate.create_user),
        };
        if (!payload.name || !payload.primary_domain || !payload.container_name) {
          throw new Error("Name, primary domain, and container are required");
        }
        const response = await apiRequest("/api/sites", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", response.message || `Site ${payload.name} created`);
        state.wizard.active = false;
        state.wizard.mode = null;
        await loadSites();
      } else if (state.wizard.mode === "site-deploy") {
        const siteId = state.wizard.siteDeploy.site_id.trim();
        if (!siteId) {
          throw new Error("Site ID is required");
        }
        const commands = parseMultiline(state.wizard.siteDeploy.post_deploy_commands);
        const payload = {
          source_type: state.wizard.siteDeploy.source_type,
          source: state.wizard.siteDeploy.source.trim(),
          ref: state.wizard.siteDeploy.ref.trim() || undefined,
          subdir: state.wizard.siteDeploy.subdir.trim() || undefined,
          strip_components: Number.parseInt(state.wizard.siteDeploy.strip_components, 10) || 0,
          post_deploy_commands: commands,
          restart_services: Boolean(state.wizard.siteDeploy.restart_services),
        };
        if (!payload.source) {
          throw new Error("Source is required");
        }
        const response = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/deploy`, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", response.message || `Deploy triggered for ${siteId}`);
        await loadSiteDetails(siteId, { includeBackups: true, silent: true });
        state.wizard.active = false;
        state.wizard.mode = null;
      } else if (state.wizard.mode === "site-backup") {
        const siteId = state.wizard.siteBackup.site_id.trim();
        if (!siteId) {
          throw new Error("Site ID is required");
        }
        const payload = {
          include_database: Boolean(state.wizard.siteBackup.include_database),
          label: state.wizard.siteBackup.label.trim() || undefined,
        };
        const response = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/backup`, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        logEvent("success", response.message || `Backup created for ${siteId}`);
        await loadSiteBackups(siteId, { silent: true });
        state.wizard.active = false;
        state.wizard.mode = null;
      } else if (state.wizard.mode === "container-restore") {
        const validation = validateContainerRestore();
        if (!validation.valid) throw new Error(validation.message);
        const restore = state.wizard.containerRestore;
        const destination = restore.destination.trim();
        const view = backupView(restore.listContainer);
        const response = await restoreStoredArchive(restore.filename, { container_name: destination });
        const message = backupMessage(response.message || `Restored ${destination}.`, response.requestId);
        view.notice = { message };
        logEvent("success", message);
        await loadGraph({ skipProbe: true }).catch((err) => logEvent("error", err.message || "Could not refresh containers"));
        if (ownsWizard()) {
          closeWizardState();
          refreshBackupHome();
        }
      } else if (rollbackAttempt) {
        const { site_id: siteId, ...payload } = siteRollbackInput(rollbackAttempt);
        const plan = rollbackAttempt.review;
        if (!plan || plan.site_id !== siteId || plan.backup_id !== payload.backup_id
          || plan.restart_services !== payload.restart_services) {
          setWizardStep(0);
          throw new Error("Check the backup again before restoring.");
        }
        const response = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/rollback`, {
          method: "POST",
          body: JSON.stringify({ ...payload, plan_revision: plan.revision }),
          withRequestId: true,
        });
        if (!ownsWizard()) return;
        logEvent("success", backupMessage(response.message || `Rollback complete for ${siteId}`, response.requestId));
        closeWizardState();
        await loadSiteDetails(siteId, { includeBackups: true, silent: true });
      } else if (state.wizard.mode === "site-services") {
        const siteId = state.wizard.siteServices.site_id.trim();
        if (!siteId) {
          throw new Error("Site ID is required");
        }
        const serviceState = state.wizard.siteServices;
        const updateRuntime = Boolean(serviceState.update_runtime);
        const restartServices = Boolean(serviceState.restart_services);
        if (!updateRuntime && !restartServices) {
          throw new Error("Enable runtime tuning and/or service restart");
        }

        let updateResponse = null;
        if (updateRuntime) {
          const fpmPool = {
            name: (serviceState.fpm_pool_name || "www").trim() || "www",
            pm: (serviceState.fpm_pm || "dynamic").trim() || "dynamic",
          };
          const maxChildren = parseIntegerField(serviceState.fpm_max_children, "pm.max_children", 1);
          const startServers = parseIntegerField(serviceState.fpm_start_servers, "pm.start_servers", 0);
          const minSpare = parseIntegerField(serviceState.fpm_min_spare_servers, "pm.min_spare_servers", 0);
          const maxSpare = parseIntegerField(serviceState.fpm_max_spare_servers, "pm.max_spare_servers", 0);
          const maxRequests = parseIntegerField(serviceState.fpm_max_requests, "pm.max_requests", 0);
          if (maxChildren !== undefined) {
            fpmPool.max_children = maxChildren;
          }
          if (startServers !== undefined) {
            fpmPool.start_servers = startServers;
          }
          if (minSpare !== undefined) {
            fpmPool.min_spare_servers = minSpare;
          }
          if (maxSpare !== undefined) {
            fpmPool.max_spare_servers = maxSpare;
          }
          if (maxRequests !== undefined) {
            fpmPool.max_requests = maxRequests;
          }
          const idleTimeout = String(serviceState.fpm_process_idle_timeout || "").trim();
          if (idleTimeout) {
            fpmPool.process_idle_timeout = idleTimeout;
          }
          const terminateTimeout = String(serviceState.fpm_request_terminate_timeout || "").trim();
          if (terminateTimeout) {
            fpmPool.request_terminate_timeout = terminateTimeout;
          }
          const overrides = parseKeyValueBlock(serviceState.fpm_overrides, "Additional overrides");
          if (Object.keys(overrides).length) {
            fpmPool.additional_overrides = overrides;
          }
          updateResponse = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}`, {
            method: "PUT",
            body: JSON.stringify({
              runtime: {
                fpm_pool: fpmPool,
              },
            }),
          });
        }

        let restartResponse = null;
        if (restartServices) {
          const services = parseCsv(serviceState.services);
          restartResponse = await apiRequest(`/api/sites/${encodeURIComponent(siteId)}/services/restart`, {
            method: "POST",
            body: JSON.stringify({ services: services.length ? services : undefined }),
          });
          if (Array.isArray(restartResponse?.failed) && restartResponse.failed.length) {
            throw new Error(`Could not restart: ${restartResponse.failed.join(", ")}`);
          }
        }

        const messages = [];
        if (updateResponse && updateResponse.message) {
          messages.push(String(updateResponse.message));
        }
        if (restartResponse && restartResponse.message) {
          messages.push(String(restartResponse.message));
        }
        logEvent("success", messages.join(" • ") || `Site runtime/services updated for ${siteId}`);
        await loadSiteDetails(siteId, { includeBackups: true, silent: true });
        state.wizard.active = false;
        state.wizard.mode = null;
      } else if (state.wizard.mode === "filemanager") {
        const containerName = state.wizard.context.container;
        if (!containerName) {
          throw new Error("Container is required for file manager install");
        }
        if (!state.wizard.filemanager.username.trim()) {
          throw new Error("File manager username is required");
        }
        if (!state.wizard.filemanager.password) {
          throw new Error("File manager password is required");
        }
        const response = await installRecipe("lamp-filemanager", containerName, {
          fm_user: state.wizard.filemanager.username.trim(),
          fm_password: state.wizard.filemanager.password,
        });
        logEvent("success", response.message || `File manager installed on ${containerName}`);
        await probeContainerServices(containerName, { updateLabels: true, log: false });
        await loadGraph({ skipProbe: true });
        state.wizard.active = false;
        state.wizard.mode = null;
      }
    } catch (err) {
      const message = err.message || "Wizard action failed";
      if (ownsWizard()) {
        if (rollbackAttempt && err.status === 409) setWizardStep(0);
        state.wizard.error = (networkAttempt || accountAttempt || rollbackAttempt) && err.requestId ? `${message} (Request ID ${err.requestId})` : message;
      } else {
        logEvent("error", message);
      }
    } finally {
      if (ownsWizard() || !state.wizard.active) {
        state.wizard.busy = false;
        renderWizard();
      }
    }
  }
}

async function loadGraph(options = {}) {
  if (!state.auth.active) {
    showAuthOverlay("Session required. Enter a delegated token.");
    return;
  }
  const response = await apiRequest("/api/apps", { method: "GET" });
  state.nodes = response.nodes || [];
  state.rootId = response.rootId || "home";
  state.containers = response.containers || [];
  state.fortress = response.fortress || { status: "unknown" };
  state.manifestStatus = ["stale", "unavailable"].includes(response.manifest_status) ? response.manifest_status : "ready";
  if (state.fortress.status === "ok") {
    const previousInventoryAccess = state.auth.credential?.package_inventory;
    state.auth.credential = response.credential || null;
    if (state.auth.credential?.package_inventory !== previousInventoryAccess) clearPackageInventories();
    const visibleContainers = new Set(state.containers.map((container) => container.name));
    reconcileAccountViews(visibleContainers);
    if (!state.auth.credential?.can_read_proxy_inventory || !visibleContainers.has(state.proxyInventory?.target)) {
      clearProxyInventory();
    }
    if (!state.auth.credential?.can_read_shared_mounts || !visibleContainers.has(state.sharedMounts?.target)) {
      state.sharedMounts = null;
    }
    for (const target of state.packageInventories.keys()) {
      if (target && !visibleContainers.has(target)) state.packageInventories.delete(target);
    }
    if (!state.auth.credential?.can_list_tokens) state.tokenInventory = null;
    if (!state.auth.credential?.can_read_upgrade_history) clearUpgradeHistory();
    if (!state.auth.credential?.can_read_terminal_recordings) clearTerminalRecordings();
  }
  syncFortressStatusDebug();
  buildNodeIndex(state.nodes);
  if (state.terminal.sessionId && state.terminal.nodeId && !state.nodesById.has(state.terminal.nodeId)) {
    disconnectTerminalSession({ log: false, disposeTerm: true, detachNode: true }).catch(() => {});
  }
  if (!state.selectedId || !state.nodesById.has(state.selectedId)) {
    state.selectedId = state.rootId;
  }
  renderAll();
  const selectedNode = getNode(state.selectedId);
  if (["containers", "routing", "recipes", "hosts", "monitoring", "firewall", "vms"].includes(state.selectedId)
      || proxyInventoryTarget(selectedNode) || sharedMountTarget(selectedNode) || isContainerAccountsNode(selectedNode)) {
    await hydrateNode(state.selectedId);
  }
  startImageCatalogRefreshLoop();
  if (!options.skipProbe) {
    autoProbeContainers().catch(() => {});
  }
}

function bindEvents() {
  document.addEventListener("click", async (event) => {
    const action = event.target.closest("[data-action-id]");
    if (action) {
      event.stopPropagation();
      const nodeId = action.getAttribute("data-node-id");
      const node = nodeId ? getNode(nodeId) : getNode(state.selectedId);
      const params = { ...action.dataset };
      delete params.actionId;
      delete params.nodeId;
      try {
        await handleAction(action.getAttribute("data-action-id"), node, params);
      } catch (err) {
        logEvent("error", err.message || "Action failed");
      }
      return;
    }

    const remoteFilter = event.target.closest("[data-image-remote]");
    if (remoteFilter) {
      const selectedRemote = remoteFilter.getAttribute("data-image-remote") || "all";
      state.images.remoteFilter = selectedRemote || "all";
      renderImageCatalog();
      return;
    }

    const navNode = event.target.closest("[data-nav-node-id]");
    if (navNode) {
      const nodeId = navNode.getAttribute("data-nav-node-id");
      if (nodeId) {
        if (state.wizard.active) {
          closeWizardState();
        }
        selectNode(nodeId);
      }
      return;
    }

    const cardOpen = event.target.closest("[data-card-open-node]");
    if (cardOpen) {
      event.preventDefault();
      event.stopPropagation();
      openAppFromCard(cardOpen.getAttribute("data-card-open-node"));
      return;
    }

    const cardExpand = event.target.closest("[data-card-expand-node]");
    if (cardExpand) {
      event.preventDefault();
      event.stopPropagation();
      toggleAppCardDetails(cardExpand.getAttribute("data-card-expand-node"));
      return;
    }

    const card = event.target.closest(".app-card");
    if (card) {
      return;
    }

    const treeItem = event.target.closest(".tree-item");
    if (treeItem) {
      selectNode(treeItem.getAttribute("data-node-id"));
    }
  });

  elements.wizard.addEventListener("click", (event) => {
    const action = event.target.closest("[data-wizard-action]");
    if (!action) {
      return;
    }
    const data = { ...action.dataset };
    delete data.wizardAction;
    handleWizardAction(action.getAttribute("data-wizard-action"), data);
  });

  if (elements.breadcrumb) {
    elements.breadcrumb.addEventListener("click", (event) => {
      const action = event.target.closest("[data-wizard-action]");
      if (!action) {
        return;
      }
      const data = { ...action.dataset };
      delete data.wizardAction;
      handleWizardAction(action.getAttribute("data-wizard-action"), data);
    });
  }

  elements.wizard.addEventListener("input", (event) => {
    const target = event.target;
    if (!target.name) {
      return;
    }
    const group = target.getAttribute("data-wizard-group") || "form";
    const value = target.type === "checkbox" ? target.checked : target.value;
    if (group === "routing") {
      state.wizard.routing[target.name] = value;
      if (target.name === "tls_mode") {
        renderWizard();
      }
    } else if (group === "filemanager") {
      state.wizard.filemanager[target.name] = value;
    } else if (group === "packages") {
      state.wizard.packages[target.name] = value;
    } else if (group === "upgrade") {
      state.wizard.upgrade[target.name] = value;
      if (target.name === "update_packages" && !value) {
        state.wizard.upgrade.full_upgrade = false;
      }
    } else if (group === "recipe") {
      state.wizard.recipe[target.name] = value;
    } else if (group === "host") {
      state.wizard.host[target.name] = value;
    } else if (group === "network") {
      state.wizard.network[target.name] = target.name === "share_peers"
        ? Array.from(target.selectedOptions, (option) => option.value) : value;
    } else if (group === "accounts" && state.wizard.accounts) {
      state.wizard.accounts[target.name] = value;
    } else if (group === "firewall") {
      state.wizard.firewall[target.name] = value;
    } else if (group === "vmSnapshot") {
      state.wizard.vmSnapshot[target.name] = value;
    } else if (group === "containerSnapshot") {
      state.wizard.containerSnapshot[target.name] = target.type === "checkbox" ? target.checked : value;
    } else if (group === "containerRestore") {
      state.wizard.containerRestore.destination = value;
    } else if (group === "exec") {
      state.wizard.exec[target.name] = value;
    } else if (group === "siteCreate") {
      state.wizard.siteCreate[target.name] = value;
    } else if (group === "siteDeploy") {
      state.wizard.siteDeploy[target.name] = value;
    } else if (group === "siteBackup") {
      state.wizard.siteBackup[target.name] = value;
    } else if (group === "siteRollback") {
      state.wizard.siteRollback[target.name] = value;
    } else if (group === "siteServices") {
      state.wizard.siteServices[target.name] = value;
      if (target.name === "update_runtime") {
        renderWizard();
      }
    } else if (group === "imagePreset") {
      state.wizard.imagePreset[target.name] = value;
    } else {
      state.wizard.form[target.name] = value;
    }
    persistWizardProgress();
  });

  elements.grid?.addEventListener("input", (event) => {
    const { form, name, value } = event.target;
    if (form?.id === "image-preset-form" && (name === "name" || name === "label")) {
      state.images.presetEditor[name] = value;
    }
    if (form?.id === "package-inventory-form" && name === "search") {
      const target = packageInventoryTarget(getNode(state.selectedId));
      if (target !== null) packageInventoryView(target).draft = value;
    }
  });
  elements.grid?.addEventListener("submit", (event) => {
    const form = event.target;
    if (form.id === "package-inventory-form") {
      event.preventDefault();
      const target = packageInventoryTarget(getNode(state.selectedId));
      void loadPackageInventory(target, form.elements.search.value.trim());
      return;
    }
    if (form.id !== "image-preset-form") return;
    event.preventDefault();
    saveImagePreset(form.elements.name.value.trim(), form.elements.label.value.trim() || undefined);
  });

  if (elements.preview) {
    elements.preview.addEventListener("change", (event) => {
      if (event.target.id === "fast-action-profile") selectFastActionProfile(event.target.value);
    });
    elements.preview.addEventListener("submit", (event) => {
      const form = event.target;
      if (form.id !== "fast-action-profile-form") return;
      event.preventDefault();
      const name = normalizeFastActionProfileName(form.elements.profileName.value);
      const preferences = state.ui.fastActionPreferences;
      const duplicate = preferences.profiles.some((profile) => profile.name.toLowerCase() === name.toLowerCase());
      if (!name || duplicate) {
        const error = form.querySelector("#fast-action-profile-error");
        error.textContent = duplicate ? "A profile with that name already exists." : "Enter a valid profile name.";
        error.hidden = false;
        return;
      }
      preferences.profiles.push({ name, actions: activeFastActionProfile().actions.slice() });
      selectFastActionProfile(name);
    });
    elements.preview.addEventListener("input", (event) => {
      const target = event.target;
      if (!target) {
        return;
      }
      const terminalField = target.getAttribute && target.getAttribute("data-terminal-field");
      if (terminalField === "shell") {
        state.terminal.shell = String(target.value || "").trim() || "/bin/bash";
        return;
      }
      if (terminalField === "requestedOsUser") {
        state.terminal.requestedOsUser = String(target.value || "").trim();
        return;
      }
      const fastActionId = target.getAttribute && target.getAttribute("data-setting-fast-action");
      if (!fastActionId) {
        return;
      }
      const enabled = Boolean(target.checked);
      const current = activeFastActionProfile().actions;
      const next = enabled
        ? [...current, fastActionId]
        : current.filter((id) => id !== fastActionId);
      updateFastActions(next);
    });
  }

  if (elements.debugPanel) {
    elements.debugPanel.addEventListener("click", (event) => {
      const button = event.target.closest("[data-debug-action]");
      if (!button) {
        return;
      }
      handleDebugAction(button.getAttribute("data-debug-action")).catch(() => {});
    });
  }

  if (elements.preview) {
    elements.preview.addEventListener("dragstart", (event) => {
      const item = event.target.closest && event.target.closest("[data-fast-order-id]");
      if (!item) {
        return;
      }
      state.ui.draggingFastActionId = item.getAttribute("data-fast-order-id");
      item.classList.add("dragging");
      if (event.dataTransfer) {
        event.dataTransfer.effectAllowed = "move";
        event.dataTransfer.setData("text/plain", state.ui.draggingFastActionId || "");
      }
    });
    elements.preview.addEventListener("dragover", (event) => {
      const item = event.target.closest && event.target.closest("[data-fast-order-id]");
      if (!item || !state.ui.draggingFastActionId) {
        return;
      }
      event.preventDefault();
      if (event.dataTransfer) {
        event.dataTransfer.dropEffect = "move";
      }
    });
    elements.preview.addEventListener("drop", (event) => {
      const item = event.target.closest && event.target.closest("[data-fast-order-id]");
      const draggedId = state.ui.draggingFastActionId;
      state.ui.draggingFastActionId = null;
      if (!item || !draggedId) {
        return;
      }
      event.preventDefault();
      const targetId = item.getAttribute("data-fast-order-id");
      const current = activeFastActionProfile().actions;
      const targetIndex = current.indexOf(targetId);
      if (targetIndex < 0 || targetId === draggedId) {
        renderPreview();
        return;
      }
      updateFastActions(moveFastAction(current, draggedId, targetIndex));
      logEvent("success", "Fast actions reordered");
    });
    elements.preview.addEventListener("dragend", () => {
      state.ui.draggingFastActionId = null;
      const dragging = elements.preview.querySelector(".fast-order-item.dragging");
      if (dragging) {
        dragging.classList.remove("dragging");
      }
    });
  }

  if (elements.imageCatalog) {
    elements.imageCatalog.addEventListener("input", (event) => {
      const target = event.target;
      if (!target || target.id !== "image-hide-unavailable") {
        return;
      }
      state.images.hideUnavailable = Boolean(target.checked);
      renderImageCatalog();
    });
  }
}

window.addEventListener("DOMContentLoaded", () => {
  loadFastActionsPreference();
  loadPendingWizardResume();
  renderDebugPanel();
  bindEvents();
  bindWizardGestures();
  startLayoutGuard();
  window.addEventListener("resize", () => {
    scheduleGridRelayout();
    scheduleTerminalResize();
  });
  if (elements.authForm) {
    elements.authForm.addEventListener("submit", handleLogin);
  }
  if (elements.adminForm) {
    elements.adminForm.addEventListener("submit", handleAdminLogin);
  }
  elements.adminSecurity.addEventListener("close", () => {
    if (!elements.adminSecurity.open) {
      closeAdminSecurity();
    }
  });
  elements.adminActivity.addEventListener("close", () => {
    if (!elements.adminActivity.open) {
      closeAdminActivity();
    }
  });
  if (elements.adminBootstrapForm) {
    elements.adminBootstrapForm.addEventListener("submit", handleAdminBootstrap);
  }
  if (elements.logoutButton) {
    elements.logoutButton.addEventListener("click", handleLogout);
  }
  if (elements.adminBootstrapButton) {
    elements.adminBootstrapButton.addEventListener("click", () => {
      showAdminOverlay("Admin bootstrap required. Use the Create admin form below.");
    });
  }
  refreshAdminSession()
    .then((payload) => {
      if (payload && payload.active) {
        return refreshSession();
      }
      return null;
    })
    .then(() => {
      if (state.auth.active && state.admin.active) {
        return loadGraph();
      }
      return null;
    })
    .catch((err) => {
      logEvent("error", err.message || "Failed to load apps");
    });
});
