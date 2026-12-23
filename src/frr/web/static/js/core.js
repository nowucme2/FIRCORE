// State, element lookup, roles, users, profile and sign-in.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

// Findings register: its views, and how many rows it shows before "Show more".
const FINDING_VIEWS = [
  ["control", "By control"],
  ["all", "All findings"],
  ["firewall", "By device"],
  ["rule", "By rule"],
];

const FINDING_PAGE = 50;

const state = {
  token: localStorage.getItem("frrToken") || "",
  user: localStorage.getItem("frrUser") || "",
  role: localStorage.getItem("frrRole") || "admin",
  name: localStorage.getItem("frrName") || "",
  users: [],
  configText: "",
  // A Word/PDF document chosen for upload, sent as the original file.
  documentFile: null,
  documentPlaceholder: "",
  result: null,
  knowledge: null,
  benchmarkMarketplace: [],
  vulnerabilityMarketplace: [],
  storageFolders: [],
  findingSeverity: "all",
  complianceFramework: "all",
  findingStatus: "all",
  findingSearch: "",
  findingFirewall: "all",
  // The findings register: which view, how it is sorted, what is expanded.
  findingView: "control",
  // Severity first, then priority inside it: the order the report and the
  // action tracker use, so the screen and the deliverable read the same way.
  findingSort: { key: "severity", dir: "desc" },
  findingLimit: 50,
  expandedControls: new Set(),
  expandedLimits: {},
  // The finding open in the detail panel, and the order Previous / Next walk.
  panelOrder: [],
  panelOrders: {},
  panelOrderLabel: "",
  panelFindingId: null,
  panelTab: "overview",
  inventorySections: [],
  inventoryContexts: [],
  inventoryContext: "all",
  inventorySearch: "",
  inventoryOpenSections: new Set(),
  inventoryExpandedSections: new Set(),
  // The network map: which context is drawn, what is selected, the view box.
  netmapContext: 0,
  netmapSelected: null,
  netmapShowFlows: false,
  netmapView: null,
  dashboard: null,
  reportChecklistText: "",
  lastReport: null,
  reviewName: "",
  reviewTimestamp: "",
  reviewId: "",
  reviewHistory: [],
};

const elements = {
  loginView: document.querySelector("#loginView"),
  workspaceView: document.querySelector("#workspaceView"),
  loginForm: document.querySelector("#loginForm"),
  loginError: document.querySelector("#loginError"),
  email: document.querySelector("#email"),
  password: document.querySelector("#password"),
  sessionUser: document.querySelector("#sessionUser"),
  logoutButton: document.querySelector("#logoutButton"),
  configFile: document.querySelector("#configFile"),
  fileName: document.querySelector("#fileName"),
  reviewName: document.querySelector("#reviewName"),
  storageFolder: document.querySelector("#storageFolder"),
  newStorageFolder: document.querySelector("#newStorageFolder"),
  createFolderButton: document.querySelector("#createFolderButton"),
  configText: document.querySelector("#configText"),
  customChecklist: document.querySelector("#customChecklist"),
  checklistFile: document.querySelector("#checklistFile"),
  checklistFileName: document.querySelector("#checklistFileName"),
  usageFile: document.querySelector("#usageFile"),
  usageFileName: document.querySelector("#usageFileName"),
  usageWindowDays: document.querySelector("#usageWindowDays"),
  rescanUsageFile: document.querySelector("#rescanUsageFile"),
  rescanUsageFileName: document.querySelector("#rescanUsageFileName"),
  reviewButton: document.querySelector("#reviewButton"),
  sampleButton: document.querySelector("#sampleButton"),
  reviewStatus: document.querySelector("#reviewStatus"),
  emptyState: document.querySelector("#emptyState"),
  findingsTabButton: document.querySelector("#findingsTabButton"),
  inventoryTabButton: document.querySelector("#inventoryTabButton"),
  coverageTabButton: document.querySelector("#coverageTabButton"),
  understandingTabButton: document.querySelector("#understandingTabButton"),
  understandingTabCount: document.querySelector("#understandingTabCount"),
  understandingTabPanel: document.querySelector("#understandingTabPanel"),
  understandingSummary: document.querySelector("#understandingSummary"),
  understandingIntro: document.querySelector("#understandingIntro"),
  understandingFilters: document.querySelector("#understandingFilters"),
  understandingList: document.querySelector("#understandingList"),
  checklistTabButton: document.querySelector("#checklistTabButton"),
  complianceTabButton: document.querySelector("#complianceTabButton"),
  relationshipsWorkspacePanel: document.querySelector("#relationshipsWorkspacePanel"),
  ruleReviewTabButton: document.querySelector("#ruleReviewTabButton"),
  relationshipsWorkspaceButton: document.querySelector("#relationshipsWorkspaceButton"),
  assistantTabButton: document.querySelector("#assistantTabButton"),
  findingsTabPanel: document.querySelector("#findingsTabPanel"),
  inventoryTabPanel: document.querySelector("#inventoryTabPanel"),
  coverageTabPanel: document.querySelector("#coverageTabPanel"),
  checklistTabPanel: document.querySelector("#checklistTabPanel"),
  complianceTabPanel: document.querySelector("#complianceTabPanel"),
  relationshipTabPanel: document.querySelector("#relationshipTabPanel"),
  assistantTabPanel: document.querySelector("#assistantTabPanel"),
  summaryBlock: document.querySelector("#summaryBlock"),
  findingsList: document.querySelector("#findingsList"),
  inventorySummary: document.querySelector("#inventorySummary"),
  inventoryList: document.querySelector("#inventoryList"),
  netmapCard: document.querySelector("#netmapCard"),
  dashboardWorkspaceButton: document.querySelector("#dashboardWorkspaceButton"),
  dashboardWorkspacePanel: document.querySelector("#dashboardWorkspacePanel"),
  dashboardRoot: document.querySelector("#dashboardRoot"),
  reviewClient: document.querySelector("#reviewClient"),
  clientOptions: document.querySelector("#clientOptions"),
  newUserOrganisation: document.querySelector("#newUserOrganisation"),
  inventoryControls: document.querySelector("#inventoryControls"),
  inventorySectionJump: document.querySelector("#inventorySectionJump"),
  inventoryContextFilter: document.querySelector("#inventoryContextFilter"),
  inventorySearch: document.querySelector("#inventorySearch"),
  inventoryDownloadSelect: document.querySelector("#inventoryDownloadSelect"),
  inventoryDownloadButton: document.querySelector("#inventoryDownloadButton"),
  inventoryStatus: document.querySelector("#inventoryStatus"),
  coverageSummary: document.querySelector("#coverageSummary"),
  coverageList: document.querySelector("#coverageList"),
  checklistSummary: document.querySelector("#checklistSummary"),
  checklistList: document.querySelector("#checklistList"),
  complianceSummary: document.querySelector("#complianceSummary"),
  complianceList: document.querySelector("#complianceList"),
  relationshipList: document.querySelector("#relationshipList"),
  assistantQuestion: document.querySelector("#assistantQuestion"),
  askAssistantButton: document.querySelector("#askAssistantButton"),
  clearAssistantButton: document.querySelector("#clearAssistantButton"),
  assistantMessages: document.querySelector("#assistantMessages"),
  assistantStatus: document.querySelector("#assistantStatus"),
  floatingAssistantLauncher: document.querySelector("#floatingAssistantLauncher"),
  floatingAssistantWindow: document.querySelector("#floatingAssistantWindow"),
  closeFloatingAssistant: document.querySelector("#closeFloatingAssistant"),
  expandFloatingAssistant: document.querySelector("#expandFloatingAssistant"),
  floatingAssistantQuestion: document.querySelector("#floatingAssistantQuestion"),
  askFloatingAssistantButton: document.querySelector("#askFloatingAssistantButton"),
  clearFloatingAssistantButton: document.querySelector("#clearFloatingAssistantButton"),
  floatingAssistantMessages: document.querySelector("#floatingAssistantMessages"),
  floatingAssistantStatus: document.querySelector("#floatingAssistantStatus"),
  floatingAssistantHealth: document.querySelector("#floatingAssistantHealth"),
  floatingAssistantHealthText: document.querySelector("#floatingAssistantHealthText"),
  dockFloatingAssistant: document.querySelector("#dockFloatingAssistant"),
  assistantContext: document.querySelector("#assistantContext"),
  assistantPrompts: document.querySelector("#assistantPrompts"),
  vendorMetric: document.querySelector("#vendorMetric"),
  deviceSubMetric: document.querySelector("#deviceSubMetric"),
  actionMetric: document.querySelector("#actionMetric"),
  actionSubMetric: document.querySelector("#actionSubMetric"),
  completenessMetric: document.querySelector("#completenessMetric"),
  completenessSubMetric: document.querySelector("#completenessSubMetric"),
  manualMetric: document.querySelector("#manualMetric"),
  manualSubMetric: document.querySelector("#manualSubMetric"),
  knowledgeSourcesMetric: document.querySelector("#knowledgeSourcesMetric"),
  pendingKnowledgeMetric: document.querySelector("#pendingKnowledgeMetric"),
  sessionRole: document.querySelector("#sessionRole"),
  helpWorkspaceButton: document.querySelector("#helpWorkspaceButton"),
  profileWorkspaceButton: document.querySelector("#profileWorkspaceButton"),
  profileWorkspacePanel: document.querySelector("#profileWorkspacePanel"),
  profileEmail: document.querySelector("#profileEmail"),
  profileRole: document.querySelector("#profileRole"),
  profileName: document.querySelector("#profileName"),
  profileForm: document.querySelector("#profileForm"),
  profileStatus: document.querySelector("#profileStatus"),
  passwordForm: document.querySelector("#passwordForm"),
  currentPassword: document.querySelector("#currentPassword"),
  newPassword: document.querySelector("#newPassword"),
  confirmPassword: document.querySelector("#confirmPassword"),
  passwordStatus: document.querySelector("#passwordStatus"),
  helpWorkspacePanel: document.querySelector("#helpWorkspacePanel"),
  generateReportCard: document.querySelector("#generateReportCard"),
  reportStatus: document.querySelector("#reportStatus"),
  configEditor: document.querySelector("#configEditor"),
  configGutter: document.querySelector("#configGutter"),
  configHighlight: document.querySelector("#configHighlight"),
  configEmpty: document.querySelector("#configEmpty"),
  configBlock: document.querySelector("#configBlock"),
  configBlockPair: document.querySelector("#configBlockPair"),
  configEditorName: document.querySelector("#configEditorName"),
  configLineCount: document.querySelector("#configLineCount"),
  configFind: document.querySelector("#configFind"),
  configFindPrev: document.querySelector("#configFindPrev"),
  configFindNext: document.querySelector("#configFindNext"),
  configFindStatus: document.querySelector("#configFindStatus"),
  adminWorkspaceButton: document.querySelector("#adminWorkspaceButton"),
  adminWorkspacePanel: document.querySelector("#adminWorkspacePanel"),
  adminPanelTitle: document.querySelector("#adminPanelTitle"),
  usersAdminButton: document.querySelector("#usersAdminButton"),
  knowledgeAdminButton: document.querySelector("#knowledgeAdminButton"),
  usersWorkspacePanel: document.querySelector("#usersWorkspacePanel"),
  usersTableBody: document.querySelector("#usersTableBody"),
  userCreateForm: document.querySelector("#userCreateForm"),
  newUserEmail: document.querySelector("#newUserEmail"),
  newUserName: document.querySelector("#newUserName"),
  newUserRole: document.querySelector("#newUserRole"),
  newUserPassword: document.querySelector("#newUserPassword"),
  userStatus: document.querySelector("#userStatus"),
  customerReportsList: document.querySelector("#customerReportsList"),
  uploadWorkspaceButton: document.querySelector("#uploadWorkspaceButton"),
  resultsWorkspaceButton: document.querySelector("#resultsWorkspaceButton"),
  rescanWorkspaceButton: document.querySelector("#rescanWorkspaceButton"),
  storedWorkspaceButton: document.querySelector("#storedWorkspaceButton"),
  uploadWorkspacePanel: document.querySelector("#uploadWorkspacePanel"),
  resultsWorkspacePanel: document.querySelector("#resultsWorkspacePanel"),
  rescanWorkspacePanel: document.querySelector("#rescanWorkspacePanel"),
  storedWorkspacePanel: document.querySelector("#storedWorkspacePanel"),
  knowledgeWorkspacePanel: document.querySelector("#knowledgeWorkspacePanel"),
  htmlReportButton: document.querySelector("#htmlReportButton"),
  docxReportButton: document.querySelector("#docxReportButton"),
  xlsxReportButton: document.querySelector("#xlsxReportButton"),
  pdfReportButton: document.querySelector("#pdfReportButton"),
  reportLocationPanel: document.querySelector("#reportLocationPanel"),
  reportLocationText: document.querySelector("#reportLocationText"),
  reportStoredDownloadButton: document.querySelector("#reportStoredDownloadButton"),
  reportStoredFilesButton: document.querySelector("#reportStoredFilesButton"),
  scanKnowledgeButton: document.querySelector("#scanKnowledgeButton"),
  scanMarketplaceButton: document.querySelector("#scanMarketplaceButton"),
  scanVulnerabilityMarketplaceButton: document.querySelector("#scanVulnerabilityMarketplaceButton"),
  knowledgeSourcesList: document.querySelector("#knowledgeSourcesList"),
  knowledgeUpdatesList: document.querySelector("#knowledgeUpdatesList"),
  benchmarkMarketplaceList: document.querySelector("#benchmarkMarketplaceList"),
  vulnerabilityMarketplaceList: document.querySelector("#vulnerabilityMarketplaceList"),
  knowledgeEngineSummary: document.querySelector("#knowledgeEngineSummary"),
  knowledgeStatus: document.querySelector("#knowledgeStatus"),
  refreshFilesButton: document.querySelector("#refreshFilesButton"),
  refreshHistoryButton: document.querySelector("#refreshHistoryButton"),
  clearHistoryButton: document.querySelector("#clearHistoryButton"),
  selectAllFilesButton: document.querySelector("#selectAllFilesButton"),
  clearFileSelectionButton: document.querySelector("#clearFileSelectionButton"),
  deleteSelectedFilesButton: document.querySelector("#deleteSelectedFilesButton"),
  reviewHistoryList: document.querySelector("#reviewHistoryList"),
  historyStatus: document.querySelector("#historyStatus"),
  storedFilesList: document.querySelector("#storedFilesList"),
  storedFilesSearch: document.querySelector("#storedFilesSearch"),
  storedFilesStatus: document.querySelector("#storedFilesStatus"),
  filesStatus: document.querySelector("#filesStatus"),
  refreshRescanFilesButton: document.querySelector("#refreshRescanFilesButton"),
  rescanBaseline: document.querySelector("#rescanBaseline"),
  rescanConfigFile: document.querySelector("#rescanConfigFile"),
  rescanFileName: document.querySelector("#rescanFileName"),
  rescanName: document.querySelector("#rescanName"),
  runRescanButton: document.querySelector("#runRescanButton"),
  rescanReportPanel: document.querySelector("#rescanReportPanel"),
  rescanReportDescription: document.querySelector("#rescanReportDescription"),
  rescanHtmlReportButton: document.querySelector("#rescanHtmlReportButton"),
  rescanDocxReportButton: document.querySelector("#rescanDocxReportButton"),
  rescanXlsxReportButton: document.querySelector("#rescanXlsxReportButton"),
  rescanPdfReportButton: document.querySelector("#rescanPdfReportButton"),
  rescanStatus: document.querySelector("#rescanStatus"),
  findingsControls: document.querySelector("#findingsControls"),
  findingSeverityFilter: document.querySelector("#findingSeverityFilter"),
  findingStatusFilter: document.querySelector("#findingStatusFilter"),
  findingSearch: document.querySelector("#findingSearch"),
  findingJumpSelect: document.querySelector("#findingJumpSelect"),
  findingFirewallFilter: document.querySelector("#findingFirewallFilter"),
  findingClearFilters: document.querySelector("#findingClearFilters"),
  findingPanel: document.querySelector("#findingPanel"),
  findingPanelBackdrop: document.querySelector("#findingPanelBackdrop"),
};

const sampleConfig = `ASA Version 9.18
hostname object-expansion-demo
interface GigabitEthernet0/1.10
 vlan 10
 nameif USERS
 security-level 50
 ip address 10.10.10.1 255.255.255.0
interface GigabitEthernet0/1.20
 vlan 20
 nameif SERVERS
 security-level 40
 ip address 10.20.20.1 255.255.255.0
object network APP01
 host 10.20.20.10
 nat (SERVERS,OUTSIDE) static 203.0.113.20
object network APP02
 host 10.20.20.11
object-group network APPLICATION_SERVERS
 network-object object APP01
 network-object object APP02
object-group network PRODUCTION_SERVERS
 group-object APPLICATION_SERVERS
object-group service WEB_SERVICES tcp
 service-object tcp destination eq 443
 service-object tcp destination eq 8443
object-group network INCOMPLETE_GROUP
 group-object MISSING_SERVER_OBJECT
access-list USERS_IN extended deny tcp any 10.20.20.0 255.255.255.0 eq 443 log
access-list USERS_IN extended permit object-group WEB_SERVICES any object-group PRODUCTION_SERVERS log
access-list USERS_IN extended permit tcp any object-group INCOMPLETE_GROUP eq 443 log
access-group USERS_IN in interface USERS
route SERVERS 10.20.20.0 255.255.255.0 10.20.20.254
http server enable
http 10.10.10.0 255.255.255.0 USERS`

const ROLE_LABELS = {
  admin: "Administrator",
  consultant: "Consultant",
  customer: "Customer",
};

/**
 * Build the interface the signed-in role is entitled to.
 *
 * Any element carrying `data-roles` lists the roles that may see it; the rest
 * is shared. Hiding a tab is presentation only -- the API refuses the same
 * calls by role, so a hidden tab is not the control.
 */
function applyRole() {
  const role = state.role || "admin";
  document.querySelectorAll("[data-roles]").forEach((element) => {
    const allowed = element.dataset.roles.split(/\s+/).filter(Boolean);
    element.classList.toggle("hidden", !allowed.includes(role));
  });
  // Hiding an `<option>` does not stop it being the select's value, and the
  // first option is the default: a consultant's create form still submitted
  // `role=consultant` and the API refused it. Disable what is hidden, then
  // move the selection to something the role may actually pick.
  document.querySelectorAll("select").forEach((select) => {
    const options = [...select.options];
    if (!options.some((option) => option.dataset.roles)) {
      return;
    }
    options.forEach((option) => {
      option.disabled = option.classList.contains("hidden");
    });
    const usable = options.find((option) => !option.disabled);
    if (usable && select.selectedOptions[0]?.disabled) {
      select.value = usable.value;
    }
  });

  elements.sessionRole.textContent = ROLE_LABELS[role] || role;
  elements.sessionRole.dataset.role = role;
  document.body.dataset.role = role;

  // A customer has no Results tab, so the review has to leave its findings
  // somewhere they can act on: the report buttons on the upload panel.
  const visibleTabs = [...document.querySelectorAll("[data-workspace-tab]")].filter(
    (button) => !button.classList.contains("hidden")
  );
  // One tab is not a choice, so the customer is not shown a tab bar at all.
  document.querySelector(".sidebar").classList.toggle("hidden", visibleTabs.length < 2);

  // A consultant's administration is onboarding their own clients, not running
  // the tool, so the rail says what it does for them.
  if (elements.adminWorkspaceButton) {
    const consultant = role === "consultant";
    // Only the label: the button also holds its icon.
    const label = elements.adminWorkspaceButton.querySelector(".nav-label") || elements.adminWorkspaceButton;
    label.textContent = consultant ? "Clients" : "Administration";
    if (elements.adminPanelTitle) {
      elements.adminPanelTitle.textContent = consultant ? "Your clients" : "Users and knowledge";
    }
  }

  // Generate report lives beside the results it describes. A customer has no
  // Results tab and still has to download the report, so the one card moves to
  // their upload column rather than being duplicated -- two copies would mean
  // two elements sharing every button id.
  const reportHome =
    role === "customer"
      ? document.querySelector(".customer-reports")
      : document.querySelector(".results-header");
  if (reportHome && elements.generateReportCard && elements.generateReportCard.parentElement !== reportHome) {
    reportHome.appendChild(elements.generateReportCard);
  }
  const current = visibleTabs.find((button) => button.classList.contains("active"));
  switchWorkspaceTab((current || visibleTabs[0])?.dataset.workspaceTab || "upload");
}

function showWorkspace() {
  elements.loginView.classList.add("hidden");
  elements.workspaceView.classList.remove("hidden");
  elements.sessionUser.textContent = state.user;
  const avatar = document.querySelector("#userAvatar");
  if (avatar) {
    const source = (state.name || state.user || "").trim();
    const words = source.replace(/@.*/, "").split(/[\s._-]+/).filter(Boolean);
    avatar.textContent = ((words[0]?.[0] || "") + (words[1]?.[0] || "")).toUpperCase() || "?";
    avatar.title = state.name ? `${state.name} (${state.user})` : state.user;
  }
  applyRole();
  // Knowledge administration is refused to every other role, so asking for it
  // would only fill the console with 403s.
  if (state.role === "admin") {
    loadKnowledgeDashboard();
  }
  if (state.role === "admin" || state.role === "consultant") {
    loadUsers();
  }
  loadStoredFiles();
  loadReviewHistory();
  loadAssistantStatus();
}

// ----- user management (administrators only) -------------------------------

async function loadUsers() {
  try {
    const response = await fetch("/api/v1/users", { headers: authHeaders() });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) {
      return;
    }
    state.users = await response.json();
    renderUsers();
  } catch (error) {
    setUserStatus("Could not load users.", true);
  }
}

function setUserStatus(message, isError) {
  if (!elements.userStatus) {
    return;
  }
  elements.userStatus.textContent = message;
  elements.userStatus.classList.toggle("error-text", Boolean(isError));
}

function renderUsers() {
  if (!elements.usersTableBody) {
    return;
  }
  if (!state.users.length) {
    elements.usersTableBody.innerHTML =
      '<tr><td colspan="7" class="muted">No users yet.</td></tr>';
    return;
  }
  elements.usersTableBody.innerHTML = state.users
    .map((user) => {
      // A consultant can only create customers, so offering them any other
      // role here would be an option the API refuses.
      const assignable = state.role === "admin" ? ["admin", "consultant", "customer"] : ["customer"];
      const options = assignable
        .map(
          (role) =>
            `<option value="${role}"${role === user.role ? " selected" : ""}>${
              ROLE_LABELS[role]
            }</option>`
        )
        .join("");
      const self = user.email === state.user;
      return `<tr data-user-id="${escapeAttribute(user.id)}">
        <td>${escapeHtml(user.email)}${self ? ' <span class="role-pill">you</span>' : ""}</td>
        <td>${escapeHtml(user.name || "\u2014")}</td>
        <td>${escapeHtml(user.organisation || "\u2014")}</td>
        <td><select class="user-role-select" data-user-id="${escapeAttribute(user.id)}">${options}</select></td>
        <td><span class="status-badge${user.active ? "" : " status-badge-muted"}">${
          user.active ? "Active" : "Disabled"
        }</span></td>
        <td>${escapeHtml(formatDate(user.created_at))}</td>
        <td class="inline-actions">
          <button type="button" class="secondary-action" data-user-action="toggle" data-user-id="${escapeAttribute(user.id)}">${
            user.active ? "Disable" : "Enable"
          }</button>
          <button type="button" class="secondary-action" data-user-action="password" data-user-id="${escapeAttribute(user.id)}">Reset password</button>
          <button type="button" class="secondary-action" data-user-action="delete" data-user-id="${escapeAttribute(user.id)}">Delete</button>
        </td>
      </tr>`;
    })
    .join("");
}

// ----- your own account ----------------------------------------------------

/**
 * The signed-in person's own record.
 *
 * `/api/v1/users` manages *other* accounts and is refused to a customer, so a
 * person could not reach their own record through it. These two forms go to
 * `/auth/profile` and `/auth/password`, which every role may call for itself.
 */
/** Users and Knowledge, inside the one Administration section. */
function switchAdminTab(tabName) {
  const panels = {
    users: elements.usersWorkspacePanel,
    knowledge: elements.knowledgeWorkspacePanel,
  };
  const buttons = {
    users: elements.usersAdminButton,
    knowledge: elements.knowledgeAdminButton,
  };
  Object.entries(panels).forEach(([name, panel]) => {
    if (panel) {
      panel.classList.toggle("hidden", name !== tabName);
    }
  });
  Object.entries(buttons).forEach(([name, button]) => {
    if (button) {
      button.classList.toggle("active", name === tabName);
    }
  });
  if (tabName === "knowledge") {
    loadKnowledgeDashboard();
  }
  if (tabName === "users") {
    loadUsers();
  }
}

function renderProfile() {
  if (!elements.profileEmail) {
    return;
  }
  elements.profileEmail.textContent = state.user || "\u2014";
  elements.profileRole.textContent = ROLE_LABELS[state.role] || state.role || "\u2014";
  if (elements.profileName && document.activeElement !== elements.profileName) {
    elements.profileName.value = state.name || "";
  }
}

function setProfileStatus(element, message, isError) {
  if (!element) {
    return;
  }
  element.textContent = message;
  element.classList.toggle("error-text", Boolean(isError));
}

async function patchUser(userId, body, successMessage) {
  const response = await fetch(`/api/v1/users/${encodeURIComponent(userId)}`, {
    method: "PATCH",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const detail = await response.json().catch(() => ({}));
    setUserStatus(detail.detail || "The change was refused.", true);
    await loadUsers();
    return false;
  }
  setUserStatus(successMessage, false);
  await loadUsers();
  return true;
}

function showLogin() {
  stopDashboardRefresh();
  state.dashboard = null;
  elements.workspaceView.classList.add("hidden");
  elements.loginView.classList.remove("hidden");
}

function authHeaders(extra = {}) {
  return {
    Authorization: `Bearer ${state.token}`,
    ...extra,
  };
}

async function login(email, password) {
  const response = await fetch("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });

  if (!response.ok) {
    throw new Error("Invalid email or password.");
  }

  const payload = await response.json();
  state.token = payload.access_token;
  state.user = email;
  state.role = payload.role || "admin";
  state.name = payload.name || "";
  localStorage.setItem("frrToken", state.token);
  localStorage.setItem("frrUser", state.user);
  localStorage.setItem("frrRole", state.role);
  localStorage.setItem("frrName", state.name);
}
