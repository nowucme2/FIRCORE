// Findings register: its views, and how many rows it shows before "Show more".
const FINDING_VIEWS = [
  ["control", "By control"],
  ["all", "All findings"],
  ["firewall", "By firewall"],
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
  reviewButton: document.querySelector("#reviewButton"),
  sampleButton: document.querySelector("#sampleButton"),
  reviewStatus: document.querySelector("#reviewStatus"),
  emptyState: document.querySelector("#emptyState"),
  findingsTabButton: document.querySelector("#findingsTabButton"),
  inventoryTabButton: document.querySelector("#inventoryTabButton"),
  coverageTabButton: document.querySelector("#coverageTabButton"),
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

document.querySelectorAll("[data-admin-tab]").forEach((button) => {
  button.addEventListener("click", () => switchAdminTab(button.dataset.adminTab));
});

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

if (elements.profileForm) {
  elements.profileForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setProfileStatus(elements.profileStatus, "", false);
    const response = await fetch("/api/v1/auth/profile", {
      method: "PATCH",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name: elements.profileName.value.trim() }),
    });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      setProfileStatus(elements.profileStatus, detail.detail || "Could not save your name.", true);
      return;
    }
    const session = await response.json();
    state.name = session.name;
    localStorage.setItem("frrName", state.name);
    setProfileStatus(elements.profileStatus, "Name saved.", false);
  });
}

if (elements.passwordForm) {
  elements.passwordForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setProfileStatus(elements.passwordStatus, "", false);
    const next = elements.newPassword.value;
    // Checked here as well as by the API: the confirmation field exists to
    // catch a typo, and the API never sees it.
    if (next !== elements.confirmPassword.value) {
      setProfileStatus(elements.passwordStatus, "The two new passwords do not match.", true);
      return;
    }
    const response = await fetch("/api/v1/auth/password", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        current_password: elements.currentPassword.value,
        new_password: next,
      }),
    });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      setProfileStatus(
        elements.passwordStatus,
        typeof detail.detail === "string" ? detail.detail : "Could not change your password.",
        true
      );
      return;
    }
    elements.passwordForm.reset();
    setProfileStatus(
      elements.passwordStatus,
      "Password changed. It applies the next time you sign in.",
      false
    );
  });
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

async function runReview() {
  const text = elements.configText.value.trim();
  if (!text) {
    setStatus("Paste or choose a firewall configuration first.", true);
    return;
  }

  state.configText = text;
  state.reviewName = elements.reviewName.value.trim() || reviewNameFromFile(elements.fileName.textContent);
  state.reviewTimestamp = currentTimestamp();
  setStatus("Running deterministic review...", false);
  elements.reviewButton.disabled = true;
  const scan = window.ScanConsole?.open({ kind: "review", fileName: state.reviewName, lineCount: text.split("\n").length });

  const data = new FormData();
  // The upload keeps its own name: reports are named `<upload>_report`.
  const chosenName = elements.fileName.textContent.trim();
  const uploadName = !chosenName || /^(No file selected|Sample )/i.test(chosenName)
    ? `${state.reviewName}.txt`
    : chosenName;
  data.append("file", new Blob([text], { type: "text/plain" }), uploadName);
  data.append("custom_checklist", elements.customChecklist.value.trim());
  data.append("storage_folder", elements.storageFolder.value.trim() || "default");
  data.append("review_name", state.reviewName);
  data.append("client", elements.reviewClient?.value.trim() || "");
  if (elements.checklistFile.files[0]) {
    data.append("checklist_file", elements.checklistFile.files[0]);
  }

  try {
    const response = await fetch("/api/v1/reviews/upload", {
      method: "POST",
      headers: authHeaders(),
      body: data,
    });

    if (response.status === 401) {
      scan?.close();
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const payload = await response.json();
    scan?.done(payload.result, payload);
    state.result = payload.result;
    state.reviewId = payload.history_item?.id || "";
    state.reportChecklistText = checklistResultToText(state.result.custom_checks || []);
    state.reviewTimestamp = timestampFromStoredFile(payload.stored_files?.[0]?.filename) || state.reviewTimestamp;
    state.lastReport = null;
    elements.checklistFile.value = "";
    elements.checklistFileName.textContent = "No checklist file selected";
    renderResult();
    switchWorkspaceTab("results");
    if ((state.result.custom_checks || []).length) {
      switchResultTab("checklist");
    } else {
      switchResultTab("findings");
    }
    await loadStoredFiles();
    await loadReviewHistory();
    const reviewWarnings = payload.warnings || [];
    setStatus(
      reviewWarnings.length ? `Review complete. ${reviewWarnings.join(" ")}` : "Review complete.",
      false
    );
  } catch (error) {
    scan?.fail(error.message);
    setStatus(`Review failed: ${error.message}`, true);
  } finally {
    elements.reviewButton.disabled = false;
  }
}

async function loadKnowledgeDashboard() {
  try {
    const response = await fetch("/api/v1/knowledge", {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    state.knowledge = await response.json();
    await loadBenchmarkMarketplace();
    await loadVulnerabilityMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus("Knowledge repository loaded.", false);
  } catch (error) {
    setKnowledgeStatus(`Knowledge dashboard failed: ${error.message}`, true);
  }
}

async function loadVulnerabilityMarketplace() {
  const response = await fetch("/api/v1/knowledge/vulnerability-marketplace", {
    headers: authHeaders(),
  });

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    throw new Error(await response.text());
  }

  state.vulnerabilityMarketplace = await response.json();
}

async function loadBenchmarkMarketplace() {
  const response = await fetch("/api/v1/knowledge/benchmark-marketplace", {
    headers: authHeaders(),
  });

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    throw new Error(await response.text());
  }

  state.benchmarkMarketplace = await response.json();
}

async function loadStoredFiles() {
  try {
    await loadStorageFolders();
    const response = await fetch("/api/v1/files", {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const files = await response.json();
    renderStoredFiles(files);
    setFilesStatus(files.length ? `${plural(files.length, "stored file")}.` : "No stored files yet.", false);
  } catch (error) {
    setFilesStatus(`Stored files failed: ${error.message}`, true);
  }
}

async function loadStorageFolders(selectedFolder = "") {
  const response = await fetch("/api/v1/files/folders", {
    headers: authHeaders(),
  });

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    throw new Error(await response.text());
  }

  state.storageFolders = await response.json();
  renderStorageFolders(selectedFolder || elements.storageFolder.value || "default");
}

async function createStorageFolder() {
  const name = elements.newStorageFolder.value.trim();
  if (!name) {
    setStatus("Enter a folder name first.", true);
    return;
  }

  try {
    const response = await fetch("/api/v1/files/folders", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name }),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const folder = await response.json();
    elements.newStorageFolder.value = "";
    await loadStorageFolders(folder.name);
    setStatus(`Folder ready: ${folder.name}`, false);
  } catch (error) {
    setStatus(`Create folder failed: ${error.message}`, true);
  }
}

async function loadReviewHistory(loadLatestRescanReport = false) {
  try {
    const response = await fetch("/api/v1/history", {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const items = await response.json();
    state.reviewHistory = items;
    renderReviewHistory(items);
    renderCustomerReports(items);
    renderRescanBaselines(items, loadLatestRescanReport);
    setHistoryStatus(
      items.length ? `${plural(items.length, "latest review record")} available. Older scans are pruned automatically.` : "No review history yet.",
      false
    );
  } catch (error) {
    setHistoryStatus(`Review history failed: ${error.message}`, true);
  }
}

/**
 * The customer's own reviews, on the one screen a customer has.
 *
 * History and stored files are already partitioned by the signed-in address,
 * so this list is scoped by the API rather than by the filter below.
 */
function renderCustomerReports(items) {
  if (!elements.customerReportsList) {
    return;
  }
  if (!items.length) {
    elements.customerReportsList.innerHTML =
      '<p class="muted">No reviews yet. Upload a configuration to produce your first report.</p>';
    return;
  }
  elements.customerReportsList.innerHTML = items
    .map((item) => {
      const name = String(item.filename || "").replace(/^\d{14}-[0-9a-f]{8}-/, "");
      return `<button type="button" class="customer-report-row" data-customer-review="${escapeAttribute(
        item.id
      )}">
        <span class="customer-report-name">${escapeHtml(name)}</span>
        <span class="customer-report-meta">${escapeHtml(formatDate(item.created_at))} \u00b7 ${escapeHtml(
          formatVendor(item.vendor)
        )} \u00b7 highest severity ${escapeHtml(item.highest_severity || "none")} \u00b7 ${plural(
          item.finding_count || 0,
          "affected rule or setting",
          "affected rules or settings"
        )}</span>
      </button>`;
    })
    .join("");
}

document.addEventListener("click", (event) => {
  const row = event.target.closest("[data-customer-review]");
  if (!row) {
    return;
  }
  loadReviewRecord(row.dataset.customerReview);
});

async function clearReviewHistory() {
  const confirmed = window.confirm("Clear all stored review history records?");
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch("/api/v1/history", {
      method: "DELETE",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadReviewHistory();
    setHistoryStatus(`Cleared ${plural(result.deleted, "review record")}.`, false);
  } catch (error) {
    setHistoryStatus(`Clear log failed: ${error.message}`, true);
  }
}

async function loadReviewRecord(reviewId, via = "history") {
  try {
    // A review someone else ran for this person's company is opened through
    // the dashboard route, which checks the client; history is private.
    const base = via === "dashboard" ? "/api/v1/dashboard/reviews" : "/api/v1/history";
    const response = await fetch(`${base}/${encodeURIComponent(reviewId)}`, {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const record = await response.json();
    state.result = record.result;
    state.reviewId = record.item.id;
    state.configText = "";
    state.reviewName = reviewNameFromFile(record.item.filename);
    state.reviewTimestamp = timestampFromStoredFile(record.item.filename) || currentTimestamp();
    state.lastReport = null;
    renderResult();
    if (state.role === "customer") {
      // A customer has no Results tab; their report buttons are on Upload.
      switchWorkspaceTab("upload");
      const loaded = document.querySelector("#customerLoadedReview");
      if (loaded) {
        const device = record.result?.inventory?.device_name;
        loaded.innerHTML = `Open now: <strong>${escapeHtml(state.reviewName)}</strong>${
          device ? ` ${entityTag(deviceKindOf(record.result?.vendor, record.result?.device_kind), device)}` : ""
        }, reviewed ${escapeHtml(formatDate(record.item.created_at))}. Choose a format below to download its report.`;
        loaded.classList.remove("hidden");
      }
    } else {
      switchWorkspaceTab("results");
      switchResultTab("findings");
    }
    setHistoryStatus(`Loaded review ${record.item.filename}.`, false);
  } catch (error) {
    setHistoryStatus(`Load review failed: ${error.message}`, true);
  }
}

async function deleteReviewRecord(reviewId) {
  const confirmed = window.confirm("Delete this stored review result?");
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch(`/api/v1/history/${encodeURIComponent(reviewId)}`, {
      method: "DELETE",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadReviewHistory();
    setHistoryStatus("Review record deleted.", false);
  } catch (error) {
    setHistoryStatus(`Delete review failed: ${error.message}`, true);
  }
}

async function deleteStoredFile(fileId) {
  const confirmed = window.confirm("Delete this stored review file?");
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch(`/api/v1/files/${encodeURIComponent(fileId)}`, {
      method: "DELETE",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadStoredFiles();
    setFilesStatus("Stored file deleted.", false);
  } catch (error) {
    setFilesStatus(`Delete failed: ${error.message}`, true);
  }
}

async function loadStoredFileIntoEditor(fileId) {
  try {
    const response = await fetch(`/api/v1/files/content/${encodeURIComponent(fileId)}`, {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const text = await response.text();
    elements.configText.value = text;
    state.configText = text;
    const name = fileId.split("/").pop() || "Stored file";
    elements.fileName.textContent = name;
    configTextChanged(name);
    setFilesStatus("Stored file loaded into configuration editor.", false);
  } catch (error) {
    setFilesStatus(`Load file failed: ${error.message}`, true);
  }
}

async function runRescan() {
  const baselineId = elements.rescanBaseline.value;
  const file = elements.rescanConfigFile.files[0];
  if (!baselineId || !file) {
    setRescanStatus("Choose an original scan and the new configuration file.", true);
    return;
  }
  elements.runRescanButton.disabled = true;
  setRescanStatus("Verifying the original vulnerabilities against the new configuration...", false);
  const scan = window.ScanConsole?.open({ kind: "rescan", fileName: file.name, lineCount: (await file.text()).split("\n").length });
  try {
    const data = new FormData();
    data.append("file", file);
    data.append("baseline_review_id", baselineId);
    data.append("storage_folder", elements.storageFolder.value || "default");
    data.append("review_name", elements.rescanName.value.trim());
    const response = await fetch("/api/v1/reviews/rescan", { method: "POST", headers: authHeaders(), body: data });
    if (response.status === 401) {
      scan?.close();
      expireSession();
      return;
    }
    if (!response.ok) throw new Error(await response.text());
    const payload = await response.json();
    scan?.done(payload.result, payload);
    state.result = payload.result;
    state.reviewId = payload.history_item?.id || "";
    state.reviewName = elements.rescanName.value.trim() || "Vulnerability rescan";
    state.reviewTimestamp = timestampFromStoredFile(payload.stored_files?.[0]?.filename) || currentTimestamp();
    renderResult();
    elements.rescanReportPanel.classList.remove("hidden");
    setRescanReportAvailability(true, payload.history_item);
    setRescanStatus(
      `Verification complete: ${payload.history_item?.resolved_count || 0} resolved and ${payload.history_item?.still_present_count || 0} still present. Final report is ready below.`,
      false
    );
    await loadReviewHistory();
  } catch (error) {
    scan?.fail(error.message);
    setRescanStatus(`Rescan failed: ${error.message}`, true);
  } finally {
    elements.runRescanButton.disabled = false;
  }
}

async function downloadStoredFile(fileId) {
  try {
    const response = await fetch(`/api/v1/files/download/${encodeURIComponent(fileId)}`, {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    const storedName = fileId.split("/").pop() || "stored-file";
    // A report downloads under its report name, without the storage prefix.
    link.download = fileId.startsWith("_reports/") ? storedName.replace(/^\d{14}-[a-f0-9]{8}-/i, "") : storedName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setFilesStatus("Download started.", false);
  } catch (error) {
    setFilesStatus(`Download failed: ${error.message}`, true);
  }
}

async function deleteSelectedStoredFiles() {
  const selected = selectedStoredFileIds();
  if (!selected.length) {
    setFilesStatus("Select one or more files first.", true);
    return;
  }

  const confirmed = window.confirm(`Delete ${plural(selected.length, "selected file")}?`);
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch("/api/v1/files/delete", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ file_ids: selected }),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadStoredFiles();
    setFilesStatus(
      `Deleted ${plural(result.deleted.length, "file")}.${result.missing.length ? ` ${result.missing.length} missing.` : ""}`,
      false
    );
  } catch (error) {
    setFilesStatus(`Bulk delete failed: ${error.message}`, true);
  }
}

async function scanKnowledgeSources() {
  elements.scanKnowledgeButton.disabled = true;
  setKnowledgeStatus("Scanning trusted knowledge sources...", false);

  try {
    const response = await fetch("/api/v1/knowledge/scan", {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    setKnowledgeStatus(
      `Scan complete: ${plural(result.updates_detected, "update")}, ${result.auto_published} auto-published, ${result.pending_approval} pending.`,
      false
    );
    await loadKnowledgeDashboard();
  } catch (error) {
    setKnowledgeStatus(`Knowledge scan failed: ${error.message}`, true);
  } finally {
    elements.scanKnowledgeButton.disabled = false;
  }
}

async function scanBenchmarkMarketplace() {
  elements.scanMarketplaceButton.disabled = true;
  setKnowledgeStatus("Downloading benchmark sources from the internet...", false);

  try {
    const response = await fetch("/api/v1/knowledge/benchmark-marketplace/scan", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadBenchmarkMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(
      `Benchmark download complete: ${result.downloaded} downloaded, ${result.failed} failed, ${result.pending_review} pending review.`,
      result.failed > 0
    );
  } catch (error) {
    setKnowledgeStatus(`Benchmark download failed: ${error.message}`, true);
  } finally {
    elements.scanMarketplaceButton.disabled = false;
  }
}

async function scanVulnerabilityMarketplace() {
  elements.scanVulnerabilityMarketplaceButton.disabled = true;
  setKnowledgeStatus("Downloading vulnerability sources from the internet...", false);

  try {
    const response = await fetch("/api/v1/knowledge/vulnerability-marketplace/scan", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadVulnerabilityMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(
      `CVE download complete: ${result.downloaded} downloaded, ${result.failed} failed, ${result.pending_review} pending review.`,
      result.failed > 0
    );
  } catch (error) {
    setKnowledgeStatus(`CVE download failed: ${error.message}`, true);
  } finally {
    elements.scanVulnerabilityMarketplaceButton.disabled = false;
  }
}

async function decideBenchmarkMarketplaceItem(itemId, action) {
  setKnowledgeStatus(`${action[0].toUpperCase()}${action.slice(1)} benchmark marketplace item...`, false);

  try {
    const response = await fetch(`/api/v1/knowledge/benchmark-marketplace/items/${itemId}/${action}`, {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadBenchmarkMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(`Benchmark marketplace item ${action}d.`, false);
  } catch (error) {
    setKnowledgeStatus(`Benchmark marketplace action failed: ${error.message}`, true);
  }
}

async function decideVulnerabilityMarketplaceItem(itemId, action) {
  setKnowledgeStatus(`${action[0].toUpperCase()}${action.slice(1)} vulnerability marketplace item...`, false);

  try {
    const response = await fetch(`/api/v1/knowledge/vulnerability-marketplace/items/${itemId}/${action}`, {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadVulnerabilityMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(`Vulnerability marketplace item ${action}d.`, false);
  } catch (error) {
    setKnowledgeStatus(`Vulnerability marketplace action failed: ${error.message}`, true);
  }
}

async function decideKnowledgeUpdate(updateId, action) {
  const actionLabel = action === "approve" ? "Approving" : "Rejecting";
  setKnowledgeStatus(`${actionLabel} knowledge update...`, false);

  try {
    const response = await fetch(`/api/v1/knowledge/updates/${updateId}/${action}`, {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadKnowledgeDashboard();
    setKnowledgeStatus(`Knowledge update ${action}d.`, false);
  } catch (error) {
    setKnowledgeStatus(`Knowledge update failed: ${error.message}`, true);
  }
}

async function generateReport(format, fromRescanTab = false) {
  const reportStatus = (message, isError) => {
    setStatus(message, isError);
    // The card moved to the Results tab, so a message written only to the
    // upload panel's status line would be on a screen the reader is not on.
    if (elements.reportStatus) {
      elements.reportStatus.textContent = message;
      elements.reportStatus.classList.toggle("error-text", Boolean(isError));
    }
    if (fromRescanTab) setRescanStatus(message, isError);
  };
  if (!state.result) {
    reportStatus("Run a review before generating reports.", true);
    return;
  }

  // PDF rendering runs to about half a minute on a large rulebase. Without a
  // note saying so, and with the buttons still live, a reader assumes nothing
  // happened and clicks again, queueing another render.
  const isRescan = state.result.review_type === "rescan";
  const kind = isRescan ? "final rescan report" : "report";
  reportStatus(
    `Generating ${format.toUpperCase()} ${kind}...` +
      (format === "pdf" ? " PDF rendering of a large rulebase can take up to a minute." : ""),
    false
  );
  const reportButtons = [
    elements.htmlReportButton,
    elements.docxReportButton,
    elements.pdfReportButton,
    elements.xlsxReportButton,
  ];
  const wasEnabled = reportButtons.map((button) => !button.disabled);
  reportButtons.forEach((button) => {
    button.disabled = true;
  });
  let response;
  try {
    response = await fetch(`/api/v1/reports/${format}`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        config_text: state.configText,
        review_id: state.reviewId || null,
        custom_checklist: state.reportChecklistText || elements.customChecklist.value.trim(),
        report_name: state.reviewName || "frr-review",
        report_timestamp: state.reviewTimestamp || currentTimestamp(),
      }),
    });
  } finally {
    reportButtons.forEach((button, index) => {
      button.disabled = !wasEnabled[index];
    });
  }

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    reportStatus(`${format.toUpperCase()} report failed. PDF requires native WeasyPrint libraries.`, true);
    return;
  }

  const blob = await response.blob();
  const storedFile = response.headers.get("X-FRR-Stored-File") || "";
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const extension = format === "html" ? "html" : format;
  link.href = url;
  link.download = downloadName(response) || `${state.reviewName || "ficore"}_report.${extension}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  state.lastReport = storedFile
    ? {
        id: storedFile,
        format: format.toUpperCase(),
      }
    : null;
  renderReportLocation();
  await loadStoredFiles();
  reportStatus(
    storedFile
      ? `${format.toUpperCase()} report downloaded and saved in Stored files > ${formatReportPath(storedFile)}.`
      : `${format.toUpperCase()} report downloaded by the browser.`,
    false
  );
}

async function loadAssistantStatus() {
  elements.floatingAssistantHealth.className = "assistant-health-dot checking";
  elements.floatingAssistantHealthText.textContent = "Checking AI...";
  try {
    const response = await fetch("/api/v1/assistant/status", { headers: authHeaders() });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) {
      throw new Error("Status unavailable");
    }
    const status = await response.json();
    state.assistantProvider = status;
    // With AI switched off the FRR engine still answers, so it is not an
    // error state: the dot is neutral, not red.
    const mode = status.available ? "ready" : status.configured ? "offline" : "engine";
    elements.floatingAssistantHealth.className = `assistant-health-dot ${mode}`;
    elements.floatingAssistantHealthText.textContent = status.available
      ? `${status.provider === "bedrock" ? "Claude on Bedrock" : "Local AI"} ready`
      : status.configured
        ? status.detail || "AI unavailable — FICORE engine answers"
        : "FICORE engine · AI off";
    elements.floatingAssistantLauncher.classList.toggle("assistant-offline", Boolean(status.configured && !status.available));
  } catch {
    elements.floatingAssistantHealth.className = "assistant-health-dot engine";
    elements.floatingAssistantHealthText.textContent = "FICORE engine";
  }
}

async function askAssistant(questionOverride = "", inputSource = "main", focusFindingId) {
  const input = inputSource === "floating" ? elements.floatingAssistantQuestion : elements.assistantQuestion;
  const question = (questionOverride || input.value).trim();
  if (!question) {
    setAssistantStatus("Type a question first.", true);
    return;
  }
  if (state.assistantBusy) return;
  state.assistantBusy = true;
  const focus = focusFindingId !== undefined ? focusFindingId : state.panelFindingId || null;
  const history = assistantConversation()
    .filter((turn) => !turn.pending && turn.content)
    .slice(-8)
    .map((turn) => ({ role: turn.role, content: turn.content }));
  pushAssistantTurn({ role: "user", content: question, focus: focus ? findingById(focus)?.title || "" : "" });
  input.value = "";
  autoGrowComposer();
  showAssistantTyping(true);
  setAssistantStatus("", false);
  elements.askAssistantButton.disabled = true;
  elements.askFloatingAssistantButton.disabled = true;

  // The server loads the stored review by id; the whole result is sent only
  // for a review that has none.
  const base = { question, focus_finding_id: focus, history };
  if (state.reviewId) base.review_id = state.reviewId;
  else base.result = state.result;
  const post = async (mode) => {
    const response = await fetch("/api/v1/assistant/ask", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ ...base, mode }),
    });
    if (response.status === 401) {
      expireSession();
      throw new Error("Session expired");
    }
    if (!response.ok) throw new Error(await response.text());
    return response.json();
  };

  // Phase 1: FRR's own answer, which is immediate and exact.
  let facts = null;
  try {
    facts = await post("facts");
    pushAssistantTurn({ role: "assistant", content: facts.answer || "No answer returned.", source: facts.source, model: facts.model || "" });
    renderAssistantMessage(question, facts);
  } catch (error) {
    pushAssistantTurn({ role: "assistant", content: `The assistant could not answer: ${error.message}`, source: "error" });
  } finally {
    state.assistantBusy = false;
    showAssistantTyping(false);
    elements.askAssistantButton.disabled = false;
    elements.askFloatingAssistantButton.disabled = false;
  }

  // Phase 2: when a model is configured, its explanation follows. It does not
  // hold up the next question -- a local model on a CPU can take a minute.
  if (!facts || facts.source === "application-guide" || !state.assistantProvider?.available) return;
  const pendingId = `ai-${Date.now()}`;
  pushAssistantTurn({ role: "assistant", pending: true, id: pendingId, kind: "ai", content: "" });
  try {
    const explained = await post("ai");
    replaceAssistantTurn(pendingId, explained.answer
      ? { pending: false, content: explained.answer, source: explained.source, model: explained.model || "" }
      : { pending: false, content: "", source: "ai-unavailable" });
    if (explained.answer) renderAssistantMessage(`${question} (AI explanation)`, explained);
  } catch {
    replaceAssistantTurn(pendingId, { pending: false, content: "", source: "ai-unavailable" });
  }
}

/**
 * Clear the finding filters when a different review is opened.
 *
 * They survived the switch: filtering to "high", then opening another review,
 * showed five groups of a device the reader had not filtered -- the new review
 * seen through the previous one's filter.
 */
function resetFindingFilters() {
  state.findingSeverity = "all";
  state.findingStatus = "all";
  state.findingSearch = "";
  state.findingFirewall = "all";
  state.findingLimit = FINDING_PAGE;
  state.expandedControls = new Set();
  state.expandedLimits = {};
  if (elements.findingFirewallFilter) elements.findingFirewallFilter.value = "all";
  if (elements.findingPanel && !elements.findingPanel.classList.contains("hidden")) closeFindingPanel();
  if (elements.findingSeverityFilter) elements.findingSeverityFilter.value = "all";
  if (elements.findingStatusFilter) elements.findingStatusFilter.value = "all";
  if (elements.findingSearch) elements.findingSearch.value = "";
  if (elements.findingJumpSelect) elements.findingJumpSelect.value = "";
  state.inventorySearch = "";
  if (elements.inventorySearch) elements.inventorySearch.value = "";
  if (state.rr) state.rr.key = "shadowed";
}

function renderResult() {
  resetFindingFilters();
  const result = state.result;
  const findings = result.findings || [];
  elements.emptyState.classList.add("hidden");
  elements.summaryBlock.classList.remove("hidden");
  const counts = result.finding_status_counts || {};
  const severityCounts = (result.findings || []).reduce((acc, finding) => { acc[finding.severity] = (acc[finding.severity] || 0) + 1; return acc; }, {});
  // Same sentence the report writes. The workspace used to build its own copy,
  // which kept the "33 distinct finding(s) across 1 review target(s)" wording
  // and the run-on clauses after the report had dropped both, so the two halves
  // of the product described the same review differently.
  const bands = (result.risk_summary || {}).band_counts || {};
  const fixFirst = bands.P1 || 0;
  const planNow = bands.P2 || 0;
  const distinct = new Set((result.findings || []).map((finding) => controlIdOf(finding) || finding.title)).size;
  const targetCount = (result.inventory_contexts || []).length || 1;
  const parts = [
    `This review found ${plural(distinct, "distinct finding")} across ${plural(targetCount, "review target")}, ` +
      `affecting ${plural((result.findings || []).length, "rule, interface or setting", "rules, interfaces or settings")}.`,
  ];
  const rated = (result.findings || []).some((finding) => finding.risk);
  if (fixFirst || planNow) {
    parts.push(
      `${plural(fixFirst, "finding")} ${fixFirst === 1 ? "is" : "are"} rated P1 and should be fixed first; ` +
        `${planNow} ${planNow === 1 ? "is" : "are"} rated P2 and should be planned now.`
    );
  } else if (!rated) {
    // Saying nothing here is how a stale review came to look like a clean one.
    parts.push(
      "This review was produced before risk rating was added, so its findings carry no priority. " +
        "Re-run the scan on the same configuration to prioritise them."
    );
  }
  const severityText = Object.entries(severityCounts)
    .map(([name, count]) => `${name.charAt(0).toUpperCase() + name.slice(1)} ${count}`)
    .join(", ");
  if (severityText) parts.push(`Severity across all instances: ${severityText}.`);
  const statusText = Object.entries(counts)
    .map(([name, count]) => `${name.replaceAll("_", " ")} ${count}`)
    .join(", ");
  if (statusText) parts.push(`Assessment status: ${statusText}.`);
  parts.push(
    "Controls marked MANUAL could not be settled from the export and require assessor evidence " +
      "before the final security conclusion is closed."
  );
  elements.summaryBlock.textContent = result.review_type === "rescan" ? result.summary : parts.join(" ");
  paintHeadlineMetrics(result, findings);
  state.lastReport = null;
  renderReportLocation();

  for (const button of [
    elements.htmlReportButton,
    elements.docxReportButton,
    elements.pdfReportButton,
    elements.xlsxReportButton,
  ]) {
    button.disabled = false;
  }

  renderFindingControls(findings);
  renderFilteredFindings();
  window.setTimeout(openFindingFromHash, 0);
  renderInventory(result.inventory, result.inventory_contexts || []);
  renderNetworkMap(result.topology);
  // Each review has its own conversation.
  renderAssistantConversation();
  renderAnalysisCoverage(result.analysis_coverage, result.manual_validation_tasks || [], result.finding_status_counts || {});
  renderChecklist(result.custom_checks || []);
  renderCompliance(result.compliance_summary);
  renderRelationships();
  renderFlowTestCases(result.flow_assessment);
}

function renderReportLocation() {
  if (!state.lastReport?.id) {
    elements.reportLocationPanel.classList.add("hidden");
    elements.reportLocationText.textContent = "No report generated yet.";
    elements.reportStoredDownloadButton.disabled = true;
    return;
  }

  elements.reportLocationPanel.classList.remove("hidden");
  elements.reportLocationText.textContent = `${state.lastReport.format} saved in Stored files > ${formatReportPath(
    state.lastReport.id
  )}`;
  elements.reportStoredDownloadButton.disabled = false;
}

function formatReportPath(fileId) {
  return String(fileId || "").replace(/^_?reports\//, "reports/");
}

function currentTimestamp() {
  const now = new Date();
  const pad = (value) => String(value).padStart(2, "0");
  return `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}${pad(
    now.getUTCHours()
  )}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;
}

/** The file name the server gave a download, from Content-Disposition. */
function downloadName(response) {
  const header = response.headers.get("Content-Disposition") || "";
  const encoded = header.match(/filename\*=UTF-8''([^;]+)/i);
  if (encoded) {
    try { return decodeURIComponent(encoded[1]); } catch (error) { return ""; }
  }
  const plain = header.match(/filename="?([^";]+)"?/i);
  return plain ? plain[1] : "";
}

function timestampFromStoredFile(filename) {
  const match = String(filename || "").match(/^(\d{14})-/);
  return match ? match[1] : "";
}

function reviewNameFromFile(filename) {
  const cleaned = String(filename || "")
    .replace(/^No file selected$/i, "")
    .replace(/^\d{14}-[a-f0-9]{8}-/i, "")
    .replace(/\.[^.]+$/, "")
    .replace(/(-config|-checklist|-frr-report|_report)$/i, "")
    .trim();
  return cleaned || "frr-review";
}

function switchWorkspaceTab(tabName) {
  const panels = {
    dashboard: elements.dashboardWorkspacePanel,
    upload: elements.uploadWorkspacePanel,
    results: elements.resultsWorkspacePanel,
    relationships: elements.relationshipsWorkspacePanel,
    rescan: elements.rescanWorkspacePanel,
    stored: elements.storedWorkspacePanel,
    admin: elements.adminWorkspacePanel,
    profile: elements.profileWorkspacePanel,
    help: elements.helpWorkspacePanel,
  };
  const buttons = {
    dashboard: elements.dashboardWorkspaceButton,
    upload: elements.uploadWorkspaceButton,
    results: elements.resultsWorkspaceButton,
    relationships: elements.relationshipsWorkspaceButton,
    rescan: elements.rescanWorkspaceButton,
    stored: elements.storedWorkspaceButton,
    admin: elements.adminWorkspaceButton,
    profile: elements.profileWorkspaceButton,
    help: elements.helpWorkspaceButton,
  };
  Object.entries(panels).forEach(([name, panel]) => {
    panel.classList.toggle("hidden", name !== tabName);
  });
  Object.entries(buttons).forEach(([name, button]) => {
    button.classList.toggle("active", name === tabName);
  });
  if (tabName === "dashboard") {
    startDashboardRefresh();
  } else {
    stopDashboardRefresh();
  }
  if (tabName === "stored") {
    loadStoredFiles();
  }
  if (tabName === "rescan") {
    loadReviewHistory(true);
  }
  // The tiles summarise a result, so they belong with the result. Upload and
  // Rescan both switch to Results the moment one exists, which means the tiles
  // were only ever seen there reading "Not reviewed / 0 / 0 / 0" -- 135px of
  // zeros above the configuration window, which wants the height.
  document.querySelector(".metrics-row").classList.toggle("hidden", tabName !== "results");

  if (tabName === "admin") {
    // A consultant has no Knowledge sub-tab, so Administration always opens on
    // Users for them rather than on a panel that is not there.
    const current = document.querySelector("[data-admin-tab].active");
    const usable =
      current && !current.classList.contains("hidden") ? current.dataset.adminTab : "users";
    switchAdminTab(usable);
  }
  if (tabName === "profile") {
    renderProfile();
  }
  if (tabName === "relationships") {
    paintRelationshipsPage();
  }
}

/** The Network map page: the open review's name, or how to open one. */
function paintRelationshipsPage() {
  const result = state.result;
  document.querySelector("#relationshipsEmpty")?.classList.toggle("hidden", Boolean(result));
  const line = document.querySelector("#relationshipsReview");
  if (line) {
    line.innerHTML = result
      ? `Review of ${entityTag(deviceKindOf(result.vendor, result.device_kind), result.inventory?.device_name || "the device")}${state.reviewName && state.reviewName !== result.inventory?.device_name ? ` · ${escapeHtml(state.reviewName)}` : ""}`
      : "";
  }
  if (!result) {
    elements.netmapCard?.classList.add("hidden");
    return;
  }
  // The canvas measures its width when drawn; the page was hidden until now.
  state.netmapView = null;
  paintNetworkMap();
}

function renderFindingControls(findings) {
  elements.findingsControls.classList.toggle("hidden", !findings.length);
  const firewalls = [...new Set(findings.map(findingTarget))].sort();
  elements.findingFirewallFilter.innerHTML = [
    '<option value="all">All firewalls</option>',
    ...firewalls.map((name) => `<option value="${escapeAttribute(name)}">${escapeHtml(name)}</option>`),
  ].join("");
  elements.findingFirewallFilter.value = firewalls.includes(state.findingFirewall) ? state.findingFirewall : "all";
  // One entry per condition, not per instance. Listing every instance gave a
  // 350-row dropdown for 39 distinct conditions on one device, the same name
  // repeating dozens of times -- and it contradicted the rest of the workspace,
  // which counts a condition once however many rules it affects.
  const seen = new Map();
  findings.forEach((finding, index) => {
    const key = controlIdOf(finding) || finding.title;
    if (!seen.has(key)) {
      seen.set(key, { index, finding, count: 0 });
    }
    seen.get(key).count += 1;
  });
  const entries = [...seen.values()].sort(
    (a, b) =>
      severityRank(a.finding.severity) - severityRank(b.finding.severity) ||
      b.count - a.count
  );
  elements.findingJumpSelect.innerHTML = [
    '<option value="">Select finding</option>',
    ...entries.map(({ index, finding, count }) => {
      const name = finding.title.split(":")[0].trim();
      const affected = count > 1 ? ` (${count})` : "";
      return `<option value="${index}">${escapeHtml(
        finding.severity.toUpperCase()
      )} - ${escapeHtml(name)}${affected}</option>`;
    }),
  ].join("");
}

function renderFilteredFindings() {
  const findings = filteredFindings();
  const verifications = state.result?.rescan_verifications || [];
  const verificationTable = verifications.length ? `<section class="coverage-card"><h3>Original vulnerability verification</h3><div class="table-scroll"><table><thead><tr><th>Original vulnerability</th><th>Severity</th><th>Verification</th></tr></thead><tbody>${verifications.map((item) => `<tr><td>${escapeHtml(item.title)}</td><td>${escapeHtml(item.severity)}</td><td><span class="status-badge">${item.status === "resolved" ? "RESOLVED" : "STILL PRESENT"}</span></td></tr>`).join("")}</tbody></table></div><p class="muted-text">Only findings from the selected original scan are included. New findings detected during analysis are excluded from this rescan.</p></section>` : "";
  if (!state.result?.findings?.length) {
    elements.findingsList.innerHTML = verificationTable || '<p class="muted-text">No findings generated.</p>';
    return;
  }
  const statusLegend = `<details class="status-legend"><summary>What FAIL, PASS, MANUAL and INFO mean</summary><div class="table-scroll"><table><thead><tr><th>Status</th><th>Meaning</th><th>Who acts</th></tr></thead><tbody>
    <tr><td class="status-fail">FAIL</td><td>Configuration evidence shows the control is not met.</td><td>Remediate on the device.</td></tr>
    <tr><td class="status-pass">PASS</td><td>Configuration evidence shows the control is met, or it does not apply.</td><td>No action.</td></tr>
    <tr><td class="status-manual">MANUAL</td><td>The export does not contain enough evidence to decide. Not a pass and not a fail.</td><td>Assessor verifies on the device and records evidence.</td></tr>
    <tr><td class="status-info">INFO</td><td>An observation recorded for context. No pass or fail judgement is made.</td><td>Read only.</td></tr>
  </tbody></table></div></details>`;
  elements.findingsList.innerHTML = findings.length
    ? verificationTable + renderFindingRegister(findings) + statusLegend
    : (state.findingSeverity === "critical"
      ? '<p class="muted-text">No Critical findings were detected from the supplied configuration evidence.</p>'
      : '<p class="muted-text">No findings match the selected filters.</p>');
}

// ----- findings register ----------------------------------------------------
//
// The tab used to render every finding as a full card inside the page: about
// 1,600px each, so opening one control of 11 shadowed rules made the page
// 22,895px long and opening every control made it 411,667px. The register is
// one compact row per control, expanding to one row per instance; a finding's
// detail opens in a panel over the list with its own scroll.


function findingResult(finding, taskByFinding = findingTaskIndex()) {
  const task = taskByFinding[finding.id];
  if (finding.assessment_status === "confirmed") return "FAIL";
  if (finding.assessment_status === "informational") return "INFO";
  if (task?.status === "pass") return "PASS";
  if (task?.status === "fail") return "FAIL";
  // The export cannot settle the control; an assessor must verify it.
  return "MANUAL";
}

function findingTaskIndex() {
  return Object.fromEntries((state.result?.manual_validation_tasks || []).map((task) => [task.finding_id, task]));
}

function findingTarget(finding) {
  return finding.context_name || finding.device_name || "Default";
}

/** The part of the title that names this instance -- the rule, the setting. */
function findingInstanceLabel(finding) {
  const at = finding.title.indexOf(":");
  return at >= 0 ? finding.title.slice(at + 1).trim() : finding.title;
}

function resultPill(result) {
  return `<span class="result-pill result-${escapeAttribute(result.toLowerCase())}">${escapeHtml(result)}</span>`;
}

function severityPill(severity) {
  return `<span class="severity-chip ${escapeAttribute(severity)}">${escapeHtml(severity)}</span>`;
}

// The band alone: a bare score beside it read as an instance count. The score
// is shown in the finding panel, next to the reasons that produce it.
function priorityChip(band) {
  if (!band) return '<span class="muted-text">&mdash;</span>';
  return `<span class="risk-chip risk-${escapeAttribute(band)}">${escapeHtml(band)}</span>`;
}

function firewallChips(targets) {
  const shown = targets.slice(0, 2).map((name) => `<span class="fw-chip fw-chip-tagged" title="${escapeAttribute(name)}"><b class="ent-mini ent-${ENTITY_KINDS[targetKind(name)]?.family || "device"}">${escapeHtml(entityTagLabel(targetKind(name)))}</b><span class="fw-chip-name">${escapeHtml(name)}</span></span>`).join("");
  return shown + (targets.length > 2 ? `<span class="fw-chip fw-chip-more">+${targets.length - 2}</span>` : "");
}

/**
 * Why an instance ranks above its siblings, on the row itself: most of a
 * control's instances score alike, and the ones reachable from the internet
 * or an untrusted zone are the reason the order changes.
 */
function exposureChip(finding) {
  const risk = finding.risk;
  if (!risk || !["internet", "untrusted"].includes(risk.exposure)) return "";
  const label = risk.exposure === "internet" ? "Internet-facing" : "Untrusted zone";
  const direction = ["inbound", "outbound"].includes(risk.exposure_direction) ? ` \u00b7 ${risk.exposure_direction}` : "";
  return ` <span class="exposure-chip exposure-${escapeAttribute(risk.exposure)}" title="Priority raised: reachable from ${escapeAttribute(risk.exposure === "internet" ? "the internet" : "an untrusted zone")}">${label}${direction}</span>`;
}

function stateTag(finding) {
  return finding.configuration_state
    ? ` <span class="status-badge state-${escapeAttribute(finding.configuration_state)}">${escapeHtml(finding.configuration_state.replaceAll("_", " "))}</span>`
    : "";
}

/** Actionable severities first, then risk: the order the report uses. */
function priorityCompare(a, b) {
  const block = (severity) => (severityRank(severity) <= 2 ? 0 : 1);
  return (
    block(a.severity) - block(b.severity) ||
    (b.score ?? -1) - (a.score ?? -1) ||
    severityRank(a.severity) - severityRank(b.severity)
  );
}

/** Worst severity first, then risk: the report's order. */
function severityCompare(a, b) {
  return severityRank(a.severity) - severityRank(b.severity) || (b.score ?? -1) - (a.score ?? -1);
}

function registerCompare(a, b) {
  const { key, dir } = state.findingSort;
  let order = 0;
  if (key === "severity") order = severityCompare(a, b);
  else if (key === "instances") order = (b.count ?? 1) - (a.count ?? 1);
  else if (key === "finding") order = a.title.localeCompare(b.title);
  else order = priorityCompare(a, b);
  order = order || (b.count ?? 1) - (a.count ?? 1) || a.title.localeCompare(b.title);
  return dir === "asc" ? -order : order;
}

function instanceItem(finding, taskByFinding) {
  return {
    finding,
    title: findingInstanceLabel(finding),
    severity: finding.severity,
    band: finding.risk?.band || null,
    score: finding.risk?.score ?? null,
    result: findingResult(finding, taskByFinding),
    target: findingTarget(finding),
  };
}

function buildControlRows(findings, taskByFinding) {
  const groups = new Map();
  findings.forEach((finding) => {
    const key = controlIdOf(finding);
    if (!groups.has(key)) {
      // `band: null`, not "P4": a review stored before risk rating carries no
      // risk, and defaulting to P4 called three HIGH findings housekeeping.
      groups.set(key, { key, title: finding.title.split(":")[0].trim(), severity: finding.severity, band: null, score: null, items: [], results: new Set(), targets: [] });
    }
    const group = groups.get(key);
    const item = instanceItem(finding, taskByFinding);
    group.items.push(item);
    group.results.add(item.result);
    if (!group.targets.includes(item.target)) group.targets.push(item.target);
    // The worst instance speaks for the control, as it does in the report.
    if (severityRank(finding.severity) < severityRank(group.severity)) group.severity = finding.severity;
    if (item.score !== null && (group.score === null || item.score > group.score)) {
      group.score = item.score;
      group.band = item.band;
    }
  });
  return [...groups.values()].map((group) => {
    group.count = group.items.length;
    group.items.sort((a, b) => severityCompare(a, b) || a.title.localeCompare(b.title));
    return group;
  });
}

function registerHeader(showCount = true) {
  const sortable = (key, label, cls = "") => {
    const active = state.findingSort.key === key;
    const arrow = active ? (state.findingSort.dir === "desc" ? " ↓" : " ↑") : "";
    return `<th class="${cls}${active ? " sort-active" : ""}"><button type="button" class="sort-button" data-sort="${key}">${label}${arrow}</button></th>`;
  };
  return `<thead><tr>
    <th class="reg-caret-col"></th>
    ${sortable("priority", "Priority", "reg-priority-col")}
    ${sortable("finding", "Finding")}
    ${sortable("severity", "Severity")}
    <th>Result</th>
    <th>Firewall</th>
    ${showCount ? sortable("instances", "Instances", "count-col") : '<th class="count-col">Rule</th>'}
  </tr></thead>`;
}

/**
 * One instance. Under a control row it carries only what the control row does
 * not already say: severity and result never differ between instances of one
 * control, so repeating "P2 HIGH FAIL" on 88 rows was noise. The priority
 * band is shown only where it differs from the control's -- an exception
 * worth seeing. Rows standing alone (All findings, By rule) show everything.
 */
/** One line under a rule-pair row saying why, so the list is readable without opening each. */
function findingReason(finding) {
  const why = finding.rule_relation?.summary;
  if (!why) return "";
  const tone = finding.rule_relation.verdict_kind === "conflict_permits" || finding.rule_relation.verdict_kind === "temporary_made_permanent" ? " is-serious" : "";
  return `<small class="reg-reason${tone}">${escapeHtml(why)}</small>`;
}

function instanceRow(item, cls = "reg-instance", label = item.title, parent = null, order = "") {
  const finding = item.finding;
  const rule = finding.policy_sequence != null || finding.policy_position != null
    ? `<span title="Place in the rule list${RULE_NUMBER_WORD[state.result?.vendor] && finding.policy_sequence != null ? `; ${RULE_NUMBER_WORD[state.result?.vendor]} in the configuration: ${finding.policy_sequence}` : ""}">${escapeHtml(ruleNumber(finding.policy_position, finding.policy_sequence))}</span>`
    : "";
  const priority = !parent ? priorityChip(item.band) : item.band && item.band !== parent.band ? priorityChip(item.band) : "";
  const severity = !parent || item.severity !== parent.severity ? severityPill(item.severity) : "";
  const result = !parent || parent.results.size > 1 ? resultPill(item.result) : "";
  return `<tr class="reg-row ${cls}" data-open-finding="${escapeAttribute(finding.id)}" data-order="${escapeAttribute(order)}" tabindex="0">
    <td class="reg-caret"></td>
    <td class="reg-priority">${priority}</td>
    <td class="reg-title">${label === item.title ? entityTag(findingSubjectKind(finding), label) : `<span>${escapeHtml(label)}</span>`}${stateTag(finding)}${exposureChip(finding)}${findingReason(finding)}</td>
    <td>${severity}</td>
    <td>${result}</td>
    <td>${firewallChips([item.target])}</td>
    <td class="count-col mono">${rule}</td>
  </tr>`;
}

function controlBody(group, expandKey) {
  const single = group.count === 1;
  const open = !single && state.expandedControls.has(expandKey);
  const results = ["FAIL", "MANUAL", "PASS", "INFO"].filter((r) => group.results.has(r)).map(resultPill).join(" ");
  // Previous / Next in the panel walk this control's instances.
  state.panelOrders[expandKey] = { ids: group.items.map((item) => item.finding.id), label: group.title };
  const action = single
    ? `data-open-finding="${escapeAttribute(group.items[0].finding.id)}" data-order="${escapeAttribute(expandKey)}"`
    : `data-toggle-control="${escapeAttribute(expandKey)}" aria-expanded="${open}"`;
  const shown = open ? group.items.slice(0, state.expandedLimits[expandKey] || FINDING_PAGE) : [];
  const more = open && group.items.length > shown.length
    ? `<tr class="reg-more"><td></td><td colspan="6"><button type="button" class="link-button" data-expand-more="${escapeAttribute(expandKey)}">${moreLabel(group.items.length - shown.length, "instances")}</button></td></tr>`
    : "";
  return `<tbody class="reg-control${open ? " is-open" : ""}" id="group-${escapeAttribute(group.key.toLowerCase())}" data-control="${escapeAttribute(group.key)}">
    <tr class="reg-row reg-control-row" ${action} tabindex="0">
      <td class="reg-caret">${single ? "" : `<span class="caret">${open ? "▾" : "▸"}</span>`}</td>
      <td class="reg-priority">${priorityChip(group.band)}</td>
      <td class="reg-title"><span>${escapeHtml(group.title)}</span>${single ? stateTag(group.items[0].finding) : ""}<small class="mono">${escapeHtml(group.key)}</small></td>
      <td>${severityPill(group.severity)}</td>
      <td>${results}</td>
      <td>${firewallChips(group.targets)}</td>
      <td class="count-col">${group.count}</td>
    </tr>
    ${shown.map((item) => instanceRow(item, "reg-instance", item.title, group, expandKey)).join("")}
    ${more}
  </tbody>`;
}

function policyNameIndex() {
  const names = {};
  (state.result?.inventory_contexts || []).forEach((context) => {
    (context.security_policies || []).forEach((policy) => {
      names[policy.id] = { name: policy.name, sequence: policy.sequence, position: policy.position, context: context.context_name || context.device_name || "" };
    });
  });
  return names;
}

function renderFindingRegister(findings) {
  const taskByFinding = findingTaskIndex();
  const controls = buildControlRows(findings, taskByFinding).sort(registerCompare);
  const firewalls = [...new Set(findings.map(findingTarget))];
  const policies = policyNameIndex();
  const ruleOf = (finding) => (finding.evidence || []).map((e) => e.location).find((location) => policies[location]);
  const ruleCount = new Set(findings.map(ruleOf).filter(Boolean)).size;
  const counts = { control: controls.length, all: findings.length, firewall: firewalls.length, rule: ruleCount };
  const toggle = FINDING_VIEWS.map(
    ([key, label]) =>
      `<button type="button" class="view-toggle${state.findingView === key ? " active" : ""}" data-finding-view="${key}">${label} <span>${counts[key]}</span></button>`
  ).join("");
  const sortLabel = { priority: "priority — highest risk first", severity: "severity — worst first, then priority", instances: "instances", finding: "name" }[state.findingSort.key];

  // The order the panel steps through with Previous / Next: the order shown,
  // narrowed to the control or rule a finding was opened from.
  const order = [];
  state.panelOrders = {};
  let body = "";
  if (state.findingView === "all") {
    const items = findings.map((f) => instanceItem(f, taskByFinding)).sort(registerCompare);
    const shown = items.slice(0, state.findingLimit);
    shown.forEach((item) => order.push(item.finding.id));
    state.panelOrders.all = { ids: shown.map((item) => item.finding.id), label: "all findings" };
    body = `<tbody>${shown.map((item) => instanceRow(item, "reg-flat", item.title, null, "all")).join("")}</tbody>` + registerMore(items.length - shown.length);
  } else if (state.findingView === "firewall") {
    body = firewalls.sort().map((firewall) => {
      const own = findings.filter((f) => findingTarget(f) === firewall);
      const groups = buildControlRows(own, taskByFinding).sort(registerCompare);
      groups.forEach((g) => g.items.forEach((item) => order.push(item.finding.id)));
      return `<tbody class="reg-section"><tr><th colspan="7">${escapeHtml(firewall)} <span>${plural(own.length, "finding")} · ${plural(groups.length, "control")}</span></th></tr></tbody>`
        + groups.map((group) => controlBody(group, `${firewall}|${group.key}`)).join("");
    }).join("");
  } else if (state.findingView === "rule") {
    const byRule = new Map();
    findings.forEach((f) => {
      const rule = ruleOf(f);
      if (rule) {
        if (!byRule.has(rule)) byRule.set(rule, []);
        byRule.get(rule).push(f);
      }
    });
    const rules = [...byRule.entries()]
      .map(([id, list]) => ({ id, list: list.map((f) => instanceItem(f, taskByFinding)).sort(severityCompare) }))
      .sort((a, b) => b.list.length - a.list.length || severityCompare(a.list[0], b.list[0]));
    const shown = rules.slice(0, state.findingLimit);
    body = shown.map(({ id, list }) => {
      const policy = policies[id];
      list.forEach((item) => order.push(item.finding.id));
      state.panelOrders[`rule:${id}`] = { ids: list.map((item) => item.finding.id), label: `rule ${policy.name}` };
      return `<tbody class="reg-section"><tr><th colspan="7"><span class="mono">${escapeHtml(ruleNumber(policy.position, policy.sequence))}</span> ${escapeHtml(policy.name)} <span>${escapeHtml(policy.context)} · ${plural(list.length, "finding")}</span></th></tr></tbody>`
        + `<tbody>${list.map((item) => instanceRow(item, "reg-instance", item.finding.title.split(":")[0].trim(), null, `rule:${id}`)).join("")}</tbody>`;
    }).join("") + registerMore(rules.length - shown.length, "rules");
  } else {
    controls.forEach((g) => g.items.forEach((item) => order.push(item.finding.id)));
    body = controls.map((group) => controlBody(group, group.key)).join("");
  }
  state.panelOrder = order;

  return `<section class="finding-register">
    <div class="register-head">
      <div class="view-toggles" role="tablist">${toggle}</div>
      <div class="register-meta">
        <span>Sorted by ${escapeHtml(sortLabel)}</span>
        <details class="scoring-logic"><summary>How priority is scored</summary>
          <p><strong>Severity</strong> is the control's rating and never changes. <strong>Priority</strong> (P1–P4 and a score) places that severity where the rule or setting actually sits: internet-facing and untrusted exposure raise it, internal-only and hard-to-exploit conditions lower it. Open a finding to see the reasons for its score.</p>
          <p>P1 fix first · P2 plan now · P3 schedule · P4 housekeeping. Critical, high and medium are listed before low and info whatever their score.</p>
        </details>
      </div>
    </div>
    <div class="table-scroll"><table class="register-table">${registerHeader(state.findingView !== "all" && state.findingView !== "rule")}${body}</table></div>
  </section>`;
}

/** "Show the remaining 38 instances", or "Show 50 more of 120 remaining ...". */
function moreLabel(remaining, noun) {
  return remaining <= FINDING_PAGE
    ? `Show the remaining ${remaining} ${noun}`
    : `Show ${FINDING_PAGE} more of ${remaining} remaining ${noun}`;
}

function registerMore(remaining, noun = "findings") {
  return remaining > 0
    ? `<tbody><tr class="reg-more"><td></td><td colspan="6"><button type="button" class="link-button" data-register-more>${moreLabel(remaining, noun)}</button></td></tr></tbody>`
    : "";
}

// ----- finding detail panel -------------------------------------------------

function findingById(id) {
  return (state.result?.findings || []).find((finding) => finding.id === id);
}

function openFindingPanel(id, { tab = null, order = null } = {}) {
  const finding = findingById(id);
  if (!finding) return;
  const group = order ? state.panelOrders[order] : null;
  if (group) {
    state.panelOrder = group.ids;
    state.panelOrderLabel = group.label;
  } else if (!state.panelOrder.includes(id)) {
    state.panelOrder = [id];
    state.panelOrderLabel = "";
  }
  state.panelFindingId = id;
  state.panelTab = tab || (finding.rule_relation ? "comparison" : "overview");
  paintFindingPanel();
  elements.findingPanel.classList.remove("hidden");
  elements.findingPanelBackdrop.classList.remove("hidden");
  document.body.classList.add("panel-open");
  // A finding has an address, so it can be sent to a colleague.
  history.replaceState(null, "", `#finding=${encodeURIComponent(id)}`);
  elements.findingPanel.querySelector(".panel-close")?.focus();
  // "this" in the assistant now means this finding.
  updateAssistantContext();
}

function closeFindingPanel() {
  elements.findingPanel.classList.add("hidden");
  elements.findingPanelBackdrop.classList.add("hidden");
  document.body.classList.remove("panel-open");
  state.panelFindingId = null;
  if (location.hash.startsWith("#finding=")) history.replaceState(null, "", location.pathname + location.search);
  updateAssistantContext();
}

function stepFindingPanel(delta) {
  const index = state.panelOrder.indexOf(state.panelFindingId);
  const next = state.panelOrder[index + delta];
  if (next) openFindingPanel(next);
}

function manualTaskFor(finding) {
  const manualTask = (state.result?.manual_validation_tasks || []).find(
    (task) => task.finding_id === finding.id || task.title === finding.title
  );
  if (manualTask) return { task: manualTask, generated: false };
  if (finding.assessment_status !== "manual_validation") return null;
  return {
    generated: true,
    task: {
      instructions: [
        "Review the cited configuration evidence in the target device or VDOM.",
        "Run the vendor-equivalent show/diagnostic command and record the complete output.",
        "Compare the observed setting with the finding recommendation and attach the evidence to this assessment.",
      ],
      evidence_required: ["Command output or screenshot showing the effective setting", "Assessor notes identifying the device and VDOM/context"],
      pass_criteria: "The control is present and meets the recommended secure setting.",
      fail_criteria: "The control is absent, ineffective, or cannot be verified.",
    },
  };
}

function renderEvidenceList(finding) {
  return renderList(
    finding.evidence.map((item) => {
      const ruleName = ruleNameForLocation(finding, item.location);
      const normalized = `${escapeHtml(item.context_name || finding.context_name || "Default")} - ${escapeHtml(
        ruleName || item.location
      )}: ${escapeHtml(item.detail)}`;
      if (!item.raw_snippet) {
        return normalized;
      }
      // The proof line opens the configuration window on that line. Checking
      // that the export really says this is the reader's job, and without a
      // way in it means searching a 139,000-line file by hand.
      // The line opens the configuration right here, under the evidence, so
      // the reader keeps their place; the full file is one link further.
      const relation = finding.rule_relation;
      const role = relation?.earlier.policy_id === item.location ? "shadowing"
        : relation?.later.policy_id === item.location ? "shadowed" : "";
      const line = item.raw_line_number
        ? ` <button type="button" class="proof-jump inline-proof" data-inline-line="${escapeAttribute(
            item.raw_line_number
          )}" data-inline-start="${escapeAttribute(item.rule_start_line || "")}" data-inline-end="${escapeAttribute(
            item.rule_end_line || ""
          )}" data-inline-role="${role}" title="Show the configuration here">line ${escapeHtml(item.raw_line_number)}</button>`
        : "";
      // A missing setting has no line of its own: the line shown is the block
      // it belongs in, so it is labelled as where to add it, not as proof.
      const label = item.proof_status === "insertion_point" ? "Add it here" : "Config proof";
      return `${normalized}<br><strong>${label}${line}:</strong> <code>${escapeHtml(item.raw_snippet)}</code><div class="snippet-slot"></div>`;
    })
  );
}

function renderManualTask(entry) {
  const { task, generated } = entry;
  const id = escapeAttribute(task.id || "");
  return `<div class="manual-task-box"><h4>Assessor manual-validation task${generated ? " (generated fallback)" : ""}</h4><label>Status <select class="manual-status-select" data-task-id="${id}"><option value="open" ${task.status === "open" ? "selected" : ""}>Open</option><option value="pass" ${task.status === "pass" ? "selected" : ""}>Pass</option><option value="fail" ${task.status === "fail" ? "selected" : ""}>Fail</option><option value="not_applicable" ${task.status === "not_applicable" ? "selected" : ""}>Not applicable</option><option value="unable_to_verify" ${task.status === "unable_to_verify" ? "selected" : ""}>Unable to verify</option></select></label><ol>${task.instructions.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol><p><strong>Evidence required:</strong> ${task.evidence_required.map(escapeHtml).join("; ")}</p><textarea class="manual-notes" data-task-id="${id}" placeholder="Assessor notes">${escapeHtml(task.assessor_notes || "")}</textarea><textarea class="manual-evidence" data-task-id="${id}" placeholder="Evidence reference">${escapeHtml(task.evidence_record || "")}</textarea><button class="secondary-action manual-save" data-task-id="${id}">Save validation</button><p><strong>Pass:</strong> ${escapeHtml(task.pass_criteria)}</p><p><strong>Fail:</strong> ${escapeHtml(task.fail_criteria)}</p></div>`;
}

/**
 * The Remediation tab: the steps to fix this finding on this device, where to
 * make the change, how to prove it is fixed and what can break. Standards and
 * references are listed once each.
 */
function renderRemediationPlan(plan) {
  const standards = (plan.standards || []).map(
    (item) => `<li><strong>${escapeHtml(item.framework)} ${escapeHtml(item.control)}</strong> — ${escapeHtml(item.description)}</li>`
  );
  const references = (plan.references || []).map((item) => {
    const label = escapeHtml(item.title);
    return `<li>${item.url ? `<a href="${escapeAttribute(item.url)}" target="_blank" rel="noopener noreferrer">${label}</a>` : label}${
      item.source && !item.url ? ` <span class="muted-text">· ${escapeHtml(item.source)}</span>` : ""
    }</li>`;
  });
  return `
    <section class="plan-block">
      <h4>Steps${plan.specific ? "" : " <span class=\"muted-text\">(general guidance for this control)</span>"}</h4>
      <ol class="plan-steps">${plan.steps.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol>
    </section>
    ${plan.where ? `<section class="plan-where"><span class="plan-label">Where${plan.vendor ? ` on ${escapeHtml(plan.vendor)}` : ""}</span><code>${escapeHtml(plan.where)}</code></section>` : ""}
    <div class="plan-grid">
      ${plan.verify ? `<section class="plan-card plan-verify"><h4>How to verify</h4><p>${escapeHtml(plan.verify)}</p></section>` : ""}
      ${plan.caution ? `<section class="plan-card plan-caution"><h4>Watch out for</h4><p>${escapeHtml(plan.caution)}</p></section>` : ""}
    </div>
    ${standards.length || references.length ? `<div class="plan-grid">
      ${standards.length ? `<section class="plan-card"><h4>Standards</h4><ul>${standards.join("")}</ul></section>` : ""}
      ${references.length ? `<section class="plan-card"><h4>References</h4><ul>${references.join("")}</ul></section>` : ""}
    </div>` : ""}`;
}

function paintFindingPanel() {
  const finding = findingById(state.panelFindingId);
  if (!finding) {
    closeFindingPanel();
    return;
  }
  const manual = manualTaskFor(finding);
  const position = state.panelOrder.indexOf(finding.id);
  const tabs = [
    ["overview", "Overview"],
    ...(finding.rule_relation ? [["comparison", "Rule comparison"]] : []),
    ["evidence", `Evidence (${finding.evidence.length})`],
    ["remediation", "Remediation"],
    ...(manual ? [["validation", "Validation"]] : []),
  ];
  if (!tabs.some(([key]) => key === state.panelTab)) state.panelTab = "overview";
  const risk = finding.risk;
  const plan = finding.remediation;
  const target = [
    finding.vlan_id != null ? `VLAN ${escapeHtml(finding.vlan_id)}` : "",
    finding.interface_name ? `Interface ${escapeHtml(finding.interface_name)}` : "",
    finding.zone ? `Zone ${escapeHtml(finding.zone)}` : "",
    finding.rulebase_name ? `Rulebase ${escapeHtml(finding.rulebase_name)}${finding.policy_sequence != null || finding.policy_position != null ? ` ${escapeHtml(ruleNumber(finding.policy_position, finding.policy_sequence))}` : ""}` : "",
  ].filter(Boolean).map((text) => `<span>${text}</span>`).join("");
  const references = renderList(
    finding.references.map((item) => {
      const text = `${escapeHtml(item.title)} - ${escapeHtml(item.source)}`;
      return item.url ? `<a href="${escapeAttribute(item.url)}" target="_blank" rel="noreferrer">${text}</a>` : text;
    })
  );
  const content = {
    // What is specific to this finding comes first; the control's general
    // text -- the same on every instance of it -- is folded away beneath.
    overview: `
      ${target ? `<div class="finding-target">${target}</div>` : ""}
      ${plan
        ? `<div class="plan-summary${finding.rule_relation?.verdict_kind === "conflict_permits" ? " plan-serious" : ""}">
            <p class="plan-action"><strong>What to do:</strong> ${escapeHtml(finding.rule_relation ? finding.rule_relation.verdict : plan.action)}</p>
            <p class="plan-risk"><strong>Why it matters:</strong> ${escapeHtml(plan.business_risk)}</p>
            <button type="button" class="link-button" data-panel-goto="remediation">How to fix it, step by step →</button>
          </div>`
        : finding.rule_relation
          ? `<div class="rule-verdict"><strong>Verdict:</strong> ${escapeHtml(finding.rule_relation.verdict)}</div>`
          : `<div class="rule-verdict"><strong>What to do:</strong> ${escapeHtml(finding.rule_advice || finding.recommendation)}</div>`}
      ${risk ? `<div class="panel-risk"><h4>Why priority ${escapeHtml(risk.band)} (score ${escapeHtml(Math.max(0, risk.score))})</h4><p>${escapeHtml(risk.meaning || "")}</p>${renderList((risk.rationale || []).map(escapeHtml))}</div>` : ""}
      <details class="about-control"${finding.rule_advice || finding.rule_relation ? "" : " open"}>
        <summary>About this control <span>${escapeHtml(controlIdOf(finding))} \u00b7 the same for every instance</span></summary>
        <p>${escapeHtml(finding.description)}</p>
        <p><strong>Impact:</strong> ${escapeHtml(finding.impact || "Impact analysis not available.")}</p>
      </details>
      <div class="finding-ai-actions">
        <button class="secondary-action finding-ai-button" type="button" data-ai-finding="${escapeAttribute(finding.title)}">Explain this finding with AI</button>
        <small>AI explains the deterministic result; it cannot change severity or evidence.</small>
      </div>`,
    comparison: finding.rule_relation ? renderRuleRelation(finding.rule_relation) : "",
    evidence: `${renderObservation(finding)}${renderEvidenceList(finding)}`,
    remediation: plan ? renderRemediationPlan(plan) : `
      <p><strong>Recommendation:</strong> ${escapeHtml(finding.rule_advice || finding.recommendation)}</p>
      <div class="detail-grid">
        <div class="detail-box"><h4>Compliance</h4>${renderList(finding.compliance.map((item) => `${escapeHtml(item.framework)} ${escapeHtml(item.control)}: ${escapeHtml(item.description)}`))}</div>
        <div class="detail-box"><h4>References</h4>${references}</div>
      </div>`,
    validation: manual ? renderManualTask(manual) : "",
  };
  elements.findingPanel.innerHTML = `
    <header class="panel-head">
      <div class="panel-nav">
        <button type="button" class="secondary-action panel-prev" ${position > 0 ? "" : "disabled"} aria-label="Previous finding">← Previous</button>
        <span class="panel-position">${position >= 0 && state.panelOrder.length > 1 ? `${position + 1} of ${state.panelOrder.length}${state.panelOrderLabel ? ` \u00b7 ${escapeHtml(state.panelOrderLabel)}` : ""}` : ""}</span>
        <button type="button" class="secondary-action panel-next" ${position >= 0 && position < state.panelOrder.length - 1 ? "" : "disabled"} aria-label="Next finding">Next →</button>
        <button type="button" class="secondary-action panel-copy-link" title="Copy a link to this finding">Copy link</button>
        <button type="button" class="panel-close" aria-label="Close">✕</button>
      </div>
      <h2 id="findingPanelTitle">${(() => {
        const at = finding.title.indexOf(":");
        const kind = findingSubjectKind(finding);
        if (at < 0 || !kind) return escapeHtml(finding.title);
        return `${escapeHtml(finding.title.slice(0, at))}: ${entityTag(kind, finding.title.slice(at + 1).trim())}`;
      })()}</h2>
      <div class="panel-chips">
        ${priorityChip(risk?.band)}
        ${severityPill(finding.severity)}
        ${resultPill(findingResult(finding))}
        ${stateTag(finding)}${exposureChip(finding)}
        ${entityTag(targetKind(findingTarget(finding)), findingTarget(finding))}
        <small class="mono">${escapeHtml(controlIdOf(finding))}</small>
      </div>
      <nav class="panel-tabs" role="tablist">${tabs
        .map(([key, label]) => `<button type="button" role="tab" class="panel-tab${state.panelTab === key ? " active" : ""}" data-panel-tab="${key}" aria-selected="${state.panelTab === key}">${escapeHtml(label)}</button>`)
        .join("")}</nav>
    </header>
    <div class="panel-body">${content[state.panelTab]}</div>`;
}

function filteredFindings() {
  const findings = state.result?.findings || [];
  const search = state.findingSearch.trim().toLowerCase();
  return findings.filter((finding) => {
    if (state.findingSeverity !== "all" && finding.severity !== state.findingSeverity) {
      return false;
    }
    if (state.findingStatus !== "all" && (finding.assessment_status || "confirmed") !== state.findingStatus) {
      return false;
    }
    if (state.findingFirewall !== "all" && findingTarget(finding) !== state.findingFirewall) {
      return false;
    }
    if (!search) {
      return true;
    }
    const evidence = (finding.evidence || [])
      .map((item) => `${item.location} ${item.detail} ${item.raw_snippet || ""}`)
      .join(" ");
    const target = `VLAN ${finding.vlan_id ?? ""} ${finding.interface_name || ""} ${finding.zone || ""} ${finding.rulebase_name || ""} ${finding.direction || ""}`;
    const haystack = `${finding.title} ${finding.description} ${finding.impact || ""} ${finding.recommendation || ""} ${target} ${evidence}`.toLowerCase();
    return haystack.includes(search);
  });
}

function jumpToFinding(indexValue) {
  const finding = state.result?.findings?.[Number(indexValue)];
  if (finding) openFindingPanel(finding.id);
}

function switchResultTab(tabName) {
  if (tabName === "relationships" || tabName === "map") {
    switchWorkspaceTab("relationships");
    return;
  }
  const showReview = tabName === "review";
  const showInventory = tabName === "inventory";
  const showCoverage = tabName === "coverage";
  const showChecklist = tabName === "checklist";
  const showCompliance = tabName === "compliance";
  const showAssistant = tabName === "assistant";
  elements.findingsTabButton.classList.toggle(
    "active",
    !showReview && !showInventory && !showCoverage && !showChecklist && !showCompliance && !showAssistant
  );
  elements.ruleReviewTabButton?.classList.toggle("active", showReview);
  elements.relationshipTabPanel?.classList.toggle("hidden", !showReview);
  if (showReview) paintRuleReview();
  elements.inventoryTabButton.classList.toggle("active", showInventory);
  elements.coverageTabButton.classList.toggle("active", showCoverage);
  elements.checklistTabButton.classList.toggle("active", showChecklist);
  elements.complianceTabButton.classList.toggle("active", showCompliance);
  elements.assistantTabButton.classList.toggle("active", showAssistant);
  elements.findingsTabPanel.classList.toggle(
    "hidden",
    showReview || showInventory || showCoverage || showChecklist || showCompliance || showAssistant
  );
  elements.inventoryTabPanel.classList.toggle("hidden", !showInventory);
  elements.coverageTabPanel.classList.toggle("hidden", !showCoverage);
  elements.checklistTabPanel.classList.toggle("hidden", !showChecklist);
  elements.complianceTabPanel.classList.toggle("hidden", !showCompliance);
  elements.assistantTabPanel.classList.toggle("hidden", !showAssistant);
}

function renderChecklist(checks) {
  if (!checks.length) {
    elements.checklistSummary.classList.add("hidden");
    elements.checklistList.innerHTML =
      '<p class="muted-text">No custom checklist was provided for this review.</p>';
    return;
  }

  // `failed = total - passed` turned every non-pass into a failure: a row whose
  // control mapping is not settled, and a test case nothing here checks, both
  // displayed as FAIL. The engine distinguishes them; this has to as well.
  const by = (status) => checks.filter((item) => (item.status || (item.passed ? "pass" : "fail")) === status).length;
  const passed = by("pass");
  const failed = by("fail");
  const confirm = by("confirm_mapping");
  const unassessed = by("unmapped") + by("unreadable");
  const summaryItems = [
    ["Total checks", checks.length],
    ["Passed", passed],
    ["Failed", failed],
  ];
  if (confirm) summaryItems.push(["Confirm mapping", confirm]);
  if (unassessed) summaryItems.push(["Not assessed", unassessed]);
  summaryItems.push([
    "Result",
    failed
      ? "Action needed"
      : confirm || unassessed
        ? "Needs assessor input"
        : "All custom checks passed",
  ]);

  elements.checklistSummary.classList.remove("hidden");
  elements.checklistSummary.innerHTML = summaryItems
    .map(
      ([label, value]) => `
        <div class="inventory-metric">
          <span>${escapeHtml(label)}</span>
          <strong>${escapeHtml(value)}</strong>
        </div>
      `
    )
    .join("");

  const LABELS = {
    pass: ["Pass", "pass", "passed"],
    fail: ["Fail", "fail", "failed"],
    confirm_mapping: ["Confirm", "manual", "needs-input"],
    unmapped: ["Not assessed", "manual", "needs-input"],
    unreadable: ["Unreadable", "manual", "needs-input"],
  };
  elements.checklistList.innerHTML = checks
    .map((item) => {
      const status = item.status || (item.passed ? "pass" : "fail");
      const [label, badge, tone] = LABELS[status] || LABELS.fail;
      // A test case carries its own wording; "test_case" is the engine's name
      // for that, not something to print at the reader.
      const expected =
        item.operator && item.operator !== "test_case"
          ? `<p><strong>Expected:</strong> ${escapeHtml(item.operator)} ${escapeHtml(item.expected)}</p>`
          : "";
      const readAs = item.interpreted_as
        ? `<p class="checklist-reading"><strong>Read as:</strong> ${escapeHtml(item.interpreted_as)}</p>`
        : "";
      return `
        <article class="checklist-item ${tone}">
          <div class="compact-title-row">
            <strong>${escapeHtml(item.title)}</strong>
            <span class="check-status ${badge}">${escapeHtml(label)}</span>
          </div>
          ${expected}
          ${readAs}
          <p><strong>Evidence:</strong> ${escapeHtml(item.evidence)}</p>
        </article>
      `;
    })
    .join("");
}

function checklistResultToText(checks) {
  return checks
    .map((item) => {
      if (item.operator === "not_contains") {
        return `not: ${item.expected}`;
      }
      return `contains: ${item.expected}`;
    })
    .join("\n");
}

const COMPLIANCE_STATUS_MEANING = {
  fail: "Configuration evidence shows the control is not met.",
  pass: "Configuration evidence shows the control is met, or it does not apply.",
  manual: "The export cannot settle this control. Not a pass and not a fail.",
  informational: "Observations only. No pass or fail judgement is made.",
};

const COMPLIANCE_STATUS_ORDER = { fail: 0, manual: 1, informational: 2, pass: 3 };

function complianceStatusOf(item) {
  const status = String(item.status || "fail").toLowerCase();
  return COMPLIANCE_STATUS_MEANING[status] ? status : "manual";
}

function renderCompliance(summary) {
  const controls = summary?.controls || [];
  if (!controls.length) {
    elements.complianceSummary.classList.add("hidden");
    elements.complianceList.innerHTML =
      '<p class="muted-text">No compliance mappings were generated for this review.</p>';
    return;
  }

  const statusCounts = summary.status_counts || {};
  const frameworks = Object.keys(summary.framework_counts || {}).sort();

  // Statuses first and framed as outcomes, then the frameworks. The strip used
  // to concatenate framework_counts and status_counts into one row of
  // identical tiles, so "PCI DSS 5 controls" and "fail 8 controls" read as the
  // same kind of thing.
  const statusTiles = ["fail", "manual", "informational", "pass"]
    .filter((status) => statusCounts[status])
    .map(
      (status) => `
        <div class="inventory-metric compliance-metric compliance-metric-${escapeAttribute(status)}">
          <span>${escapeHtml(status === "informational" ? "informational" : status)}</span>
          <strong>${escapeHtml(statusCounts[status])} control${Number(statusCounts[status]) === 1 ? "" : "s"}</strong>
        </div>`
    )
    .join("");
  const frameworkTiles = frameworks
    .map(
      (framework) => `
        <div class="inventory-metric">
          <span>${escapeHtml(framework)}</span>
          <strong>${escapeHtml(summary.framework_counts[framework])} control${
            Number(summary.framework_counts[framework]) === 1 ? "" : "s"
          }</strong>
        </div>`
    )
    .join("");

  const failing = Number(statusCounts.fail || 0);
  const unproven = Number(statusCounts.manual || 0);
  // Only a proven failure is a failure. This sentence exists because the
  // engine used to publish every mapped control as "fail", including controls
  // backed solely by "not extracted" -- 40 of 89 across the real exports.
  const lead = `${failing} control${failing === 1 ? " is" : "s are"} failed by configuration evidence.` +
    (unproven
      ? ` ${unproven} more cannot be settled from this export and need assessor evidence; ${
          unproven === 1 ? "it is" : "they are"
        } not counted as failures.`
      : "");

  elements.complianceSummary.classList.remove("hidden");
  elements.complianceSummary.innerHTML = statusTiles + frameworkTiles;

  const filterOptions = ["all", ...frameworks]
    .map(
      (framework) =>
        `<option value="${escapeAttribute(framework)}"${
          state.complianceFramework === framework ? " selected" : ""
        }>${escapeHtml(framework === "all" ? `All frameworks (${controls.length})` : framework)}</option>`
    )
    .join("");

  const visible = controls
    .filter(
      (item) =>
        state.complianceFramework === "all" || item.framework === state.complianceFramework
    )
    .slice()
    .sort(
      (a, b) =>
        (COMPLIANCE_STATUS_ORDER[complianceStatusOf(a)] ?? 9) -
          (COMPLIANCE_STATUS_ORDER[complianceStatusOf(b)] ?? 9) ||
        a.framework.localeCompare(b.framework) ||
        String(a.control).localeCompare(String(b.control), undefined, { numeric: true })
    );

  const cards = visible
    .map((item) => {
      const status = complianceStatusOf(item);
      const findings = item.finding_ids || [];
      const titles = item.finding_titles || [];
      // One row per control, not per instance. CIS 12.2 is backed by 83
      // instances of 6 controls on the Sophos export; listing all 83 titles
      // made the card a wall and repeated the same sentence dozens of times.
      const byControl = new Map();
      titles.forEach((title, index) => {
        // The same grouping key the Findings tab uses, so every link resolves.
        // A control id without trailing digits -- FRR-VULN-VERSION-MISSING --
        // falls back to the title there too; duplicating the regex here left
        // those rows as dead text.
        const key = controlIdOf({ id: findings[index], title });
        const entry = byControl.get(key);
        if (entry) entry.count += 1;
        else byControl.set(key, { title: String(title).split(":")[0].trim(), count: 1, key });
      });
      const links = [...byControl.values()]
        .sort((a, b) => b.count - a.count)
        .map((entry) => {
          const times = entry.count > 1 ? ` <span class="muted-text">&times;${entry.count}</span>` : "";
          return `<li><a href="#" data-compliance-finding="${escapeAttribute(entry.key)}">${escapeHtml(
            entry.title
          )}${times}</a></li>`;
        })
        .join("");
      const distinct = byControl.size;
      return `
        <article class="compliance-card compliance-card-${escapeAttribute(status)}">
          <div class="compact-title-row">
            <div>
              <h3>${escapeHtml(item.framework)} ${escapeHtml(item.control)}</h3>
              <p>${escapeHtml(item.description)}</p>
            </div>
            <span class="compliance-status compliance-status-${escapeAttribute(status)}">${escapeHtml(status)}</span>
          </div>
          <p class="compliance-meaning">${escapeHtml(COMPLIANCE_STATUS_MEANING[status])}</p>
          ${
            status === "pass"
              ? '<p class="muted-text">No finding mapped to this control.</p>'
              : `<p class="compliance-meta">Backed by <strong>${escapeHtml(distinct)}</strong> control${
                  distinct === 1 ? "" : "s"
                } across <strong>${escapeHtml(item.finding_count ?? findings.length)}</strong> instance${
                  (item.finding_count ?? findings.length) === 1 ? "" : "s"
                } on ${escapeHtml((item.devices || []).join(", ") || "a target the export does not attribute")}</p>
          <div class="compliance-findings"><ul>${links}</ul></div>`
          }
        </article>`;
    })
    .join("");

  elements.complianceList.innerHTML = `
    <p class="compliance-lead">${escapeHtml(lead)}</p>
    <div class="compliance-filter">
      <label for="complianceFrameworkFilter">Framework</label>
      <select id="complianceFrameworkFilter">${filterOptions}</select>
    </div>
    ${cards || '<p class="muted-text">No controls match this framework.</p>'}`;

  const filter = document.querySelector("#complianceFrameworkFilter");
  if (filter) {
    filter.addEventListener("change", (event) => {
      state.complianceFramework = event.target.value;
      renderCompliance(summary);
    });
  }
  elements.complianceList.querySelectorAll("[data-compliance-finding]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      openFindingControl(link.dataset.complianceFinding);
    });
  });
}

function openFindingControl(controlId) {
  switchResultTab("findings");
  revealControl(String(controlId));
}

/** Show a control in the register, expanded, whichever view was active. */
function revealControl(controlId) {
  const key = controlId.toUpperCase();
  if (state.findingView !== "control") {
    state.findingView = "control";
  }
  state.expandedControls.add(key);
  renderFilteredFindings();
  const target = document.querySelector(`#group-${CSS.escape(controlId.toLowerCase())}`);
  if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
}

/** Nipper-aligned flow test cases, under the findings they summarise; built when opened. */
function renderFlowTestCases(summary) {
  const box = document.querySelector("#flowTestCases");
  if (!box) return;
  const count = (summary?.results || []).length;
  box.classList.toggle("hidden", !count);
  box.innerHTML = count
    ? `<details class="inventory-section flow-test-cases" data-flow-tests><summary class="inventory-section-head"><h3>Network flow test cases</h3><span class="status-badge">${escapeHtml(count)}</span></summary></details>`
    : "";
}

document.addEventListener("toggle", (event) => {
  const details = event.target;
  if (details.matches?.("[data-flow-tests]") && details.open && !details.querySelector("section")) {
    details.insertAdjacentHTML("beforeend", renderFlowAssessment(state.result?.flow_assessment));
  }
}, true);

function flowProofList(item) {
  // The first few matched rules with their line in the supplied export, so a
  // count in this table is somewhere to go rather than a dead end.
  const rules = [...(item.matches || []), ...(item.disabled_rules || [])].slice(0, 5);
  if (!rules.length) return "";
  const rows = rules
    .map((rule) => {
      const where = rule.raw_line_number ? `line ${escapeHtml(rule.raw_line_number)}` : "not located";
      const dormant = rule.basis === "explicit" && (item.disabled_rules || []).includes(rule) ? " (disabled)" : "";
      return `<li>${escapeHtml(rule.policy_name)} ${escapeHtml(ruleNumber(rule.position, rule.sequence))}${dormant} &mdash; ${where}</li>`;
    })
    .join("");
  const more = (item.matched_rules || 0) + (item.disabled_matches || 0) - rules.length;
  return `<details><summary>Show rules</summary><ul class="muted-text">${rows}${
    more > 0 ? `<li>and ${escapeHtml(more)} more</li>` : ""
  }</ul></details>`;
}

function renderFlowAssessment(summary) {
  const results = summary?.results || [];
  if (!results.length) return "";
  const counts = summary.status_counts || {};
  // Failed first, then passed, then not assessed. The passed list is the point
  // of this panel: it is what shows which flow conditions were actually asked
  // about, so a control that found nothing reads as a result and not as a gap.
  const order = { fail: 0, pass: 1, not_assessed: 2 };
  const ordered = [...results].sort((a, b) => (order[a.status] ?? 3) - (order[b.status] ?? 3) || a.id.localeCompare(b.id));
  const label = (status) => (status === "not_assessed" ? "Not assessed" : status);
  const statusClass = (status) => (status === "fail" ? "fail" : status === "pass" ? "pass" : "");
  const scope = (item) => [item.device_name, item.context_name].filter(Boolean).join(" / ") || "Configuration scope";
  return `
    <section class="policy-conflict-panel">
      <div class="topology-heading">
        <div><p class="eyebrow">Traffic filtering</p><h3>Network flow test cases</h3></div>
        <p>Every flow test case is listed whether it failed or passed. The population is the ${escapeHtml(plural(summary.evaluated_rule_count || 0, "enabled allow rule"))}; deny rules are excluded, and so are ${escapeHtml(plural(summary.excluded_disabled_rule_count || 0, "disabled rule"))}, which permit no traffic. Test cases are aligned to the Nipper Filter Rules issue family.</p>
      </div>
      <div class="conflict-metrics">
        <span><strong>${escapeHtml(counts.fail || 0)}</strong> failed</span>
        <span><strong>${escapeHtml(counts.pass || 0)}</strong> passed</span>
        <span><strong>${escapeHtml(counts.not_assessed || 0)}</strong> not assessed</span>
      </div>
      <div class="table-scroll">
        <table>
          <thead><tr><th>ID</th><th>Test case</th><th>Result</th><th>Severity</th><th>Rules</th><th>Implied</th><th>Disabled</th><th>Scope</th></tr></thead>
          <tbody>
            ${ordered.map((item) => `
              <tr>
                <td>${escapeHtml(item.id)}</td>
                <td>${escapeHtml(item.title)}<br /><small>${escapeHtml(item.rationale || item.question)}</small>${flowProofList(item)}</td>
                <td><span class="check-status ${statusClass(item.status)}">${escapeHtml(label(item.status))}</span></td>
                <td>${escapeHtml((item.severity || "").toUpperCase())}</td>
                <td>${escapeHtml(item.matched_rules || 0)}</td>
                <td>${escapeHtml(item.implied_rules || 0)}</td>
                <td>${escapeHtml(item.disabled_matches || 0)}</td>
                <td>${escapeHtml(scope(item))}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
      <p class="muted-text"><strong>Rules</strong> counts the rules that name the condition. <strong>Implied</strong> counts rules that permit it only because their service is unrestricted; those are resolved by the any-port and any-protocol test cases. <strong>Disabled</strong> counts rules that permit no traffic today but would match if re-enabled &mdash; they never change the result, and are reported in full under FRR-POLICY-019.</p>
    </section>`;
}

function renderAssistantMessage(question, payload) {
  // The Assistant result tab keeps its own newest-first log; the floating
  // window draws from the conversation state instead.
  const block = document.createElement("article");
  block.className = "assistant-message";
  block.innerHTML = `
    <div class="assistant-question">${escapeHtml(question)}</div>
    <div class="assistant-markdown">${renderAssistantMarkdown(payload.answer || "No answer returned.")}</div>
    <small>${escapeHtml(assistantSourceLabel(payload.source, payload.model))}</small>
  `;
  elements.assistantMessages.prepend(block);
}

function renderKnowledgeDashboard() {
  const dashboard = state.knowledge;
  if (!dashboard) {
    return;
  }

  elements.knowledgeSourcesMetric.textContent = String(dashboard.sources.length);
  elements.pendingKnowledgeMetric.textContent = `${dashboard.pending_updates.length} pending`;
  elements.knowledgeEngineSummary.textContent = dashboard.engine_summary || "";
  const latestVersions = latestKnowledgeVersionsBySource(dashboard.versions || []);
  elements.knowledgeSourcesList.innerHTML = dashboard.sources
    .map((source) => renderKnowledgeSource(source, latestVersions.get(source.id)))
    .join("");

  const allUpdates = [...dashboard.pending_updates, ...dashboard.published_updates];
  elements.knowledgeUpdatesList.innerHTML = allUpdates.length
    ? allUpdates.map(renderKnowledgeUpdate).join("")
    : '<p class="muted-text">No knowledge changes detected.</p>';
  elements.benchmarkMarketplaceList.innerHTML = state.benchmarkMarketplace.length
    ? state.benchmarkMarketplace.map(renderBenchmarkMarketplaceItem).join("")
    : '<p class="muted-text">No benchmark snapshots downloaded yet.</p>';
  elements.vulnerabilityMarketplaceList.innerHTML = state.vulnerabilityMarketplace.length
    ? state.vulnerabilityMarketplace.map(renderVulnerabilityMarketplaceItem).join("")
    : '<p class="muted-text">No vulnerability snapshots downloaded yet.</p>';

}

//: Every upload is kept, so this list only grows. Rendering all of it produced
//: a 53,000 pixel page with no way to find one file.
const STORED_FILE_CAP = 50;

function renderStoredFiles(files) {
  state.storedFiles = files;
  paintStoredFiles();
}

function paintStoredFiles() {
  const all = state.storedFiles || [];
  if (!all.length) {
    elements.storedFilesStatus.classList.add("hidden");
    elements.storedFilesList.innerHTML = '<p class="muted-text">No files stored yet.</p>';
    return;
  }
  const query = (state.storedFilesSearch || "").trim().toLowerCase();
  const matched = query
    ? all.filter((file) =>
        `${file.filename} ${file.folder} ${file.path}`.toLowerCase().includes(query)
      )
    : all;
  const capped = !state.storedFilesShowAll && matched.length > STORED_FILE_CAP;
  const files = capped ? matched.slice(0, STORED_FILE_CAP) : matched;

  const parts = [];
  if (query || capped || matched.length !== all.length) {
    parts.push(
      `Showing ${files.length.toLocaleString()} of ${matched.length.toLocaleString()} matching ${matched.length === 1 ? "file" : "files"}` +
        (matched.length === all.length ? "." : ` from ${all.length.toLocaleString()} stored.`)
    );
  }
  elements.storedFilesStatus.classList.toggle("hidden", !parts.length);
  elements.storedFilesStatus.textContent = parts.join(" ");

  if (!files.length) {
    elements.storedFilesList.innerHTML = '<p class="muted-text">No stored file matches that search.</p>';
    return;
  }

  elements.storedFilesList.innerHTML = files
    .map(
      (file) => `
        <article class="stored-file-item">
          <label class="file-select-row">
            <input type="checkbox" data-file-select="${escapeAttribute(file.id)}" />
            <span>
              <strong>${escapeHtml(file.filename)}</strong>
              <p>${escapeHtml(file.folder)} &middot; ${formatBytes(file.size)}</p>
              <small>${escapeHtml(file.path)}</small>
            </span>
          </label>
          <div class="file-actions">
            ${isReadableConfigFile(file.filename) ? `<button type="button" data-load-file="${escapeAttribute(file.id)}">Load</button>` : ""}
            <button type="button" data-download-file="${escapeAttribute(file.id)}">Download</button>
            <button type="button" data-delete-file="${escapeAttribute(file.id)}">Delete</button>
          </div>
        </article>
      `
    )
    .join("") +
    (capped
      ? `<button class="secondary-action inventory-show-all" type="button" id="storedFilesShowAll">Show all ${matched.length.toLocaleString()} files</button>`
      : "");
}

function isReadableConfigFile(filename) {
  return /\.(txt|conf|cfg|xml|json|log)$/i.test(filename || "");
}

function renderStorageFolders(selectedFolder) {
  const folders = state.storageFolders.length ? state.storageFolders : [{ name: "default" }];
  elements.storageFolder.innerHTML = folders
    .map((folder) => {
      const selected = folder.name === selectedFolder ? " selected" : "";
      return `<option value="${escapeAttribute(folder.name)}"${selected}>${escapeHtml(folder.name)}</option>`;
    })
    .join("");
  if (!folders.some((folder) => folder.name === selectedFolder)) {
    elements.storageFolder.value = folders[0]?.name || "default";
  }
}

function selectedStoredFileIds() {
  return Array.from(document.querySelectorAll("[data-file-select]:checked")).map(
    (checkbox) => checkbox.dataset.fileSelect
  );
}

function setStoredFileSelection(checked) {
  document.querySelectorAll("[data-file-select]").forEach((checkbox) => {
    checkbox.checked = checked;
  });
}

function renderReviewHistory(items) {
  if (!items.length) {
    elements.reviewHistoryList.innerHTML = '<p class="muted-text">No review history yet.</p>';
    return;
  }

  elements.reviewHistoryList.innerHTML = items
    .map(
      (item) => `
        <article class="stored-file-item">
          <div>
            <strong>${escapeHtml(item.filename)}</strong>
            <p>${item.review_type === "rescan" ? `Rescan of ${escapeHtml(item.baseline_review_id || "unknown scan")} &middot; ${item.resolved_count || 0} resolved &middot; ${item.still_present_count || 0} still present` : "Original scan"}</p>
            <p><b class="ent-mini ent-device" title="${escapeAttribute(ENTITY_KINDS[deviceKindOf(item.vendor, item.device_kind)].meaning)}">${escapeHtml(entityTagLabel(deviceKindOf(item.vendor, item.device_kind)))}</b> ${escapeHtml(formatVendor(item.vendor))} &middot; ${escapeHtml(
              item.finding_count
            )} total &middot; ${escapeHtml(item.confirmed_count || 0)} confirmed &middot; ${escapeHtml(item.manual_validation_count || 0)} manual &middot; highest ${escapeHtml(item.highest_severity)}</p>
            <small>${escapeHtml(item.folder)} &middot; ${escapeHtml(formatDate(item.created_at))}</small>
          </div>
          <div class="file-actions">
            <button type="button" data-load-review="${escapeAttribute(item.id)}">Load</button>
            <button type="button" data-delete-review="${escapeAttribute(item.id)}">Delete</button>
          </div>
        </article>
      `
    )
    .join("");
}

function renderRescanBaselines(items, loadLatestReport = false) {
  const selected = elements.rescanBaseline.value;
  const scans = items.filter((item) => (item.review_type || "scan") === "scan");
  elements.rescanBaseline.innerHTML = [
    '<option value="">Choose an original scan</option>',
    ...scans.map((item) => `<option value="${escapeAttribute(item.id)}">${escapeHtml(item.filename)} — ${plural(item.finding_count, "finding")} — ${escapeHtml(formatDate(item.created_at))}</option>`),
  ].join("");
  if (scans.some((item) => item.id === selected)) elements.rescanBaseline.value = selected;
  setRescanStatus(scans.length ? "Choose the original scan, then upload the updated configuration." : "Run an original scan before starting a rescan.", false);
  const latestRescan = items.find((item) => item.review_type === "rescan");
  if (latestRescan && loadLatestReport) {
    loadLatestRescanForReport(latestRescan);
  } else if (!latestRescan) {
    setRescanReportAvailability(false);
  }
}

async function loadLatestRescanForReport(item) {
  if (state.reviewId === item.id && state.result?.review_type === "rescan") {
    setRescanReportAvailability(true, item);
    return;
  }
  try {
    const response = await fetch(`/api/v1/history/${encodeURIComponent(item.id)}`, { headers: authHeaders() });
    if (!response.ok) throw new Error(await response.text());
    const record = await response.json();
    state.result = record.result;
    state.reviewId = record.item.id;
    state.reviewName = reviewNameFromFile(record.item.filename);
    state.reviewTimestamp = timestampFromStoredFile(record.item.filename) || currentTimestamp();
    setRescanReportAvailability(true, record.item);
  } catch (error) {
    setRescanReportAvailability(false);
    setRescanStatus(`Could not load the latest rescan report: ${error.message}`, true);
  }
}

function latestKnowledgeVersionsBySource(versions) {
  const latestVersions = new Map();
  for (const version of versions) {
    if (!latestVersions.has(version.source_id)) {
      latestVersions.set(version.source_id, version);
    }
  }
  return latestVersions;
}

function renderKnowledgeSource(source, version) {
  return `
    <article class="compact-item">
      <div>
        <strong>${escapeHtml(source.name)}</strong>
        <p>${escapeHtml(source.source_type)} &middot; ${escapeHtml(source.trust_level)} &middot; ${escapeHtml(
          source.approval_mode
        )}</p>
        <p>${escapeHtml(source.import_mode || "manual/local")} &middot; ${escapeHtml(
          source.update_status || "not connected"
        )}</p>
        <small>${escapeHtml(source.access_notes || "")}</small>
      </div>
      <span class="status-badge">${escapeHtml(version?.version || "not loaded")}</span>
    </article>
  `;
}

function renderKnowledgeUpdate(update) {
  const actions =
    update.status === "discovered"
      ? `
        <div class="inline-actions">
          <button type="button" data-knowledge-action="approve" data-update-id="${escapeAttribute(
            update.id
          )}">Approve</button>
          <button type="button" data-knowledge-action="reject" data-update-id="${escapeAttribute(
            update.id
          )}">Reject</button>
        </div>
      `
      : "";

  return `
    <article class="compact-item stacked">
      <div class="compact-title-row">
        <strong>${escapeHtml(update.document_title)}</strong>
        <span class="status-badge">${escapeHtml(update.status)}</span>
      </div>
      <p>${escapeHtml(update.change_summary)}</p>
      <small>${escapeHtml(update.previous_version || "new")} &rarr; ${escapeHtml(update.new_version)}</small>
      ${actions}
    </article>
  `;
}

function renderBenchmarkMarketplaceItem(item) {
  const approveReject =
    item.status === "pending_review"
      ? `
        <div class="inline-actions">
          <button type="button" data-marketplace-action="approve" data-marketplace-id="${escapeAttribute(
            item.id
          )}">Approve</button>
          <button type="button" data-marketplace-action="reject" data-marketplace-id="${escapeAttribute(
            item.id
          )}">Reject</button>
        </div>
      `
      : "";
  const apply =
    item.status === "approved"
      ? `
        <div class="inline-actions">
          <button type="button" data-marketplace-action="apply" data-marketplace-id="${escapeAttribute(
            item.id
          )}">Apply</button>
        </div>
      `
      : "";
  return `
    <article class="compact-item stacked">
      <div class="compact-title-row">
        <strong>${escapeHtml(item.name)}</strong>
        <span class="status-badge">${escapeHtml(item.status)}</span>
      </div>
      <p>${escapeHtml(item.url)}</p>
      <small>${escapeHtml(item.checksum ? item.checksum.slice(0, 16) : item.error || "no checksum")} &middot; ${
        item.size_bytes ? escapeHtml(formatBytes(item.size_bytes)) : "0 B"
      }</small>
      ${approveReject}
      ${apply}
    </article>
  `;
}

function renderVulnerabilityMarketplaceItem(item) {
  const approveReject =
    item.status === "pending_review"
      ? `
        <div class="inline-actions">
          <button type="button" data-vulnerability-action="approve" data-vulnerability-id="${escapeAttribute(
            item.id
          )}">Approve</button>
          <button type="button" data-vulnerability-action="reject" data-vulnerability-id="${escapeAttribute(
            item.id
          )}">Reject</button>
        </div>
      `
      : "";
  const apply =
    item.status === "approved"
      ? `
        <div class="inline-actions">
          <button type="button" data-vulnerability-action="apply" data-vulnerability-id="${escapeAttribute(
            item.id
          )}">Apply</button>
        </div>
      `
      : "";
  return `
    <article class="compact-item stacked">
      <div class="compact-title-row">
        <strong>${escapeHtml(item.name)}</strong>
        <span class="status-badge">${escapeHtml(item.status)}</span>
      </div>
      <p>${escapeHtml(item.url)}</p>
      <small>${escapeHtml(plural(item.record_count, "record"))} parsed &middot; ${escapeHtml(
        item.applied_records
      )} applied &middot; ${escapeHtml(item.checksum ? item.checksum.slice(0, 16) : item.error || "no checksum")}</small>
      ${approveReject}
      ${apply}
    </article>
  `;
}

// A control id is not always digit-suffixed: FRR-VULN-NO-ADVISORY-DATA,
// FRR-VULN-VERSION-MISSING and FRR-CANDIDATE are not. Requiring \d+ made
// those three fall back to the per-instance title, so every instance became
// its own group -- six identical "Firmware was not checked" cards on one
// FortiGate. ':' is excluded from the class, so a finding id still yields
// its control and stops before the context suffix.
// Must stay identical to ReportGenerator.RULE_ID, or the workspace and the
// report group findings differently.
const RULE_ID_PATTERN = /FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*/;

/**
 * One row per control, with how many instances it raised and where.
 *
 * The table listed every instance, so a control that fired on six rules filled
 * six consecutive rows with the same name. It is the first thing shown on the
 * Results tab, and it hid how many distinct checks actually failed.
 */


/**
 * The four headline figures, every one of them a count of distinct findings.
 *
 * The row previously mixed denominators in adjacent tiles: "Findings" counted
 * controls, "Affected instances" counted rows, and "Assessment status" counted
 * rows again -- on one FortiGate that rendered "Findings 37" beside "Manual 37"
 * where the distinct manual count was 9. Nothing on screen said the two 37s
 * measured different things. Instance counts are now the sub-line under the
 * figure they belong to, and the figure is always distinct findings.
 *
 * Severity is split the way the deliverable is: critical/high/medium is the
 * work, low/info is kept for completeness.
 */
function paintHeadlineMetrics(result, findings) {
  const ACTIONABLE = new Set(["critical", "high", "medium"]);
  const worst = new Map();
  const manual = new Set();
  const order = ["critical", "high", "medium", "low", "info"];
  const rank = (severity) => {
    const index = order.indexOf(String(severity || "info").toLowerCase());
    return index === -1 ? order.length : index;
  };

  for (const finding of findings) {
    const key = controlIdOf(finding) || finding.title;
    const severity = String(finding.severity || "info").toLowerCase();
    if (!worst.has(key) || rank(severity) < rank(worst.get(key))) {
      worst.set(key, severity);
    }
    if (finding.assessment_status === "manual_validation") {
      manual.add(key);
    }
  }

  const bySeverity = {};
  for (const severity of worst.values()) {
    bySeverity[severity] = (bySeverity[severity] || 0) + 1;
  }
  const actionable = [...worst.values()].filter((s) => ACTIONABLE.has(s)).length;
  const completeness = worst.size - actionable;
  const actionableInstances = findings.filter((f) =>
    ACTIONABLE.has(String(f.severity || "info").toLowerCase())
  ).length;
  const manualInstances = findings.filter(
    (f) => f.assessment_status === "manual_validation"
  ).length;

  const deviceName =
    (result.inventory_contexts || [])[0]?.device_name || findings[0]?.device_name || "";
  elements.vendorMetric.textContent = formatVendor(result.vendor);
  elements.deviceSubMetric.innerHTML = deviceName ? entityTag(deviceKindOf(result.vendor, result.device_kind), deviceName) : "\u2014";

  elements.actionMetric.textContent = String(actionable);
  const actionParts = order
    .filter((severity) => ACTIONABLE.has(severity) && bySeverity[severity])
    .map((severity) => `${titleCase(severity)} ${bySeverity[severity]}`);
  elements.actionSubMetric.textContent = actionable
    ? `${actionParts.join(" \u00b7 ")} \u2014 ${plural(actionableInstances, "rule or setting", "rules or settings")}`
    : "Nothing rated critical, high or medium";

  elements.completenessMetric.textContent = String(completeness);
  const lowParts = ["low", "info"]
    .filter((severity) => bySeverity[severity])
    .map((severity) => `${titleCase(severity === "info" ? "informational" : severity)} ${bySeverity[severity]}`);
  elements.completenessSubMetric.textContent = lowParts.length
    ? `${lowParts.join(" \u00b7 ")} \u2014 kept for completeness`
    : "None";

  elements.manualMetric.textContent = String(manual.size);
  elements.manualSubMetric.textContent = manual.size
    ? `${plural(manualInstances, "rule or setting", "rules or settings")} the export could not settle`
    : "Every control was settled from the export";
}

function titleCase(value) {
  const text = String(value || "");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function controlIdOf(finding) {
  const match = RULE_ID_PATTERN.exec(finding.id || "");
  return match ? match[0] : finding.title;
}

/**
 * Render findings grouped by the control that raised them.
 *
 * One control firing on many policies is a single issue with several affected
 * targets. Rendering a card per instance produced 88 near-identical cards for
 * one FortiGate, which buries every other finding in the list.
 */
// A summary row points at a control group that may be collapsed and may sit
// far down the list, so the click opens it and brings it into view.
document.addEventListener("click", (event) => {
  const link = event.target.closest?.(".jump-to-group");
  if (!link) {
    return;
  }
  const group = document.getElementById(link.dataset.group);
  if (!group) {
    return;
  }
  event.preventDefault();
  if (group.dataset.control) {
    revealControl(group.dataset.control);
    return;
  }
  group.open = true;
  group.scrollIntoView({ behavior: "smooth", block: "start" });
});

// "12 stored file(s)" is the shape of a log line, not of an application.
function plural(count, noun, pluralForm) {
  return count === 1 ? `1 ${noun}` : `${count} ${pluralForm || noun + "s"}`;
}

// The one severity order the workspace ranks by. It was re-declared inline in
// three places here and in a dozen across the Python side; the values agreed,
// but nothing held them to it. Mirrors frr/domain/severity.py.
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const UNRANKED_SEVERITY = 9;

function severityRank(value) {
  return SEVERITY_RANK[String(value || "").toLowerCase()] ?? UNRANKED_SEVERITY;
}

/**
 * Assessment status as a badge, since it is no longer a heading.
 *
 * A control can hold instances of more than one status -- some settled from the
 * export, some needing the assessor. That used to split the control into two or
 * three cards carrying the same DOM id, so a Testcase Results row jumped to
 * whichever the browser found first. One card now, and the badge says "mixed".
 */
function renderAssessmentBadge(findings) {
  const statuses = new Set(findings.map((f) => f.assessment_status || "confirmed"));
  const label =
    statuses.size > 1
      ? "mixed"
      : { confirmed: "confirmed", manual_validation: "manual", informational: "info" }[
          [...statuses][0]
        ] || [...statuses][0];
  return `<span class="assessment-chip assessment-${escapeAttribute(
    statuses.size > 1 ? "mixed" : [...statuses][0]
  )}">${escapeHtml(label)}</span>`;
}

// ----- the configuration window -------------------------------------------

/**
 * Line numbers beside an editable configuration, and a way to reach a line.
 *
 * A consultant checking a finding's proof reads "line 429: set allowaccess
 * ping https ssh snmp" and has to satisfy themselves the export really says
 * that -- on `NBKZ-FGT-PRI` that is a 138,961-line file. So the gutter renders
 * only the rows on screen: drawing 139,000 numbers freezes the tab, and the
 * cost here is the height of the viewport, not the size of the file.
 *
 * Numbers line up with rows only while nothing wraps, which is why the textarea
 * is `wrap="off"` with `white-space: pre` and no vertical padding.
 */
const configView = {
  lineHeight: 20,
  offsets: null,
  matches: [],
  matchIndex: -1,
  lastQuery: "",
};

function configLineHeight() {
  const measured = parseFloat(getComputedStyle(elements.configText).lineHeight);
  if (Number.isFinite(measured) && measured > 0) {
    configView.lineHeight = measured;
  }
  return configView.lineHeight;
}

function configLineCount() {
  const value = elements.configText.value;
  return value ? value.split("\n").length : 0;
}

/** Character offset of the start of each line, built once per edit. */
function configLineOffsets() {
  if (configView.offsets) {
    return configView.offsets;
  }
  const value = elements.configText.value;
  const offsets = [0];
  let at = value.indexOf("\n");
  while (at !== -1) {
    offsets.push(at + 1);
    at = value.indexOf("\n", at + 1);
  }
  configView.offsets = offsets;
  return offsets;
}

function paintConfigGutter() {
  if (!elements.configGutter || !elements.configText) {
    return;
  }
  const height = configLineHeight();
  const total = configLineCount();
  const scrollTop = elements.configText.scrollTop;
  const first = Math.max(0, Math.floor(scrollTop / height));
  const visible = Math.ceil(elements.configText.clientHeight / height) + 2;
  const last = Math.min(total, first + visible);
  const numbers = [];
  for (let line = first + 1; line <= last; line += 1) {
    numbers.push(line);
  }
  elements.configGutter.innerHTML = `<div class="config-gutter-inner" style="transform: translateY(${
    first * height - scrollTop
  }px)">${numbers.join("\n")}</div>`;
  if (elements.configLineCount) {
    elements.configLineCount.textContent = plural(total, "line");
  }
  // An empty window was a black rectangle with a line-number column beside it
  // counting nothing. Say what belongs there instead.
  const empty = total === 0;
  elements.configEditor.classList.toggle("is-empty", empty);
  if (elements.configEmpty) {
    elements.configEmpty.classList.toggle("hidden", !empty);
  }
  paintConfigHighlight();
}

function paintConfigHighlight() {
  const height = configLineHeight();
  const scrollTop = elements.configText.scrollTop;
  const place = (element, from, to) => {
    if (!element || element.classList.contains("hidden")) {
      return;
    }
    element.style.top = `${(from - 1) * height - scrollTop}px`;
    element.style.height = `${(to - from + 1) * height}px`;
  };
  const band = elements.configHighlight;
  if (band && band.dataset.line !== undefined) {
    place(band, Number(band.dataset.line), Number(band.dataset.line));
  }
  const block = elements.configBlock;
  if (block && block.dataset.start !== undefined) {
    place(block, Number(block.dataset.start), Number(block.dataset.end));
  }
  const pair = elements.configBlockPair;
  if (pair && pair.dataset.start !== undefined) {
    place(pair, Number(pair.dataset.start), Number(pair.dataset.end));
  }
}

/**
 * Put a line in view and mark it.
 *
 * Selecting the line's text as well as banding it means the reader can copy
 * the proof straight out of the window, which is what they paste into a ticket.
 */
function goToConfigLine(lineNumber, { select = true, block = null, pair = null } = {}) {
  const total = configLineCount();
  const line = Math.min(Math.max(1, Math.round(lineNumber)), Math.max(1, total));
  if (!total) {
    return false;
  }
  const height = configLineHeight();
  const textarea = elements.configText;
  // Where a rule is known, open at its first line: a reader wants the rule's
  // name and action before the setting that raises the finding. Otherwise a
  // third down the viewport, so the lines above the proof are visible too.
  const top =
    block && block.start
      ? (block.start - 1) * height - height
      : (line - 1) * height - textarea.clientHeight / 3;
  textarea.scrollTop = Math.max(0, top);
  if (select) {
    const offsets = configLineOffsets();
    const start = offsets[line - 1] ?? 0;
    const end = line < offsets.length ? offsets[line] - 1 : textarea.value.length;
    textarea.setSelectionRange(start, end);
  }
  const band = elements.configHighlight;
  if (band) {
    band.dataset.line = String(line);
    band.classList.remove("hidden");
  }
  // The rule around the proof, banded softly. One highlighted line names a
  // condition; the block shows what the rule does with it -- its action, its
  // zones, the service list -- which is what a reader is actually checking.
  const blockBand = elements.configBlock;
  if (blockBand) {
    if (block && block.start && block.end && block.end >= block.start) {
      blockBand.dataset.start = String(block.start);
      blockBand.dataset.end = String(Math.min(block.end, Math.max(1, total)));
      blockBand.classList.remove("hidden");
    } else {
      blockBand.classList.add("hidden");
      delete blockBand.dataset.start;
    }
  }
  // A shadow names two rules. The one that takes the traffic is banded blue
  // beside the one it hides, which keeps the amber of an ordinary rule.
  const pairBand = elements.configBlockPair;
  if (pairBand) {
    if (pair && pair.start && pair.end && pair.end >= pair.start) {
      pairBand.dataset.start = String(pair.start);
      pairBand.dataset.end = String(Math.min(pair.end, Math.max(1, total)));
      pairBand.classList.remove("hidden");
    } else {
      pairBand.classList.add("hidden");
      delete pairBand.dataset.start;
    }
  }
  // Whichever rule was opened, the shadowing one is blue and the other amber.
  const openedShadowing = Boolean(block && block.role === "shadowing");
  if (blockBand) {
    blockBand.classList.toggle("rule-shadowing", openedShadowing);
  }
  if (pairBand) {
    pairBand.classList.toggle("rule-shadowing", !openedShadowing);
  }
  paintConfigGutter();
  return true;
}

function setConfigFindStatus(message) {
  if (elements.configFindStatus) {
    elements.configFindStatus.textContent = message;
  }
}

function lineOfOffset(offset) {
  const offsets = configLineOffsets();
  let low = 0;
  let high = offsets.length - 1;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (offsets[mid] <= offset) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return low + 1;
}

const MAX_CONFIG_MATCHES = 5000;

function runConfigFind(query) {
  const text = elements.configText.value;
  if (!query || !text) {
    configView.matches = [];
    configView.matchIndex = -1;
    setConfigFindStatus("");
    return;
  }
  // A bare number is a line number. That is the common case here: the reader
  // has a proof line from a finding and wants to see it.
  if (/^\d+$/.test(query)) {
    const total = configLineCount();
    const line = Number(query);
    if (line < 1 || line > total) {
      configView.matches = [];
      setConfigFindStatus(`no line ${line} (${total} lines)`);
      return;
    }
    configView.matches = [];
    configView.matchIndex = -1;
    goToConfigLine(line, { block: null });
    setConfigFindStatus(`line ${line}`);
    return;
  }
  if (query === configView.lastQuery && configView.matches.length) {
    return;
  }
  const needle = query.toLowerCase();
  const haystack = text.toLowerCase();
  const found = [];
  let at = haystack.indexOf(needle);
  while (at !== -1 && found.length < MAX_CONFIG_MATCHES) {
    found.push(at);
    at = haystack.indexOf(needle, at + needle.length);
  }
  configView.matches = found;
  configView.lastQuery = query;
  configView.matchIndex = found.length ? 0 : -1;
  if (!found.length) {
    setConfigFindStatus("no match");
    return;
  }
  showConfigMatch(0, query.length);
}

function showConfigMatch(index, length) {
  const found = configView.matches;
  if (!found.length) {
    return;
  }
  const bounded = ((index % found.length) + found.length) % found.length;
  configView.matchIndex = bounded;
  const offset = found[bounded];
  const line = lineOfOffset(offset);
  goToConfigLine(line, { select: false });
  elements.configText.setSelectionRange(offset, offset + length);
  const capped = found.length === MAX_CONFIG_MATCHES ? "+" : "";
  setConfigFindStatus(`${bounded + 1} of ${found.length}${capped} · line ${line}`);
}

function stepConfigMatch(delta) {
  const query = elements.configFind.value.trim();
  if (/^\d+$/.test(query)) {
    goToConfigLine(Number(query) + delta);
    setConfigFindStatus(`line ${Number(query) + delta}`);
    elements.configFind.value = String(Number(query) + delta);
    return;
  }
  if (!configView.matches.length) {
    runConfigFind(query);
    return;
  }
  showConfigMatch(configView.matchIndex + delta, query.length);
}

/** Called whenever the text changes, from any source. */
function configTextChanged(name) {
  configView.offsets = null;
  configView.matches = [];
  configView.matchIndex = -1;
  configView.lastQuery = "";
  if (name !== undefined && elements.configEditorName) {
    elements.configEditorName.textContent = name || (configLineCount() ? "Pasted configuration" : "No file selected");
  }
  if (elements.configHighlight) {
    elements.configHighlight.classList.add("hidden");
  }
  if (elements.configBlockPair) {
    elements.configBlockPair.classList.add("hidden");
    delete elements.configBlockPair.dataset.start;
  }
  setConfigFindStatus("");
  paintConfigGutter();
}

if (elements.configText) {
  elements.configText.addEventListener("scroll", paintConfigGutter);
  elements.configText.addEventListener("input", () => configTextChanged());
  window.addEventListener("resize", paintConfigGutter);
}
if (elements.configFind) {
  elements.configFind.addEventListener("input", (event) => runConfigFind(event.target.value.trim()));
  elements.configFind.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      stepConfigMatch(event.shiftKey ? -1 : 1);
    }
  });
}
if (elements.configFindNext) {
  elements.configFindNext.addEventListener("click", () => stepConfigMatch(1));
}
if (elements.configFindPrev) {
  elements.configFindPrev.addEventListener("click", () => stepConfigMatch(-1));
}

// A proof line in a finding opens the configuration window on that line.
document.addEventListener("click", (event) => {
  const jump = event.target.closest("[data-proof-line]");
  if (!jump) {
    return;
  }
  const line = Number(jump.dataset.proofLine);
  if (!configLineCount()) {
    setStatus(
      "Open the configuration in the Upload tab first \u2014 this review was loaded from history, so its file is not in the editor.",
      true
    );
    switchWorkspaceTab("upload");
    return;
  }
  const start = Number(jump.dataset.proofStart) || null;
  const end = Number(jump.dataset.proofEnd) || null;
  const pairStart = Number(jump.dataset.pairStart) || null;
  const pairEnd = Number(jump.dataset.pairEnd) || null;
  const role = jump.dataset.proofRole || "";
  switchWorkspaceTab("upload");
  // The panel has to be visible before the textarea reports a usable height.
  window.requestAnimationFrame(() => {
    goToConfigLine(line, {
      block: start && end ? { start, end, role } : null,
      pair: pairStart && pairEnd ? { start: pairStart, end: pairEnd } : null,
    });
    if (elements.configFind) {
      elements.configFind.value = String(line);
      setConfigFindStatus(
        start && end ? `line ${line} \u00b7 rule ${start}\u2013${end}` : `line ${line}`
      );
    }
  });
});

function renderObservation(finding) {
  // What the tool examined on the rule, so a reader can judge the finding
  // rather than take it: "exposes RDP service" reads identically for a
  // five-host bastion rule and an any-to-any one.
  const location = (finding.evidence || [])[0]?.location;
  if (!location) return "";
  // Evidence is often more specific than the subject --
  // `interfaces.port10.management_services` against `interfaces.port10` -- so
  // the longest matching prefix wins.
  let observation = null;
  for (const item of state.result?.observations || []) {
    if (location !== item.subject_id && !location.startsWith(`${item.subject_id}.`)) continue;
    if (!observation || item.subject_id.length > observation.subject_id.length) observation = item;
  }
  if (!observation) return "";
  const rows = observation.rows
    .map(
      (row) =>
        `<tr><th>${escapeHtml(row.label)}</th><td${row.concern ? ' class="observation-concern"' : ""}>${escapeHtml(row.value)}</td></tr>`
    )
    .join("");
  return `
    <details class="observation-block">
      <summary>What was analysed &mdash; ${escapeHtml(observation.subject_kind)}: ${escapeHtml(observation.subject_name)}</summary>
      <div class="table-scroll"><table class="observation-table"><tbody>${rows}</tbody></table></div>
    </details>`;
}

function renderAnalysisCoverage(coverage, manualTasks = [], findingStatusCounts = {}) {
  if (!coverage) {
    elements.coverageSummary.classList.add("hidden");
    elements.coverageList.innerHTML = '<p class="muted-text">No coverage assessment is available.</p>';
    return;
  }
  elements.coverageSummary.classList.remove("hidden");
  const counts = coverage.evidence_counts || {};
  const metrics = [
    ["Coverage score", `${coverage.score || 0}%`],
    ["Confidence", coverage.confidence || "Limited"],
    ["Export format", coverage.detected_format || "Unknown"],
    ["Evidence", `${counts.policies || 0} policies / ${counts.vlans || 0} VLANs`],
  ];
  elements.coverageSummary.innerHTML = metrics.map(([label, value]) => `
    <div class="inventory-metric"><span>${escapeHtml(label)}</span><strong>${escapeHtml(String(value))}</strong></div>
  `).join("");
  const rows = (coverage.areas || []).map((item) => [
    item.area,
    item.status,
    `${item.score}/${item.max_score}`,
    item.evidence,
    item.gap || "No material evidence gap detected.",
  ]);
  if (!manualTasks.length && Number(findingStatusCounts.manual_validation || 0) > 0) {
    manualTasks = [{ id: "MV-GENERAL", title: "Manual validation for unverified controls", device_name: "See each finding target", context_name: "", instructions: ["Review the cited evidence on the target device or VDOM.", "Run the vendor-equivalent show or diagnostic command and capture the complete output.", "Compare the observed setting with the recommendation and record pass or fail."], evidence_required: ["Command output or screenshot", "Assessor notes with device and VDOM/context"], pass_criteria: "The control is verified and meets the recommendation.", fail_criteria: "The control is absent, ineffective, or cannot be verified." }];
  }
  const list = (title, items, className = "") => `
    <section class="coverage-card ${className}"><h3>${escapeHtml(title)}</h3>
      ${items.length ? `<ul>${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : '<p class="muted-text">None identified for this assessment.</p>'}
    </section>`;
  elements.coverageList.innerHTML = `
    <div class="coverage-banner coverage-${escapeAttribute(coverage.confidence || "limited")}">
      <strong>${escapeHtml(coverage.summary)}</strong>
      <p>Coverage measures available configuration evidence. It is not a security pass score.</p>
    </div>
    <section class="inventory-section"><h3>Evidence coverage by area</h3>${renderInventoryTable(["Area", "Status", "Score", "Evidence", "Impact of gap"], rows)}</section>
    <section class="coverage-card manual-register"><h3>Manual validation instructions (${manualTasks.length})</h3>
      ${manualTasks.length ? manualTasks.map((task) => `<article class="manual-task-box"><h4>${escapeHtml(task.id)} — ${escapeHtml(task.title)}</h4><p><strong>Target:</strong> ${task.device_name && task.id !== "MV-GENERAL" ? entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), task.device_name) : escapeHtml(task.device_name || "Unknown")}${task.context_name ? ` · ${entityTag("context", task.context_name)}` : ""}</p><ol>${task.instructions.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol><p><strong>Evidence required:</strong> ${task.evidence_required.map((item) => escapeHtml(item)).join("; ")}</p><p><strong>Pass:</strong> ${escapeHtml(task.pass_criteria)}</p><p><strong>Fail:</strong> ${escapeHtml(task.fail_criteria)}</p></article>`).join("") : (Number(findingStatusCounts.manual_validation || 0) > 0 ? '<p class="warning-text">Manual findings exist, but this stored result predates the assessor task register. Run the scan again to load instructions.</p>' : '<p class="muted-text">No manual validation tasks were generated.</p>')}
    </section>
    <div class="coverage-card-grid">
      ${list("Recommended next evidence", coverage.recommendations || [], "coverage-recommendations")}
      ${list("Manual validation required", coverage.gaps || [], "coverage-gaps")}
      ${list("Known adapter limitations", coverage.unsupported_capabilities || [], "coverage-limitations")}
    </div>`;
}

function renderInventory(inventory, contexts = []) {
  if (!inventory) {
    elements.inventorySummary.classList.add("hidden");
    elements.inventoryControls.classList.add("hidden");
    state.inventorySections = [];
    setInventoryStatus("");
    elements.inventoryList.innerHTML = '<p class="muted-text">No normalized inventory available.</p>';
    return;
  }
  const visibleContexts = contexts.length ? contexts : [inventory];
  const scopeRows = visibleContexts.map((item) => [
    item.device_type || formatVendor(item.vendor),
    item.device_name || item.system_settings?.hostname || "Unknown",
    item.context_name || "Default",
    `${item.os_name || ""} ${item.os_version || ""}`.trim() || "Unknown",
    item.is_virtual ? "Virtual" : "Physical",
  ]);
  const benchmarkRows = (state.result?.applied_benchmarks || []).map((item) => [
    item.name,
    item.version || "Unversioned",
    item.category,
    `${item.executable_control_count || 0}/${item.control_count || 0}`,
    item.source_status || "Not specified",
    item.coverage_status || "Not specified",
    (item.applies_to || []).join(", ") || "All detected targets",
    item.coverage_note || "",
  ]);
  // Which catalogs the review ran against; absent on reviews stored before
  // catalogs were stamped.
  const kv = state.result?.knowledge_versions;
  const catalogRows = kv ? [
    ["Rule catalog", kv.rule_catalog_version || "Unversioned", kv.rule_catalog_fingerprint || "", ""],
    ["Vulnerability catalog", kv.vulnerability_catalog_version || "Unversioned", kv.vulnerability_catalog_fingerprint || "", String(kv.vulnerability_record_count ?? 0)],
  ] : [];
  const coverageRows = (state.result?.coverage_matrix?.items || []).map((item) => [
    item.area,
    formatCoverageStatus(item.status),
    item.automation_level,
    item.evidence_basis,
    item.manual_review,
  ]);
  const combined = combineInventory(visibleContexts);
  const policyIdWord = RULE_NUMBER_WORD[state.result?.vendor] || null;
  const anySchedule = combined.security_policies.some((item) => !ALWAYS_SCHEDULES.has(String(item.schedule || "").trim().toLowerCase()));

  const sections = [
    {
      title: "Audit scope",
      count: scopeRows.length,
      rows: scopeRows,
      headers: ["Device", "Name", "Context", "OS", "Type"],
      tags: [null, (value) => entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), value), "context"],
    },
    {
      title: "Benchmark basis",
      count: benchmarkRows.length,
      rows: benchmarkRows,
      headers: ["Benchmark", "Version", "Category", "Executable controls", "Source status", "Coverage status", "Applies to", "Note"],
    },
    {
      title: "Catalogs used",
      count: catalogRows.length,
      rows: catalogRows,
      headers: ["Catalog", "Version", "Fingerprint", "Records"],
    },
    {
      title: "Coverage matrix",
      count: coverageRows.length,
      rows: coverageRows,
      headers: ["Area", "Status", "Automation", "Evidence basis", "Manual review"],
    },
    {
      title: "Interfaces",
      count: combined.interfaces.length,
      rows: combined.interfaces.map((item) => [
        item.context,
        item.name,
        item.vlan_id ?? "N/A",
        item.parent_interface || "N/A",
        item.zone || "Unassigned",
        item.ip_address || "No IP",
        (item.network_prefixes || []).join(", ") || "Not derived",
        item.enabled ? "Enabled" : "Disabled",
      ]),
      headers: ["Context", "Name", "VLAN", "Parent", "Zone", "IP address", "Network", "Status"],
      tags: ["context", "iface", null, "iface", "zone", "host", "endpoint:list"],
    },
    {
      title: "Zones",
      count: combined.zones.length,
      rows: combined.zones.map((zone) => [zone.context, zone.name]),
      headers: ["Context", "Name"],
      tags: ["context", "zone"],
    },
    {
      title: "Address objects",
      count: combined.address_objects.length,
      rows: combined.address_objects.map((item) => [item.context, item.name, item.value]),
      headers: ["Context", "Name", "Value"],
      tags: ["context", "endpoint"],
    },
    {
      title: "Service objects",
      count: combined.service_objects.length,
      rows: combined.service_objects.map((item) => [
        item.context,
        item.name,
        item.protocol,
        item.port || "Any",
      ]),
      headers: ["Context", "Name", "Protocol", "Port"],
      tags: ["context", "svc"],
    },
    {
      title: "Object groups",
      count: combined.object_groups.length,
      rows: combined.object_groups.map((item) => [
        item.context,
        item.name,
        item.members.join(", ") || "No members",
      ]),
      headers: ["Context", "Name", "Members"],
      tags: ["context", "endpoint", "endpoint:list"],
    },
    {
      title: "Security policies",
      count: combined.security_policies.length,
      // "#" is the place in the list the firewall checks top to bottom; the
      // vendor's own number (FortiGate ID, IOS seq) gets its own column.
      rows: combined.security_policies.map((item) => [
        item.context,
        item.position ?? "N/A",
        ...(policyIdWord ? [item.sequence ?? "N/A"] : []),
        item.name,
        item.rulebase_name || "Not mapped",
        item.attached_interface || "Not mapped",
        item.direction || "N/A",
        item.action,
        item.sources.join(", ") || "Any",
        item.destinations.join(", ") || "Any",
        item.services.join(", ") || "Any",
        ...(anySchedule ? [ruleSchedule(item, visibleContexts.find((c) => (c.context_name || c.device_name || "Default") === item.context))?.text || "Always"] : []),
        item.logging_enabled ? "Enabled" : "Disabled",
      ]),
      headers: ["Context", "#", ...(policyIdWord ? [policyIdWord === "ID" ? "Policy ID" : policyIdWord === "seq" ? "Seq" : "Line"] : []), "Name", "Rulebase", "Interface", "Direction", "Action", "Sources", "Destinations", "Services", ...(anySchedule ? ["Schedule"] : []), "Logging"],
      tags: ["context", null, ...(policyIdWord ? [null] : []), "rule", null, "iface", null, null, "endpoint:list", "endpoint:list", "svc:list"],
    },
    {
      title: "NAT policies",
      count: combined.nat_policies.length,
      rows: combined.nat_policies.map((item) => [
        item.context,
        item.name,
        item.source || "Any",
        item.destination || "Any",
        item.translated_source || "None",
        item.translated_destination || "None",
      ]),
      headers: ["Context", "Name", "Source", "Destination", "Translated source", "Translated destination"],
      tags: ["context", "nat", "endpoint:list", "endpoint:list", "endpoint:list", "endpoint:list"],
    },
    {
      title: "VPN",
      count: combined.vpn_configuration.length,
      rows: combined.vpn_configuration.map((item) => [
        item.context,
        item.name,
        item.peer || "No peer",
        item.enabled ? "Enabled" : "Disabled",
      ]),
      headers: ["Context", "Name", "Peer", "Status"],
      tags: ["context", "vpn", "endpoint"],
    },
    {
      title: "Routes",
      count: combined.routes.length,
      rows: combined.routes.map((item) => [
        item.context,
        item.destination,
        item.gateway,
        item.interface || "Unassigned",
      ]),
      headers: ["Context", "Destination", "Gateway", "Interface"],
      // The gateway is the next-hop router, as the network map draws it.
      tags: ["context", "endpoint", (value) => (addressKind(value) === "host" && !/^0\.0\.0\.0$/.test(value) ? entityTag("router", value) : escapeHtml(value)), "iface"],
    },
    {
      title: "Certificates",
      count: combined.certificates.length,
      rows: combined.certificates.map((item) => [
        item.context,
        item.name,
        item.issuer || "Unknown",
        item.expires_on || "Unknown",
      ]),
      headers: ["Context", "Name", "Issuer", "Expires"],
    },
  ];

  const summaryItems = [
    ["Review targets", visibleContexts.length, "audit-scope"],
    ["Primary device", inventory.device_name || inventory.system_settings.hostname || "Unknown", "audit-scope"],
    ["Interfaces", combined.interfaces.length, "interfaces"],
    ["VLAN interfaces", combined.interfaces.filter((item) => item.vlan_id != null).length, "interfaces"],
    ["Zones", combined.zones.length, "zones"],
    ["Policies", combined.security_policies.length, "security-policies"],
    ["Routes", combined.routes.length, "routes"],
    ["Coverage automated", state.result?.coverage_matrix?.status_counts?.automated || 0, "coverage-matrix"],
    ["Coverage partial", state.result?.coverage_matrix?.status_counts?.partial || 0, "coverage-matrix"],
    ["Virtual contexts", visibleContexts.filter((item) => item.is_virtual).length, "audit-scope"],
    ["Logging", visibleContexts.some((item) => item.logging?.enabled) ? "Enabled" : "Not detected", ""],
  ];

  elements.inventorySummary.classList.remove("hidden");
  elements.inventorySummary.innerHTML = summaryItems
    .map(([label, value, target]) => {
      const jump = target ? ` data-inventory-jump="${escapeAttribute(target)}" title="Open the ${escapeAttribute(label)} section"` : "";
      return `
        <div class="inventory-metric${target ? " inventory-metric-link" : ""}"${jump}>
          <span>${escapeHtml(label)}</span>
          <strong>${escapeHtml(value)}</strong>
        </div>
      `;
    })
    .join("");

  // A section is filterable by context when one of its columns names the context.
  // Audit scope carries it in the third column; the combined tables carry it first.
  // Benchmark basis, catalogs and the coverage matrix are device-wide, so they always show.
  const contextColumns = { "Audit scope": 2, "Benchmark basis": -1, "Catalogs used": -1, "Coverage matrix": -1 };
  sections.forEach((section) => {
    section.key = inventorySectionKey(section.title);
    section.contextIndex = section.title in contextColumns ? contextColumns[section.title] : 0;
  });

  state.inventorySections = sections;
  state.inventoryContexts = inventoryContextOptions(sections);
  if (!state.inventoryContexts.includes(state.inventoryContext)) {
    state.inventoryContext = "all";
  }
  state.inventoryExpandedSections = new Set();
  if (!state.inventoryOpenSections.size) {
    const first = sections.find((section) => section.rows.length);
    if (first) {
      state.inventoryOpenSections.add(first.key);
    }
  }

  elements.inventoryControls.classList.remove("hidden");
  elements.inventorySearch.value = state.inventorySearch;
  elements.inventoryContextFilter.innerHTML = ['<option value="all">All contexts</option>']
    .concat(state.inventoryContexts.map((name) => `<option value="${escapeAttribute(name)}">${escapeHtml(name)}</option>`))
    .join("");
  elements.inventoryContextFilter.value = state.inventoryContext;
  elements.inventoryContextFilter.disabled = state.inventoryContexts.length < 2;

  paintInventory();
}

// ---- Entity tags -----------------------------------------------------------------
// A name alone does not say what it is: on Sophos one name such as "WEB_To_PARTNER" is
// both a firewall rule and a NAT rule. Wherever the tool prints the name of a
// device, virtual context, rule, NAT rule, VPN, zone, interface or object, it
// carries a short labelled tag -- text as well as colour, so it survives
// colour blindness and a black-and-white printout. The colours stay clear of
// red, amber and yellow, which mean priority and severity.

const ENTITY_KINDS = {
  firewall: { tag: "FIREWALL", family: "device", meaning: "A firewall appliance" },
  router: { tag: "ROUTER", family: "device", meaning: "A router (or a next-hop router the routes name)" },
  switch: { tag: "SWITCH", family: "device", meaning: "A switch" },
  device: { tag: "DEVICE", family: "device", meaning: "A network device" },
  context: { tag: "CONTEXT", family: "context", meaning: "A virtual firewall inside one device (VDOM, VSYS, context)" },
  rule: { tag: "RULE", family: "rule", meaning: "A firewall rule / access-list entry" },
  nat: { tag: "NAT", family: "nat", meaning: "A NAT (address translation) rule" },
  vpn: { tag: "VPN", family: "vpn", meaning: "A VPN tunnel or peer" },
  zone: { tag: "ZONE", family: "zone", meaning: "A security zone" },
  iface: { tag: "IF", family: "zone", meaning: "An interface" },
  host: { tag: "HOST", family: "endpoint", meaning: "An endpoint: one host or server address" },
  net: { tag: "NET", family: "endpoint", meaning: "An endpoint network: a subnet or an address range" },
  fqdn: { tag: "FQDN", family: "endpoint", meaning: "An endpoint named by a domain name" },
  group: { tag: "GROUP", family: "obj", meaning: "An address group: several endpoints under one name" },
  obj: { tag: "OBJ", family: "obj", meaning: "A named object the export does not resolve to an address" },
  svc: { tag: "SVC", family: "obj", meaning: "A service (port) object" },
};

function entityTagLabel(kind) {
  if (kind === "context") return (state.result?.context_word || "Context").toUpperCase();
  return ENTITY_KINDS[kind]?.tag || kind.toUpperCase();
}

/** A name with its type tag. `inner` is trusted HTML (used when the name is a link or button). */
function entityTag(kind, name, { inner = null, title = "" } = {}) {
  if (!kind || !ENTITY_KINDS[kind]) return inner ?? escapeHtml(name);
  const family = ENTITY_KINDS[kind].family;
  return `<span class="ent ent-${family}" title="${escapeAttribute(title || `${ENTITY_KINDS[kind].meaning}: ${name}`)}"><b>${escapeHtml(entityTagLabel(kind))}</b><span class="ent-name">${inner ?? escapeHtml(name)}</span></span>`;
}

/** What an address literal is: one host, a network/range, or a domain name. "any" is none of them. */
const ANY_ADDRESS = /^(any|any4|any6|all|\*|none|0\.0\.0\.0\/0|0\.0\.0\.0 0\.0\.0\.0|::\/0)$/i;

function addressKind(value) {
  const text = String(value || "").trim();
  if (!text || ANY_ADDRESS.test(text)) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}(\/32| 255\.255\.255\.255)?$/.test(text)) return "host";
  if (/^\d{1,3}(\.\d{1,3}){3}\s*(\/\d{1,2}|\s\d{1,3}(\.\d{1,3}){3}|-\s*\d{1,3}(\.\d{1,3}){3})$/.test(text)) return "net";
  if (text.includes(":") && /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(text)) return /\/(?!128$)\d+$/.test(text) ? "net" : "host";
  if (/^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(text)) return "fqdn";
  return null;
}

/** Address objects and groups of the loaded review, by name, across every context. */
function endpointIndex() {
  if (state.endpointIndex?.result === state.result) return state.endpointIndex;
  const objects = new Map();
  const groups = new Set();
  const services = new Set();
  const allGroups = [];
  for (const context of state.result?.inventory_contexts?.length ? state.result.inventory_contexts : [state.result?.inventory].filter(Boolean)) {
    (context.address_objects || []).forEach((item) => objects.set(item.name, item.value));
    (context.service_objects || []).forEach((item) => services.add(item.name));
    allGroups.push(...(context.object_groups || []));
  }
  // A group is a service group when the export says so, or when every member
  // is a service; nested service groups need a second pass or two.
  for (let pass = 0; pass < 3; pass += 1) {
    allGroups.forEach((group) => {
      const isService = group.kind === "service" || (group.kind !== "address" && group.members.length > 0 && group.members.every((member) => services.has(member) || /^(tcp|udp|icmp|sctp)[/-]?\d*/i.test(member)));
      if (isService) services.add(group.name);
    });
  }
  allGroups.forEach((group) => { if (!services.has(group.name) || group.kind === "address") groups.add(group.name); });
  state.endpointIndex = { result: state.result, objects, groups, services };
  return state.endpointIndex;
}

/** The tag for a source/destination: a name is looked up, a literal is read. Null for "any". */
function endpointKind(name) {
  const text = String(name || "").trim();
  if (ANY_ADDRESS.test(text)) return null;
  const index = endpointIndex();
  if (index.services.has(text) && !index.objects.has(text) && !index.groups.has(text)) return "svc";
  if (index.groups.has(text)) return "group";
  if (index.objects.has(text)) {
    const value = String(index.objects.get(text) || "").trim();
    // An object defined as the whole address space is a network: every address.
    return ANY_ADDRESS.test(value) && value ? "net" : addressKind(value) || "obj";
  }
  return addressKind(text) || "obj";
}

/** A name or address tagged as an endpoint; "any" stays plain. */
function endpointTag(name) {
  const kind = endpointKind(name);
  if (!kind) return `<span class="rel-chip is-any">${escapeHtml(name)}</span>`;
  const value = endpointIndex().objects.get(String(name).trim());
  return entityTag(kind, name, { title: `${ENTITY_KINDS[kind].meaning}: ${name}${value && value !== name ? ` = ${value}` : ""}` });
}

function deviceKindOf(vendor, explicit) {
  if (explicit && ENTITY_KINDS[explicit]) return explicit;
  if (!vendor) return "device";
  return vendor === "cisco_ios" ? "device" : "firewall";
}

/** Whether a finding's target names the device or one of its virtual contexts. */
function targetKind(name) {
  const result = state.result;
  if (!result) return "firewall";
  const contexts = result.inventory_contexts || [];
  const deviceName = result.inventory?.device_name;
  if (contexts.length > 1 && name && name !== deviceName && contexts.some((c) => c.context_name === name)) return "context";
  return deviceKindOf(result.vendor, result.device_kind);
}

/** What the name at the end of a finding's title is: a rule, a NAT rule, an interface… */
function findingSubjectKind(finding) {
  if (finding.rule_relation) return "rule";
  const control = (finding.id.match(/\bFRR-[A-Z]+-\d+/) || [""])[0];
  if (/^FRR-NAT-/.test(control)) return "nat";
  if (/^FRR-VPN-/.test(control)) return "vpn";
  if (/^FRR-(OBJECT)-/.test(control)) return "obj";
  if (/^FRR-(SERVICE)-/.test(control)) return "svc";
  if (finding.policy_sequence != null || finding.rulebase_name) return "rule";
  const policies = policyNameIndex();
  if ((finding.evidence || []).some((e) => policies[e.location]) || finding.id.split(":").some((part) => policies[part])) return "rule";
  if (finding.interface_name && findingInstanceLabel(finding).includes(finding.interface_name)) return "iface";
  if (finding.zone && findingInstanceLabel(finding).includes(finding.zone)) return "zone";
  return null;
}

function renderEntityLegend() {
  const rows = ["firewall", "router", "switch", "context", "rule", "nat", "vpn", "zone", "iface", "host", "net", "fqdn", "group", "obj", "svc"]
    .map((kind) => `<li>${entityTag(kind, kind === "context" ? "MANAGEMENT" : { firewall: "EDGE-FW", router: "CORE-RTR", switch: "ACCESS-SW", rule: "DMZ-WAN-ANY", nat: "WEB_PUBLISH", vpn: "Tunnel2", zone: "DMZ", iface: "port1", host: "WEB_SERVER1", net: "LAN_10.0.0.0", fqdn: "updates.example.com", group: "WEB_SERVERS", obj: "UNRESOLVED", svc: "HTTPS" }[kind])}<span>${escapeHtml(ENTITY_KINDS[kind].meaning)}${kind === "context" ? " — shown as VDOM, VSYS or CONTEXT by platform" : ""}</span></li>`)
    .join("");
  return `<ul class="ent-legend">${rows}</ul><p class="muted-text ent-legend-note">Priority (P1–P4) and severity keep their own red, amber and yellow; these tags never use them.</p>`;
}

(function bindEntityLegend() {
  const actions = document.querySelector(".topbar-actions");
  if (!actions) return;
  actions.insertAdjacentHTML("afterbegin", '<button type="button" class="ghost-action" data-entity-legend aria-expanded="false">Legend</button>');
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-entity-legend]");
    const open = document.querySelector(".ent-legend-pop");
    if (button) {
      if (open) {
        open.remove();
        button.setAttribute("aria-expanded", "false");
        return;
      }
      const rect = button.getBoundingClientRect();
      document.body.insertAdjacentHTML("beforeend", `<div class="ent-legend-pop" role="dialog" aria-label="What the name tags mean" style="top:${Math.round(rect.bottom + 8)}px; right:${Math.round(window.innerWidth - rect.right)}px"><h4>What the name tags mean</h4>${renderEntityLegend()}</div>`);
      button.setAttribute("aria-expanded", "true");
      return;
    }
    if (open && !event.target.closest(".ent-legend-pop")) {
      open.remove();
      document.querySelector("[data-entity-legend]")?.setAttribute("aria-expanded", "false");
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") document.querySelector(".ent-legend-pop")?.remove();
  });
})();

// ---- AI assistant window -------------------------------------------------------
// A movable, dockable window. Its layout (position, size, floating or docked)
// is remembered per browser; the conversation is kept per review for the
// session and sent back as history, so follow-up questions have context.

const ASSISTANT_LAYOUT_KEY = "frrAssistantLayout";
const ASSISTANT_MARGIN = 12;

function assistantLayout() {
  try {
    return JSON.parse(localStorage.getItem(ASSISTANT_LAYOUT_KEY) || "{}") || {};
  } catch {
    return {};
  }
}

function saveAssistantLayout(changes) {
  const layout = { ...assistantLayout(), ...changes };
  try {
    localStorage.setItem(ASSISTANT_LAYOUT_KEY, JSON.stringify(layout));
  } catch {
    /* storage unavailable: the layout simply is not remembered */
  }
  return layout;
}

function clampToViewport(x, y, width, height) {
  const maxX = Math.max(ASSISTANT_MARGIN, window.innerWidth - width - ASSISTANT_MARGIN);
  const maxY = Math.max(ASSISTANT_MARGIN, window.innerHeight - height - ASSISTANT_MARGIN);
  return {
    x: Math.min(Math.max(ASSISTANT_MARGIN, x), maxX),
    y: Math.min(Math.max(ASSISTANT_MARGIN, y), maxY),
  };
}

function applyAssistantLayout() {
  const layout = assistantLayout();
  const win = elements.floatingAssistantWindow;
  const launcher = elements.floatingAssistantLauncher;
  const docked = layout.mode === "docked";
  const open = !win.classList.contains("hidden");
  win.classList.toggle("is-docked", docked);
  document.body.classList.toggle("assistant-docked", docked && open);
  elements.dockFloatingAssistant?.classList.toggle("is-active", docked);

  // The launcher keeps its own place, wherever it was dragged.
  if (layout.launcher) {
    const rect = launcher.getBoundingClientRect();
    const spot = clampToViewport(layout.launcher.x, layout.launcher.y, rect.width || 56, rect.height || 56);
    launcher.style.left = `${spot.x}px`;
    launcher.style.top = `${spot.y}px`;
    launcher.style.right = "auto";
    launcher.style.bottom = "auto";
  }
  if (docked || win.classList.contains("expanded")) {
    win.style.left = win.style.top = win.style.width = win.style.height = "";
    return;
  }
  const width = Math.min(layout.width || 440, window.innerWidth - 2 * ASSISTANT_MARGIN);
  const height = Math.min(layout.height || 620, window.innerHeight - 2 * ASSISTANT_MARGIN);
  win.style.width = `${width}px`;
  win.style.height = `${height}px`;
  let x = layout.x;
  let y = layout.y;
  if (x == null || y == null) {
    // First open: above and to the left of the launcher.
    const anchor = launcher.getBoundingClientRect();
    x = anchor.right - width;
    y = anchor.top - height - 10;
  }
  const spot = clampToViewport(x, y, width, height);
  win.style.left = `${spot.x}px`;
  win.style.top = `${spot.y}px`;
}

/** Pointer-drag an element; returns whether the gesture moved (a drag, not a click). */
function makeDraggable(handle, onMove, onEnd, { ignore = "button, textarea, input, a, select" } = {}) {
  let start = null;
  handle.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || (ignore && event.target.closest(ignore) && event.target.closest(ignore) !== handle)) return;
    start = { x: event.clientX, y: event.clientY, moved: false };
    handle.setPointerCapture(event.pointerId);
  });
  handle.addEventListener("pointermove", (event) => {
    if (!start) return;
    const dx = event.clientX - start.x;
    const dy = event.clientY - start.y;
    if (!start.moved && Math.hypot(dx, dy) < 5) return;
    if (!start.moved) {
      start.moved = true;
      document.body.classList.add("assistant-dragging");
    }
    onMove(dx, dy, start);
  });
  const finish = (event) => {
    if (!start) return;
    const moved = start.moved;
    start = null;
    document.body.classList.remove("assistant-dragging");
    try {
      handle.releasePointerCapture(event.pointerId);
    } catch {
      /* already released */
    }
    onEnd(moved);
  };
  handle.addEventListener("pointerup", finish);
  handle.addEventListener("pointercancel", finish);
}

// ----- conversation state ------------------------------------------------------

function assistantConversationKey() {
  return `frrAssistant:${state.reviewId || "no-review"}`;
}

function assistantConversation() {
  try {
    return JSON.parse(sessionStorage.getItem(assistantConversationKey()) || "[]");
  } catch {
    return [];
  }
}

function saveAssistantConversation(turns) {
  try {
    sessionStorage.setItem(assistantConversationKey(), JSON.stringify(turns.slice(-40)));
  } catch {
    /* storage unavailable: the conversation lives only on screen */
  }
}

function pushAssistantTurn(turn) {
  const turns = assistantConversation();
  turns.push({ ...turn, at: new Date().toISOString() });
  saveAssistantConversation(turns);
  renderAssistantConversation();
}

function replaceAssistantTurn(id, changes) {
  const turns = assistantConversation().map((turn) => (turn.id === id ? { ...turn, ...changes } : turn));
  saveAssistantConversation(turns);
  renderAssistantConversation();
}

function assistantSourceLabel(source, model) {
  if (!source) return "";
  if (source.startsWith("ai-provider:bedrock")) return `Claude on Bedrock${model ? ` · ${model.replace(/^anthropic\./, "")}` : ""} · grounded on FICORE facts`;
  if (source.startsWith("ai-provider:")) return `${source.replace("ai-provider:", "")} AI${model ? ` · ${model}` : ""} · grounded on FICORE facts`;
  if (source === "application-guide") return "FICORE help";
  if (source === "error") return "";
  return "FICORE engine · deterministic";
}

function renderAssistantConversation() {
  const box = elements.floatingAssistantMessages;
  const turns = assistantConversation();
  updateAssistantContext();
  if (!turns.length) {
    box.innerHTML = `<div class="assistant-empty">
      <div class="assistant-empty-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 4.6L18.5 9.5l-4.6 1.9L12 16l-1.9-4.6L5.5 9.5l4.6-1.9z"/><path d="M19 15l.8 1.9 1.9.8-1.9.8L19 20.4l-.8-1.9-1.9-.8 1.9-.8z"/></svg>
      </div>
      <strong>${state.result ? "Ask about this review" : "Ask about FICORE"}</strong>
      <p>${state.result
        ? "Rules, exposure (“is RDP open from the internet?”), priorities, a rule by name, or the finding you have open. Answers link to the findings they cite."
        : "Load or run a review to ask about its rules and findings — or ask how FICORE works."}</p>
    </div>`;
    return;
  }
  box.innerHTML = turns
    .map((original, index) => {
      let turn = original;
      if (turn.role === "user") {
        return `<div class="chat-row chat-user"><div class="chat-bubble">${escapeHtml(turn.content)}${
          turn.focus ? `<small class="chat-focus">about: ${escapeHtml(turn.focus)}</small>` : ""
        }</div></div>`;
      }
      // A reload drops the request; an explanation still "pending" after five
      // minutes is not coming.
      if (turn.kind === "ai" && turn.pending && Date.now() - new Date(turn.at).getTime() > 300000) {
        turn = { ...turn, pending: false, content: "" };
      }
      if (turn.kind === "ai" && turn.pending) {
        const who = state.assistantProvider?.provider === "bedrock" ? "Claude" : "The AI";
        return `<div class="chat-row chat-assistant chat-ai"><div class="chat-bubble chat-pending">
          <span class="chat-ai-label">AI explanation</span>
          <span class="chat-pending-text"><span class="chat-dots"><span></span><span></span><span></span></span>${who} is writing an explanation of these facts…</span>
        </div></div>`;
      }
      if (turn.kind === "ai" && !turn.content) {
        return `<div class="chat-row chat-assistant chat-ai"><div class="chat-note">AI explanation unavailable — the answer above is FICORE's own.</div></div>`;
      }
      const label = assistantSourceLabel(turn.source, turn.model);
      return `<div class="chat-row chat-assistant${turn.kind === "ai" ? " chat-ai" : ""}">
        <div class="chat-bubble">
          ${turn.kind === "ai" ? '<span class="chat-ai-label">AI explanation</span>' : ""}
          <div class="assistant-markdown">${renderAssistantMarkdown(turn.content)}</div>
          <div class="chat-meta">
            ${label ? `<span class="chat-source${turn.source?.startsWith("ai-provider:") ? " is-ai" : ""}">${escapeHtml(label)}</span>` : ""}
            <button type="button" class="chat-action" data-assistant-copy="${index}" title="Copy answer">Copy</button>
          </div>
        </div>
      </div>`;
    })
    .join("");
  box.scrollTop = box.scrollHeight;
}

function showAssistantTyping(on) {
  const box = elements.floatingAssistantMessages;
  box.querySelector(".chat-typing")?.remove();
  if (!on) return;
  box.insertAdjacentHTML(
    "beforeend",
    '<div class="chat-row chat-assistant chat-typing" aria-label="Assistant is answering"><div class="chat-bubble"><span></span><span></span><span></span></div></div>'
  );
  box.scrollTop = box.scrollHeight;
}

function autoGrowComposer() {
  const field = elements.floatingAssistantQuestion;
  field.style.height = "auto";
  field.style.height = `${Math.min(field.scrollHeight, 140)}px`;
}

// ----- context and suggested questions -----------------------------------------

function updateAssistantContext() {
  const chip = elements.assistantContext;
  const prompts = elements.assistantPrompts;
  if (!chip || !prompts) return;
  const finding = state.panelFindingId ? findingById(state.panelFindingId) : null;
  const review = state.result
    ? state.reviewName || state.result.inventory?.device_name || "Current review"
    : "";
  chip.innerHTML = review
    ? `<span class="context-chip" title="The assistant answers about this review"><b>Review</b> ${escapeHtml(review)}</span>${
        finding ? `<span class="context-chip is-focus" title="“this” refers to the open finding"><b>Open finding</b> ${escapeHtml(finding.title)}</span>` : ""
      }`
    : '<span class="context-chip is-muted">No review loaded</span>';

  let questions;
  if (finding) {
    const rule = finding.title.includes(":") ? finding.title.split(":").slice(1).join(":").trim() : "";
    questions = [
      "Explain this finding",
      "How do I fix this?",
      `Why is this ${finding.risk?.band || "priority"}?`,
      rule ? `Explain rule ${rule}` : "Which other rules have this problem?",
    ];
  } else if (state.result) {
    questions = [
      "Summarize this review",
      "What should I fix first?",
      "Which rules allow any to any?",
      "Is RDP open from the internet?",
      "Is SSH open from the internet?",
      "How many P1 findings?",
    ];
  } else {
    questions = ["How do I run a review?", "What does P1 mean?", "What is shadowing?"];
  }
  prompts.innerHTML = questions
    .map((question) => `<button type="button" data-assistant-prompt="${escapeAttribute(question)}">${escapeHtml(question)}</button>`)
    .join("");
}

// ----- Markdown ------------------------------------------------------------------
// Answers are Markdown. HTML is escaped first; only a small, known set of
// constructs is then drawn, and a link is live only for an in-app finding
// (#finding=...) or an https URL.

function renderAssistantMarkdown(text) {
  const blocks = String(text || "").replace(/\r/g, "").split(/```/);
  return blocks
    .map((block, index) => {
      if (index % 2 === 1) {
        const body = block.replace(/^[a-z0-9_-]*\n/i, "");
        return `<pre class="md-code"><code>${escapeHtml(body.replace(/\n$/, ""))}</code></pre>`;
      }
      return renderMarkdownBlocks(block);
    })
    .join("");
}

function renderMarkdownInline(text) {
  let html = escapeHtml(text);
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
  html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/(^|[\s(])_([^_\n]+)_(?=$|[\s).,;:!?])/g, "$1<em>$2</em>");
  html = html.replace(/(^|[\s(])\*([^*\n]+)\*(?=$|[\s).,;:!?])/g, "$1<em>$2</em>");
  html = html.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (match, label, href) => {
    const target = href.replace(/&amp;/g, "&");
    if (target.startsWith("#finding=")) {
      return `<a class="md-finding-link" href="${escapeAttribute(target)}" data-assistant-finding="${escapeAttribute(decodeURIComponent(target.slice(9)))}">${label}</a>`;
    }
    if (/^https:\/\//i.test(target)) {
      return `<a href="${escapeAttribute(target)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
    }
    return label;
  });
  return html;
}

function renderMarkdownBlocks(text) {
  const lines = text.split("\n");
  const out = [];
  let list = null;
  let paragraph = [];
  let table = [];
  const flushParagraph = () => {
    if (paragraph.length) out.push(`<p>${paragraph.map(renderMarkdownInline).join("<br>")}</p>`);
    paragraph = [];
  };
  const flushList = () => {
    if (list) out.push(`<${list.type}>${list.items.map((item) => `<li>${item}</li>`).join("")}</${list.type}>`);
    list = null;
  };
  const flushTable = () => {
    if (table.length >= 2) {
      const cells = (row) => row.replace(/^\||\|$/g, "").split("|").map((cell) => cell.trim());
      const head = cells(table[0]);
      const body = table.slice(2).map(cells);
      out.push(`<div class="md-table"><table><thead><tr>${head.map((c) => `<th>${renderMarkdownInline(c)}</th>`).join("")}</tr></thead><tbody>${body
        .map((row) => `<tr>${row.map((c) => `<td>${renderMarkdownInline(c)}</td>`).join("")}</tr>`)
        .join("")}</tbody></table></div>`);
    } else if (table.length) {
      paragraph.push(...table);
    }
    table = [];
  };
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, "");
    if (/^\s*\|.*\|\s*$/.test(line)) {
      flushParagraph();
      flushList();
      table.push(line.trim());
      continue;
    }
    flushTable();
    const heading = line.match(/^(#{1,4})\s+(.*)$/);
    const bullet = line.match(/^\s*[-*•]\s+(.*)$/);
    const numbered = line.match(/^\s*\d+[.)]\s+(.*)$/);
    if (!line.trim()) {
      flushParagraph();
      flushList();
    } else if (heading) {
      flushParagraph();
      flushList();
      out.push(`<h${Math.min(6, heading[1].length + 2)} class="md-heading">${renderMarkdownInline(heading[2])}</h${Math.min(6, heading[1].length + 2)}>`);
    } else if (bullet || numbered) {
      flushParagraph();
      const type = bullet && !/^\s{2,}/.test(line) ? "ul" : numbered ? "ol" : "ul";
      const content = renderMarkdownInline((bullet || numbered)[1]);
      if (bullet && /^\s{2,}/.test(line) && list) {
        // An indented bullet continues the item above it.
        list.items[list.items.length - 1] += `<div class="md-sub">${content}</div>`;
      } else {
        if (!list || list.type !== type) {
          flushList();
          list = { type, items: [] };
        }
        list.items.push(content);
      }
    } else {
      flushList();
      paragraph.push(line.trim());
    }
  }
  flushTable();
  flushParagraph();
  flushList();
  return out.join("");
}

// ----- wiring --------------------------------------------------------------------

(function bindAssistantWindow() {
  const win = elements.floatingAssistantWindow;
  const launcher = elements.floatingAssistantLauncher;
  const header = win.querySelector(".floating-assistant-header");

  // The launcher: drag to move it, click to open.
  let launcherStart = null;
  makeDraggable(
    launcher,
    (dx, dy, start) => {
      if (!launcherStart) {
        const rect = launcher.getBoundingClientRect();
        launcherStart = { x: rect.left, y: rect.top, w: rect.width, h: rect.height };
      }
      const spot = clampToViewport(launcherStart.x + dx, launcherStart.y + dy, launcherStart.w, launcherStart.h);
      Object.assign(launcher.style, { left: `${spot.x}px`, top: `${spot.y}px`, right: "auto", bottom: "auto" });
    },
    (moved) => {
      if (moved) {
        const rect = launcher.getBoundingClientRect();
        saveAssistantLayout({ launcher: { x: rect.left, y: rect.top } });
      } else {
        toggleFloatingAssistant();
      }
      launcherStart = null;
    },
    { ignore: null }
  );

  // The window: drag by its header while floating.
  let winStart = null;
  makeDraggable(
    header,
    (dx, dy) => {
      if (win.classList.contains("is-docked") || win.classList.contains("expanded")) return;
      if (!winStart) {
        const rect = win.getBoundingClientRect();
        winStart = { x: rect.left, y: rect.top, w: rect.width, h: rect.height };
      }
      const spot = clampToViewport(winStart.x + dx, winStart.y + dy, winStart.w, winStart.h);
      win.style.left = `${spot.x}px`;
      win.style.top = `${spot.y}px`;
    },
    (moved) => {
      if (moved && winStart) {
        const rect = win.getBoundingClientRect();
        saveAssistantLayout({ x: rect.left, y: rect.top });
      }
      winStart = null;
    }
  );
  header.addEventListener("dblclick", (event) => {
    if (event.target.closest("button")) return;
    saveAssistantLayout({ x: null, y: null, width: null, height: null });
    applyAssistantLayout();
  });

  // Remember a size the reader dragged the corner to.
  if (window.ResizeObserver) {
    let timer = null;
    new ResizeObserver(() => {
      if (win.classList.contains("hidden") || win.classList.contains("is-docked") || win.classList.contains("expanded")) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        const rect = win.getBoundingClientRect();
        if (rect.width > 0) saveAssistantLayout({ width: Math.round(rect.width), height: Math.round(rect.height) });
      }, 250);
    }).observe(win);
  }

  elements.dockFloatingAssistant?.addEventListener("click", () => {
    const docked = assistantLayout().mode === "docked";
    win.classList.remove("expanded");
    saveAssistantLayout({ mode: docked ? "floating" : "docked" });
    applyAssistantLayout();
  });
  elements.expandFloatingAssistant.addEventListener("click", () => {
    const expanded = win.classList.toggle("expanded");
    elements.expandFloatingAssistant.setAttribute("aria-label", expanded ? "Restore Assistant size" : "Expand Assistant");
    applyAssistantLayout();
  });

  window.addEventListener("resize", () => {
    if (!win.classList.contains("hidden")) applyAssistantLayout();
  });

  // Suggested questions, finding links and copy buttons.
  win.addEventListener("click", async (event) => {
    const prompt = event.target.closest("[data-assistant-prompt]");
    if (prompt) {
      askAssistant(prompt.dataset.assistantPrompt, "floating");
      return;
    }
    const link = event.target.closest("[data-assistant-finding]");
    if (link) {
      event.preventDefault();
      const id = link.dataset.assistantFinding;
      if (findingById(id)) {
        switchWorkspaceTab("results");
        switchResultTab("findings");
        openFindingPanel(id);
        updateAssistantContext();
      }
      return;
    }
    const copy = event.target.closest("[data-assistant-copy]");
    if (copy) {
      const turn = assistantConversation()[Number(copy.dataset.assistantCopy)];
      try {
        await navigator.clipboard.writeText(turn?.content || "");
        copy.textContent = "Copied";
      } catch {
        copy.textContent = "Copy failed";
      }
      window.setTimeout(() => (copy.textContent = "Copy"), 1400);
    }
  });

  // Ctrl + / opens or closes the assistant from anywhere; Esc inside closes it.
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "/") {
      if (document.querySelector("#floatingAssistant")?.classList.contains("hidden")) return;
      event.preventDefault();
      toggleFloatingAssistant();
      return;
    }
    if (event.key === "Escape" && win.contains(document.activeElement) && !win.classList.contains("hidden")) {
      event.stopPropagation();
      toggleFloatingAssistant(false);
      launcher.focus();
    }
  }, true);

  applyAssistantLayout();
  renderAssistantConversation();
})();

// ---- Dashboard ---------------------------------------------------------------
// One endpoint, three views: the API decides what each role may see; this only
// draws it. Every list is a bounded panel -- search, filters, sortable columns,
// its own scroll and "show more" -- so a platform with hundreds of scans,
// clients or users stays one screen, not an endless page. The view refreshes
// every few seconds without losing the reader's place: it redraws only when
// the data changed, and keeps each panel's scroll, filters and the field
// being typed in.

const DASHBOARD_REFRESH_MS = 5000;
const DASH_PAGE = 50;
let dashboardTimer = null;
let dashboardTicker = null;
let dashboardSignature = "";

async function loadDashboard() {
  if (!elements.dashboardRoot) return;
  try {
    const response = await fetch("/api/v1/dashboard", { headers: authHeaders() });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) throw new Error(await response.text());
    const data = await response.json();
    const { generated_at: _ignored, ...content } = data;
    const signature = JSON.stringify(content);
    state.dashboard = data;
    fillClientOptions(data.client_names || []);
    // Redraw only when something changed; the clock and the elapsed timers
    // tick on their own.
    if (signature !== dashboardSignature || !elements.dashboardRoot.querySelector(".dash-heading")) {
      dashboardSignature = signature;
      renderDashboard();
    } else {
      const stamp = elements.dashboardRoot.querySelector("[data-dash-updated]");
      if (stamp) stamp.textContent = new Date(data.generated_at).toLocaleTimeString();
    }
  } catch (error) {
    elements.dashboardRoot.innerHTML = `<p class="error-text">Dashboard could not be loaded: ${escapeHtml(error.message)}</p>`;
  }
}

function startDashboardRefresh() {
  stopDashboardRefresh();
  dashboardSignature = "";
  loadDashboard();
  dashboardTimer = window.setInterval(() => {
    if (!document.hidden) loadDashboard();
  }, DASHBOARD_REFRESH_MS);
  dashboardTicker = window.setInterval(tickElapsed, 1000);
}

function stopDashboardRefresh() {
  if (dashboardTimer) window.clearInterval(dashboardTimer);
  if (dashboardTicker) window.clearInterval(dashboardTicker);
  dashboardTimer = null;
  dashboardTicker = null;
}

function fillClientOptions(names) {
  if (!elements.clientOptions) return;
  elements.clientOptions.innerHTML = names.map((name) => `<option value="${escapeAttribute(name)}"></option>`).join("");
}

function dashDuration(seconds) {
  if (seconds == null) return "—";
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes}m ${total % 60}s`;
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function dashAgo(value) {
  if (!value) return "never";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const seconds = (Date.now() - date.getTime()) / 1000;
  if (seconds < 45) return "just now";
  if (seconds < 3600) return `${Math.max(1, Math.floor(seconds / 60))} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  if (seconds < 7 * 86400) return `${Math.floor(seconds / 86400)} d ago`;
  return date.toLocaleDateString();
}

function dashCount(count, singular, pluralForm) {
  return `${count} ${count === 1 ? singular : pluralForm || `${singular}s`}`;
}

function tickElapsed() {
  document.querySelectorAll("[data-elapsed-since]").forEach((node) => {
    const started = new Date(node.dataset.elapsedSince).getTime();
    if (!Number.isNaN(started)) node.textContent = dashDuration((Date.now() - started) / 1000);
  });
  document.querySelectorAll("[data-ago]").forEach((node) => {
    node.textContent = dashAgo(node.dataset.ago);
  });
}

// ----- building blocks -----------------------------------------------------------

function dashTiles(tiles) {
  return `<div class="dash-tiles">${tiles
    .map(
      (tile) => `<div class="dash-tile${tile.tone ? ` tone-${tile.tone}` : ""}"${tile.title ? ` title="${escapeAttribute(tile.title)}"` : ""}>
        <span>${escapeHtml(tile.label)}</span>
        <strong>${escapeHtml(tile.value)}</strong>
        ${tile.sub ? `<small>${escapeHtml(tile.sub)}</small>` : ""}
      </div>`
    )
    .join("")}</div>`;
}

function dashWhen(value) {
  if (!value) return "—";
  return `<span data-ago="${escapeAttribute(value)}" title="${escapeAttribute(formatDate(value))}">${escapeHtml(dashAgo(value))}</span>`;
}

function dashStatus(row) {
  if (row.status === "running") {
    return `<span class="dash-status status-running"><i class="dash-spinner"></i>Running <b data-elapsed-since="${escapeAttribute(row.started_at)}">${dashDuration(row.elapsed_seconds)}</b></span>`;
  }
  const label = { completed: "Completed", failed: "Failed", interrupted: "Interrupted" }[row.status] || row.status;
  return `<span class="dash-status status-${escapeAttribute(row.status)}"${row.error ? ` title="${escapeAttribute(row.error)}"` : ""}>${escapeHtml(label)}</span>`;
}

/** Priority counts as one unbreakable group per band: they wrap between chips, never inside one. */
function dashBands(bands, { all = false } = {}) {
  const entries = (all ? ["P1", "P2", "P3", "P4"] : ["P1", "P2", "P3"]).filter((band) => bands?.[band]);
  if (!entries.length) return '<span class="muted-text">—</span>';
  return `<span class="band-group">${entries
    .map((band) => `<span class="band-chip band-${band}" title="${bands[band]} ${band} finding${bands[band] === 1 ? "" : "s"}"><b>${band}</b>${bands[band]}</span>`)
    .join("")}</span>`;
}

function dashOpenButton(row, label = "Open") {
  if (row.status !== "completed" || !row.review_id) return "";
  return `<button type="button" class="secondary-action dash-open" data-dash-open="${escapeAttribute(row.review_id)}" data-dash-via="${escapeAttribute(row.open_via)}">${escapeHtml(label)}</button>`;
}

function dashUi(key, defaults = {}) {
  state.dashUi = state.dashUi || {};
  state.dashUi[key] = { q: "", limit: DASH_PAGE, filters: {}, ...defaults, ...(state.dashUi[key] || {}) };
  return state.dashUi[key];
}

/**
 * A bounded, searchable, sortable list.
 *   columns: [{ id, label, render(row), sort?(row), className? }]
 *   search(row) -> text the search box matches
 *   filters: [{ id, label, options: [[value, label]], match(row, value) }]
 */
function dashPanel({ key, title, rows, columns, search, filters = [], sort, empty, total, rowAttrs, height = 420, note = "" }) {
  const ui = dashUi(key, { sort: sort || null });
  const query = ui.q.trim().toLowerCase();
  let shown = rows.filter((row) => !query || (search ? search(row) : "").toLowerCase().includes(query));
  for (const filter of filters) {
    const value = ui.filters[filter.id];
    if (value) shown = shown.filter((row) => filter.match(row, value));
  }
  if (ui.sort) {
    const column = columns.find((item) => item.id === ui.sort.col);
    if (column?.sort) {
      const direction = ui.sort.dir === "asc" ? 1 : -1;
      shown = [...shown].sort((a, b) => {
        const x = column.sort(a);
        const y = column.sort(b);
        if (x === y) return 0;
        if (x == null) return 1;
        if (y == null) return -1;
        return (x > y ? 1 : -1) * direction;
      });
    }
  }
  const visible = shown.slice(0, ui.limit);
  const narrowed = query || filters.some((filter) => ui.filters[filter.id]);
  const countText = narrowed ? `${shown.length} of ${rows.length}` : `${rows.length}${total && total > rows.length ? ` of ${total}` : ""}`;
  const toolbar = rows.length > 5 || narrowed
    ? `<div class="dash-toolbar">
        ${search ? `<input type="search" class="dash-search" placeholder="Search…" value="${escapeAttribute(ui.q)}" data-dash-search="${escapeAttribute(key)}" aria-label="Search ${escapeAttribute(title)}">` : ""}
        ${filters
          .map(
            (filter) => `<select data-dash-filter="${escapeAttribute(key)}" data-filter-id="${escapeAttribute(filter.id)}" aria-label="${escapeAttribute(filter.label)}">
              <option value="">${escapeHtml(filter.label)}</option>
              ${filter.options.map(([value, label]) => `<option value="${escapeAttribute(value)}"${ui.filters[filter.id] === value ? " selected" : ""}>${escapeHtml(label)}</option>`).join("")}
            </select>`
          )
          .join("")}
        ${narrowed ? `<button type="button" class="link-button" data-dash-clear="${escapeAttribute(key)}">Clear</button>` : ""}
      </div>`
    : "";
  const head = columns
    .map((column) => {
      if (!column.sort) return `<th class="${column.className || ""}">${escapeHtml(column.label)}</th>`;
      const active = ui.sort?.col === column.id;
      const arrow = active ? (ui.sort.dir === "asc" ? " ↑" : " ↓") : "";
      return `<th class="${column.className || ""} sortable${active ? " is-sorted" : ""}"><button type="button" data-dash-sort="${escapeAttribute(key)}" data-col="${escapeAttribute(column.id)}">${escapeHtml(column.label)}${arrow}</button></th>`;
    })
    .join("");
  const body = visible.length
    ? visible
        .map((row) => `<tr${rowAttrs ? rowAttrs(row) : ""}>${columns.map((column) => `<td class="${column.className || ""}">${column.render(row)}</td>`).join("")}</tr>`)
        .join("")
    : `<tr class="dash-empty-row"><td colspan="${columns.length}">${escapeHtml(narrowed ? "Nothing matches the search or filters." : empty || "Nothing yet.")}</td></tr>`;
  const more = shown.length > visible.length
    ? `<button type="button" class="secondary-action dash-more" data-dash-more="${escapeAttribute(key)}">Show ${Math.min(DASH_PAGE, shown.length - visible.length)} more</button>`
    : "";
  const footer = more || note ? `<footer class="dash-panel-foot"><span>${escapeHtml(note)}</span>${more}</footer>` : "";
  return `<section class="dash-card dash-panel" id="dash-panel-${escapeAttribute(key)}">
    <header><h3>${escapeHtml(title)} <span class="dash-count">${escapeHtml(countText)}</span></h3>${toolbar}</header>
    <div class="dash-scroll" data-dash-scroll="${escapeAttribute(key)}" style="max-height:${height}px">
      <table class="data-table dash-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>
    </div>
    ${footer}
  </section>`;
}

function dashChart(daily) {
  if (!daily?.length) return "";
  const max = Math.max(1, ...daily.map((day) => day.completed + day.failed));
  const width = 560;
  const height = 150;
  const gap = 6;
  const bar = (width - gap * (daily.length - 1)) / daily.length;
  const bars = daily
    .map((day, index) => {
      const x = index * (bar + gap);
      const done = (day.completed / max) * (height - 24);
      const failed = (day.failed / max) * (height - 24);
      const label = new Date(`${day.date}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short" });
      return `<g><title>${escapeHtml(`${label}: ${day.completed} completed, ${day.failed} failed`)}</title>
        <rect class="dash-bar-track" x="${x.toFixed(1)}" y="0" width="${bar.toFixed(1)}" height="${height - 18}" rx="2"/>
        <rect class="dash-bar" x="${x.toFixed(1)}" y="${(height - 18 - done).toFixed(1)}" width="${bar.toFixed(1)}" height="${done.toFixed(1)}" rx="2"/>
        <rect class="dash-bar-failed" x="${x.toFixed(1)}" y="${(height - 18 - done - failed).toFixed(1)}" width="${bar.toFixed(1)}" height="${failed.toFixed(1)}" rx="2"/>
        ${index % 2 === daily.length % 2 ? "" : `<text x="${(x + bar / 2).toFixed(1)}" y="${height - 4}" class="dash-axis">${escapeHtml(label)}</text>`}
      </g>`;
    })
    .join("");
  const total = daily.reduce((sum, day) => sum + day.completed + day.failed, 0);
  return `<section class="dash-card"><header><h3>Scans per day <span class="dash-count">${escapeHtml(dashCount(total, "scan"))} in ${daily.length} days</span></h3></header>
    <div class="dash-chart"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Scans per day, last ${daily.length} days: ${total} in total">${bars}</svg>
    <p class="dash-legend"><span><i class="lg-done"></i>Completed</span><span><i class="lg-failed"></i>Failed or interrupted</span></p></div></section>`;
}

function dashHeader(eyebrow, title, action = "") {
  const updated = state.dashboard?.generated_at ? new Date(state.dashboard.generated_at).toLocaleTimeString() : "";
  return `<div class="panel-heading dash-heading"><div><p class="eyebrow">${escapeHtml(eyebrow)}</p><h2>${escapeHtml(title)}</h2>
    <p class="muted-text">Updated <span data-dash-updated>${escapeHtml(updated)}</span> · refreshes every ${DASHBOARD_REFRESH_MS / 1000} seconds</p></div>${action}</div>`;
}

// ----- the shared scans list ------------------------------------------------------

function scanColumns({ client = true, owner = true, open = "Open" } = {}) {
  const severity = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return [
    { id: "started", label: "Started", render: (row) => dashWhen(row.started_at), sort: (row) => row.started_at, className: "col-when" },
    {
      id: "firewall",
      label: "Firewall",
      render: (row) =>
        `${entityTag(deviceKindOf(row.vendor, row.device_kind), row.device_name || row.name, { inner: `<strong class="dash-name">${escapeHtml(row.device_name || row.name)}</strong>` })}<small>${escapeHtml(row.vendor ? formatVendor(row.vendor) : row.name)}${
          row.review_type === "rescan" ? ' · <span class="dash-tag">rescan</span>' : ""
        }</small>`,
      sort: (row) => (row.device_name || row.name || "").toLowerCase(),
      className: "col-name",
    },
    client && {
      id: "client",
      label: "Client",
      render: (row) => (row.client
        ? `<span class="dash-clip" title="${escapeAttribute(row.client)}">${escapeHtml(row.client)}</span>`
        : '<span class="muted-text">Unassigned</span>'),
      className: "col-client",
      sort: (row) => (row.client || "~").toLowerCase(),
    },
    owner && {
      id: "owner",
      label: "Run by",
      render: (row) => `<span class="dash-clip" title="${escapeAttribute(row.owner_name)}">${escapeHtml(row.owner_name)}</span><small>${escapeHtml(ROLE_LABELS[row.owner_role] || row.owner_role)}</small>`,
      className: "col-person",
      sort: (row) => (row.owner_name || "").toLowerCase(),
    },
    { id: "status", label: "Status", render: dashStatus, sort: (row) => row.status },
    {
      id: "findings",
      label: "Findings",
      render: (row) => (row.status === "completed" ? `<span class="num">${row.finding_count}</span>` : "—"),
      sort: (row) => (row.status === "completed" ? row.finding_count : null),
      className: "col-num",
    },
    {
      id: "priority",
      label: "Priority",
      render: (row) => (row.status === "completed" ? dashBands(row.band_counts) : "—"),
      sort: (row) => (row.band_counts?.P1 || 0) * 1e6 + (row.band_counts?.P2 || 0) * 1e3 + (row.band_counts?.P3 || 0),
      className: "col-bands",
    },
    {
      id: "duration",
      label: "Took",
      render: (row) => (row.status === "running" ? "…" : dashDuration(row.duration_seconds)),
      sort: (row) => row.duration_seconds,
      className: "col-num col-optional",
    },
    { id: "open", label: "", render: (row) => dashOpenButton(row, open), className: "col-action" },
  ].filter(Boolean);
}

function scanFilters(rows, { client = true, owner = false } = {}) {
  const filters = [
    {
      id: "status",
      label: "Any status",
      options: [["running", "Running"], ["completed", "Completed"], ["failed", "Failed / interrupted"]],
      match: (row, value) => (value === "failed" ? ["failed", "interrupted"].includes(row.status) : row.status === value),
    },
    {
      id: "band",
      label: "Any priority",
      options: [["P1", "Has P1"], ["P2", "Has P2 or worse"], ["none", "No P1/P2"]],
      match: (row, value) =>
        value === "P1" ? (row.band_counts?.P1 || 0) > 0
          : value === "P2" ? (row.band_counts?.P1 || 0) + (row.band_counts?.P2 || 0) > 0
            : !(row.band_counts?.P1 || row.band_counts?.P2),
    },
  ];
  if (client) {
    const names = [...new Set(rows.map((row) => row.client || ""))].sort((a, b) => a.localeCompare(b));
    if (names.length > 1) {
      filters.push({
        id: "client",
        label: "Any client",
        options: names.map((name) => [name || "__none__", name || "Unassigned"]),
        match: (row, value) => (row.client || "__none__") === value,
      });
    }
  }
  if (owner) {
    const people = [...new Set(rows.map((row) => row.owner_name))].sort((a, b) => a.localeCompare(b));
    if (people.length > 1) {
      filters.push({ id: "owner", label: "Anyone", options: people.map((name) => [name, name]), match: (row, value) => row.owner_name === value });
    }
  }
  return filters;
}

function scanSearch(row) {
  return `${row.device_name || ""} ${row.name || ""} ${row.client || "unassigned"} ${row.owner_name || ""} ${row.vendor || ""} ${row.status}`;
}

function clientColumns({ customers = true, consultants = true } = {}) {
  return [
    {
      id: "name",
      label: "Client",
      render: (row) =>
        `<strong class="dash-name" title="${escapeAttribute(row.name)}">${escapeHtml(row.name)}</strong>${
          row.unassigned ? ' <span class="dash-tag">no client set</span>' : row.no_company ? ' <span class="dash-tag">company not set</span>' : ""
        }${row.running ? ` <span class="dash-tag tag-running">${row.running} running</span>` : ""}`,
      sort: (row) => (row.unassigned ? "~" : row.name.toLowerCase()),
      className: "col-name",
    },
    { id: "devices", label: "Firewalls", render: (row) => `<span class="num">${row.devices}</span>`, sort: (row) => row.devices, className: "col-num" },
    { id: "scans", label: "Scans", render: (row) => `<span class="num">${row.scans}</span>`, sort: (row) => row.scans, className: "col-num" },
    { id: "last", label: "Last scan", render: (row) => dashWhen(row.last_scan), sort: (row) => row.last_scan || "" },
    {
      id: "open",
      label: "Open P1 / P2",
      render: (row) => dashBands({ P1: row.open_p1, P2: row.open_p2 }),
      sort: (row) => row.open_p1 * 1e6 + row.open_p2,
      className: "col-bands",
    },
    customers && { id: "users", label: "Users", render: (row) => `<span class="num">${row.customer_users}</span>`, sort: (row) => row.customer_users, className: "col-num col-optional" },
    consultants && {
      id: "consultants",
      label: "Consultants",
      // Two names and a count: a client served by ten consultants listed
      // them all and made its row ten lines tall.
      render: (row) => {
        if (!row.consultants.length) return "—";
        const shown = row.consultants.slice(0, 2).map(escapeHtml).join(", ");
        const more = row.consultants.length > 2 ? ` <span class="dash-tag">+${row.consultants.length - 2}</span>` : "";
        return `<span class="dash-clip" title="${escapeAttribute(row.consultants.join(", "))}">${shown}</span>${more}`;
      },
      sort: (row) => row.consultants.length,
      className: "col-consultants",
    },
  ].filter(Boolean);
}

function clientRowAttrs(row) {
  const value = row.unassigned ? "__none__" : row.name;
  return ` class="dash-row-link" data-dash-client="${escapeAttribute(value)}" tabindex="0" title="Show this client's scans"`;
}

// ----- views ----------------------------------------------------------------------

function renderDashboard() {
  const data = state.dashboard;
  if (!data) return;
  const root = elements.dashboardRoot;
  // Keep the reader's place across a redraw: each panel's scroll, and the
  // field being typed in with its caret.
  const scrolls = {};
  root.querySelectorAll("[data-dash-scroll]").forEach((node) => (scrolls[node.dataset.dashScroll] = node.scrollTop));
  const active = document.activeElement;
  const typing = active && root.contains(active) && active.dataset?.dashSearch
    ? { key: active.dataset.dashSearch, start: active.selectionStart, end: active.selectionEnd }
    : null;
  const view = { admin: renderAdminDashboard, consultant: renderConsultantDashboard, customer: renderCustomerDashboard }[data.role];
  root.innerHTML = view ? view(data) : "";
  root.querySelectorAll("[data-dash-scroll]").forEach((node) => {
    if (scrolls[node.dataset.dashScroll]) node.scrollTop = scrolls[node.dataset.dashScroll];
  });
  if (typing) {
    const field = root.querySelector(`[data-dash-search="${CSS.escape(typing.key)}"]`);
    if (field) {
      field.focus();
      field.setSelectionRange(typing.start, typing.end);
    }
  }
  tickElapsed();
}

function renderAdminDashboard(data) {
  const roles = data.users.by_role;
  const online = data.online_users.length
    ? `<ul class="dash-people">${data.online_users
        .map(
          (person) => `<li><i class="dash-dot"></i><div><strong>${escapeHtml(person.name)}</strong><small>${escapeHtml(ROLE_LABELS[person.role] || person.role)} · ${escapeHtml(person.email)}</small></div><span class="muted-text">${dashWhen(person.last_seen)}</span></li>`
        )
        .join("")}</ul>`
    : '<p class="muted-text dash-empty">Nobody else is active right now.</p>';
  const consultantColumns = [
    {
      id: "name",
      label: "Consultant",
      render: (row) => `<i class="dash-dot${row.online ? "" : " is-off"}" title="${row.online ? "Online" : "Offline"}"></i><strong>${escapeHtml(row.name)}</strong>${row.active ? "" : ' <span class="dash-tag">disabled</span>'}`,
      sort: (row) => row.name.toLowerCase(),
      className: "col-name",
    },
    { id: "scans", label: "Scans", render: (row) => `<span class="num">${row.scans}</span>`, sort: (row) => row.scans, className: "col-num" },
    { id: "week", label: "7 days", render: (row) => `<span class="num">${row.scans_week}</span>`, sort: (row) => row.scans_week, className: "col-num" },
    { id: "clients", label: "Clients", render: (row) => `<span class="num">${row.clients}</span>`, sort: (row) => row.clients, className: "col-num" },
    {
      id: "running",
      label: "Running",
      render: (row) => (row.running ? `<span class="dash-tag tag-running">${row.running}</span>` : '<span class="num">0</span>'),
      sort: (row) => row.running,
      className: "col-num",
    },
    { id: "seen", label: "Last seen", render: (row) => dashWhen(row.last_seen), sort: (row) => row.last_seen || "" },
  ];
  return `${dashHeader("Administrator", "Platform overview")}
    ${dashTiles([
      { label: "Registered users", value: data.users.total, sub: `${dashCount(roles.admin, "admin")} · ${dashCount(roles.consultant, "consultant")} · ${dashCount(roles.customer, "customer")}` },
      { label: "Online now", value: data.users.online, sub: "active in the last 15 min", tone: data.users.online ? "green" : "" },
      { label: "Clients", value: data.client_count, sub: "customer companies" },
      { label: "Scans run", value: data.scans.total, sub: `${data.scans.today} today · ${data.scans.week} this week` },
      { label: "Running now", value: data.scans.running, sub: "in progress", tone: data.scans.running ? "blue" : "" },
      { label: "Failed", value: data.scans.failed_week, sub: "last 7 days", tone: data.scans.failed_week ? "red" : "" },
      { label: "Open P1", value: data.open_bands.P1, sub: `${data.open_bands.P2} P2 · latest scan per firewall`, tone: data.open_bands.P1 ? "red" : "" },
    ])}
    ${data.running.length ? dashPanel({ key: "running", title: "Running now", rows: data.running, columns: scanColumns(), height: 260 }) : ""}
    <div class="dash-grid">
      ${dashChart(data.daily)}
      <section class="dash-card"><header><h3>Online now <span class="dash-count">${data.online_users.length}</span></h3></header><div class="dash-scroll" data-dash-scroll="online" style="max-height:236px">${online}</div></section>
    </div>
    ${dashPanel({
        key: "clients",
        title: "Clients",
        rows: data.clients,
        columns: clientColumns(),
        search: (row) => `${row.name} ${row.consultants.join(" ")}`,
        sort: { col: "open", dir: "desc" },
        rowAttrs: clientRowAttrs,
        empty: "No clients yet — name the client when uploading, or set a customer's company.",
        note: "Click a client to see its scans.",
        height: 340,
      })}
    ${dashPanel({
        key: "consultants",
        title: "Consultants",
        rows: data.consultants,
        columns: consultantColumns,
        search: (row) => `${row.name} ${row.email}`,
        sort: { col: "week", dir: "desc" },
        empty: "No consultant accounts yet.",
        height: 300,
      })}
    ${dashPanel({
      key: "scans",
      title: "All scans",
      rows: data.recent,
      total: data.recent_total,
      columns: scanColumns(),
      search: scanSearch,
      filters: scanFilters(data.recent, { owner: true }),
      sort: { col: "started", dir: "desc" },
      empty: "No scans yet.",
      height: 520,
    })}`;
}

function renderConsultantDashboard(data) {
  const action = '<button type="button" class="primary-action" data-dash-goto="upload">New scan</button>';
  return `${dashHeader("Consultant", "My work", action)}
    ${dashTiles([
      { label: "Running now", value: data.scans.running, sub: "your scans in progress", tone: data.scans.running ? "blue" : "" },
      { label: "Scans today", value: data.scans.today, sub: `${data.scans.week} this week · ${data.scans.total} in total` },
      { label: "My clients", value: data.client_count, sub: "scanned or onboarded by you" },
      { label: "Open P1", value: data.open_bands.P1, sub: `${data.open_bands.P2} P2 · latest scan per firewall`, tone: data.open_bands.P1 ? "red" : "" },
      { label: "Failed", value: data.scans.failed_week, sub: "last 7 days", tone: data.scans.failed_week ? "red" : "" },
    ])}
    ${data.running.length
      ? dashPanel({ key: "running", title: "My running scans", rows: data.running, columns: scanColumns({ owner: false }), height: 260 })
      : '<section class="dash-card dash-inline-empty"><strong>Nothing running.</strong> <span class="muted-text">Start a scan from Upload; it appears here while it runs.</span></section>'}
    <div class="dash-grid dash-grid-wide-first">
      ${dashPanel({
        key: "clients",
        title: "My clients",
        rows: data.clients,
        columns: clientColumns({ consultants: false }),
        search: (row) => row.name,
        sort: { col: "open", dir: "desc" },
        rowAttrs: clientRowAttrs,
        empty: "No clients yet — name the client when you upload, or onboard a customer under Clients.",
        note: "Click a client to see its scans.",
        height: 340,
      })}
      ${dashChart(data.daily)}
    </div>
    ${dashPanel({
      key: "scans",
      title: "My scans",
      rows: data.recent,
      total: data.recent_total,
      columns: scanColumns({ owner: false }),
      search: scanSearch,
      filters: scanFilters(data.recent),
      sort: { col: "started", dir: "desc" },
      empty: "You have not run a scan yet.",
      height: 520,
    })}`;
}

function renderCustomerDashboard(data) {
  if (!data.client) {
    return `${dashHeader("Customer", "Security overview")}<section class="dash-card dash-inline-empty"><strong>Your account is not linked to a company yet.</strong> <span class="muted-text">Ask your consultant to set your company on your account; your firewalls' reviews will then appear here.</span></section>`;
  }
  // Up to two consultants by name; more become a count, named on hover.
  const consultants = !data.consultants.length
    ? ""
    : data.consultants.length <= 2
      ? `Consultant${data.consultants.length === 1 ? "" : "s"}: ${data.consultants.join(", ")}`
      : `${data.consultants.length} consultants`;
  const deviceColumns = [
    {
      id: "firewall",
      label: "Firewall",
      render: (row) => `${entityTag(deviceKindOf(row.vendor, row.device_kind), row.device_name || row.name, { inner: `<strong class="dash-name">${escapeHtml(row.device_name || row.name)}</strong>` })}<small>${escapeHtml(formatVendor(row.vendor))}</small>`,
      sort: (row) => (row.device_name || row.name || "").toLowerCase(),
      className: "col-name",
    },
    { id: "reviewed", label: "Last reviewed", render: (row) => dashWhen(row.finished_at), sort: (row) => row.finished_at || "" },
    { id: "findings", label: "Findings", render: (row) => `<span class="num">${row.finding_count}</span>`, sort: (row) => row.finding_count, className: "col-num" },
    {
      id: "priority",
      label: "Priority",
      render: (row) => dashBands(row.band_counts),
      sort: (row) => (row.band_counts?.P1 || 0) * 1e6 + (row.band_counts?.P2 || 0) * 1e3 + (row.band_counts?.P3 || 0),
      className: "col-bands",
    },
    { id: "by", label: "Reviewed by", render: (row) => escapeHtml(row.owner_name), sort: (row) => (row.owner_name || "").toLowerCase() },
    { id: "open", label: "", render: (row) => dashOpenButton(row, "Open report"), className: "col-action" },
  ];
  return `${dashHeader("Customer", `${data.client} — security overview`)}
    ${dashTiles([
      { label: "Firewalls reviewed", value: data.devices.length, sub: consultants, title: data.consultants.join(", ") },
      { label: "Open P1", value: data.open_bands.P1, sub: "fix first", tone: data.open_bands.P1 ? "red" : "" },
      { label: "Open P2", value: data.open_bands.P2, sub: "plan now", tone: data.open_bands.P2 ? "amber" : "" },
      { label: "Last review", value: data.last_review ? dashAgo(data.last_review) : "—", sub: data.last_review ? formatDate(data.last_review) : "" },
      { label: "In progress", value: data.scans.running, sub: "scans running for you", tone: data.scans.running ? "blue" : "" },
    ])}
    ${data.running.length ? dashPanel({ key: "running", title: "Scans in progress", rows: data.running, columns: scanColumns({ client: false }), height: 220 }) : ""}
    ${dashPanel({
      key: "devices",
      title: "Your firewalls",
      rows: data.devices,
      columns: deviceColumns,
      search: (row) => `${row.device_name || ""} ${row.name || ""} ${row.vendor || ""} ${row.owner_name || ""}`,
      filters: [
        {
          id: "band",
          label: "Any priority",
          options: [["P1", "Has P1"], ["P2", "Has P2 or worse"], ["none", "No P1/P2"]],
          match: (row, value) =>
            value === "P1" ? (row.band_counts?.P1 || 0) > 0
              : value === "P2" ? (row.band_counts?.P1 || 0) + (row.band_counts?.P2 || 0) > 0
                : !(row.band_counts?.P1 || row.band_counts?.P2),
        },
      ],
      sort: { col: "priority", dir: "desc" },
      empty: "No firewall has been reviewed for your company yet.",
      note: "The latest review of each firewall, most urgent first.",
      height: 420,
    })}
    ${dashPanel({
      key: "history",
      title: "Review history",
      rows: data.recent,
      total: data.recent_total,
      columns: scanColumns({ client: false, open: "Open report" }),
      search: scanSearch,
      filters: scanFilters(data.recent, { client: false }),
      sort: { col: "started", dir: "desc" },
      empty: "No reviews yet.",
      height: 420,
    })}`;
}

// ----- interaction ----------------------------------------------------------------

(function bindDashboard() {
  const root = elements.dashboardRoot;
  if (!root) return;
  let searchTimer = null;
  root.addEventListener("input", (event) => {
    const field = event.target.closest("[data-dash-search]");
    if (!field) return;
    const ui = dashUi(field.dataset.dashSearch);
    ui.q = field.value;
    ui.limit = DASH_PAGE;
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(renderDashboard, 120);
  });
  root.addEventListener("change", (event) => {
    const select = event.target.closest("[data-dash-filter]");
    if (!select) return;
    const ui = dashUi(select.dataset.dashFilter);
    ui.filters = { ...ui.filters, [select.dataset.filterId]: select.value };
    ui.limit = DASH_PAGE;
    renderDashboard();
  });
  const showClient = (value) => {
    const ui = dashUi("scans");
    ui.filters = { ...ui.filters, client: value };
    ui.q = "";
    ui.limit = DASH_PAGE;
    renderDashboard();
    document.querySelector("#dash-panel-scans")?.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  root.addEventListener("click", (event) => {
    const sort = event.target.closest("[data-dash-sort]");
    if (sort) {
      const ui = dashUi(sort.dataset.dashSort);
      const col = sort.dataset.col;
      ui.sort = { col, dir: ui.sort?.col === col && ui.sort.dir === "desc" ? "asc" : "desc" };
      renderDashboard();
      return;
    }
    const more = event.target.closest("[data-dash-more]");
    if (more) {
      dashUi(more.dataset.dashMore).limit += DASH_PAGE;
      renderDashboard();
      return;
    }
    const clear = event.target.closest("[data-dash-clear]");
    if (clear) {
      const ui = dashUi(clear.dataset.dashClear);
      ui.q = "";
      ui.filters = {};
      ui.limit = DASH_PAGE;
      renderDashboard();
      return;
    }
    const open = event.target.closest("[data-dash-open]");
    if (open) {
      loadReviewRecord(open.dataset.dashOpen, open.dataset.dashVia);
      return;
    }
    const goto = event.target.closest("[data-dash-goto]");
    if (goto) {
      switchWorkspaceTab(goto.dataset.dashGoto);
      return;
    }
    const client = event.target.closest("[data-dash-client]");
    if (client) showClient(client.dataset.dashClient);
  });
  root.addEventListener("keydown", (event) => {
    const client = event.target.closest?.("[data-dash-client]");
    if (client && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      showClient(client.dataset.dashClient);
    }
  });
})();

// ---- Rule review and network map: shared renderers (rulereview.js draws the tab) ------------
// The tab used to be one 20,000-pixel page: a card per rule (which Inventory
// already lists), a NAT section where 351 of 351 rows said "no NAT", and
// shadowing written as "tcp/135 ∩ any". It now answers four questions, one
// view each: what talks to what (the network map), where rule order hides a
// rule (drawn as a lane), what NAT translates (drawn as a journey), and what the
// firewall does with one packet (a trace). Heavy views are built only when shown.


/** What each view has that needs a look -- the same numbers drive the summary strip and the tab badges. */
function relAttention() {
  if (state.relAttention?.result === state.result) return state.relAttention;
  const flows = (state.result?.topology?.contexts || []).flatMap((map) => map.flows || []);
  const p1 = flows.filter((flow) => flow.top_band === "P1").length;
  const order = relOrderCounts();
  const nat = relNatRows();
  const natIssues = nat.filter((row) => row.verdict.tone !== "ok").length;
  const natRisk = nat.filter((row) => row.verdict.tone === "risk").length;
  state.relAttention = { result: state.result, p1, flows: flows.length, order, nat: nat.length, natIssues, natRisk };
  return state.relAttention;
}

const REL_LIST_CAP = 50;
const ALLOW_ACTIONS = new Set(["allow", "accept", "permit", "pass"]);

function relContexts() {
  const result = state.result;
  if (!result) return [];
  return result.inventory_contexts?.length ? result.inventory_contexts : [result.inventory];
}

function relPolicy(policyId, contextName) {
  for (const context of relContexts()) {
    if (contextName && (context.context_name || "") !== contextName) continue;
    const found = (context.security_policies || []).find((policy) => policy.id === policyId);
    if (found) return { policy: found, context };
  }
  if (contextName) return relPolicy(policyId, null);
  return null;
}

// "#N" is always the rule's place in the list the firewall checks top to
// bottom. The export's own number is shown beside it, named the way the
// vendor names it, only where the vendor has one and it differs: a FortiGate
// policy ID is a handle, so "#21" above "#19" read as a contradiction.
const RULE_NUMBER_WORD = { fortinet_fortigate: "ID", cisco_ios: "seq", cisco_asa: "line", pf: "ID" };

function ruleNumber(position, sequence, { inner = false } = {}) {
  const word = RULE_NUMBER_WORD[state.result?.vendor];
  if (position == null) return sequence == null ? "#?" : word ? `${word} ${sequence}` : `#${sequence}`;
  if (word && sequence != null && Number(sequence) !== Number(position)) {
    return inner ? `#${position}, ${word} ${sequence}` : `#${position} (${word} ${sequence})`;
  }
  return `#${position}`;
}

const ALWAYS_SCHEDULES = new Set(["", "always", "any", "all", "all the time"]);

/** A rule's schedule for a reader: null when it has no time limit. */
function ruleSchedule(policy, context) {
  const name = String(policy?.schedule || "").trim();
  if (ALWAYS_SCHEDULES.has(name.toLowerCase())) return null;
  const item = (context?.schedules || []).find((entry) => entry.name === name);
  if (item?.kind === "recurring" && (item.days || []).map((day) => day.toLowerCase()).join() === "none") return { text: `“${name}” — never active`, ended: true };
  if (item?.kind === "onetime" && item.end) {
    const end = new Date(item.end.replace(" ", "T"));
    const ended = !Number.isNaN(end.getTime()) && end < new Date();
    const day = Number.isNaN(end.getTime()) ? item.end : end.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" });
    return { text: `“${name}” — ${ended ? "ended" : "until"} ${day}`, ended };
  }
  if (item?.kind === "recurring") return { text: `“${name}” — recurring${item.days?.length ? `: ${item.days.join(", ")}` : ""}${item.start && item.end ? ` ${item.start}–${item.end}` : ""}`, ended: false };
  return { text: `“${name}”`, ended: false };
}

/** The "#N" chip, with the vendor's own number beside it where it differs. */
function rulePosChip(position, sequence) {
  const word = RULE_NUMBER_WORD[state.result?.vendor];
  const place = `<span class="lane-pos" title="Place in the rule list — the firewall checks rules top to bottom">#${escapeHtml(position ?? "?")}</span>`;
  const own = word && sequence != null && Number(sequence) !== Number(position)
    ? `<span class="rule-own-id" title="The ${escapeAttribute(word)} the configuration gives this rule — search the firewall by this">${escapeHtml(word)} ${escapeHtml(sequence)}</span>`
    : "";
  return place + own;
}

function relRuleRef(policy, fallbackName, sequence) {
  const name = policy?.name || fallbackName || "rule";
  return `${ruleNumber(policy?.position, policy?.sequence ?? sequence)} ${name}`;
}

/** "10.0.0.1 255.255.255.255" → "10.0.0.1"; "10.0.0.0 255.255.255.0" → "10.0.0.0/24" (FortiOS, ASA). */
function relAddress(value) {
  const text = String(value || "").trim();
  const match = text.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (!match) return text.replace(/\/32$/, "");
  const bits = match[2].split(".").reduce((total, octet) => total + (Number(octet) >>> 0).toString(2).replace(/0/g, "").length, 0);
  return bits === 32 ? match[1] : `${match[1]}/${bits}`;
}

function relChips(values, { limit = 4, empty = "any", kind = null } = {}) {
  const list = (values || []).map(relAddress).filter((value) => String(value).trim());
  if (!list.length) return `<span class="rel-chip is-any">${escapeHtml(empty)}</span>`;
  const chip = (value) => kind === "endpoint" ? endpointTag(value)
    : kind && ENTITY_KINDS[kind] && !/^(any|all)$/i.test(value) ? entityTag(kind, value)
    : `<span class="rel-chip" title="${escapeAttribute(value)}">${escapeHtml(value)}</span>`;
  const shown = list.slice(0, limit).map(chip);
  if (list.length > limit) shown.push(`<span class="rel-chip is-more" title="${escapeAttribute(list.slice(limit).join(", "))}">+${list.length - limit}</span>`);
  return shown.join("");
}

function relActionChip(action) {
  const allow = ALLOW_ACTIONS.has(String(action || "").toLowerCase());
  return `<span class="rel-action ${allow ? "is-allow" : "is-deny"}">${escapeHtml(allow ? "Allow" : action || "?")}</span>`;
}

function relRuleButton(policyId, contextName, label) {
  return entityTag("rule", label, {
    inner: `<button type="button" class="link-button rel-rule-link" data-rel-rule="${escapeAttribute(policyId)}" data-rel-context="${escapeAttribute(contextName || "")}">${escapeHtml(label)}</button>`,
  });
}

/** Zones named on a rule, tagged, before its addresses. */
function relZoneChips(zones, empty = "any zone") {
  const list = (zones || []).filter(Boolean);
  if (!list.length) return `<span class="rel-chip is-any">${escapeHtml(empty)}</span>`;
  return list.slice(0, 3).map((zone) => entityTag("zone", zone)).join(" ") + (list.length > 3 ? ` <span class="rel-chip is-more">+${list.length - 3}</span>` : "");
}

/** "a ∩ b" pairs from the conflict engine, read as the traffic both rules share. */
function relShared(pairs) {
  const narrower = (left, right) => {
    const l = left.trim();
    const r = right.trim();
    if (["any", "all", "0.0.0.0/0"].includes(l)) return r;
    if (["any", "all", "0.0.0.0/0"].includes(r)) return l;
    const bits = (value) => (value.includes("/") ? Number(value.split("/")[1]) : 32);
    return bits(r) > bits(l) ? r : l;
  };
  return [...new Set((pairs || []).map((pair) => {
    const [left, right = left] = String(pair).split("∩");
    return relAddress(narrower(relAddress(left), relAddress(right)));
  }))];
}

/** Where the two rules sit, in the reader's terms: the zones, not an internal rulebase key. */
function relLaneLabel(conflict, policy) {
  const zones = policy && (policy.source_zones.length || policy.destination_zones.length)
    ? `${policy.source_zones.join(", ") || "any"} → ${policy.destination_zones.join(", ") || "any"}`
    : "";
  const rulebase = String(conflict.rulebase_name || "").split(":").pop().replace("->", " → ");
  const generic = /^(firewall-policy|security|security-policy|policy|rules?)$/i.test(rulebase);
  return zones || (generic ? "" : rulebase) || "Rulebase";
}

function relFindingFor(conflict) {
  return (state.result?.findings || []).find((finding) => {
    const relation = finding.rule_relation;
    if (relation) return relation.earlier.policy_id === conflict.earlier_policy_id && relation.later.policy_id === conflict.later_policy_id;
    return finding.id.includes(conflict.earlier_policy_id) && finding.id.includes(conflict.later_policy_id);
  });
}

// ----- the tab ------------------------------------------------------------------------

function renderRelationships() {
  state.relUi = { natQuery: "", natType: "", natUnused: false, natIssues: false, natExplainerOpen: false, natLimit: REL_LIST_CAP };
  state.netmapTrace = null;
  state.netmapTraceForm = null;
  paintRuleReview();
  paintRelationshipsPage();
}

// The Rule review tab is drawn in rulereview.js; the network map further below.

// ----- rule order ---------------------------------------------------------------------

function relOrderCounts() {
  const conflicts = state.result?.policy_conflict_summary?.conflicts || [];
  const full = conflicts.filter((item) => item.conflict_type === "full-shadow").length;
  const clash = conflicts.filter((item) => item.conflict_type === "action-conflict").length;
  return { full, clash, overlap: conflicts.length - full - clash, attention: full + clash };
}

/** A conflict's rule number; positions come from the rule itself for reviews read before conflicts carried them. */
function relConflictNumber(conflict, side, options) {
  const policy = relPolicy(conflict[`${side}_policy_id`], conflict.context_name)?.policy;
  return ruleNumber(conflict[`${side}_position`] ?? policy?.position, conflict[`${side}_sequence`], options);
}

function relConflictSentence(conflict, shared) {
  const earlier = `${relConflictNumber(conflict, "earlier")} “${conflict.earlier_policy_name}”`;
  const later = `${relConflictNumber(conflict, "later")} “${conflict.later_policy_name}”`;
  const verb = (action) => (ALLOW_ACTIONS.has(String(action).toLowerCase()) ? "allows" : "blocks");
  const traffic = [
    shared.sources.length ? `from ${shared.sources.slice(0, 2).join(", ")}${shared.sources.length > 2 ? "…" : ""}` : "",
    shared.destinations.length ? `to ${shared.destinations.slice(0, 2).join(", ")}${shared.destinations.length > 2 ? "…" : ""}` : "",
    shared.services.length ? `on ${shared.services.slice(0, 3).join(", ")}${shared.services.length > 3 ? "…" : ""}` : "",
  ].filter(Boolean).join(" ");
  if (conflict.conflict_type === "full-shadow") {
    return `Rule ${later} is never used: ${earlier} is checked first and already ${verb(conflict.earlier_action)} everything ${later} matches.`;
  }
  if (conflict.conflict_type === "action-conflict") {
    return `For traffic ${traffic}, ${earlier} ${verb(conflict.earlier_action)} it and ${later} ${verb(conflict.later_action)} it. The firewall ${verb(conflict.earlier_action)} it, because ${earlier} is checked first.`;
  }
  return `For traffic ${traffic || "they share"}, ${earlier} answers first, so ${later} is not used for that traffic. Everything else ${later} matches still reaches it.`;
}

function renderLane(conflict) {
  const earlierHit = relPolicy(conflict.earlier_policy_id, conflict.context_name);
  const laterHit = relPolicy(conflict.later_policy_id, conflict.context_name);
  const shared = {
    sources: relShared(conflict.source_overlap),
    destinations: relShared(conflict.destination_overlap),
    services: relShared(conflict.service_overlap),
  };
  const full = conflict.conflict_type === "full-shadow";
  const finding = relFindingFor(conflict);
  const pair = relLaneLabel(conflict, earlierHit?.policy);
  const side = (hit, conflictName, sequence, action, role) => {
    const policy = hit?.policy;
    return `<div class="lane-rule lane-${role}${role === "later" && full ? " is-dead" : ""}">
      <div class="lane-rule-head">
        ${rulePosChip(policy?.position, policy?.sequence ?? sequence)}
        ${relRuleButton(policy?.id || "", hit?.context?.context_name || conflict.context_name, policy?.name || conflictName)}
        ${relActionChip(policy?.action || action)}
        <span class="lane-role">${role === "earlier" ? "checked first" : full ? "never reached" : "checked later"}</span>
      </div>
      ${policy ? `<dl class="lane-fields">
        <dt>From</dt><dd>${relZoneChips(policy.source_zones)}${relChips(policy.sources, { kind: "endpoint" })}</dd>
        <dt>To</dt><dd>${relZoneChips(policy.destination_zones)}${relChips(policy.destinations, { kind: "endpoint" })}</dd>
        <dt>Service</dt><dd>${relChips(policy.services, { kind: "svc" })}</dd>
        ${relWhenRow(policy, hit?.context)}
      </dl>` : ""}
    </div>`;
  };
  return `<article class="lane-card lane-${escapeAttribute(conflict.conflict_type)}">
    <header>
      <span class="lane-pair" title="${escapeAttribute(conflict.scope)}">${escapeHtml(pair || "Rulebase")}${relContexts().length > 1 && conflict.context_name ? ` · ${escapeHtml(conflict.context_name)}` : ""}</span>
      <span class="lane-type">${escapeHtml({ "full-shadow": "Never used", "action-conflict": "Allow vs block", "partial-shadow": "Overlap" }[conflict.conflict_type] || conflict.conflict_type)}</span>
    </header>
    <p class="lane-sentence">${escapeHtml(relConflictSentence(conflict, shared))}</p>
    <div class="lane">
      ${side(earlierHit, conflict.earlier_policy_name, conflict.earlier_sequence, conflict.earlier_action, "earlier")}
      <div class="lane-shared">
        <span class="lane-arrow" aria-hidden="true">↓</span>
        <div><strong>${full ? "Takes all of the rule below" : "Takes this traffic first"}</strong>
          <div class="lane-shared-chips">${relChips(shared.sources, { limit: 3, kind: "endpoint" })}<span class="lane-to">→</span>${relChips(shared.destinations, { limit: 3, kind: "endpoint" })}<span class="lane-to">on</span>${relChips(shared.services, { limit: 4, kind: "svc" })}</div>
        </div>
      </div>
      ${side(laterHit, conflict.later_policy_name, conflict.later_sequence, conflict.later_action, "later")}
    </div>
    ${relLaneVerdict(conflict, earlierHit?.policy, laterHit?.policy)}
    ${finding ? `<footer><a class="link-button" href="#finding=${encodeURIComponent(finding.id)}">Open the finding and how to fix it →</a></footer>` : ""}
  </article>`;
}

/** "When" on a rule card: shown only for a rule with a time limit. */
function relWhenRow(policy, context) {
  const schedule = ruleSchedule(policy, context);
  if (!schedule) return "";
  return `<dt>When</dt><dd><span class="rel-when" title="The rule applies only in this time window">${schedule.ended ? '<b class="rel-when-ended">ENDED</b>' : '<b class="rel-when-limited">TIME-LIMITED</b>'}${escapeHtml(schedule.text)}</span></dd>`;
}

/** The same closing line the NAT rows carry: is there an issue, and what to do. */
function relLaneVerdict(conflict, earlier, later) {
  const first = relConflictNumber(conflict, "earlier");
  const second = relConflictNumber(conflict, "later");
  const allows = (action) => ALLOW_ACTIONS.has(String(action || "").toLowerCase());
  const sameAction = allows(conflict.earlier_action) === allows(conflict.later_action);
  const contextOf = (side) => relPolicy(conflict[`${side}_policy_id`], conflict.context_name)?.context;
  const earlierWindow = ruleSchedule(earlier, contextOf("earlier"));
  const laterWindow = ruleSchedule(later, contextOf("later"));
  let tone;
  let title;
  let text;
  if (sameAction && earlier && later && !earlierWindow && laterWindow) {
    // Time-limited access that an always-on rule above already gives: the
    // limit does nothing, and deleting the later rule would not fix that.
    tone = "risk";
    title = "Issue: time limit has no effect";
    text = `${second} limits this access to ${laterWindow.text}, but ${first} is checked first and ${allows(conflict.earlier_action) ? "allows" : "blocks"} ${conflict.conflict_type === "full-shadow" ? "the same traffic" : "part of it"} at all times${laterWindow.ended ? ", so the access did not end when the schedule did" : ""}. If it was meant to be temporary, remove it from ${first}${laterWindow.ended ? `; then delete ${second}, whose window has passed` : ""}.`;
  } else if (conflict.conflict_type === "full-shadow") {
    tone = "warn";
    title = "Issue: dead rule";
    text = sameAction
      ? `${second} can never match and changes nothing: ${first} already does the same for all of its traffic. Delete ${second} to keep the rulebase clean.`
      : `${second} was written to ${allows(conflict.later_action) ? "allow" : "block"} this traffic but never does, because ${first} decides first. If ${second} is right, move it above ${first}; if not, delete it.`;
  } else if (conflict.conflict_type === "action-conflict") {
    tone = "risk";
    title = "Issue: opposite decisions";
    text = `For the shared traffic ${first} wins and ${allows(conflict.earlier_action) ? "allows" : "blocks"} it. If ${second}'s ${allows(conflict.later_action) ? "allow" : "block"} is what was meant, move ${second} above ${first} or narrow ${first}.`;
  } else {
    const logDiffers = earlier && later && Boolean(earlier.logging_enabled) !== Boolean(later.logging_enabled);
    tone = logDiffers ? "warn" : "ok";
    title = logDiffers ? "Check: logging differs" : "No issue";
    text = logDiffers
      ? `The shared traffic is handled by ${first}, which ${earlier.logging_enabled ? "logs" : "does not log"} it, while ${second} ${later.logging_enabled ? "would" : "would not"}. Make sure that is intended.`
      : `Two rules share some traffic and ${first} answers for it. That is normal when the earlier rule is the narrower or the intended one.`;
  }
  return `<p class="rel-verdict rel-verdict-${tone}"><strong>${tone === "ok" ? "✓" : "!"} ${escapeHtml(title)}</strong> ${escapeHtml(text)}</p>`;
}

// ----- NAT ------------------------------------------------------------------------------

function relNatRows() {
  if (state.relNatRows?.result === state.result) return state.relNatRows.rows;
  const orphans = new Set(state.result?.reachability_summary?.orphan_nat_policy_ids || []);
  const rows = [];
  for (const context of relContexts()) {
    const objects = new Map((context.address_objects || []).map((item) => [item.name, item.value]));
    const groups = new Map((context.object_groups || []).map((item) => [item.name, item.members]));
    const outsideZones = new Set((context.zone_details || []).filter((zone) => /wan|internet|untrust|outside|external/i.test(`${zone.zone_type || ""} ${zone.name}`)).map((zone) => zone.name));
    const resolve = (name, depth = 0) => {
      if (!name) return [];
      if (objects.has(name)) return [objects.get(name)];
      if (groups.has(name) && depth < 4) return groups.get(name).flatMap((member) => resolve(member, depth + 1));
      return [];
    };
    const side = (text) => {
      const names = String(text || "").split(",").map((item) => item.trim()).filter((item) => item && item.toLowerCase() !== "none");
      return names.map((name) => ({ name, values: resolve(name), group: groups.has(name) }));
    };
    for (const nat of context.nat_policies || []) {
      const linkedName = String(nat.linked_policy_name || "").trim();
      const linked = linkedName && linkedName.toLowerCase() !== "none"
        ? (context.security_policies || []).find((policy) => policy.name === linkedName)
        : null;
      const kind = nat.translated_source && nat.translated_destination ? "both" : nat.translated_destination ? "destination" : nat.translated_source ? "source" : "none";
      const after = { source: side(nat.translated_source), destination: side(nat.translated_destination) };
      // A NAT rule that states no match of its own (Sophos) matches what its
      // linked firewall rule matches; show that rather than "any". The rule
      // often lists the translated address too -- that is the result, not
      // the traffic before translation, so it is left out of "before".
      const inherit = (own, fromRule, translated) => {
        if (own.length || !linked) return own;
        const result = new Set(translated.map((item) => item.name));
        const all = (fromRule || []).map((name) => ({ name, values: resolve(name), group: groups.has(name), inherited: true }));
        const original = all.filter((item) => !result.has(item.name));
        return original.length ? original : all;
      };
      const row = {
        nat, context, kind, linked, linkedName: linked ? linkedName : "",
        unused: orphans.has(nat.id),
        before: {
          source: inherit(side(nat.source), linked?.sources, after.source),
          destination: inherit(side(nat.destination), linked?.destinations, after.destination),
        },
        after,
        fromOutside: Boolean(linked && (linked.source_zones || []).some((zone) => outsideZones.has(zone) || /^any$/i.test(zone))),
      };
      row.verdict = relNatVerdict(row);
      rows.push(row);
    }
  }
  const order = { risk: 0, warn: 1, ok: 2 };
  const kindOrder = { destination: 0, both: 1, source: 2, none: 3 };
  rows.sort((a, b) => order[a.verdict.tone] - order[b.verdict.tone] || kindOrder[a.kind] - kindOrder[b.kind]);
  state.relNatRows = { result: state.result, rows };
  return rows;
}

const NAT_KIND = {
  destination: ["Publishes a server", "Traffic to a public/outside address is sent on to an inside server (destination NAT)."],
  source: ["Hides inside addresses", "Traffic leaving is given another source address, so the far side sees that instead (source NAT)."],
  both: ["Translates both sides", "Both source and destination are rewritten."],
  none: ["No translation stated", "The rule names no translated address in the export."],
};

function relNatIsAny(items) {
  return !items.length || items.some((item) => /^(any|any4|any6|all|\*|0\.0\.0\.0\/0|0\.0\.0\.0 0\.0\.0\.0)$/i.test(item.name) || item.values.some((value) => /^0\.0\.0\.0(\/0| 0\.0\.0\.0)$/.test(String(value).trim())));
}

function relNatNames(items, fallback) {
  if (!items.length || (fallback && relNatIsAny(items))) return fallback;
  const name = (item) => `${item.name}${item.values.length === 1 && item.values[0] !== item.name ? ` (${relAddress(item.values[0])})` : ""}`;
  return items.length > 2 ? `${items.slice(0, 2).map(name).join(", ")} and ${items.length - 2} more` : items.map(name).join(" and ");
}

/** One plain sentence on what the NAT does, and whether anything about it needs fixing. */
function relNatVerdict(row) {
  const { kind, linked, unused, before, after } = row;
  const src = relNatNames(before.source, "any source");
  const dst = relNatNames(before.destination, "any destination");
  const newSrc = relNatNames(after.source, "");
  const newDst = relNatNames(after.destination, "");
  const services = (linked?.services || []).filter(Boolean);
  // Without a linked rule the ports are set by whichever rule matches the
  // translated traffic -- unknown here, so not called "every port".
  const anyService = Boolean(linked) && (!services.length || services.some((item) => /^(any|all|ip)$/i.test(item)));
  const serviceText = linked ? (anyService ? "on every port" : `on ${services.slice(0, 3).join(", ")}${services.length > 3 ? ` and ${services.length - 3} more` : ""}`) : "";
  let says;
  if (kind === "source") says = `Traffic from ${src} to ${dst} leaves the firewall as ${newSrc}. The far side sees ${newSrc}, not the real address.`;
  else if (kind === "destination") says = `Traffic from ${src} addressed to ${dst} is redirected to ${newDst}${serviceText ? ` ${serviceText}` : ""}.`;
  else if (kind === "both") says = `Traffic from ${src} to ${dst} is rewritten: the source becomes ${newSrc} and the destination becomes ${newDst}.`;
  else says = "The export names no translated address for this NAT rule, so what it changes cannot be read from the configuration.";

  if (linked?.disabled) return { says, tone: "warn", title: "Issue: tied to a disabled rule", text: `Its rule ${linked.name} is disabled, so this NAT never applies. Remove it, or enable the rule if the traffic is still needed.` };
  if (linked && /deny|drop|reject|block/i.test(linked.action || "")) return { says, tone: "warn", title: "Issue: tied to a block rule", text: `Its rule ${linked.name} blocks the traffic, so this NAT never applies. Remove it or link it to the right rule.` };
  if (unused) return { says, tone: "warn", title: "Issue: no matching rule found", text: "No firewall rule in this export matches this NAT's addresses. If none does on the device either, the NAT does nothing: check its hit count, then remove it or tie it to the rule it was meant for." };
  if (kind === "none") return { says, tone: "warn", title: "Check on the device", text: "Open this NAT on the device and confirm what it translates; the export does not say." };
  if (kind === "destination" || kind === "both") {
    const openSource = relNatIsAny(before.source);
    if (openSource && anyService) return { says, tone: "risk", title: "Issue: server open to anyone on every port", text: `Any source can reach ${newDst} on every port${row.fromOutside ? ", including the internet" : ""}. Limit the rule's source to the addresses that need it and its service to the ports the server uses.` };
    if (openSource) return { says, tone: row.fromOutside ? "risk" : "warn", title: `Issue: server open to any source${row.fromOutside ? " on the internet" : ""}`, text: `Anyone can reach ${newDst} ${serviceText}. If only known partners or sites use it, limit the rule's source to their addresses.` };
    if (anyService) return { says, tone: "warn", title: "Issue: every port published", text: `Only ${src} can reach it, but on every port. Limit the rule's service to the ports the server uses.` };
    if (!linked) return { says, tone: "ok", title: "No issue", text: `Limited to ${src}. The ports are decided by the firewall rule that matches the translated traffic; check that rule allows only what the server needs.` };
    return { says, tone: "ok", title: "No issue", text: `Reachable only from ${src} ${serviceText}. Fine, if the server is meant to be reachable from there.` };
  }
  return { says, tone: "ok", title: "No issue", text: "Normal address hiding. Nothing is opened to the outside by this NAT; it only changes the address the far side sees." };
}

function relNatChip(item) {
  const values = item.values.map(relAddress);
  const kind = item.group ? "group" : (values.length === 1 ? addressKind(values[0]) : null) || endpointKind(item.name) || "obj";
  const tag = entityTag(kind, item.name, { title: `${ENTITY_KINDS[kind].meaning}: ${item.name}` });
  if (values.length <= 1) {
    return `<span class="rel-chip" title="${escapeAttribute(values[0] || item.name)}">${tag}${values.length && values[0] !== item.name ? `<small>${escapeHtml(values[0])}</small>` : ""}</span>`;
  }
  return `<details class="rel-chip rel-chip-group"><summary title="Show the ${values.length} addresses">${tag}<small>${item.group ? "group · " : ""}${values.length} addresses ▾</small></summary><ul>${values.map((value) => `<li>${escapeHtml(value)}</li>`).join("")}</ul></details>`;
}

function relNatSide(items, fallback) {
  if (!items.length) return `<span class="rel-chip is-any">${escapeHtml(fallback)}</span>`;
  return items.slice(0, 3).map(relNatChip).join("") + (items.length > 3 ? `<span class="rel-chip is-more" title="${escapeAttribute(items.slice(3).map((item) => item.name).join(", "))}">+${items.length - 3} more</span>` : "");
}

function renderNatJourney(row) {
  const { nat, kind, linked, context, verdict } = row;
  const changedSource = row.after.source.length > 0;
  const changedDestination = row.after.destination.length > 0;
  const part = (items, fallback, changed) => `<div class="nat-part ${changed ? "is-changed" : "is-same"}">${relNatSide(items, fallback)}${changed ? '<em class="nat-flag">changed</em>' : '<em class="nat-flag">unchanged</em>'}</div>`;
  return `<article class="nat-journey tone-${verdict.tone}${row.unused ? " is-unused" : ""}">
    <header class="nat-head">
      ${entityTag("nat", nat.name, { title: `${NAT_KIND[kind][1]} NAT rule: ${nat.name}` })}
      <span class="nat-kind" title="${escapeAttribute(NAT_KIND[kind][1])}">${escapeHtml(NAT_KIND[kind][0])}</span>
      ${relContexts().length > 1 && context.context_name ? `<span class="muted-text">${entityTag("context", context.context_name)}</span>` : ""}
      <span class="nat-verdict nat-verdict-${verdict.tone}">${verdict.tone === "ok" ? "✓" : "!"} ${escapeHtml(verdict.title)}</span>
    </header>
    <p class="nat-says">${escapeHtml(verdict.says)}</p>
    <div class="nat-flow">
      <div class="nat-step">
        <small>Before${(row.before.source[0]?.inherited || row.before.destination[0]?.inherited) ? " · taken from its rule" : ""}</small>
        <div class="nat-part">${relNatSide(row.before.source, "any source")}</div>
        <span class="lane-to">→</span>
        <div class="nat-part">${relNatSide(row.before.destination, "any destination")}</div>
      </div>
      <div class="nat-arrow" aria-hidden="true">➜</div>
      <div class="nat-step">
        <small>After this NAT</small>
        ${part(changedSource ? row.after.source : row.before.source, "any source", changedSource)}
        <span class="lane-to">→</span>
        ${part(changedDestination ? row.after.destination : row.before.destination, "any destination", changedDestination)}
      </div>
      <div class="nat-arrow" aria-hidden="true">➜</div>
      <div class="nat-step nat-allowed">
        <small>Let through by</small>
        ${linked
          ? relRuleButton(linked.id, context.context_name, relRuleRef(linked))
          : row.unused
            ? '<span class="nat-warning">No matching firewall rule found</span>'
            : '<span class="muted-text">the rule that matches the translated traffic</span>'}
      </div>
    </div>
    <p class="nat-advice nat-advice-${verdict.tone}">${escapeHtml(verdict.text)}</p>
  </article>`;
}

function renderNatView() {
  const rows = relNatRows();
  if (!rows.length) {
    return '<div class="relationship-empty"><strong>No NAT rules in this export</strong><p>Addresses pass through the firewall unchanged.</p></div>';
  }
  const ui = state.relUi;
  const query = (ui.natQuery || "").trim().toLowerCase();
  const shown = rows.filter((row) =>
    (!ui.natType || row.kind === ui.natType) &&
    (!ui.natUnused || row.unused) &&
    (!ui.natIssues || row.verdict.tone !== "ok") &&
    (!query || JSON.stringify([row.nat, row.linkedName, row.verdict.says]).toLowerCase().includes(query))
  );
  const count = (kind) => rows.filter((row) => row.kind === kind).length;
  const unused = rows.filter((row) => row.unused).length;
  const issues = rows.filter((row) => row.verdict.tone !== "ok").length;
  const risky = rows.filter((row) => row.verdict.tone === "risk").length;
  const routeGaps = (state.result?.reachability_summary?.status_counts || {}).partial || 0;
  return `
    <details class="nat-explainer"${ui.natExplainerOpen ? " open" : ""} data-rel-nat-explainer>
      <summary>What is NAT and why does it matter?</summary>
      <p><strong>NAT (address translation)</strong> changes an address as traffic passes the firewall. There are two kinds:</p>
      <ul>
        <li><strong>${NAT_KIND.destination[0]}</strong> (destination NAT): outside users reach an inside server through another address. This is how servers are exposed, so these rows matter most. Check who can reach them and on which ports.</li>
        <li><strong>${NAT_KIND.source[0]}</strong> (source NAT): inside machines appear as another address when they go out. The far side never sees the real address. This is normal and opens nothing.</li>
      </ul>
      <p>Each row says in one sentence what the NAT does and then whether there is an issue. Rows with an issue come first.</p>
    </details>
    <div class="rel-tiles">
      <div class="rel-tile ${issues ? (risky ? "tone-red" : "tone-amber") : ""}" data-rel-nat-issues><strong>${issues}</strong><span>Need a look</span><small>${risky ? `${risky} open a server widely` : "none open a server widely"}</small></div>
      <div class="rel-tile" data-rel-nat-type="destination"><strong>${count("destination")}</strong><span>${NAT_KIND.destination[0]}</span><small>destination NAT</small></div>
      <div class="rel-tile" data-rel-nat-type="source"><strong>${count("source")}</strong><span>${NAT_KIND.source[0]}</span><small>source NAT · normally fine</small></div>
      ${count("both") ? `<div class="rel-tile" data-rel-nat-type="both"><strong>${count("both")}</strong><span>${NAT_KIND.both[0]}</span><small>twice NAT</small></div>` : ""}
      <div class="rel-tile ${unused ? "tone-amber" : ""}" data-rel-nat-unused><strong>${unused}</strong><span>No matching rule found</span><small>possible clean-up</small></div>
    </div>
    <div class="rel-toolbar">
      <input type="search" class="dash-search" placeholder="Search NAT rule, object or address…" value="${escapeAttribute(ui.natQuery)}" data-rel-nat-search aria-label="Search NAT rules">
      <select data-rel-nat-filter aria-label="NAT type">
        <option value="">All types</option>
        ${Object.entries(NAT_KIND).filter(([kind]) => count(kind)).map(([kind, [label]]) => `<option value="${kind}"${ui.natType === kind ? " selected" : ""}>${escapeHtml(label)}</option>`).join("")}
      </select>
      <label class="rel-check"><input type="checkbox" data-rel-nat-issues-toggle${ui.natIssues ? " checked" : ""}> Only rows with an issue</label>
      <label class="rel-check"><input type="checkbox" data-rel-nat-unused-toggle${ui.natUnused ? " checked" : ""}> Only NAT with no matching rule</label>
      <span class="dash-count">${shown.length} of ${rows.length}</span>
    </div>
    <div class="nat-list">${shown.slice(0, ui.natLimit).map(renderNatJourney).join("") || '<p class="muted-text rel-empty-line">Nothing matches.</p>'}</div>
    ${shown.length > ui.natLimit ? `<button type="button" class="secondary-action dash-more" data-rel-nat-more>Show ${Math.min(REL_LIST_CAP, shown.length - ui.natLimit)} more</button>` : ""}
    ${routeGaps ? `<p class="rel-footnote">${escapeHtml(routeGaps)} allow rules send traffic to a destination with no confirmed route; they are listed under finding <button type="button" class="link-button" data-rel-find="FRR-REACH-001">FRR-REACH-001</button>.</p>` : ""}`;
}

// ----- packet trace -----------------------------------------------------------------------

function relTraceExamples() {
  // A few real flows from the rulebase, so the form never starts blank.
  const examples = [];
  const host = (values) => (values || []).map(relAddress).find((value) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(value).trim()));
  for (const policy of (state.result?.object_expansion?.policies || [])) {
    const src = host((policy.sources || []).map((item) => item.value));
    const dst = host((policy.destinations || []).map((item) => item.value));
    const svc = (policy.services || []).map((item) => item.value).find((value) => /^(tcp|udp)\/\d+$/i.test(value));
    if (src && dst && svc) {
      const [protocol, port] = svc.toLowerCase().split("/");
      examples.push({ src: src.replace("/32", ""), dst: dst.replace("/32", ""), protocol, port, label: policy.policy_name });
    }
    if (examples.length >= 3) break;
  }
  return examples;
}

function renderTraceRule(rule, context) {
  const findings = (rule.finding_ids || []).map((id) => findingById(id)).filter(Boolean);
  return `<div class="trace-rule">
    <div class="lane-rule-head">
      ${rulePosChip(rule.position, rule.sequence)}
      ${relRuleButton(rule.policy_id, context, rule.name)}
      ${relActionChip(rule.action)}
      ${rule.source_zones?.length || rule.destination_zones?.length ? `<span class="lane-role">${escapeHtml(`${rule.source_zones.join(", ") || "any"} → ${rule.destination_zones.join(", ") || "any"}`)}</span>` : ""}
    </div>
    <dl class="lane-fields">
      <dt>From</dt><dd>${relZoneChips(rule.source_zones)}${relChips(rule.sources, { kind: "endpoint" })}</dd>
      <dt>To</dt><dd>${relZoneChips(rule.destination_zones)}${relChips(rule.destinations, { kind: "endpoint" })}</dd>
      <dt>Service</dt><dd>${relChips(rule.services, { kind: "svc" })}</dd>
      ${rule.condition ? `<dt>Why unsure</dt><dd class="trace-condition">${escapeHtml(rule.condition)}</dd>` : ""}
    </dl>
    ${findings.length ? `<p class="trace-findings">Findings on this rule: ${findings.slice(0, 4).map((f) => `<a class="link-button" href="#finding=${encodeURIComponent(f.id)}">${escapeHtml(f.risk?.band ? `${f.risk.band} · ` : "")}${escapeHtml(f.title.split(":")[0])}</a>`).join(" · ")}</p>` : ""}
  </div>`;
}

function renderTraceResult(trace) {
  if (trace.verdict === "invalid") return `<p class="error-text">${escapeHtml(trace.summary)}</p>`;
  // On FortiGate and ASA the interface is what the rules name; show it as the
  // place when the platform has no separate zone.
  const hop = (h) => {
    const place = h.zone ? entityTag("zone", h.zone) : h.interface ? entityTag("iface", h.interface) : "not placed";
    const extra = h.zone && h.interface && h.interface !== h.zone ? ` ${entityTag("iface", h.interface)}` : "";
    return `${place}${extra}<small>${escapeHtml(h.basis || "")}</small>`;
  };
  const icon = { allowed: "✔", denied: "✖", "no-match": "✖", depends: "?" }[trace.verdict] || "?";
  const nat = trace.nat
    ? `${entityTag("nat", trace.nat.name)} — ${escapeHtml(NAT_KIND[trace.nat.kind]?.[0] || trace.nat.kind)}${trace.nat.translated_source ? `; source becomes <code>${escapeHtml(trace.nat.translated_source)}</code>` : ""}${trace.nat.translated_destination ? `; destination becomes <code>${escapeHtml(trace.nat.translated_destination)}</code>` : ""}`
    : "No NAT rule applies to this packet.";
  return `
    <div class="trace-verdict verdict-${escapeAttribute(trace.verdict)}"><span class="trace-icon">${icon}</span><div><strong>${escapeHtml(trace.summary)}</strong><small class="trace-endpoints">${endpointTag(trace.source)} → ${endpointTag(trace.destination)} · ${entityTag("svc", trace.service)}${trace.contexts.length > 1 ? ` · ${entityTag("context", trace.context)}` : ""}</small></div></div>
    <ol class="trace-steps">
      <li><span class="trace-step-label">Arrives from</span><div>${endpointTag(trace.source)} in ${hop(trace.ingress)}</div></li>
      <li><span class="trace-step-label">Rules checked</span><div>${escapeHtml(trace.rules_checked)} rules with fitting zones, top to bottom${trace.matched ? " — the first that matches decides:" : " — none matched for certain."}
        ${trace.matched ? renderTraceRule(trace.matched, trace.context) : ""}</div></li>
      <li><span class="trace-step-label">NAT</span><div>${nat}</div></li>
      <li><span class="trace-step-label">Leaves towards</span><div>${endpointTag(trace.destination)} through ${hop(trace.egress)}</div></li>
    </ol>
    ${trace.conditional.length ? `<section class="trace-extra"><h4>Also check — earlier rules that might match first</h4>${trace.conditional.map((rule) => renderTraceRule(rule, trace.context)).join("")}</section>` : ""}
    ${trace.never_reached.length ? `<section class="trace-extra"><h4>Never reached for this packet — later rules that also match</h4><p class="muted-text">These rules match the same traffic but come after the deciding rule, so they are not used for it.</p>${trace.never_reached.map((rule) => renderTraceRule(rule, trace.context)).join("")}</section>` : ""}
    <ul class="trace-notes">${trace.notes.map((note) => `<li>${escapeHtml(note)}</li>`).join("")}</ul>`;
}

// ----- rule details (what used to be the object-expansion list) -------------------------

/** Whether a finding id names this rule. A FortiGate rule id holds a colon
 * ("FGT-EDGE:policy-10"), so splitting the finding id on colons never found it. */
function findingIsAboutRule(findingId, policyId) {
  return `:${findingId}:`.includes(`:${policyId}:`);
}

function openRuleDetails(policyId, contextName) {
  const hit = relPolicy(policyId, contextName);
  if (!hit) return;
  const { policy, context } = hit;
  const expansion = (state.result?.object_expansion?.policies || []).find((item) => item.policy_id === policyId && (!item.context_name || !contextName || item.context_name === contextName))
    || (state.result?.object_expansion?.policies || []).find((item) => item.policy_id === policyId);
  const resolved = (title, items) => {
    if (!items?.length) return "";
    return `<div class="rule-detail-col"><h5>${escapeHtml(title)}</h5><ul>${items.slice(0, 40).map((item) => `<li><code>${escapeHtml(item.value)}</code>${
      (item.provenance || []).length ? `<small>${escapeHtml(item.provenance.join(" › "))}</small>` : ""
    }</li>`).join("")}${items.length > 40 ? `<li class="muted-text">and ${items.length - 40} more</li>` : ""}</ul></div>`;
  };
  const findings = (state.result?.findings || []).filter((finding) => findingIsAboutRule(finding.id, policy.id) && (!finding.context_name || finding.context_name === (context.context_name || finding.context_name)));
  document.querySelector(".rule-dialog-backdrop")?.remove();
  document.body.insertAdjacentHTML("beforeend", `
    <div class="rule-dialog-backdrop" data-rule-dialog-close>
      <section class="rule-dialog" role="dialog" aria-modal="true" aria-label="Rule ${escapeAttribute(policy.name)}">
        <header>
          <div><p class="eyebrow">Rule · ${escapeHtml(`${policy.source_zones.join(", ") || "any"} → ${policy.destination_zones.join(", ") || "any"}`)}${relContexts().length > 1 && context.context_name ? ` · ${escapeHtml(context.context_name)}` : ""}</p>
          <h3>${rulePosChip(policy.position, policy.sequence)} ${escapeHtml(policy.name)} ${relActionChip(policy.action)}${policy.disabled ? ' <span class="dash-tag">disabled</span>' : ""}</h3></div>
          <button type="button" class="panel-close" data-rule-dialog-close aria-label="Close">✕</button>
        </header>
        <dl class="lane-fields">
          <dt>From</dt><dd>${relZoneChips(policy.source_zones)}${relChips(policy.sources, { limit: 8, kind: "endpoint" })}</dd>
          <dt>To</dt><dd>${relZoneChips(policy.destination_zones)}${relChips(policy.destinations, { limit: 8, kind: "endpoint" })}</dd>
          <dt>Service</dt><dd>${relChips(policy.services, { limit: 8, kind: "svc" })}</dd>
          ${relWhenRow(policy, context)}
          <dt>Logging</dt><dd>${policy.logging_observable === false ? "not stated in the export" : policy.logging_enabled ? "on" : "off"}</dd>
          ${(policy.matched_identities || []).length ? `<dt>Users</dt><dd>${relChips(policy.matched_identities)}</dd>` : ""}
          ${(policy.applications || []).length ? `<dt>Applications</dt><dd>${relChips(policy.applications)}</dd>` : ""}
        </dl>
        ${expansion ? `<h4 class="rule-detail-title">What the objects resolve to</h4><div class="rule-detail-grid">${resolved("Sources", expansion.sources)}${resolved("Destinations", expansion.destinations)}${resolved("Services", expansion.services)}</div>
          ${(expansion.diagnostics || []).length ? `<p class="nat-warning">${escapeHtml(expansion.diagnostics.join(" · "))}</p>` : ""}` : ""}
        ${findings.length ? `<h4 class="rule-detail-title">Findings on this rule</h4><ul class="rule-detail-findings">${findings.map((f) => `<li><a class="link-button" href="#finding=${encodeURIComponent(f.id)}" data-rule-dialog-close>${escapeHtml(f.risk?.band ? `${f.risk.band} · ` : "")}${escapeHtml(f.title)}</a></li>`).join("")}</ul>` : '<p class="muted-text">No finding was raised on this rule.</p>'}
      </section>
    </div>`);
}

(function bindRelationships() {
  const panel = elements.relationshipTabPanel;
  if (!panel) return;
  let typing = null;
  panel.addEventListener("click", (event) => {
    const rule = event.target.closest("[data-rel-rule]");
    if (rule && rule.dataset.relRule) {
      openRuleDetails(rule.dataset.relRule, rule.dataset.relContext || null);
      return;
    }
    const natType = event.target.closest("[data-rel-nat-type]");
    if (natType) {
      state.relUi.natType = state.relUi.natType === natType.dataset.relNatType ? "" : natType.dataset.relNatType;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rel-nat-issues]")) {
      state.relUi.natIssues = !state.relUi.natIssues;
      state.relUi.natTouched = true;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rel-nat-unused]")) {
      state.relUi.natUnused = !state.relUi.natUnused;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rel-nat-more]")) {
      state.relUi.natLimit += REL_LIST_CAP;
      paintRuleReview();
      return;
    }
    const find = event.target.closest("[data-rel-find]");
    if (find) {
      switchResultTab("findings");
      if (elements.findingSearch) {
        elements.findingSearch.value = find.dataset.relFind;
        elements.findingSearch.dispatchEvent(new Event("input", { bubbles: true }));
      }
      return;
    }
  });
  panel.addEventListener("input", (event) => {
    const natSearch = event.target.closest("[data-rel-nat-search]");
    if (!natSearch) return;
    state.relUi.natQuery = natSearch.value;
    state.relUi.natLimit = REL_LIST_CAP;
    const selector = "[data-rel-nat-search]";
    window.clearTimeout(typing);
    typing = window.setTimeout(() => {
      const caret = event.target.selectionStart;
      paintRuleReview();
      const field = elements.relationshipList.querySelector(selector);
      if (field) {
        field.focus();
        field.setSelectionRange(caret, caret);
      }
    }, 150);
  });
  panel.addEventListener("change", (event) => {
    if (event.target.matches("[data-rel-nat-filter]")) {
      state.relUi.natType = event.target.value;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
    } else if (event.target.matches("[data-rel-nat-unused-toggle]")) {
      state.relUi.natUnused = event.target.checked;
      paintRuleReview();
    } else if (event.target.matches("[data-rel-nat-issues-toggle]")) {
      state.relUi.natIssues = event.target.checked;
      state.relUi.natTouched = true;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
    }
  });
  document.addEventListener("toggle", (event) => {
    if (event.target.matches?.("[data-rel-nat-explainer]")) state.relUi.natExplainerOpen = event.target.open;
  }, true);
  document.addEventListener("click", (event) => {
    if (event.target.closest?.("[data-open-map]")) {
      switchWorkspaceTab("relationships");
      return;
    }
    if (event.target.matches?.(".rule-dialog-backdrop") || event.target.closest?.("button[data-rule-dialog-close], a[data-rule-dialog-close]")) {
      document.querySelector(".rule-dialog-backdrop")?.remove();
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && document.querySelector(".rule-dialog-backdrop")) {
      event.stopPropagation();
      document.querySelector(".rule-dialog-backdrop")?.remove();
    }
  }, true);
})();

// ---- Network map ------------------------------------------------------------
// Drawn from result.topology, which the server builds from the export alone:
// the device in the centre, its segments around it (internet-facing at the
// top, internal at the bottom), next-hop routers beyond the segment that
// reaches them, the internet beyond those, and VPN peers to the right.

const NETMAP_EXPOSURE_RANK = { internet: 0, untrusted: 1, unclassified: 2, internal: 3 };
const NETMAP_EXPOSURE_LABEL = {
  internet: "Internet-facing",
  untrusted: "Untrusted",
  internal: "Internal",
  unclassified: "Not typed in export",
};
const NETMAP_BAND_RANK = { P1: 0, P2: 1, P3: 2, P4: 3 };
const NETMAP_LIST_CAP = 40;
// A map with this many drawable flows or fewer shows them all; past it, a line
// is drawn only for the zone or flow the reader picks. Forty P1 arrows on one
// firewall were a tangle nobody could follow, and touching one lit another.
const NETMAP_SMALL_FLOWS = 10;
const netmapFlowKey = (source, target) => `${source}|${target}`;

/**
 * One line per pair of zones. A→B and B→A were two curves drawn on top of each
 * other, so a touch could never tell them apart; now they are one line with an
 * arrowhead at each end, and the panel shows both directions. The line is
 * oriented out of the selected zone, and its colour is the worse of the two.
 */
function netmapMergePairs(flows, selected = null) {
  const pairs = new Map();
  flows.forEach((flow) => {
    const pair = [flow.source, flow.target].sort().join("|");
    const entry = pairs.get(pair);
    if (!entry) pairs.set(pair, { ...flow, reverse: null });
    else entry.reverse = flow;
  });
  return [...pairs.values()].map((entry) => {
    if (!entry.reverse) return entry;
    let [a, b] = [entry, entry.reverse];
    if (selected ? b.source === selected : b.rule_count > a.rule_count) [a, b] = [b, a];
    const band = [a.top_band, b.top_band].filter(Boolean).sort((x, y) => NETMAP_BAND_RANK[x] - NETMAP_BAND_RANK[y])[0] || null;
    return { ...a, reverse: { ...b, reverse: null }, top_band: band, rule_count: a.rule_count + b.rule_count, finding_count: a.finding_count + b.finding_count };
  });
}

/**
 * The drawn line nearest a pointer, within a few screen pixels.
 *
 * Picking by what is drawn on top lit a neighbouring line wherever lines ran
 * close or crossed; the nearest line is the one the reader is pointing at.
 * Points along each line are sampled once per paint, in map units.
 */
const netmapLineSamples = new WeakMap();
function netmapNearestFlow(svg, clientX, clientY, maxPixels = 12) {
  let samples = netmapLineSamples.get(svg);
  if (!samples) {
    samples = [...svg.querySelectorAll(".netmap-flow-g")].map((group) => {
      const path = group.querySelector(".netmap-flow");
      const length = path.getTotalLength();
      const steps = Math.max(12, Math.ceil(length / 6));
      const points = [];
      for (let i = 0; i <= steps; i += 1) points.push(path.getPointAtLength((length * i) / steps));
      return { group, points };
    });
    netmapLineSamples.set(svg, samples);
  }
  const matrix = svg.getScreenCTM();
  if (!matrix || !samples.length) return null;
  const point = new DOMPoint(clientX, clientY).matrixTransform(matrix.inverse());
  const limit = maxPixels / matrix.a;
  let best = null;
  let bestDistance = limit;
  samples.forEach(({ group, points }) => {
    for (const q of points) {
      const distance = Math.hypot(q.x - point.x, q.y - point.y);
      if (distance < bestDistance) {
        bestDistance = distance;
        best = group;
      }
    }
  });
  return best;
}

/**
 * Bring the picked item, and every zone it has traffic with, into view, clear
 * of the details panel that opens over the right of the map -- moving as
 * little as possible.
 *
 * Nothing moves when they are already visible; otherwise the map slides just
 * far enough, and zooms out only when they cannot fit. It never zooms in: a
 * zone with no partner fitted tightly filled the screen, and re-centring on a
 * clicked VPN box pushed the firewall off a small map.
 */
function netmapFocus(ids) {
  const map = netmapVisible(netmapCurrent());
  if (!map) return;
  const pos = netmapLayout(map);
  const picked = [...new Set(ids)].map((id) => pos.get(id)).filter(Boolean);
  if (!picked.length) return;
  const box = (list) => ({
    minX: Math.min(...list.map((p) => p.x)) - 130,
    maxX: Math.max(...list.map((p) => p.x)) + 130,
    minY: Math.min(...list.map((p) => p.y)) - 70,
    maxY: Math.max(...list.map((p) => p.y)) + 70,
  });
  const svg = elements.netmapCard?.querySelector(".netmap-svg");
  const sw = svg?.clientWidth || 1000;
  const sh = svg?.clientHeight || 600;
  const current = state.netmapView || netmapFit(pos);
  // The SVG keeps its aspect ("meet"): the area on screen is the view grown to
  // the canvas shape, centred on it. Work in that real visible area.
  let scale = Math.max(current.w / sw, current.h / sh);
  let vw = sw * scale;
  let vh = sh * scale;
  let vx = current.x - (vw - current.w) / 2;
  let vy = current.y - (vh - current.h) / 2;
  const panelPixels = Math.min(sw * 0.65, netmapDetailsWidth() + 24);
  let freeW = vw - panelPixels * scale;
  // A small map that fits beside the panel at this zoom moves whole, so no box
  // is left under the panel where it cannot be clicked next.
  const whole = box([...pos.values()]);
  // On a narrow screen that may take a little zooming out; past 1.75x the
  // boxes get too small to read, so a large map just slides to the pick.
  const fitsWhole = Math.max((whole.maxX - whole.minX) / freeW, (whole.maxY - whole.minY) / vh) <= 1.75;
  const { minX, maxX, minY, maxY } = fitsWhole ? whole : box(picked);
  const zoomOut = Math.max(1, (maxX - minX) / freeW, (maxY - minY) / vh);
  if (zoomOut > 1) {
    scale *= zoomOut;
    vw = sw * scale;
    vh = sh * scale;
    freeW = vw - panelPixels * scale;
    vx = (minX + maxX) / 2 - freeW / 2;
    vy = (minY + maxY) / 2 - vh / 2;
  } else {
    const dx = minX < vx ? minX - vx : maxX > vx + freeW ? maxX - (vx + freeW) : 0;
    const dy = minY < vy ? minY - vy : maxY > vy + vh ? maxY - (vy + vh) : 0;
    if (!dx && !dy) return;
    vx += dx;
    vy += dy;
  }
  state.netmapView = { x: vx, y: vy, w: vw, h: vh };
}

/** The zones a zone has traffic lines with, itself included. */
function netmapPartners(id) {
  const map = netmapVisible(netmapCurrent());
  const partners = [id];
  (map?.flows || []).filter(netmapDrawable).forEach((flow) => {
    if (flow.source === id) partners.push(flow.target);
    if (flow.target === id) partners.push(flow.source);
  });
  return partners;
}

/** Flows that can be drawn as a line: two different, named segments. */
function netmapDrawable(flow) {
  return flow.source !== "seg:any" && flow.target !== "seg:any" && flow.source !== flow.target;
}

function renderNetworkMap(topology) {
  state.netmapData = topology || null;
  state.netmapSelected = null;
  state.netmapFlow = null;
  state.netmapView = null;
  const maps = topology?.contexts || [];
  // Open on the context with the most to show, not an empty root VDOM.
  state.netmapContext = maps.length
    ? maps.reduce((best, map, index) => (map.nodes.length > maps[best].nodes.length ? index : best), 0)
    : 0;
  paintNetworkMap();
}

function netmapCurrent() {
  const maps = state.netmapData?.contexts || [];
  return maps[state.netmapContext] || null;
}

/** A term with its meaning on hover (and on focus, for keyboards). */
function netmapTerm(text, meaning) {
  return `<span class="term" tabindex="0" title="${escapeAttribute(meaning)}">${escapeHtml(text)}</span>`;
}

function netmapTrunc(text, length) {
  const value = String(text ?? "");
  return value.length > length ? `${value.slice(0, length - 1)}…` : value;
}

function netmapLayout(map) {
  const pos = new Map();
  pos.set("device", { x: 0, y: 0 });
  const segments = map.nodes
    .filter((node) => node.kind === "segment")
    .sort(
      (a, b) =>
        (NETMAP_EXPOSURE_RANK[a.exposure] ?? 2) - (NETMAP_EXPOSURE_RANK[b.exposure] ?? 2) || a.label.localeCompare(b.label)
    );
  const count = segments.length;
  // Past a dozen segments one ring is too crowded to read; alternate two.
  const stagger = count > 14;
  // Never closer than the firewall box (sized to its name) plus a segment box.
  const deviceHalf = netmapDeviceHalf(map.nodes.find((node) => node.id === "device"), map);
  // 215 per box: a 172-wide box plus its badge and a clear gap to the next.
  const inner = Math.max(deviceHalf + 86 + 60, (count * (stagger ? 130 : 215)) / (2 * Math.PI));
  const ring = stagger ? inner + 100 : inner;
  const step = count ? (2 * Math.PI) / count : 0;
  const angleOf = new Map();
  // A little flatter than a circle: the canvas is wider than tall, but not by much.
  const place = (angle, radius) => ({ x: Math.cos(angle) * radius, y: Math.sin(angle) * radius * 0.84 });
  // Most exposed at the top, then outwards down both sides, so the internal
  // segments meet at the bottom: top, right, left, right, left ...
  segments.forEach((node, index) => {
    const offset = Math.ceil(index / 2) * (index % 2 ? 1 : -1);
    const angle = -Math.PI / 2 + offset * step;
    angleOf.set(node.id, angle);
    // Stagger by position on the ring, so neighbours alternate inner/outer.
    const slot = (((offset % count) + count) % count);
    pos.set(node.id, place(angle, stagger && slot % 2 ? inner + 100 : inner));
  });

  const parentOf = new Map();
  // Routers, and tunnel peers, sit outward from the segment that reaches them.
  map.links
    .filter((link) => link.kind === "route" || (link.kind === "vpn" && link.source !== "device"))
    .forEach((link) => parentOf.set(link.target, link.source));
  const children = new Map();
  parentOf.forEach((parent, router) => {
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent).push(router);
  });
  children.forEach((routers, parent) => {
    const base = parent === "device" ? Math.PI / 2 : angleOf.get(parent) ?? Math.PI / 2;
    const spread = Math.min(0.26, 1.6 / routers.length);
    routers.forEach((id, index) => {
      const angle = base + (index - (routers.length - 1) / 2) * spread;
      // Far enough out to clear the segment box (half-width 86) and their own label.
      pos.set(id, place(angle, ring + 215 + (index % 2) * 70));
    });
  });

  // Routers fanned out from neighbouring segments can land on each other;
  // push overlapping ones apart until their labels clear.
  const routerIds = [...parentOf.keys()];
  for (let pass = 0; pass < 40; pass += 1) {
    let moved = false;
    for (let i = 0; i < routerIds.length; i += 1) {
      for (let j = i + 1; j < routerIds.length; j += 1) {
        const a = pos.get(routerIds[i]);
        const b = pos.get(routerIds[j]);
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const distance = Math.hypot(dx, dy) || 1;
        if (distance >= 115) continue;
        const push = (115 - distance) / 2;
        a.x -= (dx / distance) * push;
        a.y -= (dy / distance) * push;
        b.x += (dx / distance) * push;
        b.y += (dy / distance) * push;
        moved = true;
      }
    }
    if (!moved) break;
  }

  const points = [...pos.values()];
  const minY = Math.min(...points.map((p) => p.y));
  const maxX = Math.max(...points.map((p) => Math.abs(p.x)));
  if (map.nodes.some((node) => node.id === "internet")) pos.set("internet", { x: 0, y: minY - 140 });
  map.nodes
    .filter((node) => node.kind === "vpn" && !parentOf.has(node.id))
    .forEach((node, index) => pos.set(node.id, { x: maxX + 230, y: minY + index * 74 }));
  return pos;
}

function netmapBandFor(map, id) {
  let band = null;
  let findings = 0;
  for (const flow of map.flows) {
    if (flow.source !== id && flow.target !== id) continue;
    findings += flow.finding_count;
    if (flow.top_band && (band === null || NETMAP_BAND_RANK[flow.top_band] < NETMAP_BAND_RANK[band])) band = flow.top_band;
  }
  return { band, findings };
}

/** The selected element and everything linked to it; the rest is dimmed (focus mode). */
function netmapRelated(map) {
  if (state.netmapFlow) {
    const [source, target] = state.netmapFlow.split("|");
    return new Set(["device", source, target]);
  }
  const id = state.netmapSelected;
  if (!id) return null;
  const related = new Set([id]);
  map.links.forEach((link) => {
    if (link.source === id) related.add(link.target);
    if (link.target === id) related.add(link.source);
  });
  map.flows.forEach((flow) => {
    if (flow.source === id) related.add(flow.target);
    if (flow.target === id) related.add(flow.source);
  });
  return related;
}

function netmapNodeSvg(node, point, map, related = null, positions = null) {
  const selected = (state.netmapSelected === node.id ? " is-selected" : "") + (related && !related.has(node.id) ? " is-dim" : "");
  const title = `<title>${escapeHtml(node.label)}${node.sublabel ? ` — ${escapeHtml(node.sublabel)}` : ""}</title>`;
  const open = `<g class="netmap-node netmap-${escapeAttribute(node.kind)} exp-${escapeAttribute(node.exposure || "none")}${selected}" data-netmap-node="${escapeAttribute(node.id)}" transform="translate(${point.x.toFixed(1)},${point.y.toFixed(1)})" tabindex="0">${title}`;
  if (node.kind === "device") {
    // The instance the map is of, named the way the platform names it:
    // "VDOM VPN", "VSYS vsys1", "CONTEXT admin".
    const { label, instance } = netmapDeviceLines(node, map);
    // Wide enough for both lines: a firewall is known by its hostname and model.
    const half = netmapDeviceHalf(node, map);
    const left = -half + NETMAP_DEVICE_TEXT_X;
    const room = half * 2 - NETMAP_DEVICE_TEXT_X - NETMAP_DEVICE_PAD;
    return `${open}<rect x="${-half}" y="-34" width="${half * 2}" height="68" rx="10" class="netmap-shape"/>
      <g class="netmap-glyph" transform="translate(${-half + 16},-12)"><rect width="26" height="24" rx="3"/><path d="M0 8h26M0 16h26M9 0v8M18 8v8M9 16v8"/></g>
      ${netmapTagSvg(entityTagLabel(deviceKindOf(state.result?.vendor, state.result?.device_kind)), left, -24, "device")}
      <text x="${left}" y="4" class="netmap-label">${escapeHtml(netmapFitText(label, room, "netmap-label"))}</text>
      <text x="${left}" y="22" class="netmap-sub">${escapeHtml(netmapFitText(instance, room, "netmap-sub"))}</text></g>`;
  }
  if (node.kind === "segment") {
    const { band } = netmapBandFor(map, node.id);
    const badge = band ? `<g class="netmap-badge band-${escapeAttribute(band)}" transform="translate(80,-31)"><rect x="-15" y="-9" width="30" height="18" rx="9"/><text y="4">${escapeHtml(band)}</text></g>` : "";
    const isInterface = (node.interfaces || []).some((item) => item.name === node.label);
    return `${open}<rect x="-86" y="-26" width="172" height="52" rx="8" class="netmap-shape"/>
      <rect x="-86" y="-26" width="5" height="52" rx="2" class="netmap-accent"/>
      ${netmapTagSvg(isInterface ? "IF" : "ZONE", -72, -18, "zone")}
      <text x="${isInterface ? -50 : -34}" y="-6" class="netmap-label${node.label.length > (isInterface ? 15 : 13) ? " netmap-label-long" : ""}">${escapeHtml(netmapTrunc(node.label, isInterface ? 17 : 15))}</text>
      <text x="-72" y="15" class="netmap-sub">${escapeHtml(netmapTrunc(node.sublabel, 24))}</text>${badge}</g>`;
  }
  if (node.kind === "router") {
    const glyph = `<circle r="21" class="netmap-shape"/>
      <path class="netmap-glyph-line" d="M-10 0h20M0 -10v20M6 -4l4 4-4 4M-6 -4l-4 4 4 4M-4 -6l4 -4 4 4M-4 6l4 4 4 -4"/>`;
    // A line arriving from above or below would run through a label under
    // the circle (and the default route leaves upwards): put it beside.
    const link = map.links.find((item) => item.target === node.id && item.kind === "route");
    const parent = link && positions?.get(link.source);
    const vertical = parent && Math.abs(point.y - parent.y) > Math.abs(point.x - parent.x) * 0.8;
    if (vertical) {
      return `${open}${glyph}
        ${netmapTagSvg("ROUTER", 28, -24, "router")}
        <text x="28" y="4" class="netmap-label">${escapeHtml(netmapTrunc(node.label, 18))}</text>
        <text x="28" y="20" class="netmap-sub">${escapeHtml(netmapTrunc(node.sublabel || "", 26))}</text></g>`;
    }
    return `${open}${glyph}
      ${netmapTagSvg("ROUTER", -(6 * 6.2 + 8) / 2, 26, "router")}
      <text y="54" class="netmap-label netmap-center">${escapeHtml(netmapTrunc(node.label, 18))}</text>
      <text y="70" class="netmap-sub netmap-center">${escapeHtml(netmapTrunc(node.sublabel || "", 26))}</text></g>`;
  }
  if (node.kind === "internet") {
    return `${open}<path class="netmap-shape" d="M-58 22 C-84 22 -84 -10 -58 -10 C-56 -34 -20 -38 -8 -20 C4 -40 44 -34 42 -8 C70 -8 70 22 44 22 Z"/>
      <text y="4" class="netmap-label netmap-center">${escapeHtml(node.label)}</text>
      <text y="42" class="netmap-sub netmap-center">${escapeHtml(node.sublabel)}</text></g>`;
  }
  return `${open}<rect x="-82" y="-28" width="164" height="56" rx="28" class="netmap-shape"/>
    <g class="netmap-glyph" transform="translate(-68,-9)"><rect y="7" width="14" height="11" rx="2"/><path d="M3 7V3a4 4 0 0 1 8 0v4"/></g>
    ${netmapTagSvg("VPN", -46, -23, "vpn")}
    <text x="-46" y="5" class="netmap-label">${escapeHtml(netmapTrunc(node.label, 15))}</text>
    <text x="-46" y="20" class="netmap-sub">${escapeHtml(netmapTrunc(node.sublabel, 19))}</text></g>`;
}

/** The type tag drawn inside a map box: the same words as everywhere else in the tool. */
function netmapTagSvg(text, x, y, family) {
  const width = text.length * 6.2 + 8;
  return `<g class="netmap-tag tag-${family}" transform="translate(${x},${y})"><rect width="${width}" height="13" rx="3"/><text x="${width / 2}" y="9.8">${escapeHtml(text)}</text></g>`;
}

function netmapLinkSvg(link, pos, byId, related = null) {
  const a = pos.get(link.source);
  const b = pos.get(link.target);
  if (!a || !b) return "";
  const target = byId.get(link.target);
  const exposure = link.kind === "interface" ? target?.exposure || "unclassified" : "";
  const touches = state.netmapSelected === link.source || state.netmapSelected === link.target;
  const selected = state.netmapSelected ? (touches ? " is-related" : related && related.has(link.source) && related.has(link.target) ? "" : " is-dim") : "";
  return `<line class="netmap-link link-${escapeAttribute(link.kind)} exp-${escapeAttribute(exposure || "none")}${selected}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"/>`;
}

/** The firewall box's two lines: its hostname, and the instance or model under it. */
function netmapDeviceLines(node, map) {
  const instance = map?.context_name && map.context_name !== node.label
    ? `${entityTagLabel("context")} ${map.context_name}`
    : node.sublabel;
  return { label: node.label || "", instance: instance || "" };
}

/** Rendered width of map text in the class it is drawn with (sizes come from
 * styles.css and theme.css, so they are measured, not assumed). */
function netmapTextWidth(text, cls) {
  let probe = netmapTextWidth.probe;
  if (!probe?.isConnected) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("aria-hidden", "true");
    svg.style.cssText = "position:absolute;left:-9999px;top:0;width:0;height:0;visibility:hidden";
    probe = document.createElementNS("http://www.w3.org/2000/svg", "text");
    svg.appendChild(probe);
    document.body.appendChild(svg);
    netmapTextWidth.probe = probe;
  }
  probe.setAttribute("class", cls);
  probe.textContent = String(text ?? "");
  return probe.getComputedTextLength();
}

// The box was sized from the hostname alone, so a short name ("STCP-FW1")
// over a long model line ("Fortinet FortiGate Firewall FGT60E") ran the model
// into the border and cut off the part that identifies the device. Both lines
// are measured; past the cap the longer one is shortened to fit.
const NETMAP_DEVICE_TEXT_X = 50;
const NETMAP_DEVICE_PAD = 16;
const NETMAP_DEVICE_MAX_HALF = 190;

function netmapDeviceHalf(node, map) {
  if (!node) return 96;
  if (node._netmapHalf && !map) return node._netmapHalf;
  const { label, instance } = netmapDeviceLines(node, map);
  const text = Math.max(netmapTextWidth(label, "netmap-label"), netmapTextWidth(instance, "netmap-sub"));
  const half = Math.round(Math.min(NETMAP_DEVICE_MAX_HALF, Math.max(96, (NETMAP_DEVICE_TEXT_X + text + NETMAP_DEVICE_PAD) / 2)));
  node._netmapHalf = half;
  return half;
}

/** Shorten text to the pixel width it has, with an ellipsis. */
function netmapFitText(text, width, cls) {
  const value = String(text ?? "");
  if (netmapTextWidth(value, cls) <= width) return value;
  let cut = value.length;
  while (cut > 1 && netmapTextWidth(`${value.slice(0, cut)}…`, cls) > width) cut -= 1;
  return `${value.slice(0, cut)}…`;
}

/** Half width and height of a box, for where an arrow meets its edge. */
function netmapHalf(node) {
  if (!node) return [24, 24];
  if (node.kind === "device") return [netmapDeviceHalf(node), 34];
  if (node.kind === "segment") return [86, 26];
  if (node.kind === "vpn") return [82, 28];
  if (node.kind === "internet") return [70, 28];
  return [22, 22];
}

/** Zone-to-zone flows, drawn so they read: each arc leaves and meets a box at
 * its edge (not its centre), several arcs at one box are spread along that
 * edge instead of meeting in a knot, and an arc whose bend would cross the
 * firewall box is steered round it. */
function netmapFlowSvgs(flows, pos, byId, selected = null) {
  const [deviceHalfW, deviceHalfH] = netmapHalf(byId.get("device"));
  const items = flows.map((flow) => {
    const a = pos.get(flow.source);
    const b = pos.get(flow.target);
    if (!a || !b || flow.source === flow.target) return null;
    // With a zone selected its lines fan out straight from it: lines from one
    // point meet only there, so each can be touched on its own. The curves
    // steered round the firewall crossed each other, and a line could lie
    // under others along its whole length.
    if (selected) return { flow, cx: (a.x + b.x) / 2, cy: (a.y + b.y) / 2, length: Math.hypot(b.x - a.x, b.y - a.y) };
    let cx = (a.x + b.x) * 0.3;
    let cy = (a.y + b.y) * 0.3;
    if (Math.abs(cx) < deviceHalfW + 50 && Math.abs(cy) < deviceHalfH + 50) {
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const length = Math.hypot(dx, dy) || 1;
      // Each direction passes on its own side, so A→B and B→A do not overlap.
      const side = flow.source < flow.target ? 1 : -1;
      cx += (-dy / length) * (deviceHalfH + 110) * side;
      cy += (dx / length) * (deviceHalfH + 110) * side;
    }
    return { flow, cx, cy };
  }).filter(Boolean);
  const ends = new Map();
  const add = (id, entry) => (ends.get(id) || ends.set(id, []).get(id)).push(entry);
  items.forEach((item) => {
    add(item.flow.source, { item, end: "start" });
    add(item.flow.target, { item, end: "end" });
  });
  ends.forEach((list, id) => {
    const centre = pos.get(id);
    const [hw, hh] = netmapHalf(byId.get(id));
    const angle = (entry) => Math.atan2(entry.item.cy - centre.y, entry.item.cx - centre.x);
    list.sort((p, q) => angle(p) - angle(q));
    list.forEach((entry, index) => {
      const dx = entry.item.cx - centre.x;
      const dy = entry.item.cy - centre.y;
      const scale = Math.min(Math.abs(dx) > 0.01 ? hw / Math.abs(dx) : Infinity, Math.abs(dy) > 0.01 ? hh / Math.abs(dy) : Infinity);
      const edgeX = centre.x + dx * scale;
      const edgeY = centre.y + dy * scale;
      const topOrBottom = Math.abs(Math.abs(edgeY - centre.y) - hh) < 0.5;
      const spread = (index - (list.length - 1) / 2) * 15;
      const gap = entry.end === "end" ? 5 : 2;
      entry.item[entry.end] = topOrBottom
        ? { x: Math.min(centre.x + hw - 8, Math.max(centre.x - hw + 8, edgeX + spread)), y: edgeY + Math.sign(dy || 1) * gap }
        : { x: edgeX + Math.sign(dx || 1) * gap, y: Math.min(centre.y + hh - 6, Math.max(centre.y - hh + 6, edgeY + spread)) };
    });
  });
  // Longest first, so a shorter line along the same bearing is drawn over it
  // and the longer one stays exposed beyond it.
  if (selected) items.sort((p, q) => q.length - p.length);
  return items.map(({ flow, cx, cy, start, end }) => {
    // Thin enough that arcs meeting one box stay apart; the count is in the card.
    const width = Math.min(4.5, 1.2 + Math.log2(flow.rule_count + 1) * 0.7);
    const band = flow.top_band ? `band-${flow.top_band}` : "band-none";
    const both = Boolean(flow.reverse);
    const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
    const a = byId.get(flow.source)?.label;
    const b = byId.get(flow.target)?.label;
    const label = both
      ? `${a} ⇄ ${b}: ${count(flow.rule_count - flow.reverse.rule_count, "allow rule")} ${a} → ${b}, ${count(flow.reverse.rule_count, "allow rule")} back${flow.finding_count ? `, ${count(flow.finding_count, "finding")}` : ""}`
      : `${a} → ${b}: ${count(flow.rule_count, "allow rule")}${flow.finding_count ? `, ${count(flow.finding_count, "finding")}` : ""}`;
    const key = netmapFlowKey(flow.source, flow.target);
    // Out of the picked zone solid, into it dashed, both ways solid with two
    // arrowheads: direction without hunting for a small arrowhead.
    const direction = selected ? (both ? " flow-both" : flow.source === selected ? " flow-out" : " flow-in") : "";
    const picked = state.netmapFlow === key || (both && state.netmapFlow === netmapFlowKey(flow.target, flow.source)) ? " is-picked" : "";
    const d = `M${start.x.toFixed(1)} ${start.y.toFixed(1)} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${end.x.toFixed(1)} ${end.y.toFixed(1)}`;
    // A pointer picks the nearest line (netmapNearestFlow), so the thin line
    // needs no wider invisible stroke to be touchable.
    return `<g class="netmap-flow-g${picked}" data-netmap-flow="${escapeAttribute(key)}" tabindex="0" role="button" aria-label="${escapeAttribute(label)}"><title>${escapeHtml(label)}</title>
      <path class="netmap-flow ${band}${direction}" style="stroke-width:${width.toFixed(1)}"${both ? ` marker-start="url(#netmapArrow-${flow.top_band || "none"})"` : ""} marker-end="url(#netmapArrow-${flow.top_band || "none"})" d="${d}"/></g>`;
  }).join("");
}

function netmapFit(pos) {
  const points = [...pos.values()];
  const minX = Math.min(...points.map((p) => p.x)) - 130;
  const maxX = Math.max(...points.map((p) => p.x)) + 130;
  const minY = Math.min(...points.map((p) => p.y)) - 70;
  const maxY = Math.max(...points.map((p) => p.y)) + 80;
  return { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
}

/** The side drawer (search, filters, what needs a look): open by default on a wide screen, then as the user left it. */
function netmapDrawerOpen() {
  if (typeof state.netmapDrawer === "boolean") return state.netmapDrawer;
  try {
    const saved = localStorage.getItem("frrNetmapDrawer");
    if (saved === "open" || saved === "closed") return (state.netmapDrawer = saved === "open");
  } catch (error) {
    /* storage unavailable: fall through to the default */
  }
  return (state.netmapDrawer = window.innerWidth >= 1500);
}

function netmapSetDrawer(open) {
  state.netmapDrawer = open;
  try {
    localStorage.setItem("frrNetmapDrawer", open ? "open" : "closed");
  } catch (error) {
    /* not remembered, still applied */
  }
}

/** The map without the segment types the reviewer has hidden, and what hangs off them. */
function netmapVisible(map) {
  const hidden = state.netmapHide || new Set();
  if (!hidden.size) return map;
  const gone = new Set(map.nodes.filter((node) => node.kind === "segment" && hidden.has(node.exposure || "unclassified")).map((node) => node.id));
  // Routers and tunnel peers reached only through a hidden segment go with it.
  map.links.forEach((link) => {
    if (gone.has(link.source) && (link.kind === "route" || link.kind === "vpn")) gone.add(link.target);
  });
  return {
    ...map,
    nodes: map.nodes.filter((node) => !gone.has(node.id)),
    links: map.links.filter((link) => !gone.has(link.source) && !gone.has(link.target)),
    flows: map.flows.filter((flow) => !gone.has(flow.source) && !gone.has(flow.target)),
  };
}

function netmapDrawer(fullMap, map, findOptions, contextPicker) {
  return netmapZoneForm(map) + netmapTraceForm() + netmapDrawerParts(fullMap, map, findOptions, contextPicker);
}

/** "What traffic goes from zone A to zone B?" -- answered from the rules and drawn as one line. */
function netmapZoneForm(map) {
  const segments = map.nodes.filter((node) => node.kind === "segment").sort((a, b) => a.label.localeCompare(b.label));
  if (segments.length < 2) return "";
  const [source, target] = (state.netmapFlow || "|").split("|");
  const options = (chosen) => segments
    .map((node) => `<option value="${escapeAttribute(node.id)}"${node.id === chosen ? " selected" : ""}>${escapeHtml(node.label)}</option>`)
    .join("");
  return `<section class="netmap-drawer-part">
      <h5>Traffic between two zones</h5>
      <form class="netmap-zone-form" data-netmap-zone-form>
        <select name="source" aria-label="From zone"><option value="">From zone…</option>${options(source)}</select>
        <select name="target" aria-label="To zone"><option value="">To zone…</option>${options(target)}</select>
        <button type="submit" class="primary-action">Show</button>
      </form>
    </section>`;
}

function netmapDrawerParts(fullMap, map, findOptions, contextPicker) {
  const byId = new Map(fullMap.nodes.map((node) => [node.id, node]));
  const name = (id) => (id === "seg:any" ? "Any zone" : byId.get(id)?.label || id);
  const risky = fullMap.flows
    .filter((flow) => flow.top_band === "P1" || flow.top_band === "P2")
    .sort((a, b) => NETMAP_BAND_RANK[a.top_band] - NETMAP_BAND_RANK[b.top_band] || b.finding_count - a.finding_count);
  const p1 = risky.filter((flow) => flow.top_band === "P1").length;
  const hidden = state.netmapHide || new Set();
  const counts = {};
  fullMap.nodes.filter((node) => node.kind === "segment").forEach((node) => {
    const key = node.exposure || "unclassified";
    counts[key] = (counts[key] || 0) + 1;
  });
  const notes = (fullMap.notes || []).map((note) => `<li>${escapeHtml(note)}</li>`).join("");
  return `
    <section class="netmap-drawer-part">
      <h5>Find</h5>
      <label class="netmap-find"><span class="visually-hidden">Find</span><input type="search" list="netmapFindList" placeholder="Zone, interface, router, peer…" data-netmap-find aria-label="Find a zone, interface, router or peer"><datalist id="netmapFindList">${findOptions.map((value) => `<option value="${escapeAttribute(value)}"></option>`).join("")}</datalist></label>
      ${contextPicker}
    </section>
    <section class="netmap-drawer-part">
      <h5>Show</h5>
      <label class="netmap-toggle" title="Draw every flow between zones at once. Unticked, a line appears for the zone or flow you pick."><input type="checkbox" data-netmap-flows${state.netmapShowFlows ? " checked" : ""}/> Show all traffic lines</label>
      ${Object.keys(NETMAP_EXPOSURE_LABEL).filter((key) => counts[key]).map((key) => `<label class="netmap-toggle"><input type="checkbox" data-netmap-exposure="${escapeAttribute(key)}"${hidden.has(key) ? "" : " checked"}/> <i class="lg exp-${escapeAttribute(key)}"></i>${escapeHtml(NETMAP_EXPOSURE_LABEL[key])} <small>${counts[key]}</small></label>`).join("")}
    </section>
    <details class="netmap-drawer-part" open>
      <summary><h5>Needs a look</h5></summary>
      ${risky.length
        ? `<p class="rel-verdict rel-verdict-${p1 ? "risk" : "warn"}"><strong>! ${p1 ? `${p1} flow${p1 === 1 ? "" : "s"} with a P1 finding` : "Flows with a P2 finding"}</strong></p>
          <ul class="netmap-risk-list">${risky.slice(0, 8).map((flow) => `<li><button type="button" class="netmap-risk" ${flow.source === "seg:any" || flow.target === "seg:any"
            ? `data-netmap-node="${escapeAttribute(flow.source === "seg:any" ? flow.target : flow.source)}"`
            : `data-netmap-flow="${escapeAttribute(netmapFlowKey(flow.source, flow.target))}"`}>
            <span class="risk-chip risk-${escapeAttribute(flow.top_band)}">${escapeHtml(flow.top_band)}</span>
            <span><strong>${escapeHtml(name(flow.source))} → ${escapeHtml(name(flow.target))}</strong><small>${flow.rule_count} allow rule${flow.rule_count === 1 ? "" : "s"}, ${flow.finding_count} finding${flow.finding_count === 1 ? "" : "s"}</small></span>
          </button></li>`).join("")}</ul>${risky.length > 8 ? `<p class="muted-text">and ${risky.length - 8} more.</p>` : ""}`
        : '<p class="rel-verdict rel-verdict-ok"><strong>✓ No issue</strong> No P1 or P2 finding on any flow between segments.</p>'}
    </details>
    <details class="netmap-drawer-part">
      <summary><h5>Legend</h5></summary>
      <div class="netmap-legend">
        <span><i class="lg exp-internet"></i>Internet-facing</span>
        <span><i class="lg exp-untrusted"></i>Untrusted (DMZ, VPN, Wi-Fi)</span>
        <span><i class="lg exp-internal"></i>Internal</span>
        <span><i class="lg exp-unclassified"></i>Not typed in export</span>
        <span><i class="lg lg-flow band-P1"></i>Flow with P1 finding</span>
        <span><i class="lg lg-flow band-P2"></i>P2</span>
        <span><i class="lg lg-flow band-none"></i>No finding</span>
        <span><i class="lg lg-flow band-none"></i>Out of the selected zone</span>
        <span><i class="lg lg-flow lg-flow-in band-none"></i>Into the selected zone</span>
        <span><i class="lg lg-flow band-none"></i>⇄ Both ways (arrow at each end)</span>
      </div>
    </details>
    ${notes ? `<details class="netmap-drawer-part"><summary><h5>Not drawn</h5></summary><ul class="netmap-notes">${notes}</ul></details>` : ""}`;
}

/** Where a traced packet enters and leaves, as boxes on the current map. */
function netmapTraceOn(map) {
  const trace = state.netmapTrace;
  if (!trace || trace.verdict === "invalid") return null;
  if ((state.netmapData?.contexts || []).length > 1 && map.context_name !== trace.context) return null;
  const segmentFor = (hop) => {
    const names = [hop?.zone, hop?.interface].filter(Boolean).map((name) => String(name).toLowerCase());
    if (!names.length) return null;
    const node = map.nodes.find((item) => item.kind === "segment" && names.includes(item.label.toLowerCase()))
      || map.nodes.find((item) => item.kind === "segment" && (item.interfaces || []).some((iface) => names.includes(String(iface.name).toLowerCase())));
    return node?.id || null;
  };
  return { trace, inId: segmentFor(trace.ingress), outId: segmentFor(trace.egress) };
}

function netmapTraceSvg(on, pos) {
  if (!on) return "";
  const device = pos.get("device");
  const tone = on.trace.verdict === "allowed" ? "allowed" : on.trace.verdict === "depends" ? "depends" : "denied";
  const leg = (id, towards) => {
    const point = pos.get(id);
    if (!point || !device) return "";
    const [a, b] = towards ? [point, device] : [device, point];
    return `<line class="netmap-trace trace-${tone}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" marker-end="url(#netmapTraceArrow-${tone})"/>`;
  };
  return `${leg(on.inId, true)}${tone === "allowed" || tone === "depends" ? leg(on.outId, false) : ""}`;
}

/** "Can A reach B?" sits on the map: the answer is drawn as the path it takes. */
function netmapTraceForm() {
  const form = state.netmapTraceForm || {};
  const examples = relTraceExamples();
  return `<section class="netmap-drawer-part">
      <h5>Can A reach B?</h5>
      <form class="netmap-trace-form" data-netmap-trace-form>
        <input name="source" required placeholder="Source IP" aria-label="Source IP" value="${escapeAttribute(form.source || "")}">
        <input name="destination" required placeholder="Destination IP" aria-label="Destination IP" value="${escapeAttribute(form.destination || "")}">
        <div class="netmap-trace-row">
          <select name="protocol" aria-label="Protocol">${["tcp", "udp", "icmp", "any"].map((p) => `<option value="${p}"${(form.protocol || "tcp") === p ? " selected" : ""}>${p.toUpperCase()}</option>`).join("")}</select>
          <input name="port" inputmode="numeric" placeholder="Port" aria-label="Port" value="${escapeAttribute(form.port || "")}">
          <button type="submit" class="primary-action">Trace</button>
        </div>
      </form>
      ${examples.length ? `<p class="netmap-trace-examples"><span class="muted-text">Try:</span> ${examples.map((ex, index) => `<button type="button" class="link-button" data-netmap-trace-example="${index}" title="A flow rule ${escapeAttribute(ex.label)} was written for">${escapeHtml(ex.src)} → ${escapeHtml(ex.dst)} ${escapeHtml(ex.protocol)}/${escapeHtml(ex.port)}</button>`).join("")}</p>` : ""}
      ${state.netmapTrace ? '<button type="button" class="link-button" data-netmap-action="clear-trace">Clear the trace</button>' : ""}
    </section>`;
}

/** The trace beside the path it draws: short, so the path stays in view. The
 * rule opens its full details; the steps are the same the tracer states. */
function netmapTraceCard(trace) {
  if (trace.verdict === "invalid") return `<p class="error-text">${escapeHtml(trace.summary)}</p>`;
  const icon = { allowed: "✔", denied: "✖", "no-match": "✖", depends: "?" }[trace.verdict] || "?";
  const hop = (h) => {
    const place = h.zone ? entityTag("zone", h.zone) : h.interface ? entityTag("iface", h.interface) : '<span class="muted-text">not placed</span>';
    return `${place}<small>${escapeHtml(h.basis || "")}</small>`;
  };
  const rule = trace.matched;
  const nat = trace.nat
    ? `${entityTag("nat", trace.nat.name)}${trace.nat.translated_source ? `<small>source becomes ${escapeHtml(trace.nat.translated_source)}</small>` : ""}${trace.nat.translated_destination ? `<small>destination becomes ${escapeHtml(trace.nat.translated_destination)}</small>` : ""}`
    : '<span class="muted-text">none</span>';
  return `
    <div class="trace-verdict verdict-${escapeAttribute(trace.verdict)}"><span class="trace-icon">${icon}</span><div><strong>${escapeHtml(trace.summary)}</strong><small class="trace-endpoints">${endpointTag(trace.source)} → ${endpointTag(trace.destination)} · ${entityTag("svc", trace.service)}</small></div></div>
    <dl class="netmap-trace-steps">
      <dt>Enters</dt><dd>${hop(trace.ingress)}</dd>
      <dt>Decided by</dt><dd>${rule ? `${relRuleButton(rule.policy_id, trace.context, `${ruleNumber(rule.position, rule.sequence)} ${rule.name}`)} ${relActionChip(rule.action)}<small>${escapeHtml(trace.rules_checked)} rules with fitting zones checked, top to bottom</small>` : `<span class="muted-text">no rule for certain (${escapeHtml(trace.rules_checked)} checked)</span>`}</dd>
      <dt>NAT</dt><dd>${nat}</dd>
      <dt>Leaves by</dt><dd>${hop(trace.egress)}</dd>
    </dl>
    ${trace.conditional.length ? `<p class="muted-text">Also check: ${trace.conditional.slice(0, 3).map((item) => relRuleButton(item.policy_id, trace.context, `${ruleNumber(item.position, item.sequence)} ${item.name}`)).join(" ")} might match first (${escapeHtml(trace.conditional[0].condition)}).</p>` : ""}
    ${trace.never_reached.length ? `<p class="muted-text">${trace.never_reached.length} later rule${trace.never_reached.length === 1 ? "" : "s"} also match this packet but are never reached for it.</p>` : ""}
    <p class="muted-text netmap-trace-note">${escapeHtml(trace.notes?.[0] || "")}</p>`;
}

async function netmapRunTrace(data) {
  state.netmapTraceForm = data;
  if (!state.reviewId) {
    state.netmapTrace = { verdict: "invalid", summary: "Tracing needs a saved review. Run or load a review first." };
    return paintNetworkMap();
  }
  try {
    const response = await fetch(`/api/v1/reviews/${encodeURIComponent(state.reviewId)}/trace`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        source: data.source, destination: data.destination, protocol: data.protocol,
        port: data.port ? Number(data.port) : null,
        context: (state.netmapData?.contexts || []).length > 1 ? netmapCurrent()?.context_name || null : null,
      }),
    });
    if (response.status === 401) return expireSession();
    const payload = await response.json();
    state.netmapTrace = response.ok ? payload : { verdict: "invalid", summary: payload.detail || "The trace failed." };
  } catch (error) {
    state.netmapTrace = { verdict: "invalid", summary: `The trace failed: ${error.message}` };
  }
  // Show the context the packet was traced in.
  const maps = state.netmapData?.contexts || [];
  const index = maps.findIndex((item) => item.context_name === state.netmapTrace.context);
  if (index >= 0 && index !== state.netmapContext) {
    state.netmapContext = index;
    state.netmapView = null;
  }
  state.netmapSelected = null;
  state.netmapFlow = null;
  paintNetworkMap();
}

function paintNetworkMap() {
  const card = elements.netmapCard;
  const maps = state.netmapData?.contexts || [];
  if (!maps.length) {
    card.classList.add("hidden");
    card.innerHTML = "";
    return;
  }
  card.classList.remove("hidden");
  const fullMap = netmapCurrent();
  const map = netmapVisible(fullMap);
  const pos = netmapLayout(map);
  const byId = new Map(map.nodes.map((node) => [node.id, node]));
  if (state.netmapSelected && !byId.has(state.netmapSelected)) state.netmapSelected = null;
  if (!state.netmapView) state.netmapView = netmapFit(pos);
  const view = state.netmapView;
  const selected = state.netmapSelected;
  const traceOn = netmapTraceOn(map);
  const related = netmapRelated(map) || (traceOn ? new Set(["device", traceOn.inId, traceOn.outId].filter(Boolean)) : null);
  const findOptions = fullMap.nodes
    .filter((node) => node.kind !== "device")
    .flatMap((node) => [node.label, ...(node.interfaces || []).map((item) => item.name)])
    .filter((value, index, all) => value && all.indexOf(value) === index)
    .sort((a, b) => a.localeCompare(b));
  const full = document.fullscreenElement === card || card.classList.contains("netmap-maximized");
  // The map opens on how things connect. Traffic lines are drawn for what the
  // reader asks about: one picked flow, the flows of the picked zone, or all of
  // them when asked (or when there are few enough to read).
  const drawable = map.flows.filter(netmapDrawable);
  if (state.netmapFlow) {
    const [source, target] = state.netmapFlow.split("|");
    if (!byId.has(source) || !byId.has(target)) state.netmapFlow = null;
  }
  const allFlows = state.netmapShowFlows || drawable.length <= NETMAP_SMALL_FLOWS;
  const flows = state.netmapFlow
    ? drawable.filter((flow) => {
        const [source, target] = state.netmapFlow.split("|");
        return (flow.source === source && flow.target === target) || (flow.source === target && flow.target === source);
      })
    : selected
      ? drawable.filter((flow) => flow.source === selected || flow.target === selected)
      : allFlows
        ? drawable
        : [];
  const linesHidden = !state.netmapFlow && !selected && !allFlows && drawable.length > 0;
  const markers = ["P1", "P2", "P3", "P4", "none"]
    .map((band) => `<marker id="netmapArrow-${band}" class="band-${band}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z"/></marker>`)
    .join("") + ["allowed", "denied", "depends"].map((tone) => `<marker id="netmapTraceArrow-${tone}" class="trace-${tone}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="4" markerHeight="4" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z"/></marker>`).join("");
  const contextPicker =
    maps.length > 1
      ? `<label class="netmap-context">${escapeHtml(entityTagLabel("context"))} <select data-netmap-context>${maps
          .map((item, index) => `<option value="${index}"${index === state.netmapContext ? " selected" : ""}>${escapeHtml(item.context_name)}</option>`)
          .join("")}</select></label>`
      : "";
  const segmentCount = map.nodes.filter((node) => node.kind === "segment").length;
  const routerCount = map.nodes.filter((node) => node.kind === "router").length;
  const drawerOpen = netmapDrawerOpen();
  card.innerHTML = `
    <header class="netmap-head">
      <div class="netmap-title">
        <button type="button" class="secondary-action netmap-drawer-toggle" data-netmap-action="drawer" aria-expanded="${drawerOpen}" title="${drawerOpen ? "Hide" : "Show"} trace, search, filters and what needs a look">${drawerOpen ? "«" : "»"} Trace, search &amp; filters</button>
        <div>
          <p class="netmap-context-line">${maps.length > 1 ? entityTag("context", fullMap.context_name) : entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), fullMap.device_label)}</p>
          <p>${netmapTerm(`${segmentCount} segment${segmentCount === 1 ? "" : "s"}`, "A segment is one network part the firewall connects: a zone, or an interface where the platform has no zones.")} · ${netmapTerm(`${routerCount} next-hop router${routerCount === 1 ? "" : "s"}`, "A router the routing table sends traffic to. Only its address is known; it is not part of this review.")} · ${netmapTerm(`${map.flows.length} zone-to-zone flow${map.flows.length === 1 ? "" : "s"}`, "A flow is all the allow rules from one segment to another, drawn as one arrow. Its colour is the worst finding on those rules.")}</p>
        </div>
      </div>
      <div class="netmap-tools">
        <span class="netmap-zoom">
          <button type="button" class="secondary-action" data-netmap-action="in" aria-label="Zoom in">+</button>
          <button type="button" class="secondary-action" data-netmap-action="out" aria-label="Zoom out">−</button>
          <button type="button" class="secondary-action" data-netmap-action="fit">Fit</button>
          <button type="button" class="secondary-action" data-netmap-action="download" title="Save the map as a picture for a report">⤓ Image</button>
          <button type="button" class="secondary-action" data-netmap-action="full" title="${full ? "Exit full screen (Esc)" : "Full screen"}" aria-label="${full ? "Exit full screen" : "Full screen"}">${full ? "Exit full screen" : "⤢ Full screen"}</button>
        </span>
      </div>
    </header>
    <div class="netmap-body${drawerOpen ? " drawer-open" : ""}">
      ${drawerOpen ? `<aside class="netmap-drawer" aria-label="Search, filters and what needs a look">${netmapDrawer(fullMap, map, findOptions, contextPicker)}</aside>` : ""}
      <div class="netmap-canvas">
        <svg class="netmap-svg" viewBox="${view.x} ${view.y} ${view.w} ${view.h}" role="img" aria-label="Network map of ${escapeAttribute(map.device_label)}">
          <defs>${markers}</defs>
          <g class="netmap-links">${map.links.map((link) => netmapLinkSvg(link, pos, byId, related)).join("")}</g>
          <g class="netmap-flows">${netmapFlowSvgs(netmapMergePairs(flows, selected), pos, byId, state.netmapFlow ? null : selected)}</g>
          <g class="netmap-trace-layer">${netmapTraceSvg(traceOn, pos)}</g>
          <g class="netmap-nodes">${map.nodes.map((node) => netmapNodeSvg(node, pos.get(node.id), map, related, pos)).join("")}</g>
        </svg>
        ${state.netmapFlow
          ? `<aside class="netmap-details" aria-label="Traffic flow" style="width:${netmapDetailsWidth()}px">${netmapGrip()}<button type="button" class="panel-close netmap-details-close" data-netmap-action="clear-flow" aria-label="Close the flow">✕</button>${netmapPairDetails(map, byId)}</aside>`
          : selected && byId.has(selected)
          ? `<aside class="netmap-details" aria-label="Details" style="width:${netmapDetailsWidth()}px">${netmapGrip()}<button type="button" class="panel-close netmap-details-close" data-netmap-action="clear" aria-label="Close details">✕</button>${netmapDetails(map, byId)}</aside>`
          : state.netmapTrace
            ? `<aside class="netmap-details netmap-trace-result" aria-label="Trace" style="width:${netmapDetailsWidth()}px">${netmapGrip()}<button type="button" class="panel-close netmap-details-close" data-netmap-action="clear-trace" aria-label="Clear the trace">✕</button><p class="eyebrow">Can A reach B?</p>${netmapTraceCard(state.netmapTrace)}</aside>`
            : ""}
        <p class="netmap-hint">${linesHidden
          ? `Showing how the network connects. Traffic lines (${drawable.length}) appear when you click a zone, pick a flow under “Needs a look”, or tick “Show all traffic lines”.`
          : state.netmapFlow
            ? "Showing one traffic flow · click another line or a zone, or ✕ to go back"
            : selected && byId.get(selected)?.kind === "segment"
              ? "Solid line: traffic out of the selected zone · dashed: traffic into it · click a line for its rules"
              : selected
              ? "Details on the right · click a zone for its traffic"
              : "Click a line for its rules · click a zone for its traffic"} · Drag to pan · Ctrl + scroll to zoom</p>
      </div>
    </div>`;
}

/** The worst priority band among a rule's open findings, for the chip beside it. */
function netmapRuleBand(policyId) {
  const cache = state.netmapBands?.result === state.result ? state.netmapBands : (state.netmapBands = { result: state.result, bands: new Map() });
  if (!cache.bands.has(policyId)) {
    const bands = (state.result?.findings || [])
      .filter((finding) => finding.assessment_status !== "informational" && findingIsAboutRule(finding.id, policyId))
      .map((finding) => finding.risk?.band)
      .filter(Boolean)
      .sort((x, y) => (NETMAP_BAND_RANK[x] ?? 9) - (NETMAP_BAND_RANK[y] ?? 9));
    cache.bands.set(policyId, bands[0] || null);
  }
  return cache.bands.get(policyId);
}

function netmapRuleLink(policyId, contextName, fallbackName) {
  const hit = relPolicy(policyId, contextName);
  const label = hit ? `${ruleNumber(hit.policy.position, hit.policy.sequence)} ${hit.policy.name}` : fallbackName || policyId;
  const band = netmapRuleBand(policyId);
  return `<li>${relRuleButton(policyId, hit?.context?.context_name || contextName, label)}${band ? ` <span class="risk-chip risk-${escapeAttribute(band)}">${escapeHtml(band)}</span>` : ""}</li>`;
}

const NETMAP_FLOW_RULES_SHOWN = 3;
const NETMAP_FLOW_RULES_CAP = 60;

function netmapFlowRows(flows, byId, direction, map) {
  if (!flows.length) return "";
  const other = (flow) => (direction === "out" ? flow.target : flow.source);
  const name = (id) => (id === "seg:any" ? "Any zone" : byId.get(id)?.label || id);
  const context = map?.context_name || null;
  const rows = flows
    .slice()
    .sort((a, b) => (NETMAP_BAND_RANK[a.top_band] ?? 9) - (NETMAP_BAND_RANK[b.top_band] ?? 9) || b.rule_count - a.rule_count)
    .map((flow) => {
      // Same-zone traffic has no line to draw; say so rather than naming the
      // zone as its own destination.
      const self = flow.source === flow.target;
      const heading = self ? "↻ Within this zone" : `${direction === "out" ? "→" : "←"} ${escapeHtml(name(other(flow)))}`;
      const open = netmapDrawable(flow)
        ? ` <button type="button" class="link-button" data-netmap-flow="${escapeAttribute(netmapFlowKey(flow.source, flow.target))}">Show line</button>`
        : "";
      return `<li>
        <div class="netmap-flow-row">
          <strong>${heading}</strong>
          <span>${flow.rule_count} rule${flow.rule_count === 1 ? "" : "s"}${flow.finding_count ? ` · ${flow.finding_count} finding${flow.finding_count === 1 ? "" : "s"}` : ""}</span>
          ${flow.top_band ? `<span class="risk-chip risk-${escapeAttribute(flow.top_band)}">${escapeHtml(flow.top_band)}</span>` : ""}${open}
        </div>
        ${netmapFlowRuleList(flow, context)}
      </li>`;
    })
    .join("");
  return `<h5>${direction === "out" ? "Allowed out to" : "Allowed in from"}</h5><ul class="netmap-flow-list">${rows}</ul>`;
}

/** A flow's rules, those with a finding first: those are the ones to open. */
function netmapFlowRuleList(flow, context, shown = NETMAP_FLOW_RULES_SHOWN) {
  const ids = flow.rule_ids || [];
  if (!ids.length) return `<small>${escapeHtml((flow.rule_names || []).join(", "))}</small>`;
  const ordered = ids.slice().sort((x, y) => (NETMAP_BAND_RANK[netmapRuleBand(x)] ?? 9) - (NETMAP_BAND_RANK[netmapRuleBand(y)] ?? 9));
  const first = ordered.slice(0, shown);
  const rest = ordered.slice(shown, NETMAP_FLOW_RULES_CAP);
  return `<ul class="netmap-flow-rules">${first.map((id) => netmapRuleLink(id, context)).join("")}</ul>
    ${rest.length ? `<details class="netmap-flow-more"><summary>Show all ${ids.length} rules</summary><ul class="netmap-flow-rules">${rest.map((id) => netmapRuleLink(id, context)).join("")}</ul>${ids.length > NETMAP_FLOW_RULES_CAP ? `<small>and ${ids.length - NETMAP_FLOW_RULES_CAP} more — search them on the Findings tab.</small>` : ""}</details>` : ""}`;
}

/**
 * Traffic from one zone to another, whether or not a line can be drawn for it.
 *
 * The line is only the rules that name both zones. Rules naming "any" zone on
 * either side let the same traffic through and are not drawn, so they are
 * listed here too -- otherwise the map would read as "only these rules" when
 * an any-zone rule allows more.
 */
function netmapPairDetails(map, byId) {
  const [source, target] = state.netmapFlow.split("|");
  const name = (id) => (id === "seg:any" ? "Any zone" : byId.get(id)?.label || id);
  const find = (s, t) => map.flows.find((flow) => flow.source === s && flow.target === t);
  const context = map?.context_name || null;
  const direct = find(source, target);
  const viaAny = [find("seg:any", target), find(source, "seg:any"), find("seg:any", "seg:any")].filter(Boolean);
  const reverse = source !== target ? find(target, source) : null;
  const bands = [direct, ...viaAny].filter(Boolean).map((flow) => flow.top_band).filter(Boolean)
    .sort((x, y) => NETMAP_BAND_RANK[x] - NETMAP_BAND_RANK[y]);
  const rules = [direct, ...viaAny].filter(Boolean).reduce((total, flow) => total + flow.rule_count, 0);
  const zoneButton = (id) => `<button type="button" class="link-button" data-netmap-node="${escapeAttribute(id)}">${escapeHtml(name(id))}</button>`;
  const verdict = !rules
    ? `<p class="rel-verdict rel-verdict-ok"><strong>No enabled allow rule</strong> names ${escapeHtml(name(source))} as source and ${escapeHtml(name(target))} as destination${source === target ? ". Some platforms allow traffic within one zone by default (PAN-OS intrazone-default), which the export's rule list does not show" : ""}.</p>`
    : bands[0] === "P1" || bands[0] === "P2"
      ? `<p class="rel-verdict rel-verdict-${bands[0] === "P1" ? "risk" : "warn"}"><strong>! ${escapeHtml(bands[0])} finding</strong> on the rules that allow this traffic. Open them below.</p>`
      : `<p class="rel-verdict rel-verdict-ok"><strong>✓ No P1 or P2 finding</strong> on the rules that allow this traffic.</p>`;
  const block = (title, flow, note = "") => flow
    ? `<h5>${title} <span class="status-badge">${flow.rule_count}</span>${flow.top_band ? ` <span class="risk-chip risk-${escapeAttribute(flow.top_band)}">${escapeHtml(flow.top_band)}</span>` : ""}</h5>${note}${netmapFlowRuleList(flow, context, 5)}`
    : "";
  return `<p class="eyebrow">Traffic flow</p>
    <h4>${entityTag("zone", name(source))} → ${entityTag("zone", name(target))}</h4>
    <p>${rules} enabled allow rule${rules === 1 ? "" : "s"}${direct?.finding_count ? ` · ${direct.finding_count} finding${direct.finding_count === 1 ? "" : "s"} on the drawn ones` : ""}</p>
    ${verdict}
    ${!direct && reverse ? `<p class="muted-text">No rule names ${escapeHtml(name(source))} as source and ${escapeHtml(name(target))} as destination. The line on the map is the other direction, ${escapeHtml(name(target))} → ${escapeHtml(name(source))}; its arrow points that way.</p>` : ""}
    ${block(source === target ? "Rules within the zone" : "Rules naming both zones (the line)", direct)}
    ${viaAny.map((flow) => block(
      flow.source === "seg:any" && flow.target === "seg:any" ? "Rules from any zone to any zone"
        : flow.source === "seg:any" ? `Rules from any zone to ${escapeHtml(name(target))}` : `Rules from ${escapeHtml(name(source))} to any zone`,
      flow,
      '<p class="muted-text">Not drawn: a rule on “any” zone has no single line. It lets this traffic through as well.</p>'
    )).join("")}
    ${reverse ? `<h5>Other direction: ${escapeHtml(name(target))} → ${escapeHtml(name(source))} <span class="status-badge">${reverse.rule_count}</span>${reverse.top_band ? ` <span class="risk-chip risk-${escapeAttribute(reverse.top_band)}">${escapeHtml(reverse.top_band)}</span>` : ""}</h5>${netmapFlowRuleList(reverse, context, 3)}` : ""}
    <p class="muted-text">These are the rules that allow the traffic, read in the export's order. A deny rule above them can still stop part of it; for one exact packet use “Can A reach B?” with addresses.</p>
    <p>${reverse ? `<button type="button" class="link-button" data-netmap-flow="${escapeAttribute(netmapFlowKey(target, source))}">Start from ${escapeHtml(name(target))} instead</button> · ` : source !== target ? '<span class="muted-text">No rule in the other direction.</span> · ' : ""}Zones: ${zoneButton(source)}${source !== target ? ` · ${zoneButton(target)}` : ""}</p>`;
}

/** A titled list that shows its first few items and folds the rest, so a long
 * list of networks does not push the rule flows out of the card. */
function netmapList(title, values, kind = null) {
  if (!values.length) return "";
  const item = (value) => `<li>${kind ? endpointTag(value) : escapeHtml(value)}</li>`;
  const first = values.slice(0, 5);
  const rest = values.slice(5, NETMAP_LIST_CAP);
  const beyond = values.length > NETMAP_LIST_CAP ? `<li class="muted-text">and ${values.length - NETMAP_LIST_CAP} more</li>` : "";
  return `<h5>${escapeHtml(title)} <span class="status-badge">${values.length}</span></h5><ul class="netmap-values">${first.map(item).join("")}</ul>${
    rest.length ? `<details class="netmap-flow-more"><summary>Show all ${values.length}</summary><ul class="netmap-values">${rest.map(item).join("")}${beyond}</ul></details>` : ""
  }`;
}

function netmapDetails(map, byId) {
  const node = byId.get(state.netmapSelected);
  if (!node) return "";
  const close = `<button type="button" class="link-button" data-netmap-action="clear">Clear selection</button>`;
  if (node.kind === "segment") {
    const interfaces = node.interfaces.length
      ? `<h5>Interfaces</h5>${renderInventoryTable(
          ["Name", "IP", "VLAN", "Status"],
          node.interfaces.map((item) => [
            item.name,
            item.ip_address || "No IP",
            item.vlan_id ?? "—",
            item.enabled ? "Enabled" : "Disabled",
          ]),
          ["iface", "host"]
        )}${netmapList(
          "Management services on these interfaces",
          [...new Set(node.interfaces.flatMap((item) => item.management_services || []))]
        )}`
      : `<p class="muted-text">A zone the rules name with no interface in the export.</p>`;
    const out = map.flows.filter((flow) => flow.source === node.id);
    const inbound = map.flows.filter((flow) => flow.target === node.id && flow.source !== node.id);
    const { findings, band } = netmapBandFor(map, node.id);
    const isInterface = (node.interfaces || []).some((item) => item.name === node.label);
    const worst = [...out, ...inbound].filter((flow) => flow.top_band === band);
    const verdict = band === "P1" || band === "P2"
      ? `<p class="rel-verdict rel-verdict-${band === "P1" ? "risk" : "warn"}"><strong>! Issue: ${band} finding on its rules</strong> ${escapeHtml(worst.map((flow) => `${flow.source === node.id ? "to" : "from"} ${flow.source === node.id ? byId.get(flow.target)?.label || "any zone" : byId.get(flow.source)?.label || "any zone"}`).slice(0, 3).join(", "))}. Open the rules below, then their findings.</p>`
      : `<p class="rel-verdict rel-verdict-ok"><strong>✓ ${findings ? "No P1 or P2 issue" : "No issue"}</strong> ${findings ? "Only lower-priority findings on the rules into or out of it." : "No finding on the rules into or out of it."}</p>`;
    return `<p class="eyebrow">Segment${node.zone_type ? ` · zone type ${escapeHtml(node.zone_type)}` : ""}</p>
      <h4>${entityTag(isInterface ? "iface" : "zone", node.label)}</h4>
      <p><span class="netmap-exp exp-${escapeAttribute(node.exposure)}">${escapeHtml(NETMAP_EXPOSURE_LABEL[node.exposure] || node.exposure)}</span>${findings ? ` · ${findings} finding${findings === 1 ? "" : "s"} on its rules` : ""}</p>
      ${verdict}${interfaces}${netmapList("Networks", node.networks, "endpoint")}
      ${netmapFlowRows(out, byId, "out", map)}${netmapFlowRows(inbound, byId, "in", map)}
      ${!out.length && !inbound.length ? '<p class="muted-text">No enabled allow rule names this segment.</p>' : ""}${close}`;
  }
  if (node.kind === "router") {
    const via = map.links.find((link) => link.target === node.id && link.kind === "route");
    const carriesDefault = map.links.some((link) => link.source === node.id && link.kind === "default-route");
    return `<p class="eyebrow">Next-hop router</p><h4>${entityTag("router", node.label)}</h4>
      <p>Reached through <strong>${escapeHtml(byId.get(via?.source)?.label || "the device")}</strong>${carriesDefault ? " · carries the default route" : ""}.</p>
      <p class="muted-text">Known only as a gateway address in the routing table; its own configuration is not part of this review.</p>
      ${netmapList("Networks routed through it", node.networks, "endpoint")}${close}`;
  }
  if (node.kind === "internet") {
    const exits = map.links.filter((link) => link.target === node.id).map((link) => byId.get(link.source)?.label || link.source);
    return `<p class="eyebrow">${escapeHtml(node.sublabel)}</p><h4>${escapeHtml(node.label)}</h4>
      ${node.label !== "Internet" ? '<p class="muted-text">The default route leaves this context, but the export does not show that path reaching the internet (it may run over a VPN or to another context).</p>' : ""}
      ${netmapList("Reached through", exits)}${close}`;
  }
  if (node.kind === "vpn") {
    const tunnel = map.links.find((link) => link.target === node.id && link.kind === "vpn" && link.source !== "device");
    const tunnelNode = tunnel ? byId.get(tunnel.source) : null;
    const flows = tunnelNode ? map.flows.filter((flow) => flow.source === tunnelNode.id || flow.target === tunnelNode.id) : [];
    const rules = flows.reduce((total, flow) => total + flow.rule_count, 0);
    const worst = flows.map((flow) => flow.top_band).filter(Boolean).sort((x, y) => NETMAP_BAND_RANK[x] - NETMAP_BAND_RANK[y])[0];
    return `<p class="eyebrow">${tunnelNode ? "VPN peer" : "VPN"}</p><h4>${entityTag("vpn", node.label)}</h4>
      ${tunnelNode
        ? `<p>The far end of tunnel <button type="button" class="link-button" data-netmap-node="${escapeAttribute(tunnelNode.id)}">${escapeHtml(tunnelNode.label)}</button>: ${tunnelNode.networks.length} network${tunnelNode.networks.length === 1 ? "" : "s"} routed through it, ${rules} allow rule${rules === 1 ? "" : "s"} into or out of it${worst ? ` <span class="risk-chip risk-${escapeAttribute(worst)}">${escapeHtml(worst)}</span>` : ""}.</p>
          ${netmapList("Networks through the tunnel", tunnelNode.networks, "endpoint")}`
        : `<p>Peer: <strong>${escapeHtml(node.sublabel)}</strong></p>`}
      ${netmapVpnSettings(map)}${close}`;
  }
  const segments = map.nodes.filter((item) => item.kind === "segment");
  return `<p class="eyebrow">Reviewed device</p><h4>${entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), node.label)}</h4><p>${escapeHtml(node.sublabel)}</p>
    ${netmapList("Segments", segments.map((item) => `${item.label} — ${NETMAP_EXPOSURE_LABEL[item.exposure] || item.exposure}`))}${close}`;
}

/** The VPN settings the export states for this context, and the VPN findings on them. */
function netmapVpnSettings(map) {
  const context = relContexts().find((item) => (item.context_name || "") === (map.context_name || "")) || relContexts()[0];
  const crypto = context?.vpn_crypto || {};
  const rows = [
    ["IKE", crypto.ike_version],
    ["Phase 1", [crypto.phase1_encryption, crypto.phase1_hash, crypto.phase1_dh_group && `DH ${crypto.phase1_dh_group}`, crypto.phase1_lifetime_seconds && `${Math.round(crypto.phase1_lifetime_seconds / 3600)} h`].filter(Boolean).join(" · ")],
    ["Phase 2", [crypto.phase2_encryption, crypto.phase2_hash, crypto.phase2_dh_group && `DH ${crypto.phase2_dh_group}`].filter(Boolean).join(" · ")],
    ["PFS", crypto.pfs_enabled == null ? "" : crypto.pfs_enabled ? "on" : "off"],
  ].filter(([, value]) => value);
  const findings = (state.result?.findings || []).filter((finding) =>
    /FRR-VPN-\d+/.test(finding.id) && finding.assessment_status !== "informational" && (!finding.context_name || finding.context_name === context?.context_name));
  if (!rows.length && !findings.length) return "";
  return `<h5>VPN settings in this ${escapeHtml(entityTagLabel("context"))}</h5>
    ${rows.length ? `<dl class="netmap-kv">${rows.map(([key, value]) => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>`).join("")}</dl>
      <p class="muted-text">As the export states them for this ${escapeHtml(entityTagLabel("context"))}; it does not tie them to one tunnel.</p>` : ""}
    ${findings.length ? `<ul class="netmap-finding-list">${findings.slice(0, 5).map((finding) => `<li><a class="link-button" href="#finding=${encodeURIComponent(finding.id)}">${escapeHtml(finding.risk?.band ? `${finding.risk.band} · ` : "")}${escapeHtml(finding.title)}</a></li>`).join("")}</ul>` : '<p class="muted-text">No VPN finding in this review.</p>'}`;
}

function netmapGrip() {
  return '<div class="netmap-details-grip" data-netmap-resize role="separator" aria-orientation="vertical" aria-label="Drag to make the card wider or narrower; double-click to switch between narrow and wide" title="Drag to resize · double-click: narrow / wide" tabindex="0"></div>';
}

/** The details card's width: dragged by its left edge, remembered per browser. */
function netmapDetailsWidth() {
  if (typeof state.netmapDetailsWidth === "number") return state.netmapDetailsWidth;
  try {
    const saved = Number(localStorage.getItem("frrNetmapDetailsWidth"));
    state.netmapDetailsWidth = saved >= 280 ? saved : 340;
  } catch (error) {
    state.netmapDetailsWidth = 340;
  }
  return state.netmapDetailsWidth;
}

function netmapSetView(view) {
  state.netmapView = view;
  const svg = elements.netmapCard.querySelector(".netmap-svg");
  if (svg) svg.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
}

function netmapZoom(factor, centerX, centerY) {
  const view = state.netmapView;
  if (!view) return;
  const cx = centerX ?? view.x + view.w / 2;
  const cy = centerY ?? view.y + view.h / 2;
  const w = Math.min(Math.max(view.w * factor, 200), 12000);
  const scale = w / view.w;
  netmapSetView({ x: cx - (cx - view.x) * scale, y: cy - (cy - view.y) * scale, w, h: view.h * scale });
}

/** Full screen: the browser's own where available, a window-filling overlay otherwise. */
function netmapToggleFull() {
  const card = elements.netmapCard;
  if (document.fullscreenElement === card) {
    document.exitFullscreen?.();
    return;
  }
  if (card.classList.contains("netmap-maximized")) {
    card.classList.remove("netmap-maximized");
    paintNetworkMap();
    return;
  }
  if (card.requestFullscreen) {
    card.requestFullscreen().catch(() => {
      card.classList.add("netmap-maximized");
      paintNetworkMap();
    });
  } else {
    card.classList.add("netmap-maximized");
    paintNetworkMap();
  }
}

/** Save the map as it is shown (filters, selection, zoom) as a PNG for a report.
 * The page's stylesheet does not travel with the SVG, so every drawn element
 * carries its computed style into the copy first. */
function netmapDownload() {
  const svg = elements.netmapCard.querySelector(".netmap-svg");
  if (!svg) return;
  const copy = svg.cloneNode(true);
  const properties = ["fill", "stroke", "stroke-width", "stroke-dasharray", "opacity", "font-size", "font-weight", "font-family", "text-anchor", "filter"];
  const originals = svg.querySelectorAll("*");
  copy.querySelectorAll("*").forEach((element, index) => {
    const computed = getComputedStyle(originals[index]);
    element.setAttribute("style", properties.map((name) => `${name}:${computed.getPropertyValue(name)}`).join(";"));
  });
  const [x, y, w, h] = (svg.getAttribute("viewBox") || "0 0 1200 800").split(/\s+/).map(Number);
  const scale = Math.min(3, 2400 / w);
  copy.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  copy.setAttribute("width", String(Math.round(w * scale)));
  copy.setAttribute("height", String(Math.round(h * scale)));
  const background = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  Object.entries({ x, y, width: w, height: h, fill: getComputedStyle(document.body).backgroundColor || "#0e1520" }).forEach(([key, value]) => background.setAttribute(key, value));
  copy.insertBefore(background, copy.firstChild);
  const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)], { type: "image/svg+xml" }));
  const image = new Image();
  image.onload = () => {
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(w * scale);
    canvas.height = Math.round(h * scale);
    canvas.getContext("2d").drawImage(image, 0, 0);
    URL.revokeObjectURL(url);
    const map = netmapCurrent();
    const link = document.createElement("a");
    link.download = `network-map-${String(map?.context_name || "firewall").replace(/[^\w.-]+/g, "_")}.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  };
  image.src = url;
}

/** Jump to a zone, interface or router by name: select it and centre the view on it. */
function netmapFind(text) {
  const wanted = String(text || "").trim().toLowerCase();
  if (wanted) state.netmapHide = new Set();
  const map = netmapCurrent();
  if (!wanted || !map) return false;
  const node = map.nodes.find((item) => item.label.toLowerCase() === wanted)
    || map.nodes.find((item) => (item.interfaces || []).some((i) => i.name.toLowerCase() === wanted))
    || map.nodes.find((item) => item.kind !== "device" && item.label.toLowerCase().includes(wanted));
  if (!node) return false;
  const point = netmapLayout(map).get(node.id);
  const fit = netmapFit(netmapLayout(map));
  const width = Math.min(state.netmapView?.w || fit.w, fit.w * 0.55);
  const height = width * (fit.h / fit.w);
  state.netmapSelected = node.id;
  state.netmapFlow = null;
  state.netmapView = { x: point.x - width / 2, y: point.y - height / 2, w: width, h: height };
  paintNetworkMap();
  return true;
}

(function bindNetworkMap() {
  const card = elements.netmapCard;
  if (!card) return;
  let drag = null;
  let suppressClick = false;
  card.addEventListener("click", (event) => {
    if (suppressClick) {
      suppressClick = false;
      return;
    }
    const action = event.target.closest("[data-netmap-action]")?.dataset.netmapAction;
    if (action === "in") return netmapZoom(0.8);
    if (action === "out") return netmapZoom(1.25);
    if (action === "fit") {
      state.netmapView = null;
      return paintNetworkMap();
    }
    if (action === "clear") {
      state.netmapSelected = null;
      state.netmapFlow = null;
      return paintNetworkMap();
    }
    if (action === "clear-flow") {
      // Back to the zone the flow was opened from, if any.
      state.netmapFlow = null;
      return paintNetworkMap();
    }
    if (action === "full") return netmapToggleFull();
    if (action === "drawer") {
      netmapSetDrawer(!netmapDrawerOpen());
      return paintNetworkMap();
    }
    if (action === "download") return netmapDownload();
    if (action === "clear-trace") {
      state.netmapTrace = null;
      return paintNetworkMap();
    }
    const example = event.target.closest("[data-netmap-trace-example]");
    if (example) {
      const ex = relTraceExamples()[Number(example.dataset.netmapTraceExample)];
      if (ex) netmapRunTrace({ source: ex.src, destination: ex.dst, protocol: ex.protocol, port: ex.port });
      return;
    }
    const rule = event.target.closest("[data-rel-rule]");
    if (rule && rule.dataset.relRule) return openRuleDetails(rule.dataset.relRule, rule.dataset.relContext || null);
    const svg = event.target.closest(".netmap-svg");
    const onNode = event.target.closest(".netmap-node");
    // On the map, a line is picked by nearness to the pointer, not by which
    // line happens to be drawn on top; a zone box still wins over a line.
    // The line lit under the pointer is the one clicked: the click event's
    // whole-pixel position could otherwise land on a neighbour where lines
    // fan out less than a pixel apart. A tap has no hover, so it measures.
    const flow = svg && !onNode
      ? svg.querySelector(".netmap-flow-g.is-hot") || netmapNearestFlow(svg, event.clientX, event.clientY)
      : event.target.closest("button[data-netmap-flow]");
    if (flow) {
      const key = flow.dataset.netmapFlow;
      const drawn = svg && state.netmapFlow && flow.classList.contains("is-picked");
      state.netmapFlow = drawn ? null : key;
      state.netmapTrace = null;
      if (state.netmapFlow && !svg) netmapFocus(key.split("|"));
      return paintNetworkMap();
    }
    const node = event.target.closest("[data-netmap-node]");
    if (node) {
      const id = node.dataset.netmapNode;
      state.netmapSelected = state.netmapSelected === id && !state.netmapFlow ? null : id;
      state.netmapFlow = null;
      if (state.netmapSelected) netmapFocus(netmapPartners(id));
      paintNetworkMap();
    }
  });
  // Hover lights the line a click would pick: the nearest one.
  let hoverFrame = null;
  card.addEventListener("pointermove", (event) => {
    const svg = event.target.closest?.(".netmap-svg");
    if (!svg || drag?.moved) return;
    const { clientX, clientY } = event;
    const onNode = event.target.closest(".netmap-node");
    if (hoverFrame) cancelAnimationFrame(hoverFrame);
    hoverFrame = requestAnimationFrame(() => {
      const hot = onNode ? null : netmapNearestFlow(svg, clientX, clientY);
      svg.querySelectorAll(".netmap-flow-g.is-hot").forEach((group) => group !== hot && group.classList.remove("is-hot"));
      if (hot) hot.classList.add("is-hot");
      svg.classList.toggle("over-line", Boolean(hot));
    });
  });
  card.addEventListener("pointerleave", () => {
    card.querySelectorAll(".netmap-flow-g.is-hot").forEach((group) => group.classList.remove("is-hot"));
  });
  document.addEventListener("fullscreenchange", () => {
    if (!elements.netmapCard.classList.contains("hidden")) paintNetworkMap();
  });
  card.addEventListener("change", (event) => {
    if (event.target.matches?.("[data-netmap-find]")) netmapFind(event.target.value);
  });
  card.addEventListener("submit", (event) => {
    const zones = event.target.closest("[data-netmap-zone-form]");
    if (zones) {
      event.preventDefault();
      const { source, target } = Object.fromEntries(new FormData(zones).entries());
      if (!source || !target) return;
      state.netmapFlow = netmapFlowKey(source, target);
      state.netmapTrace = null;
      netmapFocus([source, target]);
      return paintNetworkMap();
    }
    const form = event.target.closest("[data-netmap-trace-form]");
    if (!form) return;
    event.preventDefault();
    netmapRunTrace(Object.fromEntries(new FormData(form).entries()));
  });
  card.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && card.classList.contains("netmap-maximized")) {
      card.classList.remove("netmap-maximized");
      paintNetworkMap();
      return;
    }
    if (event.key === "Enter" && event.target.matches?.("[data-netmap-find]")) {
      event.preventDefault();
      if (!netmapFind(event.target.value)) event.target.setCustomValidity?.("Not on this map");
      return;
    }
    const flow = event.target.closest?.("[data-netmap-flow]");
    if (flow && flow.tagName !== "BUTTON" && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      state.netmapFlow = flow.dataset.netmapFlow;
      paintNetworkMap();
      return;
    }
    const node = event.target.closest?.("[data-netmap-node]");
    if (node && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      state.netmapSelected = node.dataset.netmapNode;
      state.netmapFlow = null;
      paintNetworkMap();
    }
  });
  card.addEventListener("change", (event) => {
    if (event.target.matches("[data-netmap-context]")) {
      state.netmapContext = Number(event.target.value) || 0;
      state.netmapSelected = null;
      state.netmapFlow = null;
      state.netmapView = null;
      paintNetworkMap();
    } else if (event.target.matches("[data-netmap-flows]")) {
      state.netmapShowFlows = event.target.checked;
      paintNetworkMap();
    } else if (event.target.matches("[data-netmap-exposure]")) {
      const hidden = new Set(state.netmapHide || []);
      if (event.target.checked) hidden.delete(event.target.dataset.netmapExposure);
      else hidden.add(event.target.dataset.netmapExposure);
      state.netmapHide = hidden;
      state.netmapView = null;
      paintNetworkMap();
    }
  });
  let resize = null;
  const setWidth = (width, save) => {
    const canvas = card.querySelector(".netmap-canvas");
    const max = Math.max(300, (canvas?.clientWidth || 900) - 40);
    const clamped = Math.round(Math.min(Math.max(width, 280), max));
    state.netmapDetailsWidth = clamped;
    const aside = card.querySelector(".netmap-canvas > .netmap-details");
    if (aside) aside.style.width = `${clamped}px`;
    if (save) {
      try {
        localStorage.setItem("frrNetmapDetailsWidth", String(clamped));
      } catch (error) {
        /* applied, not remembered */
      }
    }
  };
  card.addEventListener("pointerdown", (event) => {
    const grip = event.target.closest("[data-netmap-resize]");
    if (!grip) return;
    event.preventDefault();
    resize = { x: event.clientX, width: grip.parentElement.getBoundingClientRect().width };
    grip.setPointerCapture?.(event.pointerId);
  });
  card.addEventListener("pointermove", (event) => {
    if (!resize) return;
    // The card is anchored on the right, so dragging its left edge left widens it.
    setWidth(resize.width + (resize.x - event.clientX), false);
  });
  card.addEventListener("pointerup", () => {
    if (!resize) return;
    resize = null;
    setWidth(state.netmapDetailsWidth, true);
  });
  card.addEventListener("dblclick", (event) => {
    if (!event.target.closest("[data-netmap-resize]")) return;
    const canvas = card.querySelector(".netmap-canvas");
    const wide = Math.round((canvas?.clientWidth || 900) * 0.6);
    setWidth(netmapDetailsWidth() >= wide - 10 ? 340 : wide, true);
  });
  card.addEventListener("keydown", (event) => {
    if (!event.target.closest?.("[data-netmap-resize]") || !["ArrowLeft", "ArrowRight"].includes(event.key)) return;
    event.preventDefault();
    setWidth(netmapDetailsWidth() + (event.key === "ArrowLeft" ? 40 : -40), true);
  });
  card.addEventListener("pointerdown", (event) => {
    const svg = event.target.closest(".netmap-svg");
    if (!svg || event.button !== 0) return;
    drag = { x: event.clientX, y: event.clientY, view: { ...state.netmapView }, scale: state.netmapView.w / svg.clientWidth, moved: false };
  });
  window.addEventListener("pointermove", (event) => {
    if (!drag) return;
    const dx = event.clientX - drag.x;
    const dy = event.clientY - drag.y;
    if (!drag.moved && Math.hypot(dx, dy) < 4) return;
    drag.moved = true;
    card.querySelector(".netmap-svg")?.classList.add("is-panning");
    netmapSetView({ ...drag.view, x: drag.view.x - dx * drag.scale, y: drag.view.y - dy * drag.scale });
  });
  window.addEventListener("pointerup", () => {
    if (drag?.moved) suppressClick = true;
    card.querySelector(".netmap-svg")?.classList.remove("is-panning");
    drag = null;
  });
  card.addEventListener(
    "wheel",
    (event) => {
      const svg = event.target.closest(".netmap-svg");
      if (!svg || !(event.ctrlKey || event.metaKey)) return;
      event.preventDefault();
      const rect = svg.getBoundingClientRect();
      const view = state.netmapView;
      const scale = Math.max(view.w / rect.width, view.h / rect.height);
      const x = view.x + (event.clientX - rect.left - (rect.width - view.w / scale) / 2) * scale;
      const y = view.y + (event.clientY - rect.top - (rect.height - view.h / scale) / 2) * scale;
      netmapZoom(event.deltaY > 0 ? 1.15 : 0.87, x, y);
    },
    { passive: false }
  );
})();

const INVENTORY_ROW_CAP = 100;

function inventorySectionKey(title) {
  return String(title)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

// The filter list is read back off the rendered rows so that a context name
// always matches exactly what a row holds, whatever the parser produced.
function inventoryContextOptions(sections) {
  const names = new Set();
  sections.forEach((section) => {
    if (section.contextIndex < 0) {
      return;
    }
    section.rows.forEach((row) => {
      const name = String(row[section.contextIndex] ?? "").trim();
      if (name) {
        names.add(name);
      }
    });
  });
  return [...names].sort((left, right) => left.localeCompare(right));
}

function inventoryVisibleRows(section) {
  const query = state.inventorySearch.trim().toLowerCase();
  let rows = section.rows;
  if (state.inventoryContext !== "all" && section.contextIndex >= 0) {
    rows = rows.filter((row) => String(row[section.contextIndex] ?? "").trim() === state.inventoryContext);
  }
  if (query) {
    rows = rows.filter((row) => row.some((cell) => String(cell ?? "").toLowerCase().includes(query)));
  }
  return rows;
}

function inventoryCount(count, noun) {
  return `${count.toLocaleString()} ${noun}${count === 1 ? "" : "s"}`;
}

function describeInventoryFilters() {
  const parts = [];
  if (state.inventoryContext !== "all") {
    parts.push(`context ${state.inventoryContext}`);
  }
  if (state.inventorySearch.trim()) {
    parts.push(`search "${state.inventorySearch.trim()}"`);
  }
  return parts.length ? ` (filtered by ${parts.join(" and ")})` : "";
}

function setInventoryStatus(message, isError = false) {
  elements.inventoryStatus.classList.toggle("hidden", !message);
  elements.inventoryStatus.classList.toggle("error-text", Boolean(message) && isError);
  elements.inventoryStatus.textContent = message || "";
}

function paintInventory() {
  const views = state.inventorySections.map((section) => ({ section, rows: inventoryVisibleRows(section) }));
  const populated = views.filter((view) => view.rows.length);

  const options = populated.map(
    (view) => `<option value="${escapeAttribute(view.section.key)}">${escapeHtml(view.section.title)} (${view.rows.length.toLocaleString()})</option>`
  );
  elements.inventorySectionJump.innerHTML = ['<option value="">Select section</option>'].concat(options).join("");

  const previousChoice = elements.inventoryDownloadSelect.value;
  elements.inventoryDownloadSelect.innerHTML = ['<option value="__all__">Full inventory</option>'].concat(options).join("");
  if ([...elements.inventoryDownloadSelect.options].some((option) => option.value === previousChoice)) {
    elements.inventoryDownloadSelect.value = previousChoice;
  }

  elements.inventoryList.innerHTML = views.map(renderInventorySection).join("");

  const total = views.reduce((sum, view) => sum + view.rows.length, 0);
  const filters = describeInventoryFilters();
  setInventoryStatus(
    filters ? `Showing ${inventoryCount(total, "row")} in ${populated.length} of ${views.length} sections${filters}.` : ""
  );
}

function openInventorySection(key) {
  if (!key) {
    return;
  }
  state.inventoryOpenSections.add(key);
  paintInventory();
  const node = document.getElementById(`inventory-section-${key}`);
  if (node) {
    node.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function inventoryCsvCell(value) {
  const text = String(value ?? "");
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function inventoryCsvBlock(headers, rows) {
  return [headers, ...rows].map((row) => row.map(inventoryCsvCell).join(",")).join("\r\n");
}

function downloadInventoryCsv() {
  if (!state.inventorySections.length) {
    return;
  }
  const choice = elements.inventoryDownloadSelect.value || "__all__";
  const views = state.inventorySections
    .map((section) => ({ section, rows: inventoryVisibleRows(section) }))
    .filter((view) => (choice === "__all__" ? view.rows.length : view.section.key === choice));
  if (!views.length) {
    setInventoryStatus("No rows match the current filters, so there is nothing to download.", true);
    return;
  }

  // Sections carry different columns, so a full export is written as one titled
  // block per section rather than forced into a single header row.
  const csv = `\ufeff${views
    .map(({ section, rows }) => [`Section,${inventoryCsvCell(section.title)}`, inventoryCsvBlock(section.headers, rows)].join("\r\n"))
    .join("\r\n\r\n")}\r\n`;
  const device = String(state.result?.inventory?.device_name || "inventory").replace(/[^A-Za-z0-9._-]+/g, "-");
  triggerDownload(
    new Blob([csv], { type: "text/csv;charset=utf-8" }),
    `frr-inventory-${device}-${choice === "__all__" ? "full" : choice}.csv`
  );
  const total = views.reduce((sum, view) => sum + view.rows.length, 0);
  setInventoryStatus(
    `Downloaded ${inventoryCount(total, "row")} from ${inventoryCount(views.length, "section")}${describeInventoryFilters()}.`
  );
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function formatCoverageStatus(status) {
  const labels = {
    automated: "Automated",
    partial: "Partially automated",
    manual: "Manual review",
    not_supported: "Not supported",
  };
  return labels[status] || status || "Unknown";
}

function combineInventory(contexts) {
  const withContext = (items, context, mapper = (item) => item) =>
    (items || []).map((item) => ({ context: context.context_name || context.device_name || "Default", ...mapper(item) }));
  return contexts.reduce(
    (combined, context) => {
      combined.interfaces.push(...withContext(context.interfaces, context));
      combined.zones.push(...(context.zones || []).map((name) => ({ context: context.context_name || "Default", name })));
      combined.address_objects.push(...withContext(context.address_objects, context));
      combined.service_objects.push(...withContext(context.service_objects, context));
      combined.object_groups.push(...withContext(context.object_groups, context));
      combined.security_policies.push(...withContext(context.security_policies, context));
      combined.nat_policies.push(...withContext(context.nat_policies, context));
      combined.vpn_configuration.push(...withContext(context.vpn_configuration, context));
      combined.routes.push(...withContext(context.routes, context));
      combined.certificates.push(...withContext(context.certificates, context));
      return combined;
    },
    {
      interfaces: [],
      zones: [],
      address_objects: [],
      service_objects: [],
      object_groups: [],
      security_policies: [],
      nat_policies: [],
      vpn_configuration: [],
      routes: [],
      certificates: [],
    }
  );
}

function renderInventorySection({ section, rows }) {
  const expanded = state.inventoryExpandedSections.has(section.key);
  const capped = !expanded && rows.length > INVENTORY_ROW_CAP;
  const shown = capped ? rows.slice(0, INVENTORY_ROW_CAP) : rows;
  // A search opens whatever it matched; otherwise the reader decides what is open.
  const open = state.inventorySearch.trim() ? rows.length > 0 : state.inventoryOpenSections.has(section.key);
  const badge =
    rows.length === section.rows.length
      ? rows.length.toLocaleString()
      : `${rows.length.toLocaleString()} of ${section.rows.length.toLocaleString()}`;
  return `
    <article class="inventory-section" id="inventory-section-${escapeAttribute(section.key)}">
      <details data-inventory-section="${escapeAttribute(section.key)}"${open ? " open" : ""}>
        <summary class="inventory-section-head">
          <h3>${escapeHtml(section.title)}</h3>
          <span class="status-badge">${escapeHtml(badge)}</span>
        </summary>
        ${renderInventoryTable(section.headers, shown, section.tags)}
        ${
          capped
            ? `<button class="secondary-action inventory-show-all" type="button" data-inventory-expand="${escapeAttribute(section.key)}">Show all ${inventoryCount(rows.length, "row")}</button>`
            : ""
        }
      </details>
    </article>
  `;
}

// Cell text that is a placeholder, not a name, stays untagged.
const INVENTORY_PLACEHOLDERS = new Set(["N/A", "Unassigned", "Not mapped", "Any", "None", "No IP", "Not derived", "No members", "No peer", "Unknown", "Default", "Disabled", "Enabled"]);

function inventoryCell(cell, tag) {
  const text = String(cell ?? "");
  if (!tag || !text.trim() || INVENTORY_PLACEHOLDERS.has(text)) return escapeHtml(text);
  if (tag === "context" && relContexts().length < 2) return escapeHtml(text);
  if (typeof tag === "function") return tag(text);
  const [kind, list] = tag.split(":");
  const one = (value) => (INVENTORY_PLACEHOLDERS.has(value) ? escapeHtml(value) : kind === "endpoint" ? endpointTag(value) : entityTag(kind, value));
  if (!list) return one(text);
  const names = text.split(/,\s*/).filter(Boolean);
  const cap = 6;
  return `<div class="inv-tags">${names.slice(0, cap).map(one).join("")}${names.length > cap ? `<span class="rel-chip is-more" title="${escapeAttribute(names.slice(cap).join(", "))}">+${names.length - cap} more</span>` : ""}</div>`;
}

function renderInventoryTable(headers, rows, tags = []) {
  if (!rows.length) {
    return '<p class="muted-text">No records extracted.</p>';
  }

  return `
    <div class="table-scroll">
      <table>
        <thead>
          <tr>${headers.map((header) => `<th>${escapeHtml(header)}</th>`).join("")}</tr>
        </thead>
        <tbody>
          ${rows
            .map(
              (row) => `
                <tr>${row.map((cell, index) => `<td>${inventoryCell(cell, tags[index])}</td>`).join("")}</tr>
              `
            )
            .join("")}
        </tbody>
      </table>
    </div>
  `;
}

/** The rule an evidence location names, where the finding compares rules. */
function ruleNameForLocation(finding, location) {
  const relation = finding.rule_relation;
  if (!relation) {
    return "";
  }
  for (const side of [relation.earlier, relation.later]) {
    if (side && side.policy_id === location) {
      return `rule ${side.name}`;
    }
  }
  return "";
}

/**
 * "Rule A shadows rule B", side by side.
 *
 * The finding used to name only the rule that never matches; the one taking
 * its traffic was a sentence in the evidence with no line to open. Both are
 * shown here in fixed colours -- blue for the rule that is matched first,
 * amber for the one it hides -- and the same colours band them in the
 * configuration window.
 */
function renderRuleRelation(relation) {
  const conflict = relation.kind === "action-conflict";
  const sideCard = (side, other, role) => {
    const winner = role === "shadowing";
    const label = winner
      ? (conflict ? "Overrides \u2014 matched first" : "Shadowing \u2014 matched first")
      : (conflict ? "Overridden \u2014 never applied" : "Shadowed \u2014 never matched");
    const word = RULE_NUMBER_WORD[state.result?.vendor];
    const position = side.position
      ? `#${escapeHtml(side.position)} of ${escapeHtml(side.total)} in the list${word && side.sequence != null && side.sequence !== side.position ? ` \u00b7 ${word} ${escapeHtml(side.sequence)}` : ""}`
      : escapeHtml(ruleNumber(null, side.sequence));
    const jump = side.start_line
      ? ` \u00b7 <button type="button" class="proof-jump relation-proof" title="Show both rules here">line ${escapeHtml(side.start_line)}</button>`
      : "";
    return `<div class="rule-side rule-side-${role}">
      <span class="rule-side-label">${winner ? "A" : "B"} \u00b7 ${label}</span>
      <strong class="rule-side-name">${escapeHtml(side.name)}</strong>
      <small>${position} \u00b7 ${escapeHtml(side.action)}${jump}</small>
    </div>`;
  };
  const relationLabel = { same: "= same", inside: "\u2282 inside A", opposite: "\u2260 opposite" };
  const rows = (relation.fields || [])
    .map(
      (row) => `<tr class="rel-${escapeAttribute(row.relation)}">
        <th>${escapeHtml(row.field)}</th>
        <td class="rule-a">${escapeHtml(row.earlier)}</td>
        <td class="rule-b">${escapeHtml(row.later)}</td>
        <td><span class="rel-chip rel-chip-${escapeAttribute(row.relation)}">${escapeHtml(relationLabel[row.relation] || row.relation)}</span></td>
      </tr>`
    )
    .join("");
  const also = (relation.also_covered_by || []).length
    ? `<p class="rule-also">Also covered by: ${relation.also_covered_by.map(escapeHtml).join(", ")}</p>`
    : "";
  const serious = relation.verdict_kind === "conflict_permits";
  return `<div class="rule-relation verdict-${escapeAttribute(relation.verdict_kind)}">
    <div class="rule-pair">
      ${sideCard(relation.earlier, relation.later, "shadowing")}
      <span class="rule-pair-arrow" aria-hidden="true">\u2192</span>
      ${sideCard(relation.later, relation.earlier, "shadowed")}
    </div>
    <div class="rule-compare-wrap"><table class="rule-compare">
      <thead><tr><th>Field</th><th class="rule-a">A \u2014 ${escapeHtml(relation.earlier.name)}</th><th class="rule-b">B \u2014 ${escapeHtml(relation.later.name)}</th><th>Why</th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>
    <div class="relation-snippets" data-a-start="${escapeAttribute(relation.earlier.start_line || "")}" data-a-end="${escapeAttribute(relation.earlier.end_line || "")}" data-b-start="${escapeAttribute(relation.later.start_line || "")}" data-b-end="${escapeAttribute(relation.later.end_line || "")}"></div>
    ${also}
    <div class="rule-verdict${serious ? " rule-verdict-serious" : ""}">
      <strong>${serious ? "Verdict \u2014 security control not working:" : "Verdict:"}</strong> ${escapeHtml(relation.verdict)}
    </div>
  </div>`;
}

// ----- configuration shown in place ---------------------------------------

/**
 * The review's own configuration lines, or null.
 *
 * Line numbers are the backend's, counted on the file as uploaded -- the
 * editor's text, not the trimmed copy kept for reports. After a review is
 * loaded from history the editor may hold a different file, and quoting its
 * lines would show the wrong rule, so nothing is shown then.
 */
function reviewConfigLines() {
  const text = elements.configText?.value || "";
  if (!state.configText || text.trim() !== state.configText) return null;
  if (configView.snippetSource !== text) {
    configView.snippetSource = text;
    configView.snippetLines = text.split("\n");
  }
  return configView.snippetLines;
}

const SNIPPET_CONTEXT = 2;
const SNIPPET_MAX = 60;

function configSnippet({ line = null, start = null, end = null, role = "", label = "" }) {
  const lines = reviewConfigLines();
  if (!lines) {
    return `<div class="config-snippet snippet-missing">This review was loaded from history, so its configuration is not open. Load the file from Stored files to see these lines.</div>`;
  }
  const focus = line || start;
  let from = Math.max(1, (start || focus) - SNIPPET_CONTEXT);
  let to = Math.min(lines.length, (end || focus) + SNIPPET_CONTEXT);
  if (to - from + 1 > SNIPPET_MAX) {
    // A long block is cut around the line that proves the finding.
    from = Math.max(1, focus - Math.floor(SNIPPET_MAX / 2));
    to = Math.min(lines.length, from + SNIPPET_MAX - 1);
  }
  const rows = [];
  for (let n = from; n <= to; n += 1) {
    const inBlock = start && end && n >= start && n <= end;
    const cls = [n === line ? "hl" : "", inBlock ? "in-block" : ""].filter(Boolean).join(" ");
    rows.push(`<span class="sl ${cls}"><span class="ln">${n}</span><span class="lt">${escapeHtml(lines[n - 1] ?? "")}</span></span>`);
  }
  const full = `data-proof-line="${escapeAttribute(focus)}"${start && end ? ` data-proof-start="${escapeAttribute(start)}" data-proof-end="${escapeAttribute(end)}"` : ""}`;
  return `<div class="config-snippet${role ? ` snippet-${escapeAttribute(role)}` : ""}">
    <div class="snippet-head">
      <span>${label ? `${escapeHtml(label)} \u00b7 ` : ""}lines ${from}\u2013${to}</span>
      <span class="snippet-actions">
        <button type="button" class="link-button snippet-copy" data-copy-from="${start && end ? start : from}" data-copy-to="${start && end ? end : to}" title="${start && end ? "Copy the rule (context lines excluded)" : "Copy these lines"}">Copy</button>
        <button type="button" class="link-button open-full-config" ${full}>Open in full configuration</button>
      </span>
    </div>
    <pre>${rows.join("")}</pre>
  </div>`;
}

function toggleInlineProof(button) {
  const slot = button.closest("li")?.querySelector(".snippet-slot");
  if (!slot) return;
  if (slot.innerHTML) {
    slot.innerHTML = "";
    button.classList.remove("active");
    return;
  }
  const number = (value) => Number(value) || null;
  const role = button.dataset.inlineRole || "";
  slot.innerHTML = configSnippet({
    line: number(button.dataset.inlineLine),
    start: number(button.dataset.inlineStart),
    end: number(button.dataset.inlineEnd),
    role,
    label: role === "shadowing" ? "A \u2014 matched first" : role === "shadowed" ? "B \u2014 never matched" : "",
  });
  button.classList.add("active");
}

function toggleRelationSnippets(button) {
  const holder = button.closest(".rule-relation")?.querySelector(".relation-snippets");
  if (!holder) return;
  if (holder.innerHTML) {
    holder.innerHTML = "";
    return;
  }
  const n = (key) => Number(holder.dataset[key]) || null;
  holder.innerHTML =
    configSnippet({ start: n("aStart"), end: n("aEnd"), line: n("aStart"), role: "shadowing", label: "A \u2014 matched first" }) +
    configSnippet({ start: n("bStart"), end: n("bEnd"), line: n("bStart"), role: "shadowed", label: "B \u2014 never matched" });
}

async function copySnippet(button) {
  const lines = reviewConfigLines();
  if (!lines) return;
  const text = lines.slice(Number(button.dataset.copyFrom) - 1, Number(button.dataset.copyTo)).join("\n");
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy failed";
  }
  window.setTimeout(() => { button.textContent = "Copy"; }, 1500);
}

async function copyFindingLink(button) {
  try {
    await navigator.clipboard.writeText(location.href);
    button.textContent = "Link copied";
  } catch {
    button.textContent = "Copy failed";
  }
  window.setTimeout(() => { button.textContent = "Copy link"; }, 1500);
}

function renderList(items) {
  if (!items.length) {
    return "<p>None provided.</p>";
  }
  return `<ul>${items.map((item) => `<li>${item}</li>`).join("")}</ul>`;
}

function highestSeverity(findings) {
  const order = ["critical", "high", "medium", "low", "info"];
  const found = order.find((severity) => findings.some((finding) => finding.severity === severity));
  return found ? found[0].toUpperCase() + found.slice(1) : "None";
}

function formatVendor(vendor) {
  return vendor
    .split("_")
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join(" ");
}

function setStatus(message, isError) {
  elements.reviewStatus.textContent = message;
  elements.reviewStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setKnowledgeStatus(message, isError) {
  elements.knowledgeStatus.textContent = message;
  elements.knowledgeStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setFilesStatus(message, isError) {
  elements.filesStatus.textContent = message;
  elements.filesStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setRescanStatus(message, isError) {
  elements.rescanStatus.textContent = message;
  elements.rescanStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setRescanReportAvailability(available, item = null) {
  for (const button of [elements.rescanHtmlReportButton, elements.rescanDocxReportButton, elements.rescanPdfReportButton, elements.rescanXlsxReportButton]) {
    button.disabled = !available;
  }
  elements.rescanReportDescription.textContent = available
    ? `Latest rescan: ${item?.filename || state.reviewName || state.reviewId}. Download the original-scan versus latest-rescan report.`
    : "No completed rescan report is available yet.";
}

function setHistoryStatus(message, isError) {
  elements.historyStatus.textContent = message;
  elements.historyStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setAssistantStatus(message, isError) {
  elements.assistantStatus.textContent = message;
  elements.assistantStatus.style.color = isError ? "var(--red)" : "var(--muted)";
  elements.floatingAssistantStatus.textContent = message;
  elements.floatingAssistantStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function toggleFloatingAssistant(forceOpen) {
  const shouldOpen = forceOpen ?? elements.floatingAssistantWindow.classList.contains("hidden");
  elements.floatingAssistantWindow.classList.toggle("hidden", !shouldOpen);
  elements.floatingAssistantLauncher.setAttribute("aria-expanded", String(shouldOpen));
  document.body.classList.toggle("assistant-docked", shouldOpen && assistantLayout().mode === "docked");
  if (shouldOpen) {
    applyAssistantLayout();
    renderAssistantConversation();
    elements.floatingAssistantQuestion.focus();
  }
}

function clearAssistantConversation() {
  elements.assistantMessages.innerHTML = "";
  saveAssistantConversation([]);
  renderAssistantConversation();
  setAssistantStatus("", false);
}

function expireSession() {
  localStorage.removeItem("frrToken");
  localStorage.removeItem("frrUser");
  localStorage.removeItem("frrRole");
  localStorage.removeItem("frrName");
  state.token = "";
  state.user = "";
  state.name = "";
  showLogin();
  elements.loginError.textContent = "Session expired. Sign in again.";
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function escapeAttribute(value) {
  return escapeHtml(value).replaceAll("`", "&#096;");
}

function formatBytes(bytes) {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function formatDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString();
}

elements.loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  elements.loginError.textContent = "";
  try {
    await login(elements.email.value, elements.password.value);
    showWorkspace();
  } catch (error) {
    elements.loginError.textContent = error.message;
  }
});

elements.logoutButton.addEventListener("click", () => {
  localStorage.removeItem("frrToken");
  localStorage.removeItem("frrUser");
  localStorage.removeItem("frrRole");
  localStorage.removeItem("frrName");
  state.token = "";
  state.user = "";
  state.role = "admin";
  state.name = "";
  showLogin();
});

if (elements.userCreateForm) {
  elements.userCreateForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setUserStatus("", false);
    const response = await fetch("/api/v1/users", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        email: elements.newUserEmail.value.trim(),
        name: elements.newUserName.value.trim(),
        role: elements.newUserRole.value,
        password: elements.newUserPassword.value,
        organisation: elements.newUserOrganisation?.value.trim() || "",
      }),
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      const message = detail.detail;
      setUserStatus(
        typeof message === "string" ? message : "The account could not be created.",
        true
      );
      return;
    }
    const created = await response.json();
    elements.userCreateForm.reset();
    setUserStatus(`${created.email} added as ${ROLE_LABELS[created.role] || created.role}.`, false);
    await loadUsers();
  });
}

document.addEventListener("change", (event) => {
  const select = event.target.closest(".user-role-select");
  if (!select) {
    return;
  }
  patchUser(select.dataset.userId, { role: select.value }, "Role updated.");
});

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-user-action]");
  if (!button) {
    return;
  }
  const userId = button.dataset.userId;
  const user = state.users.find((candidate) => candidate.id === userId);
  if (!user) {
    return;
  }
  const action = button.dataset.userAction;
  if (action === "toggle") {
    await patchUser(
      userId,
      { active: !user.active },
      `${user.email} ${user.active ? "disabled" : "enabled"}.`
    );
    return;
  }
  if (action === "password") {
    const password = window.prompt(`New password for ${user.email} (at least 8 characters)`);
    if (!password) {
      return;
    }
    await patchUser(userId, { password }, `Password reset for ${user.email}.`);
    return;
  }
  if (action === "delete") {
    if (!window.confirm(`Delete ${user.email}? Their stored reviews and reports stay on disk.`)) {
      return;
    }
    const response = await fetch(`/api/v1/users/${encodeURIComponent(userId)}`, {
      method: "DELETE",
      headers: authHeaders(),
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      setUserStatus(detail.detail || "The account could not be deleted.", true);
      return;
    }
    setUserStatus(`${user.email} deleted.`, false);
    await loadUsers();
  }
});

elements.configFile.addEventListener("change", async () => {
  const file = elements.configFile.files[0];
  if (!file) {
    return;
  }
  elements.fileName.textContent = file.name;
  elements.configText.value = await file.text();
  configTextChanged(file.name);
});

elements.checklistFile.addEventListener("change", () => {
  const file = elements.checklistFile.files[0];
  elements.checklistFileName.textContent = file ? file.name : "No checklist file selected";
});

elements.reviewButton.addEventListener("click", runReview);
elements.createFolderButton.addEventListener("click", createStorageFolder);
document.querySelectorAll("[data-workspace-tab]").forEach((button) => {
  button.addEventListener("click", () => switchWorkspaceTab(button.dataset.workspaceTab));
});
elements.sampleButton.addEventListener("click", () => {
  elements.configText.value = sampleConfig;
  configTextChanged("Sample Cisco ASA configuration");
  elements.fileName.textContent = "Sample Cisco ASA configuration";
  if (!elements.reviewName.value.trim()) {
    elements.reviewName.value = "Sample Cisco ASA review";
  }
});
elements.findingsTabButton.addEventListener("click", () => switchResultTab("findings"));
elements.ruleReviewTabButton?.addEventListener("click", () => switchResultTab("review"));
elements.inventoryTabButton.addEventListener("click", () => switchResultTab("inventory"));

elements.inventoryContextFilter.addEventListener("change", (event) => {
  state.inventoryContext = event.target.value;
  paintInventory();
});

elements.inventorySearch.addEventListener("input", (event) => {
  state.inventorySearch = event.target.value;
  paintInventory();
});

elements.inventorySectionJump.addEventListener("change", (event) => {
  const key = event.target.value;
  event.target.value = "";
  openInventorySection(key);
});

elements.inventoryDownloadButton.addEventListener("click", downloadInventoryCsv);

// `toggle` does not bubble, so the open/closed set is tracked in the capture phase.
elements.inventoryList.addEventListener(
  "toggle",
  (event) => {
    const key = event.target.dataset?.inventorySection;
    if (!key) {
      return;
    }
    if (event.target.open) {
      state.inventoryOpenSections.add(key);
    } else {
      state.inventoryOpenSections.delete(key);
    }
  },
  true
);

elements.inventoryList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-inventory-expand]");
  if (!button) {
    return;
  }
  state.inventoryExpandedSections.add(button.dataset.inventoryExpand);
  paintInventory();
});

elements.inventorySummary.addEventListener("click", (event) => {
  const tile = event.target.closest("[data-inventory-jump]");
  if (tile) {
    openInventorySection(tile.dataset.inventoryJump);
  }
});
elements.coverageTabButton.addEventListener("click", () => switchResultTab("coverage"));
elements.checklistTabButton.addEventListener("click", () => switchResultTab("checklist"));
elements.complianceTabButton.addEventListener("click", () => switchResultTab("compliance"));
elements.assistantTabButton.addEventListener("click", () => switchResultTab("assistant"));
elements.askAssistantButton.addEventListener("click", () => askAssistant());
elements.clearAssistantButton.addEventListener("click", clearAssistantConversation);
document.querySelectorAll("[data-assistant-question]").forEach((button) => {
  button.addEventListener("click", () => askAssistant(button.dataset.assistantQuestion));
});
elements.closeFloatingAssistant.addEventListener("click", () => toggleFloatingAssistant(false));
elements.askFloatingAssistantButton.addEventListener("click", () => askAssistant("", "floating"));
elements.clearFloatingAssistantButton.addEventListener("click", clearAssistantConversation);
function explainFindingWithAi(event) {
  const button = event.target.closest("[data-ai-finding]");
  if (!button) {
    return;
  }
  toggleFloatingAssistant(true);
  askAssistant("Explain this finding: why it matters, its impact, and how to fix it.", "floating", state.panelFindingId || null);
}
elements.findingsList.addEventListener("click", explainFindingWithAi);
// The button lives in the finding panel, which is outside the list: without
// this it did nothing.
elements.findingPanel.addEventListener("click", explainFindingWithAi);
elements.findingPanel.addEventListener("click", explainFindingWithAi);

// ----- register and panel interaction ----------------------------------------
elements.findingsList.addEventListener("click", (event) => {
  if (event.target.closest("a, .proof-jump, summary, details.scoring-logic")) return;
  const view = event.target.closest("[data-finding-view]");
  if (view) {
    state.findingView = view.dataset.findingView;
    state.findingLimit = FINDING_PAGE;
    renderFilteredFindings();
    return;
  }
  const sort = event.target.closest("[data-sort]");
  if (sort) {
    const key = sort.dataset.sort;
    state.findingSort =
      state.findingSort.key === key
        ? { key, dir: state.findingSort.dir === "desc" ? "asc" : "desc" }
        : { key, dir: "desc" };
    renderFilteredFindings();
    return;
  }
  if (event.target.closest("[data-register-more]")) {
    state.findingLimit += FINDING_PAGE;
    renderFilteredFindings();
    return;
  }
  const more = event.target.closest("[data-expand-more]");
  if (more) {
    const key = more.dataset.expandMore;
    state.expandedLimits[key] = (state.expandedLimits[key] || FINDING_PAGE) + FINDING_PAGE;
    renderFilteredFindings();
    return;
  }
  const toggle = event.target.closest("[data-toggle-control]");
  if (toggle) {
    const key = toggle.dataset.toggleControl;
    if (state.expandedControls.has(key)) state.expandedControls.delete(key);
    else state.expandedControls.add(key);
    renderFilteredFindings();
    return;
  }
  const row = event.target.closest("[data-open-finding]");
  if (row) openFindingPanel(row.dataset.openFinding, { order: row.dataset.order });
});
elements.findingsList.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const row = event.target.closest("[data-open-finding], [data-toggle-control]");
  if (!row || event.target !== row) return;
  event.preventDefault();
  row.click();
});
elements.findingPanel.addEventListener("click", (event) => {
  const inline = event.target.closest(".inline-proof");
  if (inline) return toggleInlineProof(inline);
  const pair = event.target.closest(".relation-proof");
  if (pair) return toggleRelationSnippets(pair);
  const copy = event.target.closest(".snippet-copy");
  if (copy) return copySnippet(copy);
  const link = event.target.closest(".panel-copy-link");
  if (link) return copyFindingLink(link);
  if (event.target.closest(".panel-close")) return closeFindingPanel();
  if (event.target.closest(".panel-prev")) return stepFindingPanel(-1);
  if (event.target.closest(".panel-next")) return stepFindingPanel(1);
  const tab = event.target.closest("[data-panel-tab]") || event.target.closest("[data-panel-goto]");
  if (tab) {
    state.panelTab = tab.dataset.panelTab || tab.dataset.panelGoto;
    paintFindingPanel();
  }
});
elements.findingPanelBackdrop.addEventListener("click", closeFindingPanel);
document.addEventListener("keydown", (event) => {
  if (elements.findingPanel.classList.contains("hidden")) return;
  if (event.key === "Escape") {
    closeFindingPanel();
    return;
  }
  // Arrow keys step through findings, except while typing notes.
  if (event.target.closest("input, textarea, select")) return;
  if (event.key === "ArrowLeft") stepFindingPanel(-1);
  if (event.key === "ArrowRight") stepFindingPanel(1);
});
// A proof line opens the configuration window, which the panel would cover.
document.addEventListener("click", (event) => {
  if (event.target.closest("#findingPanel [data-proof-line]")) closeFindingPanel();
}, true);
elements.findingFirewallFilter.addEventListener("change", () => {
  state.findingFirewall = elements.findingFirewallFilter.value;
  state.findingLimit = FINDING_PAGE;
  renderFilteredFindings();
});
elements.findingClearFilters.addEventListener("click", () => {
  resetFindingFilters();
  state.findingView = "control";
  renderFilteredFindings();
});
window.addEventListener("hashchange", openFindingFromHash);

/** `#finding=<id>` opens that finding once a review is on screen. */
function openFindingFromHash() {
  const match = location.hash.match(/^#finding=(.+)$/);
  if (!match || !state.result) return;
  const id = decodeURIComponent(match[1]);
  if (findingById(id) && state.panelFindingId !== id) {
    switchWorkspaceTab("results");
    switchResultTab("findings");
    openFindingPanel(id);
  }
}
elements.floatingAssistantQuestion.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    askAssistant("", "floating");
  }
});
elements.floatingAssistantQuestion.addEventListener("input", autoGrowComposer);
document.querySelectorAll("[data-floating-question]").forEach((button) => {
  button.addEventListener("click", () => askAssistant(button.dataset.floatingQuestion, "floating"));
});
elements.htmlReportButton.addEventListener("click", () => generateReport("html"));
elements.docxReportButton.addEventListener("click", () => generateReport("docx"));
elements.xlsxReportButton.addEventListener("click", () => generateReport("xlsx"));
elements.pdfReportButton.addEventListener("click", () => generateReport("pdf"));
elements.reportStoredDownloadButton.addEventListener("click", () => {
  if (state.lastReport?.id) {
    downloadStoredFile(state.lastReport.id);
  }
});
elements.reportStoredFilesButton.addEventListener("click", () => switchWorkspaceTab("stored"));
elements.findingSeverityFilter.addEventListener("change", () => {
  state.findingSeverity = elements.findingSeverityFilter.value;
  elements.findingJumpSelect.value = "";
  renderFilteredFindings();
});
elements.findingStatusFilter.addEventListener("change", () => {
  state.findingStatus = elements.findingStatusFilter.value;
  elements.findingJumpSelect.value = "";
  renderFilteredFindings();
});
elements.findingSearch.addEventListener("input", () => {
  state.findingSearch = elements.findingSearch.value;
  elements.findingJumpSelect.value = "";
  renderFilteredFindings();
});
async function saveManualValidation(event) {
  const button = event.target.closest(".manual-save");
  if (!button || !state.reviewId) return;
  const id = button.dataset.taskId;
  const card = button.closest(".manual-task-box");
  const status = card.querySelector(`[data-task-id="${CSS.escape(id)}"].manual-status-select`).value;
  const notes = card.querySelector(".manual-notes").value;
  const evidence = card.querySelector(".manual-evidence").value;
  const response = await fetch(`/api/v1/reviews/${encodeURIComponent(state.reviewId)}/manual-validation/${encodeURIComponent(id)}`, {method: "PATCH", headers: { ...authHeaders(), "Content-Type": "application/json" }, body: JSON.stringify({status, assessor_notes: notes, evidence_record: evidence})});
  if (!response.ok) { setStatus("Could not save manual validation.", true); return; }
  const record = await response.json();
  const openId = state.panelFindingId;
  state.result = record.result;
  renderResult();
  if (openId) openFindingPanel(openId, { tab: "validation" });
  setStatus("Manual validation saved.", false);
}
elements.findingsList.addEventListener("click", saveManualValidation);
elements.findingPanel.addEventListener("click", saveManualValidation);
elements.findingJumpSelect.addEventListener("change", () => {
  if (elements.findingJumpSelect.value === "") {
    renderFilteredFindings();
    return;
  }
  jumpToFinding(elements.findingJumpSelect.value);
});
elements.scanKnowledgeButton.addEventListener("click", scanKnowledgeSources);
elements.scanMarketplaceButton.addEventListener("click", scanBenchmarkMarketplace);
elements.scanVulnerabilityMarketplaceButton.addEventListener("click", scanVulnerabilityMarketplace);
elements.refreshFilesButton.addEventListener("click", loadStoredFiles);
elements.refreshRescanFilesButton.addEventListener("click", () => loadReviewHistory(true));
elements.rescanConfigFile.addEventListener("change", () => {
  const file = elements.rescanConfigFile.files[0];
  elements.rescanFileName.textContent = file ? file.name : "No new file selected";
});
elements.runRescanButton.addEventListener("click", runRescan);
elements.rescanHtmlReportButton.addEventListener("click", () => generateReport("html", true));
elements.rescanDocxReportButton.addEventListener("click", () => generateReport("docx", true));
elements.rescanXlsxReportButton.addEventListener("click", () => generateReport("xlsx", true));
elements.rescanPdfReportButton.addEventListener("click", () => generateReport("pdf", true));
elements.refreshHistoryButton.addEventListener("click", loadReviewHistory);
elements.clearHistoryButton.addEventListener("click", clearReviewHistory);
elements.selectAllFilesButton.addEventListener("click", () => setStoredFileSelection(true));
elements.clearFileSelectionButton.addEventListener("click", () => setStoredFileSelection(false));
elements.deleteSelectedFilesButton.addEventListener("click", deleteSelectedStoredFiles);
elements.reviewHistoryList.addEventListener("click", (event) => {
  const loadButton = event.target.closest("[data-load-review]");
  if (loadButton) {
    loadReviewRecord(loadButton.dataset.loadReview);
    return;
  }
  const deleteButton = event.target.closest("[data-delete-review]");
  if (deleteButton) {
    deleteReviewRecord(deleteButton.dataset.deleteReview);
  }
});
elements.storedFilesSearch.addEventListener("input", (event) => {
  state.storedFilesSearch = event.target.value;
  state.storedFilesShowAll = false;
  paintStoredFiles();
});

elements.storedFilesList.addEventListener("click", (event) => {
  if (event.target.closest("#storedFilesShowAll")) {
    state.storedFilesShowAll = true;
    paintStoredFiles();
    return;
  }
  const loadButton = event.target.closest("[data-load-file]");
  if (loadButton) {
    loadStoredFileIntoEditor(loadButton.dataset.loadFile);
    return;
  }
  const downloadButton = event.target.closest("[data-download-file]");
  if (downloadButton) {
    downloadStoredFile(downloadButton.dataset.downloadFile);
    return;
  }
  const deleteButton = event.target.closest("[data-delete-file]");
  if (!deleteButton) {
    return;
  }
  deleteStoredFile(deleteButton.dataset.deleteFile);
});
elements.knowledgeUpdatesList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-knowledge-action]");
  if (!button) {
    return;
  }
  decideKnowledgeUpdate(button.dataset.updateId, button.dataset.knowledgeAction);
});
elements.benchmarkMarketplaceList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-marketplace-action]");
  if (!button) {
    return;
  }
  decideBenchmarkMarketplaceItem(button.dataset.marketplaceId, button.dataset.marketplaceAction);
});
elements.vulnerabilityMarketplaceList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-vulnerability-action]");
  if (!button) {
    return;
  }
  decideVulnerabilityMarketplaceItem(button.dataset.vulnerabilityId, button.dataset.vulnerabilityAction);
});

// The window starts empty, and nothing had painted it yet: the gutter drew a
// column numbering nothing beside a blank rectangle.
configTextChanged("");

if (state.token) {
  showWorkspace();
} else {
  showLogin();
}
