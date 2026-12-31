"use strict";

const roles = {
  "sgw-c": "Serving gateway control plane",
  "sgw-u": "Serving gateway user plane",
  "pgw-c": "Packet gateway control plane",
  "pgw-u": "Packet gateway user plane"
};
const titles = {overview: "Gateway overview", monitoring: "Monitoring", configuration: "Configuration"};
const byId = id => document.getElementById(id);
const content = byId("content");
let session = null;
let page = "overview";
let role = "sgw-c";
let statuses = null;
let receivedAt = null;
let fetchingStatus = false;
let sessionVersion = 0;
let configVersion = 0;
let editor = null;
let saving = false;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function button(text, id, handler, className) {
  const node = element("button", text, className);
  node.type = "button";
  if (id) node.id = id;
  node.addEventListener("click", handler);
  return node;
}
function message(id, text = "", level = "") {
  const node = byId(id);
  node.textContent = text;
  node.className = "message" + (level ? " " + level : "");
  node.hidden = !text;
}
function safeEndpoint(value) {
  if (!value) return "";
  try {
    const url = new URL(value.includes("://") ? value : "http://" + value);
    return url.host;
  } catch { return ""; }
}
function timestamp(value) {
  if (!value) return "Not observed";
  const time = new Date(value);
  return Number.isNaN(+time) ? "Not observed" : time.toLocaleTimeString();
}
function safeField(key) {
  return key && !/(?:password|secret|private.?key|credential|token|passphrase|pre.?shared|auth.?key|key.?material)/i.test(key);
}
function roleBadge(row) {
  if (!row) return element("span", "No observation", "badge");
  if (!row.reachable) return element("span", "Unreachable", "badge bad");
  return row.healthy ? element("span", "Healthy", "badge good") : element("span", "Degraded", "badge warn");
}
function metrics(row) {
  return Array.isArray(row?.metrics) ? row.metrics.filter(m => typeof m?.label === "string" && safeField(m.label) && m.value != null) : [];
}
function metricList(items, className) {
  const list = element("dl", undefined, className);
  for (const {label, value} of items) {
    const pair = element("div");
    pair.append(element("dt", label), element("dd", String(value)));
    list.append(pair);
  }
  return list;
}
function confirmAction(title, text, yes) {
  const dialog = byId("confirm-action");
  if (dialog.open) return Promise.resolve(false);
  byId("confirm-heading").textContent = title;
  byId("confirm-body").textContent = text;
  byId("confirm-yes").textContent = yes;
  dialog.returnValue = "";
  return new Promise(resolve => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), {once: true});
    dialog.showModal();
  });
}

async function api(path, method = "GET", body) {
  const version = sessionVersion;
  const headers = {Accept: "application/json"};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && session?.csrf) headers["X-CSRF-Token"] = session.csrf;
  const response = await fetch("/api" + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin", cache: "no-store"
  });
  const text = await response.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; }
  catch { data = null; }
  if (!response.ok || data === null) {
    const err = new Error(typeof data?.error === "string" ? data.error : "Request failed (HTTP " + response.status + ").");
    err.status = response.status;
    if (response.status === 401 && session && version === sessionVersion) showLogin("Session expired. Sign in again.");
    throw err;
  }
  return data;
}
function showLogin(text = "") {
  session = null;
  sessionVersion++;
  configVersion++;
  editor = null;
  statuses = null;
  receivedAt = null;
  fetchingStatus = false;
  saving = false;
  if (byId("confirm-action").open) byId("confirm-action").close("cancel");
  content.replaceChildren();
  byId("loading").hidden = true;
  byId("login-panel").hidden = false;
  byId("workspace").hidden = byId("main-nav").hidden = byId("logout").hidden = true;
  byId("password").value = "";
  message("login-error", text, "error");
  byId("password").focus();
}
async function openSession() {
  const data = await api("/session");
  if (!data.authenticated) { showLogin(); return; }
  sessionVersion++;
  session = data;
  page = "overview";
  role = "sgw-c";
  byId("login-panel").hidden = byId("loading").hidden = true;
  byId("workspace").hidden = byId("main-nav").hidden = byId("logout").hidden = false;
  renderPage();
  await refreshStatus();
}
byId("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  const submit = event.currentTarget.querySelector("button");
  submit.disabled = true;
  message("login-error");
  try {
    await api("/login", "POST", {password: byId("password").value});
    byId("password").value = "";
    await openSession();
    if (session) byId("main").focus();
  } catch (err) {
    message("login-error", err.message, "error");
    byId("password").focus();
  } finally { submit.disabled = false; }
});
byId("logout").addEventListener("click", async () => {
  if (!await leaveEditor()) return;
  try { await api("/logout", "POST", {}); showLogin(); }
  catch (err) { if (session) message("notice", err.message, "error"); }
});

async function leaveEditor() {
  if (saving) { message("notice", "Wait for the current configuration request to finish."); return false; }
  return !editor?.dirty || await confirmAction("Discard unsaved changes?", "Your edits to " + role.toUpperCase() + " will be lost.", "Discard changes");
}
async function navigate(next, selected = role) {
  if (next === page && selected === role) return;
  if (!await leaveEditor() || !session) return;
  configVersion++;
  editor = null;
  page = next;
  role = selected;
  renderPage();
  if (page === "configuration") await loadConfig();
  else await refreshStatus();
}
for (const key of Object.keys(titles)) byId("nav-" + key).addEventListener("click", () => navigate(key));
function renderPage() {
  message("notice");
  byId("page-title").textContent = titles[page];
  byId("status-actions").hidden = page === "configuration";
  for (const key of Object.keys(titles)) {
    const nav = byId("nav-" + key);
    if (key === page) nav.setAttribute("aria-current", "page"); else nav.removeAttribute("aria-current");
  }
  if (page === "configuration") content.replaceChildren(roleSelector(), element("p", "Loading configuration…", "muted"));
  else renderStatus();
}
function roleSelector() {
  const nav = element("div", undefined, "role-nav");
  nav.setAttribute("role", "group");
  nav.setAttribute("aria-label", "Gateway role");
  for (const key of Object.keys(roles)) {
    const b = button(key.toUpperCase(), "", () => navigate(page, key));
    b.dataset.role = key;
    if (key === role) b.setAttribute("aria-current", "true");
    nav.append(b);
  }
  return nav;
}
async function refreshStatus() {
  if (!session || fetchingStatus || page === "configuration") return;
  const version = sessionVersion;
  fetchingStatus = true;
  byId("refresh-status").disabled = true;
  try {
    const data = await api("/status");
    if (!Array.isArray(data.roles)) throw new Error("Status response is missing the gateway roles.");
    if (sessionVersion !== version) return;
    statuses = Object.fromEntries(data.roles.filter(r => r && Object.hasOwn(roles, r.role)).map(r => [r.role, r]));
    receivedAt = new Date();
    if (page !== "configuration") { message("notice"); renderStatus(); }
  } catch (err) {
    if (sessionVersion === version && page !== "configuration") {
      message("notice", "Status refresh failed. " + err.message + (receivedAt ? " Showing the last observation." : ""), "error");
    }
  } finally {
    if (sessionVersion === version) { fetchingStatus = false; byId("refresh-status").disabled = false; }
  }
}
byId("refresh-status").addEventListener("click", refreshStatus);
byId("refresh-auto").addEventListener("change", () => { if (byId("refresh-auto").checked) refreshStatus(); });
window.setInterval(() => {
  if (!document.hidden && byId("refresh-auto").checked && !byId("confirm-action").open) refreshStatus();
}, 10000);
function renderStatus() {
  // Preserve keyboard position across a background refresh.
  const active = document.activeElement?.dataset;
  const focusSelector = active?.openRole ? '[data-open-role="' + active.openRole + '"]'
    : active?.role ? '[data-role="' + active.role + '"]' : null;
  if (page === "overview") renderOverview(); else renderMonitoring();
  if (focusSelector) content.querySelector(focusSelector)?.focus({preventScroll:true});
}
function renderOverview() {
  const summary = element("section", undefined, "summary");
  const heading = element("div");
  const healthy = Object.values(statuses || {}).filter(r => r.reachable && r.healthy).length;
  heading.append(element("div", "Role health", "eyebrow"), element("strong", statuses ? healthy + " of 4 roles healthy" : "Waiting for observation"));
  summary.append(heading, element("span", receivedAt ? "Last updated " + timestamp(receivedAt) : "Awaiting first refresh", "meta"));
  const grid = element("div", undefined, "grid");
  for (const [key, description] of Object.entries(roles)) {
    const row = statuses?.[key];
    const card = element("article", undefined, "role-card");
    const head = element("div", undefined, "card-head");
    const title = element("div");
    title.append(element("h3", key.toUpperCase(), "role-name"), element("p", description, "card-description"));
    head.append(title, roleBadge(row));
    card.append(head);
    const data = metrics(row);
    if (data.length) {
      const main = data.filter(m => /session|tunnel|traffic|packet|byte|bearer/i.test(m.label));
      card.append(metricList((main.length ? main : data).slice(0, 3), "stat-grid"));
    } else card.append(element("p", row?.reachable ? "No metrics reported." : "Metrics unavailable.", "empty"));
    const footer = element("div", undefined, "card-footer");
    footer.append(element("span", safeEndpoint(row?.endpoint), "meta"));
    const open = button("View details", "", () => navigate("monitoring", key), "text-button");
    open.dataset.openRole = key;
    open.setAttribute("aria-label", "View " + key.toUpperCase() + " details");
    footer.append(open);
    card.append(footer);
    grid.append(card);
  }
  const section = element("div", undefined, "section-head");
  section.append(element("h2", "Gateway roles"));
  content.replaceChildren(summary, section, grid);
}
function renderMonitoring() {
  const row = statuses?.[role];
  const grid = element("div", undefined, "monitor-grid");
  const panel = element("section", undefined, "panel");
  const head = element("div", undefined, "panel-head");
  head.append(element("h2", role.toUpperCase() + " metrics"), roleBadge(row));
  const status = element("div", undefined, "status-line");
  const address = safeEndpoint(row?.endpoint);
  status.append(element("span", address ? "Saved management endpoint: " + address : "Saved endpoint unavailable"), element("span", timestamp(row?.observedAt)));
  panel.append(head, status);
  if (row?.error) panel.append(element("p", row.error, "message warn"));
  else if (row?.status) panel.append(element("p", "Status: " + row.status, "muted"));
  const data = metrics(row);
  panel.append(data.length ? metricList(data, "metric-list") : element("p", "No metrics reported for this role.", "empty"));
  const log = element("section", undefined, "panel");
  log.append(element("h2", "Recent events"));
  const events = Array.isArray(row?.events) ? row.events : [];
  for (const item of events) {
    const text = typeof item === "string" ? item : item?.message ?? item?.summary ?? item?.text;
    if (!text) continue;
    const line = element("div", undefined, "event");
    if (typeof item === "object" && (item.time || item.at || item.timestamp)) {
      line.append(element("span", timestamp(item.time || item.at || item.timestamp), "meta"));
    }
    line.append(element("span", String(text)));
    log.append(line);
  }
  if (log.childElementCount === 1) log.append(element("p", "No recent events reported.", "empty"));
  grid.append(panel, log);
  content.replaceChildren(roleSelector(), grid);
}

async function loadConfig() {
  const version = ++configVersion;
  editor = null;
  content.replaceChildren(roleSelector(), element("p", "Loading configuration…", "muted"));
  try {
    const data = await api("/config/" + role);
    if (version !== configVersion || !session) return;
    showEditor(data);
  } catch (err) {
    if (version !== configVersion || !session) return;
    message("notice", "Could not load configuration. " + err.message, "error");
    content.replaceChildren(roleSelector(), button("Retry", "reload-config", loadConfig));
  }
}
function valuesFor(fields, inputs) {
  return Object.fromEntries(fields.map(f => {
    const text = inputs.get(f.key).value;
    let value = text;
    if (f.type === "list") value = text.split(/\r?\n/).map(v => v.trim()).filter(Boolean);
    if (f.type === "number") value = text.trim() ? Number(text) : null;
    return [f.key, value];
  }));
}
function showEditor(data) {
  if (data.role !== role || !data.revision || !Array.isArray(data.fields)) throw new Error("Invalid configuration response.");
  const fields = data.fields.filter(f => safeField(f?.key) && ["text","number","list"].includes(f.type));
  const form = element("form", undefined, "panel form-panel");
  form.id = "config-form";
  const head = element("div", undefined, "panel-head");
  head.append(element("h2", role.toUpperCase() + " settings"));
  const change = element("span", "Saved configuration", "meta");
  change.id = "edit-status";
  head.append(change);
  form.append(head);
  const grid = element("div", undefined, "form-grid");
  const inputs = new Map();
  for (const [index, f] of fields.entries()) {
    const field = element("div", undefined, "field");
    const label = element("label", f.label || f.key);
    const input = element(f.type === "list" ? "textarea" : "input");
    input.id = "config-field-" + index;
    input.name = f.key;
    input.dataset.field = f.key;
    label.htmlFor = input.id;
    if (f.type === "number") {
      input.type = "number";
      input.min = "0";
      input.max = String(Number.MAX_SAFE_INTEGER);
      input.step = "1";
      input.required = true;
    }
    if (f.type === "list") {
      input.rows = 3;
      input.value = Array.isArray(f.value) ? f.value.join("\n") : String(f.value ?? "");
    } else input.value = f.value ?? "";
    input.spellcheck = false;
    inputs.set(f.key, input);
    field.append(label, input);
    const helpText = [f.description, f.type === "list" ? "Enter one value per line." : ""].filter(Boolean).join(" ");
    if (helpText) {
      const help = element("span", helpText, "help");
      help.id = input.id + "-help";
      field.append(help);
      input.setAttribute("aria-describedby", help.id);
    }
    grid.append(field);
  }
  editor = {revision:data.revision, fields, inputs, dirty:false, conflict:false,
    original:JSON.stringify(valuesFor(fields, inputs))};
  const row = element("div", undefined, "form-actions");
  const buttons = element("div", undefined, "actions");
  buttons.append(button("Validate", "validate-config", () => writeConfig(false)), button("Save configuration", "save-config", () => writeConfig(true), "primary"));
  row.append(buttons);
  if (session.canRestart) row.append(button("Restart " + role.toUpperCase(), "restart-role", restartRole, "restart"));
  form.append(grid, row);
  form.addEventListener("submit", event => {event.preventDefault(); writeConfig(false);});
  form.addEventListener("input", () => {
    editor.dirty = JSON.stringify(valuesFor(fields, inputs)) !== editor.original;
    change.textContent = editor.dirty ? "Unsaved changes" : "Saved configuration";
    if (!editor.conflict) message("notice");
    updateEditor();
  });
  content.replaceChildren(roleSelector(), form);
  updateEditor();
}
function updateEditor() {
  if (!editor) return;
  const disabled = saving || editor.conflict;
  byId("save-config").disabled = disabled || !editor.dirty;
  byId("validate-config").disabled = disabled;
  if (byId("restart-role")) byId("restart-role").disabled = disabled || editor.dirty;
  for (const input of editor.inputs.values()) input.disabled = saving;
}
function configError(err) {
  if (err.status === 409 || err.status === 412) {
    editor.conflict = true;
    message("notice", "Another change was saved. Your edits are still displayed. Reload the current settings before making a new change.", "warn");
    byId("notice").append(" ", button("Reload settings", "reload-config", async () => {
      if (!await leaveEditor()) return;
      message("notice");
      await loadConfig();
    }));
  } else message("notice", err.message, "error");
}
async function writeConfig(save) {
  if (!editor || saving || editor.conflict || !byId("config-form").reportValidity()) return;
  const version = configVersion;
  const values = valuesFor(editor.fields, editor.inputs);
  saving = true;
  updateEditor();
  try {
    const data = await api("/config/" + role + (save ? "" : "/validate"), save ? "PUT" : "POST",
      {revision:editor.revision, values});
    if (version !== configVersion) return;
    if (save) showEditor(data);
    message("notice", !save ? "Configuration is valid."
      : session?.canRestart ? "Configuration saved. Restart " + role.toUpperCase() + " to apply the saved settings."
      : "Configuration saved, but not in use yet. Restart " + role.toUpperCase() + ", or run on the gateway: sudo hyperion-gateway apply");
  } catch (err) {
    if (version === configVersion && editor) configError(err);
  } finally { if (version === configVersion) { saving = false; updateEditor(); } }
}
async function restartRole() {
  if (!session?.canRestart || !editor || saving || editor.conflict || editor.dirty) return;
  const version = configVersion;
  const selected = role, revision = editor.revision;
  const yes = await confirmAction("Restart " + selected.toUpperCase() + "?",
    "This restarts the selected service with its saved configuration. Active sessions may be interrupted.", "Restart " + selected.toUpperCase());
  if (!yes || version !== configVersion || !session) return;
  saving = true;
  updateEditor();
  try {
    const result = await api("/restart/" + selected, "POST", {revision});
    if (version === configVersion) message("notice", result.message || "Restart requested for " + selected.toUpperCase() + ".");
  } catch (err) { if (version === configVersion && editor) configError(err); }
  finally { if (version === configVersion) { saving = false; updateEditor(); } }
}
window.addEventListener("beforeunload", event => {
  if (editor?.dirty) { event.preventDefault(); event.returnValue = ""; }
});
openSession().catch(err => showLogin("Could not open the console session. " + err.message));
