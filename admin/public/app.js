const authView = document.querySelector("#auth-view");
const dashboard = document.querySelector("#dashboard");
const authForm = document.querySelector("#auth-form");
const authTitle = document.querySelector("#auth-title");
const authCopy = document.querySelector("#auth-copy");
const authSubmit = document.querySelector("#auth-submit");
const authError = document.querySelector("#auth-error");
const mappingDialog = document.querySelector("#mapping-dialog");
const mappingForm = document.querySelector("#mapping-form");
const mappingError = document.querySelector("#mapping-error");
const groupSelect = document.querySelector("#group-select");
const channelSelect = document.querySelector("#channel-select");
const mappingList = document.querySelector("#mapping-list");
const loading = document.querySelector("#loading");
const empty = document.querySelector("#empty");
const stateError = document.querySelector("#state-error");
const stateErrorCopy = document.querySelector("#state-error-copy");

const logView = document.querySelector("#log-view");
const logEmpty = document.querySelector("#log-empty");
const logStatus = document.querySelector("#logs-status");
const logLevel = document.querySelector("#log-level");
const logSearch = document.querySelector("#log-search");
const logPause = document.querySelector("#log-pause");

const LOG_LEVELS = ["debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"];
const LOG_LINE = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\.\d{3} \[(\w+)\] ?(.*)$/;
const MAX_LOG_ENTRIES = 2000;
const LOG_POLL_MS = 2000;

let csrfToken;
let logCursor = "";
let logTimer;
let logsPaused = false;
let lastLogEntry;
let setupRequired = false;
let bridgeState;

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body) headers["Content-Type"] = "application/json";
  if (csrfToken && options.method && options.method !== "GET") {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const response = await fetch(path.replace(/^\//, ""), { ...options, headers });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(body.error || "Request failed");
    error.status = response.status;
    throw error;
  }
  return body;
}

function setAuthenticated(authenticated) {
  authView.hidden = authenticated;
  dashboard.hidden = !authenticated;
  clearTimeout(logTimer);
  if (authenticated) pollLogs();
}

function logEntryVisible(entry) {
  const minimum = LOG_LEVELS.indexOf(logLevel.value);
  const level = LOG_LEVELS.indexOf(entry.dataset.level);
  const query = logSearch.value.trim().toLowerCase();
  return (
    (level === -1 || level >= minimum) &&
    (!query || entry.textContent.toLowerCase().includes(query))
  );
}

function applyLogFilters() {
  for (const entry of logView.querySelectorAll(".log-entry")) {
    entry.hidden = !logEntryVisible(entry);
  }
}

function createLogEntry(date, time, level, message) {
  const entry = document.createElement("div");
  entry.className = `log-entry level-${level}`;
  entry.dataset.level = level;
  const stamp = document.createElement("time");
  stamp.dateTime = `${date}T${time}Z`;
  stamp.title = `${date} ${time} UTC`;
  stamp.textContent = time;
  const badge = document.createElement("span");
  badge.className = "log-level";
  badge.textContent = level;
  const text = document.createElement("span");
  text.className = "log-message";
  text.textContent = message;
  entry.append(stamp, badge, text);
  return entry;
}

function appendLogs(text) {
  const nearBottom =
    logView.scrollHeight - logView.scrollTop - logView.clientHeight < 40;
  const fragment = document.createDocumentFragment();
  const touched = new Set();

  for (const line of text.split("\n")) {
    if (!line) continue;
    const match = LOG_LINE.exec(line);
    if (match) {
      lastLogEntry = createLogEntry(match[1], match[2], match[3], match[4]);
      fragment.append(lastLogEntry);
      touched.add(lastLogEntry);
    } else if (lastLogEntry) {
      lastLogEntry.querySelector(".log-message").textContent += `\n${line}`;
      touched.add(lastLogEntry);
    } else {
      lastLogEntry = createLogEntry("", "", "raw", line);
      fragment.append(lastLogEntry);
      touched.add(lastLogEntry);
    }
  }

  for (const entry of touched) entry.hidden = !logEntryVisible(entry);
  logView.append(fragment);
  const entries = logView.querySelectorAll(".log-entry");
  for (let index = 0; index < entries.length - MAX_LOG_ENTRIES; index += 1) {
    entries[index].remove();
  }
  logEmpty.hidden = logView.querySelector(".log-entry") !== null;
  if (nearBottom) logView.scrollTop = logView.scrollHeight;
}

async function pollLogs() {
  clearTimeout(logTimer);
  if (dashboard.hidden) return;
  if (!logsPaused && !document.hidden) {
    try {
      const result = await api(
        `/api/siri/logs?cursor=${encodeURIComponent(logCursor)}`
      );
      logCursor = result.cursor;
      if (result.text) appendLogs(result.text);
      logStatus.textContent = result.available
        ? `Live · updated ${new Date().toLocaleTimeString()}`
        : "No log file yet. Siri writes one once it starts with LOG_FILE set.";
    } catch (error) {
      if (error.status === 401) {
        csrfToken = undefined;
        await initialize();
        return;
      }
      logStatus.textContent = `Couldn't load logs: ${error.message}`;
    }
  }
  logTimer = setTimeout(pollLogs, LOG_POLL_MS);
}

async function initialize() {
  try {
    const status = await api("/api/auth/status");
    setupRequired = status.setupRequired;
    csrfToken = status.csrfToken;
    if (status.authenticated) {
      setAuthenticated(true);
      await loadState();
      return;
    }
    authTitle.textContent = setupRequired
      ? "Create your admin password"
      : "Unlock Bridge Control";
    authCopy.textContent = setupRequired
      ? "This first-run setup is available only inside your WireGuard network. Use at least 16 characters."
      : "Sign in to manage your WhatsApp and Discord routes.";
    authSubmit.textContent = setupRequired ? "Create password" : "Sign in";
    document.querySelector("#password").autocomplete = setupRequired
      ? "new-password"
      : "current-password";
    setAuthenticated(false);
  } catch (error) {
    setAuthenticated(false);
    authError.textContent = error.message;
  }
}

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  authError.textContent = "";
  authSubmit.disabled = true;
  try {
    const password = new FormData(authForm).get("password");
    const result = await api(
      setupRequired ? "/api/auth/setup" : "/api/auth/login",
      { method: "POST", body: JSON.stringify({ password }) }
    );
    csrfToken = result.csrfToken;
    authForm.reset();
    setAuthenticated(true);
    await loadState();
  } catch (error) {
    authError.textContent = error.message;
  } finally {
    authSubmit.disabled = false;
  }
});

function setConnection(name, online) {
  const status = document.querySelector(`#${name}-status`);
  const dot = document.querySelector(`#${name}-dot`);
  status.textContent = online ? "Connected" : "Offline";
  dot.classList.toggle("online", online);
  dot.classList.toggle("offline", !online);
}

function createParty(name, id, className = "") {
  const party = document.createElement("div");
  party.className = `mapping-party ${className}`;
  const title = document.createElement("strong");
  title.textContent = name;
  const code = document.createElement("code");
  code.textContent = id;
  party.append(title, code);
  return party;
}

function renderMappings() {
  mappingList.replaceChildren();
  const mappings = bridgeState.mappings || [];
  document.querySelector("#mapping-count").textContent = mappings.length;
  document.querySelector("#group-count").textContent =
    bridgeState.groups?.length || 0;
  empty.hidden = mappings.length > 0;
  mappingList.hidden = mappings.length === 0;

  for (const mapping of mappings) {
    const row = document.createElement("article");
    row.className = "mapping-row";
    const arrow = document.createElement("span");
    arrow.className = "route-arrow";
    arrow.textContent = "↔";
    arrow.setAttribute("aria-hidden", "true");

    const actions = document.createElement("div");
    actions.className = "mapping-actions";
    const status = document.createElement("span");
    status.className = "badge";
    status.textContent = "Live";
    const remove = document.createElement("button");
    remove.className = "button danger";
    remove.type = "button";
    remove.textContent = "Remove";
    remove.addEventListener("click", () => removeMapping(mapping, remove));
    actions.append(status, remove);

    row.append(
      createParty(mapping.groupName, mapping.chatId),
      arrow,
      createParty(`#${mapping.channelName}`, mapping.channelId, "discord"),
      actions
    );
    mappingList.append(row);
  }
}

async function loadState() {
  loading.hidden = false;
  mappingList.hidden = true;
  empty.hidden = true;
  stateError.hidden = true;
  try {
    bridgeState = await api("/api/state");
    setConnection("whatsapp", bridgeState.connections.whatsapp);
    setConnection("discord", bridgeState.connections.discord);
    renderMappings();
  } catch (error) {
    if (error.status === 401) {
      csrfToken = undefined;
      await initialize();
      return;
    }
    stateErrorCopy.textContent = error.message;
    stateError.hidden = false;
  } finally {
    loading.hidden = true;
  }
}

function addOption(select, label, value, disabled = false) {
  const option = document.createElement("option");
  option.value = value;
  option.textContent = label;
  option.disabled = disabled;
  select.append(option);
}

function openMappingDialog() {
  mappingError.textContent = "";
  groupSelect.replaceChildren();
  channelSelect.replaceChildren();
  const mappedGroups = new Set(bridgeState.mappings.map((item) => item.chatId));
  const mappedChannels = new Set(
    bridgeState.mappings.map((item) => item.channelId)
  );
  const availableGroupCount = bridgeState.groups.filter(
    (group) => !mappedGroups.has(group.id)
  ).length;
  const availableChannelCount = bridgeState.channels.filter(
    (channel) => !mappedChannels.has(channel.id)
  ).length;

  addOption(
    groupSelect,
    availableGroupCount ? "Choose a group" : "No unconnected groups",
    "",
    true
  );
  for (const group of bridgeState.groups) {
    if (!mappedGroups.has(group.id)) {
      addOption(
        groupSelect,
        `${group.name} · ${group.participantCount} members`,
        group.id
      );
    }
  }

  addOption(
    channelSelect,
    availableChannelCount ? "Choose a channel" : "No available channels",
    "",
    true
  );
  for (const channel of bridgeState.channels) {
    if (!mappedChannels.has(channel.id)) {
      const prefix = channel.parentName ? `${channel.parentName} / ` : "";
      addOption(channelSelect, `${prefix}#${channel.name}`, channel.id);
    }
  }

  document.querySelector("#save-mapping").disabled =
    !availableGroupCount || !availableChannelCount;
  mappingDialog.showModal();
}

mappingForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  mappingError.textContent = "";
  const save = document.querySelector("#save-mapping");
  save.disabled = true;
  save.textContent = "Connecting…";
  try {
    await api("/api/mappings", {
      method: "POST",
      body: JSON.stringify({
        chatId: groupSelect.value,
        channelId: channelSelect.value,
      }),
    });
    mappingDialog.close();
    await loadState();
  } catch (error) {
    mappingError.textContent = error.message;
  } finally {
    save.disabled = false;
    save.textContent = "Connect group";
  }
});

async function removeMapping(mapping, button) {
  if (!window.confirm(`Remove the route for ${mapping.groupName}?`)) return;
  button.disabled = true;
  try {
    await api(`/api/mappings/${encodeURIComponent(mapping.chatId)}`, {
      method: "DELETE",
    });
    await loadState();
  } catch (error) {
    stateErrorCopy.textContent = error.message;
    stateError.hidden = false;
    button.disabled = false;
  }
}

logLevel.addEventListener("change", applyLogFilters);
logSearch.addEventListener("input", applyLogFilters);
logPause.addEventListener("click", () => {
  logsPaused = !logsPaused;
  logPause.textContent = logsPaused ? "Resume" : "Pause";
  logStatus.textContent = logsPaused ? "Paused" : "Resuming…";
  if (!logsPaused) pollLogs();
});
document.querySelector("#log-clear").addEventListener("click", () => {
  for (const entry of logView.querySelectorAll(".log-entry")) entry.remove();
  lastLogEntry = undefined;
  logEmpty.hidden = false;
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !dashboard.hidden) pollLogs();
});
document.querySelector("#refresh").addEventListener("click", loadState);
document.querySelector("#retry").addEventListener("click", loadState);
document.querySelector("#open-add").addEventListener("click", openMappingDialog);
document.querySelector("#empty-add").addEventListener("click", openMappingDialog);
document.querySelector("#close-dialog").addEventListener("click", () =>
  mappingDialog.close()
);
document.querySelector("#cancel-dialog").addEventListener("click", () =>
  mappingDialog.close()
);
document.querySelector("#logout").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  csrfToken = undefined;
  await initialize();
});

initialize();
