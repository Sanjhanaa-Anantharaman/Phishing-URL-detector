const API_BASE = "http://127.0.0.1:8000";
const REDIRECT_RULE_ID = 1;
const ALLOWLIST_RULE_ID_START = 100;
const SITE_ORIGINS = ["http://*/*", "https://*/*"];
const inFlightChecks = new Map();

function pendingKey(tabId) {
  return `pending:${tabId}`;
}

function scoreKey(tabId) {
  return `score:${tabId}`;
}

function tabRuleId(tabId) {
  return Math.abs(tabId) + 1;
}

function normalizeDomain(value) {
  const input = value.trim().toLowerCase();
  if (!input) return null;

  try {
    const hostname = new URL(input.includes("://") ? input : `https://${input}`).hostname;
    if (!hostname || hostname.includes("..") || hostname.endsWith(".")) return null;
    return hostname;
  } catch {
    return null;
  }
}

function isAllowlisted(hostname, domains) {
  return domains.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
}

async function getSettings() {
  const result = await chrome.storage.local.get(["enabled", "allowlist"]);
  return {
    enabled: result.enabled === true,
    allowlist: Array.isArray(result.allowlist) ? result.allowlist : [],
  };
}

async function updateNavigationRules() {
  const settings = await getSettings();
  const hasSiteAccess = await chrome.permissions.contains({ origins: SITE_ORIGINS });
  const enabled = settings.enabled && hasSiteAccess;
  const currentRules = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = currentRules
    .filter((rule) => rule.id === REDIRECT_RULE_ID || rule.id >= ALLOWLIST_RULE_ID_START)
    .map((rule) => rule.id);
  const addRules = [];

  if (enabled) {
    addRules.push({
      id: REDIRECT_RULE_ID,
      priority: 1,
      action: {
        type: "redirect",
        redirect: { extensionPath: "/interstitial.html" },
      },
      condition: {
        regexFilter: "^https?://",
        resourceTypes: ["main_frame"],
      },
    });

    settings.allowlist.slice(0, 1000).forEach((domain, index) => {
      addRules.push({
        id: ALLOWLIST_RULE_ID_START + index,
        priority: 2,
        action: { type: "allow" },
        condition: {
          requestDomains: [domain],
          resourceTypes: ["main_frame"],
        },
      });
    });
  }

  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

async function getApiKey() {
  const { apiKey } = await chrome.storage.local.get("apiKey");
  if (apiKey) return apiKey;

  const response = await fetch(`${API_BASE}/register`, {
    method: "POST",
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) {
    throw new Error(`API registration failed (${response.status}).`);
  }

  const body = await response.json();
  if (typeof body.api_key !== "string" || !body.api_key) {
    throw new Error("The API returned an invalid registration response.");
  }
  await chrome.storage.local.set({ apiKey: body.api_key });
  return body.api_key;
}

async function scoreUrl(url) {
  const apiKey = await getApiKey();
  const response = await fetch(`${API_BASE}/score`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": apiKey,
    },
    body: JSON.stringify({ url }),
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail || `Scoring failed (${response.status}).`);
  }

  const result = await response.json();
  if (typeof result.score !== "number" || !["low", "medium", "high"].includes(result.label)) {
    throw new Error("The API returned an invalid scoring response.");
  }
  return result;
}

async function passThrough(tabId, url) {
  const hostname = new URL(url).hostname;
  const ruleId = tabRuleId(tabId);
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [ruleId],
    addRules: [{
      id: ruleId,
      priority: 2,
      action: { type: "allow" },
      condition: {
        requestDomains: [hostname],
        resourceTypes: ["main_frame"],
        tabIds: [tabId],
      },
    }],
  });
  await chrome.storage.session.set({
    [pendingKey(tabId)]: { url, status: "passing" },
  });
  await chrome.tabs.update(tabId, { url });
}

async function checkNavigation(tabId) {
  if (inFlightChecks.has(tabId)) return inFlightChecks.get(tabId);

  const check = (async () => {
    const key = pendingKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const pending = stored[key];
    if (!pending || typeof pending.url !== "string") {
      return { status: "waiting" };
    }

    const url = pending.url;
    const hostname = new URL(url).hostname;
    const { allowlist } = await getSettings();
    if (isAllowlisted(hostname, allowlist)) {
      await passThrough(tabId, url);
      return { status: "allowlisted" };
    }

    const result = await scoreUrl(url);
    await chrome.storage.session.set({ [scoreKey(tabId)]: result });
    if (result.label === "high") {
      return { status: "warning", result };
    }

    await passThrough(tabId, url);
    return { status: "safe", result };
  })();

  inFlightChecks.set(tabId, check);
  try {
    return await check;
  } finally {
    inFlightChecks.delete(tabId);
  }
}

async function handleMessage(message, sender) {
  if (message?.type === "GET_SETTINGS") {
    const settings = await getSettings();
    return {
      ...settings,
      hasSiteAccess: await chrome.permissions.contains({ origins: SITE_ORIGINS }),
    };
  }

  if (message?.type === "GET_TAB_SCORE") {
    const tabId = Number.isInteger(message.tabId) ? message.tabId : sender.tab?.id;
    if (!Number.isInteger(tabId)) return { result: null };
    const stored = await chrome.storage.session.get(scoreKey(tabId));
    return { result: stored[scoreKey(tabId)] || null };
  }

  if (message?.type === "SET_ENABLED") {
    if (message.enabled === true) {
      const hasSiteAccess = await chrome.permissions.contains({ origins: SITE_ORIGINS });
      if (!hasSiteAccess) {
        return { enabled: false, error: "Grant HTTP(S) site access from the extension popup first." };
      }
      await chrome.storage.local.set({ enabled: true });
    } else {
      await chrome.storage.local.set({ enabled: false });
    }
    await updateNavigationRules();
    if (message.enabled !== true) {
      await chrome.permissions.remove({ origins: SITE_ORIGINS });
    }
    return { enabled: message.enabled === true };
  }

  if (message?.type === "SET_ALLOWLIST") {
    const rawDomains = Array.isArray(message.domains) ? message.domains : [];
    if (rawDomains.length > 1000) throw new Error("The allowlist is limited to 1,000 domains.");
    const domains = rawDomains.map(normalizeDomain);
    if (domains.some((domain) => !domain)) {
      throw new Error("Every allowlist entry must be a valid domain.");
    }
    const uniqueDomains = [...new Set(domains)];
    await chrome.storage.local.set({ allowlist: uniqueDomains });
    await updateNavigationRules();
    return { allowlist: uniqueDomains };
  }

  if (message?.type === "CHECK_NAVIGATION" || message?.type === "CONTINUE") {
    const interstitialUrl = chrome.runtime.getURL("interstitial.html");
    if (!sender.url?.startsWith(interstitialUrl) || !Number.isInteger(sender.tab?.id)) {
      throw new Error("Navigation actions are only available from the extension interstitial.");
    }
    const tabId = sender.tab.id;
    if (message.type === "CHECK_NAVIGATION") return checkNavigation(tabId);

    const stored = await chrome.storage.session.get(pendingKey(tabId));
    const pending = stored[pendingKey(tabId)];
    if (!pending?.url) throw new Error("The destination is no longer available.");
    await passThrough(tabId, pending.url);
    return { status: "continued" };
  }

  throw new Error("Unsupported extension message.");
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then(sendResponse)
    .catch((error) => sendResponse({ error: error.message || "Unexpected extension error." }));
  return true;
});

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0 || !/^https?:\/\//i.test(details.url)) return;
  const key = pendingKey(details.tabId);
  void chrome.storage.session.get(key).then((stored) => {
    const existing = stored[key];
    if (existing?.status === "passing" && existing.url === details.url) return;
    return chrome.storage.session.set({
      [key]: { url: details.url, status: "checking" },
    });
  }).catch((error) => {
    console.error("Could not prepare navigation check.", error);
  });
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0 || !/^https?:\/\//i.test(details.url)) return;
  void chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [tabRuleId(details.tabId)],
  }).catch((error) => console.error("Could not clear navigation allow rule.", error));
  void chrome.storage.session.remove(pendingKey(details.tabId))
    .catch((error) => console.error("Could not clear pending navigation.", error));
});

chrome.runtime.onInstalled.addListener(() => {
  void updateNavigationRules().catch((error) => console.error("Could not initialize navigation rules.", error));
});

chrome.runtime.onStartup.addListener(() => {
  void updateNavigationRules().catch((error) => console.error("Could not restore navigation rules.", error));
});
