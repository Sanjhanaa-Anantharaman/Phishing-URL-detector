const enabledCheckbox = document.querySelector("#enabled");
const allowlistInput = document.querySelector("#allowlist");
const statusMessage = document.querySelector("#status");
const scoreMessage = document.querySelector("#score");

function setStatus(message, isError = false) {
  statusMessage.textContent = message;
  statusMessage.classList.toggle("error", isError);
}

async function send(message) {
  const response = await chrome.runtime.sendMessage(message);
  if (response?.error) throw new Error(response.error);
  return response;
}

async function loadPopup() {
  try {
    const settings = await send({ type: "GET_SETTINGS" });
    enabledCheckbox.checked = settings.enabled && settings.hasSiteAccess;
    allowlistInput.value = settings.allowlist.join("\n");
    if (settings.enabled && !settings.hasSiteAccess) {
      setStatus("Site access is missing. Turn checking off and on to grant access.", true);
    }

    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) return;
    const { result } = await send({ type: "GET_TAB_SCORE", tabId: tab.id });
    if (result) {
      scoreMessage.textContent = `${Math.round(result.score * 100)}% · ${result.label.toUpperCase()} · ${result.domain}`;
    }
  } catch (error) {
    setStatus(error.message, true);
  }
}

enabledCheckbox.addEventListener("change", async () => {
  enabledCheckbox.disabled = true;
  try {
    if (enabledCheckbox.checked) {
      const granted = await chrome.permissions.request({
        origins: ["http://*/*", "https://*/*"],
      });
      if (!granted) throw new Error("HTTP(S) site access was not granted.");
    }
    const result = await send({ type: "SET_ENABLED", enabled: enabledCheckbox.checked });
    if (result.error) throw new Error(result.error);
    enabledCheckbox.checked = result.enabled;
    setStatus(result.enabled
      ? "Navigation checks enabled. Full URLs are sent to the local scoring API."
      : "Navigation checks disabled.");
  } catch (error) {
    enabledCheckbox.checked = false;
    setStatus(error.message, true);
  } finally {
    enabledCheckbox.disabled = false;
  }
});

document.querySelector("#save-allowlist").addEventListener("click", async () => {
  try {
    const domains = allowlistInput.value.split(/\r?\n/).map((domain) => domain.trim()).filter(Boolean);
    const result = await send({ type: "SET_ALLOWLIST", domains });
    allowlistInput.value = result.allowlist.join("\n");
    setStatus("Allowlist saved.");
  } catch (error) {
    setStatus(error.message, true);
  }
});

void loadPopup();
