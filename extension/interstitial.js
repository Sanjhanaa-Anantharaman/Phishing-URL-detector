const title = document.querySelector("#title");
const message = document.querySelector("#message");
const scoreSection = document.querySelector("#score");
const actions = document.querySelector("#actions");
const continueButton = document.querySelector("#continue");

function showError(error) {
  title.textContent = "Could not check this destination";
  message.textContent = `${error} The page remains here until you choose what to do.`;
  actions.hidden = false;
  continueButton.hidden = false;
}

function showResult(status, result) {
  if (status === "warning") {
    title.textContent = "This URL looks dangerous";
    message.textContent = "The detector classified this destination as high risk. Avoid entering passwords or payment details.";
    scoreSection.textContent = `Risk score: ${Math.round(result.score * 100)}% · ${result.domain}`;
    scoreSection.hidden = false;
    actions.hidden = false;
    continueButton.hidden = false;
    return;
  }

  if (status === "safe") {
    title.textContent = "No high risk detected";
    message.textContent = "Opening the destination. A low score does not guarantee that a site is safe.";
    scoreSection.textContent = `Risk score: ${Math.round(result.score * 100)}% · ${result.domain}`;
    scoreSection.hidden = false;
    return;
  }

  title.textContent = "Allowlisted destination";
  message.textContent = "This domain is on your allowlist and was not checked.";
}

async function send(type) {
  const response = await chrome.runtime.sendMessage({ type });
  if (response?.error) throw new Error(response.error);
  return response;
}

async function check() {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      const response = await send("CHECK_NAVIGATION");
      if (response.status === "waiting") {
        await new Promise((resolve) => setTimeout(resolve, 150));
        continue;
      }
      showResult(response.status, response.result);
      return;
    } catch (error) {
      showError(error.message);
      return;
    }
  }
  showError("The destination was not ready in time. Reload the page to try again.");
}

continueButton.addEventListener("click", async () => {
  continueButton.disabled = true;
  try {
    await send("CONTINUE");
  } catch (error) {
    continueButton.disabled = false;
    showError(error.message);
  }
});

document.querySelector("#back").addEventListener("click", () => history.back());
void check();
