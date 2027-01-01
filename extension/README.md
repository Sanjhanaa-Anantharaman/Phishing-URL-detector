# Chrome extension (Manifest V3)

The extension checks HTTP(S) main-frame navigations only after the user opts in.
While enabled, a `declarativeNetRequest` redirect holds a navigation on the
extension interstitial while the service worker asks the local scoring API for
its score. High-risk destinations remain on the warning until the user chooses
to continue. Low- and medium-risk destinations continue automatically. API
failures stay visible on the interstitial and do not silently approve a page.

The first enable action requests access to all HTTP(S) sites; this is required
to intercept destinations before they load. Turning checking off removes the
navigation rules and releases that optional site access. Allowlisted domains
and their subdomains bypass checks.

## Run locally

1. Train the model if `models/scoring_model.joblib` is missing:
   `uv run python src/train_scoring_model.py`
2. Start the API: `uv run uvicorn --app-dir src api:app --host 127.0.0.1 --port 8000`
3. In Chrome, open `chrome://extensions`, enable **Developer mode**, select
   **Load unpacked**, and choose this `extension/` folder.
4. Open the extension popup and enable **Check web navigation**. Allow Chrome's
   site-access prompt. The extension registers its own API key on first use and
   keeps it in extension-local storage.
5. In a fresh Chrome profile, visit
   `http://paypal.verify-account.tk/login?id=123456`. With the API running, the
   page should remain on the high-risk warning interstitial. Use **Continue
   anyway** only for testing.
6. Open `http://127.0.0.1:8000/dashboard/` to see live scan aggregates from the
   API database. The dashboard refreshes automatically every 30 seconds.

The known test URL scores about `1.00` with the checked-in model bundle and
the configured `0.85` high-risk threshold. The API receives the complete URL
for classification; the included API stores only the registered domain, score,
label, and timestamp. Use HTTPS if changing this extension to call a remote API.
