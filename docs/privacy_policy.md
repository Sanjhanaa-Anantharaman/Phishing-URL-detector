# Privacy Design

## Data Collection

The initial application will accept URLs submitted by the user for analysis.

The application will not intentionally collect browsing history, cookies, credentials, or webpage contents.

## Data Transmission

Only the URL required for classification will be sent to the backend. The
extension defaults to the local scoring API over loopback HTTP; deployments
using a remote API must use HTTPS.

## Data Storage

The application will avoid retaining complete submitted URLs unless necessary.

Sensitive query parameters, tokens, and other private URL components should not be stored in logs.

## User Control

The browser extension is disabled by default. When a user explicitly enables navigation checks, HTTP(S) main-frame destinations are sent to the configured scoring API before the destination is allowed to load. The extension requests broad HTTP(S) site access only as part of this opt-in, and removes its navigation rules and optional site access when disabled. Users can bypass checks for domains they add to their local allowlist.

## Limitations

The privacy design will be reviewed again when the browser extension and backend are implemented.
