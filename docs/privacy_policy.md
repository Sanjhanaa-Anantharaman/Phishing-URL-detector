# Privacy Design

## Data Collection

The initial application will accept URLs submitted by the user for analysis.

The application will not intentionally collect browsing history, cookies, credentials, or webpage contents.

## Data Transmission

Only the URL required for classification will be sent to the backend.

Communication between the extension and backend should use HTTPS.

## Data Storage

The application will avoid retaining complete submitted URLs unless necessary.

Sensitive query parameters, tokens, and other private URL components should not be stored in logs.

## User Control

The initial browser extension workflow will use a user-initiated URL check rather than automatic monitoring of all browsing activity.

## Limitations

The privacy design will be reviewed again when the browser extension and backend are implemented.
