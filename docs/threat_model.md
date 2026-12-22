# Threat Model

## Assets to Protect

1. User-submitted URLs.
2. User browsing privacy.
3. API availability.
4. Model availability and integrity.
5. User scan history, if stored.

## Potential Threats

### 1. Phishing URL Creation

Attackers create deceptive URLs to impersonate legitimate websites.

Mitigation: Use URL-based classification and evaluate the model on previously unseen domains.

### 2. API Abuse

An attacker sends excessive requests to the scoring endpoint.

Mitigation: Add input validation, rate limiting, and request monitoring.

### 3. Malicious Inputs

An attacker submits malformed or unusually large URLs.

Mitigation: Validate URL structure and enforce input size limits.

### 4. Model Evasion

Attackers construct URLs designed to avoid detection.

Mitigation: Evaluate different URL patterns and document model limitations.

### 5. Privacy Exposure

Submitted URLs may contain personal information, session identifiers, or reset tokens.

Mitigation: Minimize collection, avoid storing full URLs unnecessarily, and use HTTPS for communication.

## Out of Scope

- Guaranteed phishing prevention.
- Malware file scanning.
- Website HTML inspection.
- Antivirus replacement.

## Security Assumptions

The application is an additional detection aid. Users should not treat a legitimate prediction as proof that a website is safe.
