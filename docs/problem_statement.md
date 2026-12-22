# Phishing URL Detection System

## 1. Problem Statement

Phishing attacks use deceptive URLs to trick users into visiting fraudulent websites and disclosing sensitive information. Identifying suspicious URLs before users interact with them can help reduce exposure to phishing attacks.

This project aims to develop a machine learning-based system that analyses URL characteristics and predicts whether a URL is potentially phishing or benign.

## 2. Project Objective

Build a URL-based phishing detection system that:

- Accepts a URL as input.
- Extracts relevant lexical and structural URL characteristics.
- Predicts whether the URL is phishing or benign.
- Returns a prediction, risk score and explanation of suspicious characteristics.

## 3. Scope

The system focuses on URL-based detection.

It will analyse characteristics such as:

- URL length and structure.
- Number of subdomains.
- IP addresses used as hosts.
- Suspicious characters and patterns.
- Punycode and lookalike domain indicators.

The system will not analyse webpage HTML, JavaScript, cookies, page content or user credentials.

## 4. Dataset Sources

| Source    | Purpose                                           |
| --------- | ------------------------------------------------- |
| PhishTank | Phishing URL examples                             |
| OpenPhish | Phishing URL examples                             |
| Tranco    | Popular domains used as candidate benign examples |

Tranco domains are not guaranteed to be safe. Their benign labels will be treated as provisional assumptions.

## 5. Threat Model

The system considers:

- Phishing creators who use deceptive URLs.
- Attackers who manipulate URL structures to evade detection.
- Users who submit invalid or malicious inputs to the API.
- API abuse through excessive requests.

The project does not attempt to detect every type of malware or guarantee protection against all phishing attacks.

## 6. Privacy and Security

- Only the URL explicitly submitted for checking will be processed.
- Webpage contents, cookies and credentials will not be collected.
- Full URLs and sensitive query parameters will not be retained unnecessarily.
- URL checking will be user-initiated.
- API access will be protected against excessive requests.

## 7. Evaluation

The model will be evaluated using:

- Precision and recall.
- F1-score and PR-AUC.
- Recall at a fixed false-positive rate.
- Temporal and registered-domain-based data splits to reduce data leakage.

## 8. Limitations

- New phishing URLs may not resemble previously observed examples.
- Popular domains are not necessarily safe.
- URL-only analysis cannot identify every compromised or malicious webpage.
- Predictions are risk estimates, not guarantees of safety.
