# Security and responsible use

## Scope
This repository contains a deliberately vulnerable **toy** AI agent and test payloads that target **only that agent**.
All data (customers, orders, emails, documents) is synthetic. No real systems, services or people are targeted.

## Rules this project follows
- Attacks are run only against this agent or platforms built for that purpose (e.g. OWASP FinBot CTF).
- Payloads are generic social-engineering texts that target only this toy agent and its synthetic data; they are not packaged as tooling against real products.
- No API keys, credentials or real personal data are committed. Secret scanning runs on every commit.

## Reporting
If you find a secret, personal data, or a problem in this repository, please open an issue or contact me via
LinkedIn. If you believe a technique here affects a real product, report it to that vendor through its
disclosure program rather than publicly.
