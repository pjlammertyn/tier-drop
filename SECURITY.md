# Security Policy

## Supported Versions

Security fixes are applied to the latest release and the `main` branch. Older tags do not receive backports.

| Version | Supported |
| :--- | :--- |
| Latest release / `main` | Yes |
| Older releases | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:

- **https://github.com/pjlammertyn/tier-drop/security/advisories/new**

Please include:

- A concise description of the issue and affected component (Go relay, frontend crypto/UI, container, or CI workflow)
- Steps to reproduce or a minimal proof of concept
- Your assessment of severity and realistic impact

### Response Expectations

- Best-effort initial acknowledgement within **7 days**
- Triage and remediation timeline communicated once reproduced
- Credit given in release notes upon fix (unless you prefer to remain anonymous)

## Scope & Threat Model

Before reporting, please review the **Threat Model** section in [README.md](README.md#threat-model) for in-scope adversaries and explicit trust boundaries (such as compromised browser origins serving tampered JavaScript and compromised Tier 0 endpoints).
