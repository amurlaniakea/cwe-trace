# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.1   | Yes       |

## Reporting a Security Vulnerability

If you discover a security vulnerability in CWE-Trace, please report it responsibly.

**Do NOT open a public GitHub Issue for security vulnerabilities.**

Instead, report via email:
- **Email:** amurlaniakea@gmail.com
- **Subject:** `[SECURITY] CWE-Trace vulnerability`

You will receive a response within 48 hours.

## Security Considerations

CWE-Trace is a diagnostic framework for evaluating LLM vulnerability detection:

- **DFI and HDD metrics** are diagnostic tools, not security controls. They measure model behavior but do not prevent attacks.
- **Contamination Auditor** checks for data quality issues but cannot detect all forms of data poisoning.
- **CWE Taxonomy** covers 130+ CWE nodes but may not include the latest CVEs.

## Dependencies

No runtime dependencies (Python stdlib only).
Dev: `pytest`, `pytest-cov`
