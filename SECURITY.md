# Security Policy

## Scope & Defensive Commitment

**CyberGuard Multi-Agent AI** is designed strictly for **defensive security auditing** on systems, codebases, and configurations you own or have explicit written authorization to assess.

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` (`main`) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in CyberGuard (such as an SSRF bypass, ReDoS vector, XSS in the Web UI, ScopeGuard/EgressGateway bypass, or prompt-injection escape), please **do not** open a public issue with exploit details.

Instead, report it privately via **GitHub Private Vulnerability Reporting**:

1. Go to the **Security** tab of this repository.
2. Click **Advisories** → **Report a vulnerability**.
3. Provide:
   - Affected component/file and version or commit hash
   - Clear description of the security impact
   - Minimal, non-destructive reproduction steps
   - Suggested remediation (if known)

## What to Expect

- We aim to acknowledge reports promptly and review defensive fixes with high priority.
- Once a fix is verified and released, we will gladly credit reporters who wish to be acknowledged.

Thank you for helping keep CyberGuard and its users safe!
