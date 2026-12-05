# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in AEGIS-Ω, please report it responsibly.

**Do not** open a public GitHub issue for security-related reports.

Instead:

1. Email the maintainer (or use GitHub Security Advisories if enabled).
2. Include a clear description of the issue, steps to reproduce, and potential impact.
3. Allow reasonable time for a fix before any public disclosure.

We will acknowledge receipt within a few days and work with you on a coordinated disclosure.

## Scope

This policy applies to the AEGIS-Ω codebase, its dependencies as used by the project, and official documentation.

Out of scope:

- Vulnerabilities in third-party services (Kafka, Elasticsearch, etc.) themselves
- Issues that only affect misconfigured deployments
- Theoretical issues without a practical exploit path

## Safe Usage Notes

- Keep `dry_run: true` (FirewallResponder) until you fully understand the detection quality in your environment.
- Never expose management interfaces or model training endpoints to untrusted networks.
- Treat trained models and detection rules as sensitive assets.
