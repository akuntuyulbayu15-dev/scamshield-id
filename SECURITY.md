# Security Policy

## Design guarantees

- ScamShield ID performs **no network access** and never fetches URLs found
  in analyzed text.
- It has **zero third-party dependencies** (Python standard library only).
- Input is treated as untrusted text: it is never executed, and is capped
  at 100 KB.

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Instead, use
GitHub's private vulnerability reporting ("Security" tab → "Report a
vulnerability") on this repository, or contact the maintainer privately.

Include: a description of the issue, steps to reproduce with **fictional**
example text, and the version/commit affected. We aim to acknowledge reports
within 7 days.

## Supported versions

Only the latest release receives security fixes.
