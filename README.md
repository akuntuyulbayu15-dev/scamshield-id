# ScamShield ID 🛡️

[![CI](https://github.com/akuntuyulbayu15-dev/scamshield-id/actions/workflows/ci.yml/badge.svg)](https://github.com/akuntuyulbayu15-dev/scamshield-id/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](#privacy)

**Offline, privacy-first phishing/scam message analyzer for Indonesian and
English SMS, WhatsApp, and email text.**

Paste a suspicious message, get a 0–100 risk score with a plain-language,
explainable list of *why* it looks dangerous. The text **never leaves your
machine** — no network, no telemetry, no accounts.

> ⚠️ **Disclaimer:** ScamShield ID is a heuristic aid, not a guarantee.
> A low score does not prove a message is safe, and a high score does not
> prove it is a scam. Always verify through official channels.

## The problem

Indonesia has faced years of SMS/WhatsApp phishing: fake bank "customer
service" chats asking for OTPs, prize/lottery bait, malicious `.apk`
"wedding invitation" files, and look-alike domains impersonating BCA, BRI,
DANA, OVO, GoPay, PLN, BPJS, and others. Most checkers require uploading the
message — which may contain personal data — to someone else's server.
ScamShield ID runs entirely offline, so checking a message leaks nothing.

## Features

- **Explainable scoring** — 0–100 score, risk level
  (`low` / `medium` / `high` / `critical`), and a findings list where every
  point is accounted for.
- **URL analysis** (without ever fetching the URL): raw IP hosts, punycode
  (`xn--`) homographs, URL shorteners, suspicious TLDs, excessive
  subdomains, `@`-in-URL destination hiding, and brand impersonation in the
  subdomain/host/path for BCA, BRI, BNI, Mandiri, DANA, OVO, GoPay,
  Tokopedia, Shopee, PLN, and BPJS.
- **Content checks** in Indonesian + English: OTP/PIN/password requests
  (critical), urgency and account-blocking threats, prize/lottery bait,
  transfer/top-up requests, `.apk` file mentions, and sender claims of
  being "official CS/admin" of a known brand.
- **Smart negatives** — legitimate warnings like *"Jangan berikan kode OTP
  Anda…"* / *"Never share your PIN"* are not flagged as OTP requests.
- **Zero dependencies** — Python ≥ 3.10 standard library only.
- **CLI + library + JSON output**, with exit codes for scripting.

## Quickstart

```bash
git clone https://github.com/akuntuyulbayu15-dev/scamshield-id.git
cd scamshield-id
pip install .
scamshield check "Segera kirimkan kode OTP Anda, akun akan diblokir!"
```

No install? Run it straight from the source tree:

```bash
PYTHONPATH=src python3 -m scamshield check "Halo, besok meeting jam 10 ya"
```

## Usage

```bash
scamshield check "message text here"     # analyze inline text
scamshield check --file msg.txt          # analyze a UTF-8 text file
scamshield check --json "message text"   # machine-readable JSON
```

**Exit codes:** `0` = low/medium risk · `2` = high/critical risk ·
`1` = input/usage error (empty input, missing file, input over the 100 KB cap).

### Example (Indonesian)

```console
$ scamshield check "CS BCA: Segera kirimkan kode OTP Anda, akun akan diblokir dalam 24 jam! Verifikasi di https://bca.aman-login.xyz/verifikasi"
Score: 100/100
Risk level: critical
Findings:
  - [medium] URL uses the '.xyz' top-level domain, frequently abused for disposable phishing sites. (+20)
  - [high] URL mentions brand 'bca' in its host but the host (bca.aman-login.xyz) is not an official bca domain. (+40)
  - [critical] Message asks you to share an OTP, PIN, password, or verification code. Legitimate banks and services never ask for these — treat as critical. (+75)
  - [high] Message threatens account blocking/closure or other harm to pressure you into acting. (+20)
  - [medium] Message uses urgency language to rush you before you can think or verify. (+15)
  - [medium] Sender claims to be an official/admin/customer-service representative of a known brand; verify via official channels, not links in the message. (+15)
Note: heuristic aid only — not a guarantee that a message is safe or unsafe.
```

### Example (English)

```console
$ scamshield check "Congratulations! You have won a prize. Claim now at https://bit.ly/claim-prize and transfer the admin fee immediately"
Score: 80/100
Risk level: critical
Findings:
  - [medium] URL uses a shortener (bit.ly) that hides the real destination. (+15)
  - [medium] Message uses urgency language to rush you before you can think or verify. (+15)
  - [medium] Message uses prize/lottery bait, a very common scam hook. (+25)
  - [medium] Message asks for a transfer, top-up, or payment. (+25)
Note: heuristic aid only — not a guarantee that a message is safe or unsafe.
```

### As a library

```python
from scamshield import analyze

result = analyze("Unduh undangan pernikahan.apk untuk detail acara")
print(result.score, result.risk_level)
for finding in result.findings:
    print(finding.severity, finding.message)
```

See [`examples/`](examples/) for fictional sample messages.

## How scoring works

Each finding adds points; the total is capped at 100.
**0–24 low · 25–49 medium · 50–74 high · 75–100 critical.**

| Check | Points |
|---|---:|
| Asks you to share OTP / PIN / password / verification code | 75 |
| Brand impersonation in URL host/path (non-official domain) | 40 |
| `.apk` file mention | 40 |
| URL host is a raw IP address | 35 |
| Punycode (`xn--`) host | 30 |
| `@` in URL (hidden destination) | 25 |
| Prize / lottery bait | 25 |
| Transfer / top-up / payment request | 25 |
| Suspicious TLD (`.xyz`, `.click`, `.top`, …) | 20 |
| Account-blocking / harm threat | 20 |
| URL shortener | 15 |
| Excessive subdomains (≥ 5 labels) | 15 |
| Urgency language | 15 |
| Sender claims to be official CS/admin of a brand | 15 |

## Privacy

- **No network access, ever.** URLs in the message are parsed as text only;
  they are never fetched, resolved, or pinged.
- **No telemetry, no accounts, no storage.** Input is analyzed in memory.
- **No code execution from input.** No `eval`/`exec`/`subprocess`; input is
  treated purely as untrusted text and capped at 100 KB.

## Limitations

- Heuristics can miss novel scams (false negatives) and flag legitimate
  marketing messages (false positives).
- Keyword lists cover common Indonesian/English patterns, not every dialect
  or obfuscation (e.g. spaced-out words, images, voice notes).
- It cannot verify a sender's real identity or check live domain reputation
  — that would require network access, which this tool deliberately avoids.

## Roadmap

- [ ] More brand/domain coverage and regional-language keywords
- [ ] Optional user-defined keyword/domain blocklists (local file)
- [ ] Screenshot/OCR front-end (still fully offline)
- [ ] Publish to PyPI

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
Please **never paste real personal messages, OTPs, or account numbers**
into issues or tests; use clearly fictional examples.

## License

[MIT](LICENSE) © 2026 Bayu Fathan Ilmi
