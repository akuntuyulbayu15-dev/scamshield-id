# Contributing to ScamShield ID

Thanks for helping make scam messages easier to spot!

## Ground rules

- **Privacy first:** the analyzer must never gain network access, telemetry,
  or third-party dependencies without a very good reason discussed in an issue.
- **Never commit real personal data** — no real phone numbers, OTPs, account
  numbers, or private messages. All examples and tests must be fictional.
- Standard library only; Python ≥ 3.10.

## Development

```bash
git clone https://github.com/akuntuyulbayu15-dev/scamshield-id.git
cd scamshield-id
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Making changes

1. Open an issue first for new checks or scoring changes — false positives
   hurt trust, so explain the pattern and give fictional examples.
2. Add a test for every new pattern, including a benign look-alike that must
   **not** be flagged.
3. Keep findings explainable: every point of score needs a human-readable
   reason.
4. Update the scoring table in `README.md` and `CHANGELOG.md` when scores change.

## Reporting bugs

Use the bug-report issue template. Redact any personal data from example
messages before posting.
