# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- Offline heuristic analyzer for Indonesian + English scam messages with
  0–100 scoring, risk levels, and explainable findings.
- URL checks: IP hosts, punycode, shorteners, suspicious TLDs, excessive
  subdomains, `@`-in-URL, and Indonesian brand impersonation.
- Content checks: OTP/PIN/password requests, urgency/threats, prize bait,
  transfer/top-up requests, `.apk` mentions, official-sender claims.
- CLI (`scamshield check`, `--file`, `--json`) with documented exit codes.
- 100 KB input cap; zero third-party dependencies.
