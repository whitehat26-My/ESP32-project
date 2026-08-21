# Security Policy

## Scope & intended use

This repository is an **authorized-security-testing toolkit** for the ESP32. It is meant
for work you are explicitly permitted to do — your own networks and devices, a client
engagement with signed scope, a lab, or a sanctioned red/blue-team exercise. It
deliberately **excludes** indiscriminate denial-of-service / mass-disruption tooling
(deauth/beacon floods, mass evil-twin credential harvesting); see the top-level
[`README.md`](README.md) and [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

Using these tools against systems you do not own or have written permission to test is
illegal in most jurisdictions. You are responsible for staying inside your scope and the
law.

## Reporting a vulnerability

If you find a security issue **in this firmware/repo** (e.g. a memory-safety bug in a
parser that handles hostile radio/network input, a way to crash a sensor, or a secret
that slipped into the tree), please report it privately rather than opening a public
issue:

1. Preferred: open a **GitHub private security advisory** (repo → *Security* →
   *Report a vulnerability*).
2. Alternatively, email the maintainer at the address on their GitHub profile.

Please include: affected sketch + line(s), the malformed input or conditions that trigger
it, expected vs. actual behavior, and a crash/repro if you have one. We aim to acknowledge
within a few days.

Do **not** include real captured credentials, handshakes, or third-party data in a report.

## What is in scope for a report

- Memory-safety / out-of-bounds / overflow in any parser (`wifi-monitor`,
  `rogue-ap-deauth-detector`, `handshake-pmkid-capture`, `recon-scanner`, `ble-scanner`,
  `honeypot-canary`).
- Remote crash / denial-of-service of a sensor from crafted frames or connections.
- A committed secret, key, or credential.
- CI/supply-chain weaknesses in `.github/workflows/`.

## Not in scope

- The tools doing what they are designed to do (capturing handshakes, scanning ports on
  an authorized target, etc.).
- Misuse against unauthorized targets — that is a legal/ethical matter, not a firmware bug.

## Supported versions

This is a single active branch; fixes land on the default branch. Pin a commit if you need
a stable reference for an engagement.

## Hardening

Device-level self-defense (Flash Encryption, Secure Boot, JTAG/UART lockdown, watchdog,
anti-tamper wipe) is documented in [`docs/device-hardening.md`](docs/device-hardening.md).
