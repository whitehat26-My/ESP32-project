# Threat model

This documents what the firmware defends against, what it doesn't, and why. It reflects a
security audit of every parser that ingests attacker-controlled input.

## Assets to protect

- **The device itself** — must not be crashable, exploitable, or trivially reflashable when
  deployed in the field.
- **Captured material** — WPA handshakes / PMKIDs, observed SSIDs/BSSIDs/clients, and any
  Wi-Fi credentials in `config.h` — must not leak from a seized device.
- **Integrity** — an attacker must not be able to run their own firmware on the device.

## Attacker capabilities considered

1. **Radio-adjacent attacker.** Can transmit arbitrary/malformed 802.11 frames and BLE
   advertisements that our promiscuous parsers ingest. This is the primary remote surface.
2. **Network-adjacent attacker.** Can connect to the honeypot's fake TCP services and send
   arbitrary bytes; can flood/slow-loris them.
3. **Physical attacker.** Finds the deployed device and tries to dump its flash, read it
   over JTAG/UART, or reflash it.

## Surface → mitigation

| Surface | Threat | Mitigation | Residual risk |
|---|---|---|---|
| 802.11 IE/EAPOL/PMKID/probe parsing | OOB read/overflow → crash or RCE | Every TLV loop bounds-checks `i + 2 + tlen <= len` before reading; SSID/name copies clamped to buffer; fixed-offset reads length-guarded first (audit-confirmed) | Relies on the driver reporting `rx_ctrl.sig_len` no larger than the real buffer (a hardware invariant) |
| BLE advertisement parsing | Memory-exhaustion DoS via spoofed-address spray | `g_seen` map capped at `MAX_SEEN`; device reported but map stops growing (F1) | Attacker can still fill the cap; detection of *new* devices pauses while flooded |
| Honeypot TCP services | Slow-loris / flood starves other ports (single-threaded) | Read deadline re-checked inside the inner loop + per-pass byte budget (F2); low-interaction, no shell, no eval → no pivot into the device | One busy connection still gets its bounded time slice |
| String handling | Overflow / non-terminated string | `snprintf` for MAC formatting (F4); explicit NUL-termination after `strncpy` (F3); JSON output escapes attacker-chosen SSIDs | — |
| Runtime hang / DoS | Device wedged | Optional task **watchdog** (`FIELD_HARDENING`) panic-reboots a stalled loop | Off by default |
| Flash at rest | Seized device leaks captures/creds | **Flash Encryption** (guide) encrypts flash; optional **anti-tamper NVS wipe** on a tamper GPIO | Code-side wipe only helps if secrets are in NVS; full protection needs the eFuse guide |
| Reflash / backdoor | Attacker loads malicious firmware | **Secure Boot v2** (guide) — only signed firmware boots | Requires the user to burn eFuses on the chip |
| JTAG / UART readout | Debug-port data extraction | eFuse **JTAG disable** + **UART download disable** (guide) | Irreversible; user-run |

## What is intentionally NOT defended / NOT built

- **Indiscriminate DoS tooling** (deauth/beacon floods) is not in the repo — by policy, not
  oversight.
- The tools are **detectable when active** (the honeypot and port scanner must talk on the
  network). No IDS/IPS evasion is included.
- Physical extraction by a well-resourced lab attacker (decapping, side-channel) is out of
  scope; Flash Encryption + Secure Boot raise the bar, not to nation-state-proof.

## Supply chain / CI posture

- Firmware uses **only** the bundled arduino-esp32 framework — no third-party Arduino
  libraries.
- PlatformIO platform pinned (`espressif32@6.5.0`); CI pins the ESP32 **core** versions,
  the arduino-cli version, actions by commit SHA, and runs with least-privilege
  `permissions: contents: read`.
- Secret scanning (gitleaks) and static analysis (cppcheck) run on every push
  (`.github/workflows/security.yml`).

See [`docs/device-hardening.md`](device-hardening.md) for the hardware lockdown steps.
