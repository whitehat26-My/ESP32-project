# ESP32 Security-Assessment Toolkit

[![build](https://github.com/whitehat26-My/ESP32-project/actions/workflows/build.yml/badge.svg)](https://github.com/whitehat26-My/ESP32-project/actions/workflows/build.yml)
[![security](https://github.com/whitehat26-My/ESP32-project/actions/workflows/security.yml/badge.svg)](https://github.com/whitehat26-My/ESP32-project/actions/workflows/security.yml)

A collection of small, self-contained ESP32 firmware projects for **authorized**
wireless security assessment, network recon, and defensive monitoring. Built for the
**classic ESP32** (WROOM-class) — every project here runs on the **on-board Wi-Fi/BLE
radio only**, so nothing beyond the starter-kit board is required.

Each project is both a valid **Arduino IDE** sketch and an independent **PlatformIO**
project, so you can flash it whichever way you prefer.

> **Build status:** all six projects are compile-verified against **arduino-esp32 2.0.17**
> *and* **3.3.11** (see [`.github/workflows/build.yml`](.github/workflows/build.yml), which
> re-checks both on every push). The code is written to build on the 2.x and 3.x cores
> alike, so a future core update is unlikely to break it — and CI will flag it early if one does.

---

## ⚖️ Authorized use only

These tools are for security work you are **explicitly authorized** to perform — your
own networks/devices, a client engagement with signed scope, a lab, or a sanctioned
red/blue-team exercise. Passively capturing traffic, probing hosts, or capturing
authentication material on networks you do not own or have written permission to test
is illegal in most jurisdictions. **You are responsible for staying inside your scope
and the law.** When in doubt, don't.

### What this toolkit intentionally does *not* include

To keep the kit on the right side of "assessment" vs. "disruption", it deliberately
**excludes** indiscriminate denial-of-service / mass-disruption tooling:

- **Deauth / disassociation flooders** — wireless DoS that knocks every client in range
  offline.
- **Beacon / SSID spam** — nuisance/DoS that floods the airspace.
- **Mass evil-twin credential harvesting.**

These affect bystanders indiscriminately and aren't included regardless of
authorization. Note that the assessment capability here does **not** need them:
handshake/PMKID capture (project 5) is fully **passive**. If a scoped engagement
genuinely requires forced reassociation, mature public tools already exist
([ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder),
[esp32-deauther](https://github.com/SpacehuhnTech/esp8266_deauther)) — this repo does
not reimplement them.

---

## Projects

| # | Project | Radio use | What it does |
|---|---------|-----------|--------------|
| 1 | [`wifi-monitor`](projects/wifi-monitor) | passive | Promiscuous survey of APs/clients: SSID, BSSID, channel, encryption, RSSI → serial + CSV |
| 2 | [`rogue-ap-deauth-detector`](projects/rogue-ap-deauth-detector) | passive (RX only) | Flags evil-twin SSIDs and counts deauth/disassoc floods; LED + serial alerts |
| 3 | [`ble-scanner`](projects/ble-scanner) | passive | Enumerates nearby BLE devices, services, manufacturer data, RSSI proximity |
| 4 | [`honeypot-canary`](projects/honeypot-canary) | station | Fake SSH/HTTP/Telnet services that log any connection as a tripwire alert |
| 5 | [`handshake-pmkid-capture`](projects/handshake-pmkid-capture) | **passive** | Captures WPA/WPA2 EAPOL handshakes + PMKIDs for **offline** cracking (hashcat) |
| 6 | [`recon-scanner`](projects/recon-scanner) | passive + station | Probe-request/client recon, plus an on-network TCP port scanner |

---

## Hardware

- **Board:** classic ESP32 dev board (ESP32-WROOM-32 / "esp32dev"). Also works on
  most classic-ESP32 variants. (S2/C3 lack Bluetooth Classic; BLE project still works
  on C3/S3.)
- **USB cable** (data-capable) and the CP210x / CH340 driver for your board.
- Nothing else — no external RF modules needed for any project here.

## Flashing

See [`docs/flashing.md`](docs/flashing.md) for the full Arduino IDE and PlatformIO
setup. Quick version:

```bash
# PlatformIO (from inside any project folder)
cd projects/wifi-monitor
pio run -t upload
pio device monitor -b 115200
```

Or open the project's `.ino` in the Arduino IDE (board: "ESP32 Dev Module",
115200 baud) and click Upload.

## Connecting the ESP32 directly to your PC

On a **classic ESP32 (WROOM)** the USB port is wired to a **USB-to-UART bridge**
(CP210x or CH340) — the chip itself has **no native USB**. So when you plug it into a
computer it appears as a **serial / COM port**, not as a keyboard, drive, or network
device. Practically:

- **Flashing + live data.** That serial link is how you upload firmware and how you read
  everything these tools emit. Capture results straight to a file for your evidence log:
  ```bash
  # PlatformIO
  pio device monitor -b 115200 | tee capture_$(date +%F).log
  # or raw, without PlatformIO
  cat /dev/ttyUSB0 > capture.log   # Linux ; use the right port
  ```
  The `CSV,...` lines each project prints are made for exactly this — grep them into a
  spreadsheet.
- **It will *not* act as a USB attack device.** A classic ESP32 cannot pretend to be a
  keyboard/HID (BadUSB-style), a mass-storage device, or a USB NIC when plugged into a
  target — that needs native USB, i.e. an **ESP32-S2 or ESP32-S3**. If USB-HID endpoint
  testing is ever in your scope, that's the board to get, and I can add an S2/S3 HID
  project then.
- **No drivers, no problem.** If no serial port shows up, it's almost always the missing
  CP210x/CH340 driver or a charge-only cable — see [`docs/flashing.md`](docs/flashing.md).

## Stealth & OPSEC

What "stealth" can and can't mean here, honestly:

- **The five passive tools are silent by design.** `wifi-monitor`,
  `rogue-ap-deauth-detector`, `ble-scanner`, `handshake-pmkid-capture`, and
  `recon-scanner` (probe mode) run the radio in **receive-only** promiscuous mode and
  never transmit a frame. There is no beacon, no probe, no association — so there is
  nothing on the air for a WIDS/blue-team to detect. That's real, and it's a
  *correctness* property, not a trick.
- **`STEALTH_MODE`** (in `rogue-ap-deauth-detector`) keeps the on-board LED dark for
  physical discretion while still logging alerts over serial. Flip it to `1` to build a
  quiet sensor.
- **`RANDOMIZE_MAC`** (in `honeypot-canary` and `recon-scanner` station mode) associates
  using a random *locally-administered* MAC instead of the factory Espressif one, so the
  device isn't trivially fingerprinted by its OUI. This is OPSEC **hygiene** — the same
  thing modern phones do — not activity-hiding.
- **The two active tools are detectable by design, and that's intended.** The honeypot
  and the TCP port scanner have to talk on the network to do their job, so they *are*
  visible to it. This kit does **not** include IDS/IPS-evasion (timing/decoy/fragmentation
  tricks) — evading a defender's detection is out of scope regardless of authorization,
  and authorized engagements are typically coordinated with the blue team rather than
  hidden from it. If your rules of engagement call for covert testing, that's a scoping
  conversation with the client, not a firmware feature.

## Security & hardening

This repo has been security-audited and hardened. Two axes:

**The toolkit's own security** — the parsers that ingest hostile radio/network input are
bounds-checked (no OOB/overflow/RCE), DoS-resilient (BLE map capped, honeypot reads
bounded), secrets stay out of git, and every push runs **static analysis (cppcheck)** and
**secret scanning (gitleaks)** plus a **least-privilege, SHA-pinned** build
([`.github/workflows/security.yml`](.github/workflows/security.yml)).

**Protecting the ESP32 device itself** — so a found/seized device can't be read, reflashed,
crashed, or exploited:

- **Code-side (safe, reversible):** build with `-DFIELD_HARDENING=1` for a task **watchdog**
  (a flood/hang reboots instead of wedging) and an optional **anti-tamper NVS wipe**
  (`-DTAMPER_GPIO=n`). See [`hardening.h`](projects/wifi-monitor/hardening.h).
- **Hardware lockdown (permanent, eFuse):** **Flash Encryption**, **Secure Boot v2**, and
  **JTAG/UART disable** — step-by-step with brick warnings in
  [`docs/device-hardening.md`](docs/device-hardening.md).

Docs: [`SECURITY.md`](SECURITY.md) (disclosure) · [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md)
· [`docs/device-hardening.md`](docs/device-hardening.md) ·
[`docs/blue-team-deployment.md`](docs/blue-team-deployment.md) (run the detector + honeypot
as SIEM sensors). None of this removes any offensive capability — it's all additive defense.

## Repo layout

```
projects/<name>/
  <name>.ino          # the sketch (Arduino-IDE openable)
  platformio.ini      # PlatformIO build config (src_dir = .)
  README.md           # per-project usage & notes
  config.example.h    # (where creds are needed) copy to config.h and fill in
```

Real credentials live in `config.h`, which is **gitignored** — commit only
`config.example.h`.
