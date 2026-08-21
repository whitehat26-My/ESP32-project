# ESP32 Security-Assessment Toolkit

A collection of small, self-contained ESP32 firmware projects for **authorized**
wireless security assessment, network recon, and defensive monitoring. Built for the
**classic ESP32** (WROOM-class) — every project here runs on the **on-board Wi-Fi/BLE
radio only**, so nothing beyond the starter-kit board is required.

Each project is both a valid **Arduino IDE** sketch and an independent **PlatformIO**
project, so you can flash it whichever way you prefer.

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
