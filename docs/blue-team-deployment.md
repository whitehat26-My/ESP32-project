# Blue-team deployment — ESP32 as defensive sensors

Two of the tools double as **detective sensors** you can leave running on your network. A
classic ESP32 can't be promiscuous (monitor) *and* associated (on the LAN) at the same
time, so this is a **two-sensor** deployment:

| Sensor | Firmware | Radio mode | Detects |
|---|---|---|---|
| Wi-Fi attack sensor | `rogue-ap-deauth-detector` | promiscuous (RX-only) | evil-twin / rogue APs, deauth & disassoc floods |
| Network tripwire | `honeypot-canary` | associated (station) | scanning / lateral movement touching fake SSH/HTTP/Telnet |

Both can emit **structured JSON alerts** for a SIEM. Enable with `-DALERT_JSON=1`.

---

## Sensor 1 — Wi-Fi attack sensor (serial → syslog)

Build with alerts on (`platformio.ini`):

```ini
build_flags = -DALERT_JSON=1 -DFIELD_HARDENING=1
```

Each alert prints a line prefixed `ALERT ` followed by JSON, e.g.:

```
ALERT {"sensor":"rogue-ap","type":"deauth_flood","deauth":42,"disassoc":3,"window_ms":2000,"channel":6,"src":"66:77:88:99:AA:BB","uptime_s":812}
ALERT {"sensor":"rogue-ap","type":"evil_twin","ssid":"CorpWiFi","bssids":2,"uptime_s":540}
```

The ESP32 has no LAN connection in this mode, so a small host (Raspberry Pi / mini-PC) reads
the USB serial and forwards to your SIEM:

```bash
# Forward every ALERT line to syslog (which your SIEM already ingests)
stdbuf -oL cat /dev/ttyUSB0 | grep --line-buffered '^ALERT ' \
  | while read -r _ json; do logger -t esp32-ids "$json"; done
```

or ship straight to a collector (e.g. netcat to a TCP syslog / Vector / Fluent Bit input):

```bash
stdbuf -oL cat /dev/ttyUSB0 | grep --line-buffered '^ALERT ' | nc siem.internal 5514
```

Pin the sensor to your AP's channel (edit `HOP_INTERVAL_MS`/set a fixed channel in the
sketch) for reliable counts on a known network; leave hopping for wide coverage.

---

## Sensor 2 — Network tripwire (direct webhook)

This sensor is on the LAN, so it can POST alerts itself — no host needed. Set the JSON flag
and a webhook URL:

```ini
build_flags = -DALERT_JSON=1 -DALERT_WEBHOOK_URL="http://siem.internal:8080/ids" -DFIELD_HARDENING=1
```

(and create `config.h` from `config.example.h` with your Wi-Fi creds). On every touch it
prints and POSTs:

```
ALERT {"sensor":"honeypot","type":"tcp_touch","service":"http","src_ip":"10.0.0.9","src_port":51544,"hit":1,"uptime_s":37}
```

The POST is a plain `application/json` body to your endpoint (a SIEM HTTP input, a webhook
relay, a Slack/Teams incoming webhook, etc.). Any connection to ports 22/23/80 on this
device is high-signal — nothing legitimate should ever talk to it.

> Deploy the tripwire on the segment you want to watch, ideally a quiet one, and give it a
> plausible hostname (`HONEYPOT_HOSTNAME` in `config.h`). Because it only *listens* and
> logs, it can't be used to pivot into the ESP32 (low-interaction, bounded reads, no shell).

---

## Alert schema (for SIEM parsing)

All alerts are one JSON object per line, prefixed with `ALERT `. Common field: `sensor`,
`type`, `uptime_s`. Type-specific fields:

| `type` | fields |
|---|---|
| `deauth_flood` | `deauth`, `disassoc`, `window_ms`, `channel`, `src` |
| `evil_twin` | `ssid` (JSON-escaped), `bssids` |
| `tcp_touch` | `service`, `src_ip`, `src_port`, `hit` |

Attacker-controlled text (the `ssid`) is JSON-escaped by the firmware, so it's safe to parse
and won't inject into your log pipeline.

---

## Hardening the sensors

Deployed sensors are field devices — harden them per
[`device-hardening.md`](device-hardening.md). At minimum build with `-DFIELD_HARDENING=1`
(watchdog) so a flood can't wedge the sensor; consider Flash Encryption if the honeypot's
`config.h` Wi-Fi creds matter.
