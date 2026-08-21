# wifi-monitor

Passive 802.11 survey. The ESP32 sits in promiscuous mode, channel-hops 1→13, and
builds a live table of the access points it hears.

**RX only — never transmits.** Authorized survey/assessment use only.

## What you get
- Live table: **BSSID, channel, RSSI, encryption (OPEN/WEP/WPA/WPA2), beacon count, SSID**.
- A `CSV,...` line per AP (grep the serial log to build a site-survey spreadsheet).

## Build & run
```bash
cd projects/wifi-monitor
pio run -t upload
pio device monitor -b 115200
```
Or open `wifi-monitor.ino` in the Arduino IDE (board: ESP32 Dev Module), Upload, and
open Serial Monitor at 115200.

## Reading the output
```
BSSID              CH  RSSI  ENC    BEACONS  SSID
AA:BB:CC:11:22:33   6   -47  WPA2       128  CorpWiFi
CSV,AA:BB:CC:11:22:33,CorpWiFi,6,-47,WPA2,128
```
Capture CSV to a file:
```bash
pio device monitor -b 115200 | grep '^CSV,' | tee survey.csv
```

## Notes / limitations
- Encryption is a quick heuristic from the RSN/WPA IEs + Privacy bit. WPA3/OWE need a
  deeper AKM-suite parse (left as an extension — see `parseTags()`).
- Hidden SSIDs show as `<hidden>` until a probe response reveals them.
- Table caps at `MAX_APS` (64); bump it in the sketch for busier sites.
- Channel range defaults to 1–13; set `MAX_CHANNEL` for your regulatory domain.

## Extending
This is the shared promiscuous base used by `rogue-ap-deauth-detector`,
`handshake-pmkid-capture`, and `recon-scanner` (probe mode). The `snifferCb()` +
`parseTags()` layout is intentionally simple so you can bolt on client tracking,
per-channel dwell tuning, or a deauth counter.
