# rogue-ap-deauth-detector

A passive blue-team monitor for two common Wi-Fi attacks. **RX only — this sketch never
transmits.** Authorized monitoring use only.

## Detections
1. **Evil-twin / rogue AP** — the same SSID advertised from two or more different BSSIDs.
2. **Deauth / disassoc flood** — management-frame subtypes `0x0C` (deauth) and `0x0A`
   (disassoc) counted per window; a burst over `DEAUTH_THRESHOLD` raises an alert.

Alerts print to serial **and** blink the on-board LED (GPIO2).

## Build & run
```bash
cd projects/rogue-ap-deauth-detector
pio run -t upload
pio device monitor -b 115200
```
Or open the `.ino` in the Arduino IDE and Upload.

## Example output
```
*** ALERT: possible EVIL-TWIN / rogue AP ***
    SSID "CorpWiFi" seen from 2 different BSSIDs:
      - AA:BB:CC:11:22:33
      - DE:AD:BE:EF:00:01

*** ALERT: DEAUTH/DISASSOC FLOOD detected ***
    deauth=42 disassoc=3 in 2000ms (ch~6), last src 66:77:88:99:AA:BB
```

## Tuning
- `DEAUTH_THRESHOLD` / `WINDOW_MS` — sensitivity of the flood alarm.
- `HOP_INTERVAL_MS` — faster hop = wider coverage but more missed frames per channel.
  To watch **one** channel continuously (e.g. your AP's), set a fixed channel in
  `setup()` and remove the hop in `loop()`.
- `LED_PIN` — change if your board's LED isn't on GPIO2.

## Notes
- Because it channel-hops, the deauth counter is approximate per channel; pin the
  channel for precise counts on a known AP.
- Legitimate networks sometimes send deauths (roaming, band-steering), so treat the
  flood alert as a signal to investigate, not proof of attack.
