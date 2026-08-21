# ble-scanner

Passive BLE recon. Continuously scans for BLE advertisements and enumerates each device
it hears — useful for spotting unmanaged / shadow BLE devices on-site. Observation only.

## What you get
Per device: **address + type, advertised name, TX power, RSSI (rough proximity),
service UUID, manufacturer data** (with a best-effort company-ID label). First-seen
devices are tagged `[NEW]`, and every hit emits a `CSV,...` line.

## Build & run
```bash
cd projects/ble-scanner
pio run -t upload
pio device monitor -b 115200
```
Or open `ble-scanner.ino` in the Arduino IDE and Upload.

## Example output
```
[NEW] 4c:11:22:33:44:55  RSSI -63 dBm
  addr=4c:11:22:33:44:55 rssi=-63 name="" mfg=Apple(0x004C) svc=0xfe9f
CSV,4c:11:22:33:44:55,-63,,0x004C,4C0010...
```
Proximity rule of thumb: RSSI closer to 0 = closer device (≈ -40 near, -90 far).

## Core-version note (important)
This sketch targets the **arduino-esp32 2.0.x** BLE API (`BLEAdvertisedDeviceCallbacks`,
`setAdvertisedDeviceCallbacks`). The pinned `platform = espressif32@6.5.0` provides it.

- **Arduino IDE:** in Boards Manager, install **esp32 v2.0.17** (Tools → Board →
  Boards Manager → esp32 → pick 2.0.17) so the BLE API matches.
- **Core 3.x** renamed these to `BLEScanCallbacks` / `setScanCallbacks` and changed
  string return types. To port, swap the callback base class and adjust
  `getName()/getManufacturerData()` handling (they return `String` in 3.x).

## Notes
- `SCAN_SECONDS` controls each pass length; results are cleared between passes to keep
  heap healthy on long runs.
- The company-ID table is a small sample — extend `companyName()` from the Bluetooth
  SIG assigned-numbers list for fuller labels.
- Classic ESP32 and ESP32-C3/S3 all support BLE; ESP32-S2 does **not**.
