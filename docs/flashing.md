# Flashing & serial monitor

Two supported paths: the **Arduino IDE** (easiest with a starter kit) and
**PlatformIO** (best for the command line / CI). Pick one.

---

## 1. USB driver

Your ESP32 board uses a USB-to-UART bridge — usually **CP210x** (Silicon Labs) or
**CH340** (WCH). Install the matching driver, plug the board in, and confirm a serial
port appears:

- **Linux:** `ls /dev/ttyUSB*` (you may need to add yourself to the `dialout` group:
  `sudo usermod -aG dialout $USER`, then re-login).
- **macOS:** `ls /dev/cu.*`
- **Windows:** check Device Manager → Ports (COM & LPT).

---

## 2A. Arduino IDE

1. Install the **Arduino IDE** (2.x).
2. **File → Preferences → Additional boards manager URLs**, add:
   ```
   https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json
   ```
3. **Tools → Board → Boards Manager**, search **esp32**, install "esp32 by Espressif".
4. **Tools → Board** → **ESP32 Dev Module**.
5. **Tools → Port** → your serial port from step 1.
6. Open `projects/<name>/<name>.ino`.
7. Click **Upload** (→). If upload stalls at "Connecting…", hold the board's **BOOT**
   button until it starts.
8. **Tools → Serial Monitor**, set baud to **115200**.

> The folder name matches the `.ino` name on purpose — that's what the Arduino IDE
> requires. Just open the `.ino` and the IDE loads the whole folder.

---

## 2B. PlatformIO (CLI)

1. Install PlatformIO Core: `pip install platformio` (or the VS Code extension).
2. From inside a project folder:
   ```bash
   cd projects/wifi-monitor
   pio run                 # compile only
   pio run -t upload       # compile + flash
   pio device monitor -b 115200   # open serial monitor
   ```
   Combine upload + monitor:
   ```bash
   pio run -t upload -t monitor
   ```

Each project's `platformio.ini` pins `board = esp32dev`, `framework = arduino`, and
`monitor_speed = 115200`. If your board enumerates on a specific port, add
`upload_port = /dev/ttyUSB0` (or your port) to the `[env:esp32dev]` section.

---

## 3. Projects that need Wi-Fi credentials

`honeypot-canary` and `recon-scanner` (station mode) connect to a network. Copy the
template and fill in **your authorized test network**:

```bash
cd projects/honeypot-canary
cp config.example.h config.h      # config.h is gitignored — never commit it
$EDITOR config.h
```

---

## Troubleshooting

- **"Failed to connect / Timed out waiting for packet header"** — hold **BOOT** during
  upload; try a lower `upload_speed` (e.g. 115200); swap to a data-capable USB cable.
- **No serial port** — wrong/again missing USB driver, or a charge-only cable.
- **Garbled serial output** — monitor baud must be **115200**.
- **Promiscuous projects show nothing** — that's normal in a very quiet RF environment;
  move near active Wi-Fi and give it a few channel-hop cycles.
