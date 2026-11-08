# ESP32-project

ESP32 security tooling for a **lab you own or are authorized to test**. The focus
is the blue-team / defensive side: detecting attacks, observing your own
traffic, and prototyping secure IoT.

## Scope

Everything here is passive or self-targeted. Use it only on networks and
devices you own or have written permission to test. Transmitting attack frames
(e.g. deauth) at networks you don't control is illegal in most jurisdictions —
keep that to isolated lab gear whose MACs you own.

## Modules

### WiFiIDS — passive 802.11 intrusion detector
A monitor-mode sniffer that **never transmits**. It:

- hops channels and counts deauth/disassoc frames, alarming on a flood;
- watches beacons for your protected SSID coming from an unexpected BSSID
  (evil-twin / rogue-AP signature);
- signals via Serial and the onboard LED.

**Build & flash (Arduino):**
1. Install the [Arduino-ESP32 core](https://docs.espressif.com/projects/arduino-esp32/).
2. Open `WiFiIDS/WiFiIDS.ino`.
3. Edit `WiFiIDS/config.h` — set `PROTECTED_SSID` and your real AP's BSSID in
   `ALLOWED_BSSIDS`, adjust channels/thresholds.
4. Select your ESP32 board, flash, open Serial Monitor @ 115200.

## Roadmap

- Lab-scoped deauth + handshake-capture study tool (targets locked to your own
  AP/device MACs), for learning the reconnect/handshake flow in a closed setup.
- BLE/Wi-Fi passive scanner with SD/CSV logging.
- PCAP capture of your own traffic for Wireshark.
- IoT hardening demos: mbedTLS, Secure Boot, flash encryption.
