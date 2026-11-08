// config.h — Wi-Fi IDS settings
// Tune these for your lab. Everything here is about *detecting* attacks on a
// network you own, not generating them.

#pragma once

// ---- Channel hopping ----------------------------------------------------
// The monitor can only listen on one channel at a time, so it hops. List the
// channels you care about (1-13 for 2.4 GHz; 1/6/11 are the usual non-overlap).
static const uint8_t SCAN_CHANNELS[] = {1, 6, 11};
static const uint32_t CHANNEL_DWELL_MS = 300;   // time spent per channel

// ---- Deauth / disassoc flood detection ----------------------------------
// A handful of deauth frames is normal. A flood is not. If we see more than
// DEAUTH_ALARM_THRESHOLD management-disconnect frames inside one window,
// raise the alarm.
static const uint32_t DEAUTH_WINDOW_MS      = 1000;
static const uint32_t DEAUTH_ALARM_THRESHOLD = 20;

// ---- Rogue / evil-twin AP detection -------------------------------------
// List the SSID you want to protect and the BSSID(s) that are legitimately
// allowed to broadcast it (your real AP, mesh nodes, etc). A beacon carrying
// this SSID from any *other* BSSID is flagged as a possible evil twin.
#define PROTECTED_SSID "MyLabAP"

// Allowed BSSIDs for PROTECTED_SSID, as 6-byte MACs. Fill in your AP's real
// BSSID(s). Example below is a placeholder — replace it.
static const uint8_t ALLOWED_BSSIDS[][6] = {
  {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01},
};

// ---- Alerting -----------------------------------------------------------
#define ALERT_LED_PIN 2        // onboard LED on most ESP32 dev boards
#define SERIAL_BAUD   115200
