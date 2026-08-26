/*
 * rogue-ap-deauth-detector  —  passive Wi-Fi attack detector (classic ESP32)
 *
 * Two blue-team detections, both purely RX (this sketch NEVER transmits):
 *   1) Evil-twin / rogue AP: the same SSID advertised from two or more different
 *      BSSIDs (a classic sign of an impostor AP).
 *   2) Deauth / disassoc flood: management-frame subtypes 0x0C (deauth) and 0x0A
 *      (disassoc) counted per source; a burst over threshold raises an alert.
 *
 * Alerts go to serial and blink the on-board LED (GPIO2 on most dev boards).
 * Authorized monitoring use only.
 *
 * Serial: 115200 baud.
 */

#include <WiFi.h>
#include <esp_wifi.h>
#include "hardening.h"   // optional device self-defense (off unless -DFIELD_HARDENING=1)

// ---------------- Tunables ----------------
static const uint32_t HOP_INTERVAL_MS   = 250;
static const uint32_t WINDOW_MS         = 2000; // deauth counting window
static const uint16_t DEAUTH_THRESHOLD  = 8;    // frames/window -> alert
static const uint8_t  MAX_CHANNEL       = 13;
static const uint8_t  MAX_SSIDS         = 48;
static const int      LED_PIN           = 2;

// STEALTH_MODE: this detector is already RX-only and transmits nothing, so it has no
// network/RF footprint to hide. Set to 1 to also keep the on-board LED dark for physical
// discretion (serial alerts still fire). 0 = LED alerts on.
#ifndef STEALTH_MODE
#define STEALTH_MODE 0
#endif

// ALERT_JSON: also emit one machine-readable JSON line per alert (prefix "ALERT ") so a
// host/Pi can forward it to a SIEM/syslog. See docs/blue-team-deployment.md. 0 = off.
#ifndef ALERT_JSON
#define ALERT_JSON 0
#endif

// ---------------- State ----------------
struct SsidRecord {
  char     ssid[33];
  uint8_t  bssids[4][6];  // track up to 4 BSSIDs advertising this SSID
  uint8_t  bssidCount;
  bool     used;
  bool     flaggedTwin;
};
static SsidRecord g_ssids[MAX_SSIDS];

static uint8_t  g_channel = 1;
static uint32_t g_lastHop = 0;
static uint32_t g_windowStart = 0;
static uint32_t g_deauthCount = 0;
static uint32_t g_disassocCount = 0;
static uint32_t g_totalDeauth = 0;
static uint8_t  g_lastAttacker[6] = {0};
static volatile bool g_twinBlink = false;   // set in RX callback, serviced in loop()

// ---------------- Helpers ----------------
static void macToStr(const uint8_t *m, char *out) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}
static bool macEq(const uint8_t *a, const uint8_t *b) {
  for (int i = 0; i < 6; i++) if (a[i] != b[i]) return false;
  return true;
}
static void blink(int times) {
#if STEALTH_MODE
  (void)times;   // LED suppressed for discretion
#else
  for (int i = 0; i < times; i++) {
    digitalWrite(LED_PIN, HIGH); delay(40);
    digitalWrite(LED_PIN, LOW);  delay(40);
  }
#endif
}

// Pull the SSID out of a beacon/probe-resp tagged-parameter list.
static bool extractSsid(const uint8_t *payload, int len, char *out) {
  int off = 24 + 12; // header + fixed params
  int i = off;
  while (i + 2 <= len) {
    uint8_t tag = payload[i], tlen = payload[i + 1];
    if (i + 2 + tlen > len) break;
    if (tag == 0x00) {
      uint8_t n = tlen > 32 ? 32 : tlen;
      memcpy(out, &payload[i + 2], n);
      out[n] = '\0';
      return n > 0;
    }
    i += 2 + tlen;
  }
  return false;
}

#if ALERT_JSON
// Print a JSON string body (no surrounding quotes), escaping quotes/backslashes/control
// chars so an attacker-chosen SSID can't break the JSON or inject into the log stream.
static void jsonEscaped(const char *s) {
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    unsigned char c = *p;
    if (c == '"' || c == '\\') { Serial.print('\\'); Serial.print((char)c); }
    else if (c < 0x20)         Serial.printf("\\u%04x", c);
    else                       Serial.print((char)c);
  }
}
#endif

static void checkEvilTwin(const char *ssid, const uint8_t *bssid) {
  SsidRecord *rec = nullptr;
  int freeSlot = -1;
  for (int i = 0; i < MAX_SSIDS; i++) {
    if (g_ssids[i].used && strcmp(g_ssids[i].ssid, ssid) == 0) { rec = &g_ssids[i]; break; }
    if (!g_ssids[i].used && freeSlot < 0) freeSlot = i;
  }
  if (!rec) {
    if (freeSlot < 0) return;
    rec = &g_ssids[freeSlot];
    memset(rec, 0, sizeof(*rec));
    rec->used = true;
    strncpy(rec->ssid, ssid, sizeof(rec->ssid) - 1);
    rec->ssid[sizeof(rec->ssid) - 1] = '\0';  // F3: don't rely on the memset for termination
  }
  for (int i = 0; i < rec->bssidCount; i++)
    if (macEq(rec->bssids[i], bssid)) return; // already known BSSID
  if (rec->bssidCount < 4) memcpy(rec->bssids[rec->bssidCount++], bssid, 6);

  if (rec->bssidCount >= 2 && !rec->flaggedTwin) {
    rec->flaggedTwin = true;
    Serial.println("\n*** ALERT: possible EVIL-TWIN / rogue AP ***");
    Serial.printf("    SSID \"%s\" seen from %u different BSSIDs:\n", ssid, rec->bssidCount);
    for (int i = 0; i < rec->bssidCount; i++) {
      char mac[18]; macToStr(rec->bssids[i], mac);
      Serial.printf("      - %s\n", mac);
    }
    g_twinBlink = true;   // do the LED blink in loop(), never delay() in the RX callback
#if ALERT_JSON
    Serial.print("ALERT {\"sensor\":\"rogue-ap\",\"type\":\"evil_twin\",\"ssid\":\"");
    jsonEscaped(ssid);
    Serial.printf("\",\"bssids\":%u,\"uptime_s\":%lu}\n",
                  rec->bssidCount, (unsigned long)(millis() / 1000));
#endif
  }
}

// ---------------- Promiscuous callback ----------------
static void snifferCb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *ppkt = (wifi_promiscuous_pkt_t *)buf;
  const uint8_t *p = ppkt->payload;
  int len = ppkt->rx_ctrl.sig_len;
  if (len < 24) return;

  uint8_t subtype = (p[0] & 0xF0) >> 4;

  if (subtype == 0x0C || subtype == 0x0A) {           // deauth / disassoc
    if (subtype == 0x0C) { g_deauthCount++; g_totalDeauth++; }
    else                 g_disassocCount++;
    memcpy(g_lastAttacker, &p[10], 6);                // addr2 = transmitter
    return;
  }
  if (subtype == 8 || subtype == 5) {                 // beacon / probe-resp
    char ssid[33];
    if (extractSsid(p, len, ssid) && ssid[0] != '\0')
      checkEvilTwin(ssid, &p[16]);                    // addr3 = BSSID
  }
}

// ---------------- Arduino entry points ----------------
void setup() {
  Serial.begin(115200);
  delay(300);
#if !STEALTH_MODE
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);
#endif
  Serial.println("\n[rogue-ap-deauth-detector] passive detector — RX only, never transmits");
  memset(g_ssids, 0, sizeof(g_ssids));

  WiFi.mode(WIFI_STA);      // init+start the driver (NULL mode is a no-op at boot)
  WiFi.disconnect();        // stay unassociated — we only sniff, never associate
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
  g_windowStart = millis();
  Serial.println("[rogue-ap-deauth-detector] watching for evil-twins + deauth floods…");
  hardeningSetup();
}

void loop() {
  hardeningLoop();
  uint32_t now = millis();

  if (g_twinBlink) { g_twinBlink = false; blink(6); }

  if (now - g_lastHop >= HOP_INTERVAL_MS) {
    g_lastHop = now;
    g_channel = (g_channel % MAX_CHANNEL) + 1;
    esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
  }

  if (now - g_windowStart >= WINDOW_MS) {
    if (g_deauthCount + g_disassocCount >= DEAUTH_THRESHOLD) {
      char mac[18]; macToStr(g_lastAttacker, mac);
      Serial.println("\n*** ALERT: DEAUTH/DISASSOC FLOOD detected ***");
      Serial.printf("    deauth=%lu disassoc=%lu in %lums (ch~%u), last src %s\n",
                    g_deauthCount, g_disassocCount, (unsigned long)WINDOW_MS,
                    g_channel, mac);
      blink(10);
#if ALERT_JSON
      Serial.printf("ALERT {\"sensor\":\"rogue-ap\",\"type\":\"deauth_flood\",\"deauth\":%lu,"
                    "\"disassoc\":%lu,\"window_ms\":%lu,\"channel\":%u,\"src\":\"%s\","
                    "\"uptime_s\":%lu}\n",
                    g_deauthCount, g_disassocCount, (unsigned long)WINDOW_MS, g_channel, mac,
                    (unsigned long)(now / 1000));
#endif
    } else if (g_deauthCount + g_disassocCount > 0) {
      Serial.printf("[info] deauth=%lu disassoc=%lu this window (total deauth=%lu)\n",
                    g_deauthCount, g_disassocCount, g_totalDeauth);
    }
    g_deauthCount = g_disassocCount = 0;
    g_windowStart = now;
  }
}
