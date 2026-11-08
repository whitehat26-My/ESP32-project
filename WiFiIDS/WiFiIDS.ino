/*
 * WiFiIDS — a passive 802.11 intrusion detector for the ESP32.
 *
 * What it does:
 *   - Puts the radio in promiscuous (monitor) mode and hops channels.
 *   - Counts deauthentication / disassociation frames and alarms on a flood.
 *   - Watches beacons for a protected SSID appearing from an unexpected BSSID
 *     (classic evil-twin / rogue-AP signature).
 *   - Signals alerts over Serial and the onboard LED.
 *
 * What it does NOT do: it never transmits. It only listens. Point it at a
 * network you own or are authorized to monitor.
 *
 * Board: any ESP32 (Arduino-ESP32 core). Flash, open Serial @ 115200.
 */

#include <Arduino.h>
#include "esp_wifi.h"
#include "esp_event.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <WiFi.h>
#include <string.h>
#include "config.h"

// ---- 802.11 frame layout (little-endian frame control) ------------------
typedef struct {
  uint8_t  frame_ctrl_lo;   // protocol/type/subtype
  uint8_t  frame_ctrl_hi;   // flags
  uint16_t duration;
  uint8_t  addr1[6];        // destination / receiver
  uint8_t  addr2[6];        // source / transmitter
  uint8_t  addr3[6];        // BSSID
  uint16_t seq_ctrl;
} __attribute__((packed)) wifi_mac_hdr_t;

// Frame types / subtypes we care about
static const uint8_t TYPE_MGMT        = 0x0;
static const uint8_t SUBTYPE_DEAUTH   = 0xC;
static const uint8_t SUBTYPE_DISASSOC = 0xA;
static const uint8_t SUBTYPE_BEACON   = 0x8;

// ---- Runtime state ------------------------------------------------------
static volatile uint32_t deauthCount = 0;    // touched in callback + loop
static uint32_t lastDeauthWindow = 0;
static uint32_t lastChannelHop = 0;
static uint8_t  channelIdx = 0;
static bool     alarmLatched = false;

// ---- Helpers ------------------------------------------------------------
static inline uint8_t frameType(uint8_t fcLo)    { return (fcLo & 0x0C) >> 2; }
static inline uint8_t frameSubtype(uint8_t fcLo) { return (fcLo & 0xF0) >> 4; }

static void macToStr(const uint8_t *m, char *out) {
  sprintf(out, "%02X:%02X:%02X:%02X:%02X:%02X",
          m[0], m[1], m[2], m[3], m[4], m[5]);
}

static bool bssidAllowed(const uint8_t *bssid) {
  const size_t n = sizeof(ALLOWED_BSSIDS) / sizeof(ALLOWED_BSSIDS[0]);
  for (size_t i = 0; i < n; i++) {
    if (memcmp(bssid, ALLOWED_BSSIDS[i], 6) == 0) return true;
  }
  return false;
}

static void raiseAlert(const char *tag, const char *detail) {
  digitalWrite(ALERT_LED_PIN, HIGH);
  alarmLatched = true;
  Serial.printf("[ALERT][%s] %s  (t=%lu ms)\n", tag, detail, (unsigned long)millis());
}

// Pull the SSID out of a beacon's tagged parameters.
// Returns length copied (0 if none / hidden), writes into ssidOut (<=32+1).
static uint8_t extractSsid(const uint8_t *payload, uint16_t len, char *ssidOut) {
  // MAC header (24) + fixed beacon fields (timestamp 8 + interval 2 + cap 2 = 12)
  const uint16_t tagStart = 24 + 12;
  if (len <= tagStart) return 0;
  uint16_t i = tagStart;
  while (i + 2 <= len) {
    uint8_t tagNum = payload[i];
    uint8_t tagLen = payload[i + 1];
    if (i + 2 + tagLen > len) break;
    if (tagNum == 0) {                 // SSID element
      uint8_t copy = tagLen > 32 ? 32 : tagLen;
      memcpy(ssidOut, &payload[i + 2], copy);
      ssidOut[copy] = '\0';
      return copy;
    }
    i += 2 + tagLen;
  }
  return 0;
}

// ---- Promiscuous RX callback -------------------------------------------
static void IRAM_ATTR promiscCb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;

  const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  const uint8_t *payload = pkt->payload;
  const uint16_t len = pkt->rx_ctrl.sig_len;
  if (len < sizeof(wifi_mac_hdr_t)) return;

  const wifi_mac_hdr_t *hdr = (const wifi_mac_hdr_t *)payload;
  if (frameType(hdr->frame_ctrl_lo) != TYPE_MGMT) return;

  const uint8_t subtype = frameSubtype(hdr->frame_ctrl_lo);

  if (subtype == SUBTYPE_DEAUTH || subtype == SUBTYPE_DISASSOC) {
    deauthCount++;
    return;
  }

  if (subtype == SUBTYPE_BEACON) {
    char ssid[33];
    if (extractSsid(payload, len, ssid) == 0) return;
    if (strcmp(ssid, PROTECTED_SSID) == 0 && !bssidAllowed(hdr->addr3)) {
      char bssidStr[18];
      macToStr(hdr->addr3, bssidStr);
      char detail[96];
      snprintf(detail, sizeof(detail),
               "SSID '%s' beaconed by unknown BSSID %s (ch %u, rssi %d)",
               ssid, bssidStr, pkt->rx_ctrl.channel, pkt->rx_ctrl.rssi);
      raiseAlert("EVIL_TWIN", detail);
    }
  }
}

// ---- Setup / loop -------------------------------------------------------
void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(200);
  pinMode(ALERT_LED_PIN, OUTPUT);
  digitalWrite(ALERT_LED_PIN, LOW);

  Serial.println();
  Serial.println("=== WiFiIDS: passive 802.11 intrusion detector ===");
  Serial.printf("Protected SSID: '%s'\n", PROTECTED_SSID);
  Serial.printf("Deauth alarm: >%lu frames / %lu ms\n",
                (unsigned long)DEAUTH_ALARM_THRESHOLD,
                (unsigned long)DEAUTH_WINDOW_MS);

  // Bring up Wi-Fi in a null state, then enable promiscuous monitoring.
  WiFi.mode(WIFI_MODE_NULL);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&promiscCb);
  esp_wifi_set_channel(SCAN_CHANNELS[0], WIFI_SECOND_CHAN_NONE);

  lastDeauthWindow = millis();
  lastChannelHop = millis();
  Serial.println("Listening...");
}

void loop() {
  const uint32_t now = millis();

  // Hop channels so we cover the band over time.
  if (now - lastChannelHop >= CHANNEL_DWELL_MS) {
    channelIdx = (channelIdx + 1) % (sizeof(SCAN_CHANNELS) / sizeof(SCAN_CHANNELS[0]));
    esp_wifi_set_channel(SCAN_CHANNELS[channelIdx], WIFI_SECOND_CHAN_NONE);
    lastChannelHop = now;
  }

  // Evaluate the deauth/disassoc flood window.
  if (now - lastDeauthWindow >= DEAUTH_WINDOW_MS) {
    const uint32_t count = deauthCount;
    deauthCount = 0;
    lastDeauthWindow = now;

    if (count > 0) {
      Serial.printf("[stat] deauth/disassoc in last %lu ms: %lu\n",
                    (unsigned long)DEAUTH_WINDOW_MS, (unsigned long)count);
    }
    if (count >= DEAUTH_ALARM_THRESHOLD) {
      char detail[80];
      snprintf(detail, sizeof(detail),
               "%lu deauth/disassoc frames in %lu ms — possible deauth attack",
               (unsigned long)count, (unsigned long)DEAUTH_WINDOW_MS);
      raiseAlert("DEAUTH_FLOOD", detail);
    } else if (alarmLatched && count == 0) {
      // Flood subsided and no evil twin this window — clear the LED.
      alarmLatched = false;
      digitalWrite(ALERT_LED_PIN, LOW);
      Serial.println("[info] alarm cleared");
    }
  }

  delay(5);
}
