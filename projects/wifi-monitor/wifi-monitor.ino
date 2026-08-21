/*
 * wifi-monitor  —  passive 802.11 survey for the classic ESP32
 *
 * Puts the radio in promiscuous (monitor) mode, channel-hops 1..13, and builds a
 * live table of access points and clients it hears: SSID, BSSID, channel, RSSI,
 * and encryption. Prints a table to serial and emits CSV lines you can capture for
 * a site survey.
 *
 * RX only — this sketch never transmits. Authorized assessment / survey use only.
 *
 * Serial: 115200 baud.
 */

#include <WiFi.h>
#include <esp_wifi.h>
#include "hardening.h"   // optional device self-defense (off unless -DFIELD_HARDENING=1)

// ---------------- Tunables ----------------
static const uint32_t HOP_INTERVAL_MS = 300;   // dwell time per channel
static const uint32_t PRINT_INTERVAL_MS = 5000; // how often to reprint the table
static const uint8_t  MAX_CHANNEL = 13;         // 1..13 (region dependent)
static const uint8_t  MAX_APS = 64;             // table size

// ---------------- 802.11 frame structures ----------------
// Minimal management-frame header (works for beacons / probe responses).
typedef struct {
  uint8_t  frame_ctrl[2];
  uint8_t  duration[2];
  uint8_t  addr1[6];   // destination
  uint8_t  addr2[6];   // source
  uint8_t  addr3[6];   // BSSID
  uint8_t  seq_ctrl[2];
} __attribute__((packed)) wifi_hdr_t;

struct ApRecord {
  uint8_t  bssid[6];
  char     ssid[33];
  uint8_t  channel;
  int8_t   rssi;
  char     enc[8];     // "OPEN" / "WEP" / "WPA" / "WPA2" / "WPA3"
  uint32_t beacons;
  bool     used;
};

static ApRecord g_aps[MAX_APS];
static uint8_t  g_channel = 1;
static uint32_t g_lastHop = 0;
static uint32_t g_lastPrint = 0;
static uint32_t g_frameCount = 0;

// ---------------- Helpers ----------------
static void macToStr(const uint8_t *m, char *out) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static bool macEq(const uint8_t *a, const uint8_t *b) {
  for (int i = 0; i < 6; i++) if (a[i] != b[i]) return false;
  return true;
}

// Parse tagged parameters of a beacon/probe-resp to extract SSID, channel, and a
// rough encryption guess. `ies` points at the first tag; `len` is bytes remaining.
static void parseTags(const uint8_t *ies, int len, ApRecord *ap, uint16_t capability) {
  bool sawRSN = false, sawWPA = false;
  bool privacy = (capability & 0x0010) != 0;   // capability bit 4 = Privacy
  int i = 0;
  while (i + 2 <= len) {
    uint8_t tag = ies[i];
    uint8_t tlen = ies[i + 1];
    const uint8_t *val = &ies[i + 2];
    if (i + 2 + tlen > len) break;

    if (tag == 0x00) { // SSID
      uint8_t n = tlen > 32 ? 32 : tlen;
      memcpy(ap->ssid, val, n);
      ap->ssid[n] = '\0';
      if (n == 0) strcpy(ap->ssid, "<hidden>");
    } else if (tag == 0x03 && tlen >= 1) { // DS Parameter Set -> channel
      ap->channel = val[0];
    } else if (tag == 0x30) { // RSN -> WPA2/WPA3
      sawRSN = true;
    } else if (tag == 0xDD && tlen >= 4 &&      // vendor-specific WPA (Microsoft OUI)
               val[0] == 0x00 && val[1] == 0x50 && val[2] == 0xF2 && val[3] == 0x01) {
      sawWPA = true;
    }
    i += 2 + tlen;
  }
  if (sawRSN)       strcpy(ap->enc, "WPA2");   // RSN; WPA3 needs deeper AKM parse
  else if (sawWPA)  strcpy(ap->enc, "WPA");
  else if (privacy) strcpy(ap->enc, "WEP");
  else              strcpy(ap->enc, "OPEN");
}

static ApRecord *findOrAddAp(const uint8_t *bssid) {
  int freeSlot = -1;
  for (int i = 0; i < MAX_APS; i++) {
    if (g_aps[i].used && macEq(g_aps[i].bssid, bssid)) return &g_aps[i];
    if (!g_aps[i].used && freeSlot < 0) freeSlot = i;
  }
  if (freeSlot < 0) return nullptr; // table full
  ApRecord *ap = &g_aps[freeSlot];
  memset(ap, 0, sizeof(*ap));
  memcpy(ap->bssid, bssid, 6);
  ap->used = true;
  strcpy(ap->enc, "?");
  strcpy(ap->ssid, "?");
  return ap;
}

// ---------------- Promiscuous callback ----------------
static void snifferCb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *ppkt = (wifi_promiscuous_pkt_t *)buf;
  const uint8_t *payload = ppkt->payload;
  int len = ppkt->rx_ctrl.sig_len;
  if (len < (int)sizeof(wifi_hdr_t)) return;

  uint8_t subtype = (payload[0] & 0xF0) >> 4;   // 8 = beacon, 5 = probe response
  if (subtype != 8 && subtype != 5) return;

  const wifi_hdr_t *hdr = (const wifi_hdr_t *)payload;
  ApRecord *ap = findOrAddAp(hdr->addr3);
  if (!ap) return;

  ap->rssi = ppkt->rx_ctrl.rssi;
  ap->beacons++;
  g_frameCount++;

  // Fixed params after the 24-byte header: timestamp(8) interval(2) capability(2)
  int fixedOffset = 24;
  if (len < fixedOffset + 12) return;
  uint16_t capability = payload[fixedOffset + 10] | (payload[fixedOffset + 11] << 8);
  const uint8_t *ies = payload + fixedOffset + 12;
  int iesLen = len - (fixedOffset + 12);
  parseTags(ies, iesLen, ap, capability);
  if (ap->channel == 0) ap->channel = g_channel;  // fall back to current channel
}

// ---------------- Output ----------------
static void printTable() {
  int n = 0;
  Serial.println();
  Serial.println("=========================================================================");
  Serial.printf("APs seen: (frames=%lu)  CSV: BSSID,SSID,CH,RSSI,ENC,BEACONS\n", g_frameCount);
  Serial.println("BSSID              CH  RSSI  ENC    BEACONS  SSID");
  Serial.println("-----------------  --  ----  -----  -------  --------------------------");
  for (int i = 0; i < MAX_APS; i++) {
    if (!g_aps[i].used) continue;
    char mac[18];
    macToStr(g_aps[i].bssid, mac);
    Serial.printf("%-17s  %2u  %4d  %-5s  %7lu  %s\n",
                  mac, g_aps[i].channel, g_aps[i].rssi, g_aps[i].enc,
                  g_aps[i].beacons, g_aps[i].ssid);
    n++;
  }
  // Machine-readable CSV block (prefix "CSV," for easy grep/capture)
  for (int i = 0; i < MAX_APS; i++) {
    if (!g_aps[i].used) continue;
    char mac[18];
    macToStr(g_aps[i].bssid, mac);
    Serial.printf("CSV,%s,%s,%u,%d,%s,%lu\n",
                  mac, g_aps[i].ssid, g_aps[i].channel, g_aps[i].rssi,
                  g_aps[i].enc, g_aps[i].beacons);
  }
  Serial.printf("Total APs: %d\n", n);
}

// ---------------- Arduino entry points ----------------
void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n[wifi-monitor] passive 802.11 survey — RX only");
  memset(g_aps, 0, sizeof(g_aps));

  WiFi.mode(WIFI_STA);      // init+start the driver (NULL mode is a no-op at boot)
  WiFi.disconnect();        // stay unassociated — we only sniff, never associate
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
  Serial.println("[wifi-monitor] sniffing… channel-hopping 1..13");
  hardeningSetup();
}

void loop() {
  hardeningLoop();
  uint32_t now = millis();
  if (now - g_lastHop >= HOP_INTERVAL_MS) {
    g_lastHop = now;
    g_channel = (g_channel % MAX_CHANNEL) + 1;
    esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
  }
  if (now - g_lastPrint >= PRINT_INTERVAL_MS) {
    g_lastPrint = now;
    printTable();
  }
}
