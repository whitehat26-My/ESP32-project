/*
 * recon-scanner  —  Wi-Fi recon for the classic ESP32 (two modes)
 *
 * MODE_PROBE    : passive promiscuous logger of client PROBE REQUESTs. Builds a picture
 *                 of nearby devices and the SSIDs in their preferred-network lists (PNL)
 *                 — useful for engagement scoping / social-engineering context. RX only.
 *
 * MODE_PORTSCAN : joins your authorized network (config.h) and runs a TCP-connect port
 *                 scan against a target host or /24. Ordinary connect() scanning against
 *                 hosts you are authorized to assess.
 *
 * Pick the mode below. Authorized assessment use only.
 * Serial: 115200 baud.
 */

// ============ choose one ============
#define MODE_PROBE     1
#define MODE_PORTSCAN  2
#define SCAN_MODE      MODE_PROBE     // <-- set to MODE_PROBE or MODE_PORTSCAN
// ====================================

#include <WiFi.h>
#include "hardening.h"   // optional device self-defense (off unless -DFIELD_HARDENING=1)

#if SCAN_MODE == MODE_PROBE
// ------------------------------------------------------------------ PROBE MODE
#include <esp_wifi.h>

static const uint32_t HOP_INTERVAL_MS = 300;
static const uint8_t  MAX_CHANNEL     = 13;
static uint8_t  g_channel = 1;
static uint32_t g_lastHop = 0;
static uint32_t g_probes = 0;

static void macToStr(const uint8_t *m, char *o) {
  snprintf(o, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0],m[1],m[2],m[3],m[4],m[5]);
}

// Pull the requested SSID from a probe-request's tagged params (tag 0).
static bool probeSsid(const uint8_t *p, int len, char *out) {
  int i = 24; // no fixed params in a probe request
  while (i + 2 <= len) {
    uint8_t tag = p[i], tlen = p[i + 1];
    if (i + 2 + tlen > len) break;
    if (tag == 0x00) {
      uint8_t n = tlen > 32 ? 32 : tlen;
      memcpy(out, &p[i + 2], n); out[n] = '\0';
      return true;  // n==0 means broadcast probe (wildcard)
    }
    i += 2 + tlen;
  }
  return false;
}

static void snifferCb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *ppkt = (wifi_promiscuous_pkt_t *)buf;
  const uint8_t *p = ppkt->payload;
  int len = ppkt->rx_ctrl.sig_len;
  if (len < 24) return;
  uint8_t subtype = (p[0] & 0xF0) >> 4;
  if (subtype != 4) return;             // 4 = probe request

  char ssid[33] = {0};
  bool have = probeSsid(p, len, ssid);
  char sta[18]; macToStr(&p[10], sta);  // addr2 = client
  g_probes++;
  if (have && ssid[0] != '\0')
    Serial.printf("[PROBE] %s  wants \"%s\"  rssi=%d  ch=%u\n",
                  sta, ssid, ppkt->rx_ctrl.rssi, g_channel);
  else
    Serial.printf("[PROBE] %s  (broadcast)  rssi=%d  ch=%u\n",
                  sta, ppkt->rx_ctrl.rssi, g_channel);
  Serial.printf("CSV,%s,%s,%d\n", sta, (have ? ssid : ""), ppkt->rx_ctrl.rssi);
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n[recon-scanner] PROBE mode — logging client probe requests (RX only)");
  WiFi.mode(WIFI_STA);      // init+start the driver (NULL mode is a no-op at boot)
  WiFi.disconnect();        // stay unassociated — we only sniff, never associate
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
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
}

#else
// --------------------------------------------------------------- PORTSCAN MODE
#include <esp_wifi.h>
#include <esp_random.h>

// Real settings go in config.h (gitignored); a local config.h is picked up automatically.
// If absent, the placeholder defaults below let it compile (edit config.h to actually run).
#if defined(__has_include)
#  if __has_include("config.h")
#    include "config.h"
#  endif
#endif
#ifndef WIFI_SSID
#  warning "config.h with WIFI_SSID not found - using placeholders. Copy config.example.h to config.h."
#  define WIFI_SSID     "your-authorized-ssid"
#  define WIFI_PASSWORD "your-wifi-password"
#endif
#ifndef TARGET_HOST
#  define TARGET_HOST "10.0.0.10"
#endif
#ifndef SCAN_CIDR24
#  define SCAN_CIDR24 0
#endif
#ifndef TARGET_PORTS
#  define TARGET_PORTS { 21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389, 8080, 8443 }
#endif
#ifndef CONNECT_TIMEOUT_MS
#  define CONNECT_TIMEOUT_MS 350
#endif

// OPSEC (optional): associate with a random locally-administered MAC (hygiene, not
// evasion - the scan itself is still fully visible). Keep within engagement rules.
#ifndef RANDOMIZE_MAC
#define RANDOMIZE_MAC 0
#endif

static const uint16_t kPorts[] = TARGET_PORTS;
static const int kNumPorts = sizeof(kPorts) / sizeof(kPorts[0]);

static void scanHost(IPAddress ip) {
  int openCount = 0;
  for (int i = 0; i < kNumPorts; i++) {
    WiFiClient c;
    if (c.connect(ip, kPorts[i], CONNECT_TIMEOUT_MS)) {
      Serial.printf("  OPEN  %s:%u\n", ip.toString().c_str(), kPorts[i]);
      Serial.printf("CSV,%s,%u,open\n", ip.toString().c_str(), kPorts[i]);
      openCount++;
      c.stop();
    }
    delay(5);
  }
  if (openCount == 0)
    Serial.printf("  (no listed ports open on %s)\n", ip.toString().c_str());
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n[recon-scanner] PORTSCAN mode — TCP-connect scan (authorized targets only)");
  WiFi.mode(WIFI_STA);
#if RANDOMIZE_MAC
  {
    uint8_t mac[6];
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)(esp_random() & 0xFF);
    mac[0] = (mac[0] & 0xFE) | 0x02;   // locally-administered, unicast
    esp_wifi_set_mac(WIFI_IF_STA, mac);
    Serial.printf("[recon-scanner] using random MAC %02X:%02X:%02X:%02X:%02X:%02X\n",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  }
#endif
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.printf("[recon-scanner] joining \"%s\"…\n", WIFI_SSID);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) { delay(400); Serial.print('.'); }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[recon-scanner] Wi-Fi FAILED — check config.h. Halting.");
    while (true) delay(1000);
  }
  Serial.printf("[recon-scanner] online as %s\n", WiFi.localIP().toString().c_str());

  IPAddress target;
  if (!target.fromString(TARGET_HOST)) {
    Serial.println("[recon-scanner] TARGET_HOST is not a valid IP. Halting.");
    while (true) delay(1000);
  }

#if SCAN_CIDR24
  Serial.printf("[recon-scanner] sweeping %u.%u.%u.1-254 …\n", target[0], target[1], target[2]);
  for (int last = 1; last <= 254; last++) {
    IPAddress ip(target[0], target[1], target[2], last);
    scanHost(ip);
  }
#else
  Serial.printf("[recon-scanner] scanning host %s …\n", target.toString().c_str());
  scanHost(target);
#endif
  Serial.println("[recon-scanner] scan complete.");
  hardeningSetup();
}

void loop() { hardeningLoop(); delay(1000); }

#endif
