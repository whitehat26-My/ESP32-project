/*
 * handshake-pmkid-capture  —  passive WPA/WPA2 material capture (classic ESP32)
 *
 * Sits in promiscuous mode and watches for the EAPOL (802.1X) frames of the WPA/WPA2
 * 4-way handshake. It:
 *   - identifies which handshake message (M1..M4) each EAPOL frame is,
 *   - extracts the PMKID from M1 when the AP includes it (enables clientless,
 *     offline auditing),
 *   - dumps the raw EAPOL bytes as hex plus the AP/client MACs so you can build a
 *     hashcat-crackable file OFFLINE.
 *
 * This is PASSIVE: it never transmits, never deauthenticates anyone. You capture what
 * naturally occurs when a client (re)associates. For authorized WPA audits only — the
 * captured material is cracked OFFLINE against networks you are permitted to test.
 *
 * Optionally lock to one channel (CAPTURE_CHANNEL) to avoid missing frames while
 * hopping. Serial: 115200 baud.
 */

#include <WiFi.h>
#include <esp_wifi.h>
#include "hardening.h"   // optional device self-defense (off unless -DFIELD_HARDENING=1)

// ---------------- Config ----------------
// 0 = channel-hop 1..13 (find handshakes anywhere, may miss frames).
// 1..13 = lock to that channel (best when you know the target AP's channel).
static const uint8_t  CAPTURE_CHANNEL = 0;
static const uint32_t HOP_INTERVAL_MS = 500;
static const uint8_t  MAX_CHANNEL     = 13;

// ---------------- State ----------------
static uint8_t  g_channel = 1;
static uint32_t g_lastHop = 0;
static uint32_t g_eapolSeen = 0;
static uint32_t g_pmkidSeen = 0;

// ---------------- Helpers ----------------
static void macToStr(const uint8_t *m, char *out) {
  snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}
static void printHex(const uint8_t *d, int n) {
  for (int i = 0; i < n; i++) Serial.printf("%02x", d[i]);
}

// Find the EAPOL payload inside an 802.11 data frame.
// Returns pointer to the start of the 802.1X header, or nullptr. Sets *eapolLen.
// Also returns header length via *hdrLen so callers can read addresses.
static const uint8_t *findEapol(const uint8_t *p, int len, int *eapolLen) {
  if (len < 24) return nullptr;
  uint8_t type    = (p[0] & 0x0C) >> 2;   // 2 = data
  uint8_t subtype = (p[0] & 0xF0) >> 4;
  if (type != 2) return nullptr;

  // QoS data frames (subtype & 0x08) carry a 2-byte QoS control field.
  int hdrLen = 24;
  if (subtype & 0x08) hdrLen += 2;
  // Address-4 present when ToDS && FromDS (WDS) — rare; add 6 bytes.
  bool toDS   = p[1] & 0x01;
  bool fromDS = p[1] & 0x02;
  if (toDS && fromDS) hdrLen += 6;

  // LLC/SNAP: AA AA 03 00 00 00 <ethertype>. EAPOL ethertype = 0x888E.
  if (len < hdrLen + 8) return nullptr;
  const uint8_t *llc = p + hdrLen;
  if (!(llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03 &&
        llc[6] == 0x88 && llc[7] == 0x8E)) return nullptr;

  const uint8_t *eapol = llc + 8;   // 802.1X header starts here
  *eapolLen = len - (int)(eapol - p);
  if (*eapolLen < 4) return nullptr;
  return eapol;
}

// Classify the 4-way handshake message from the EAPOL-Key Key Information field.
// eapol[0]=version, [1]=type(3=Key), [2..3]=body length, then Key Descriptor Type,
// then Key Information (2 bytes, big-endian) at offset 5..6.
static const char *classifyEapol(const uint8_t *eapol, int len, bool *isM1) {
  *isM1 = false;
  if (len < 7 || eapol[1] != 0x03) return "EAPOL(non-key)";
  uint16_t keyInfo = (eapol[5] << 8) | eapol[6];
  bool pairwise = keyInfo & 0x0008;
  bool install  = keyInfo & 0x0040;
  bool ack      = keyInfo & 0x0080;
  bool mic      = keyInfo & 0x0100;
  bool secure   = keyInfo & 0x0200;
  if (!pairwise) return "EAPOL(group)";
  if (ack && !mic && !install)      { *isM1 = true; return "M1 (AP->STA)"; }
  if (mic && !ack && !secure)       { return "M2 (STA->AP)"; }
  if (ack && mic && install)        { return "M3 (AP->STA)"; }
  if (mic && secure && !ack)        { return "M4 (STA->AP)"; }
  return "EAPOL(key)";
}

// Extract PMKID from the Key Data field of M1, if present.
// Key Data starts after the fixed 95-byte EAPOL-Key body header. PMKID lives in an
// RSN PMKID KDE: DD <len> 00 0F AC 04 <16-byte PMKID>.
static bool extractPmkid(const uint8_t *eapol, int len, uint8_t out[16]) {
  // 802.1X hdr(4) + descType(1) + keyInfo(2) + keyLen(2) + replay(8) + nonce(32)
  // + IV(16) + RSC(8) + reserved(8) + MIC(16) + keyDataLen(2) = 99
  const int KEY_DATA_OFFSET = 4 + 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8 + 16 + 2; // = 99
  if (len < KEY_DATA_OFFSET + 2) return false;
  const uint8_t *kd = eapol + KEY_DATA_OFFSET;
  int kdLen = len - KEY_DATA_OFFSET;
  int i = 0;
  while (i + 2 <= kdLen) {
    uint8_t tag = kd[i], tlen = kd[i + 1];
    if (i + 2 + tlen > kdLen) break;
    if (tag == 0xDD && tlen >= 20 &&
        kd[i + 2] == 0x00 && kd[i + 3] == 0x0F &&
        kd[i + 4] == 0xAC && kd[i + 5] == 0x04) {
      memcpy(out, &kd[i + 6], 16);
      return true;
    }
    i += 2 + tlen;
  }
  return false;
}

// ---------------- Promiscuous callback ----------------
static void snifferCb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_DATA) return;
  const wifi_promiscuous_pkt_t *ppkt = (wifi_promiscuous_pkt_t *)buf;
  const uint8_t *p = ppkt->payload;
  int len = ppkt->rx_ctrl.sig_len;

  int eapolLen = 0;
  const uint8_t *eapol = findEapol(p, len, &eapolLen);
  if (!eapol) return;

  g_eapolSeen++;

  // 802.11 addresses: addr1 (dst)=p[4], addr2 (src)=p[10], addr3 (bssid)=p[16].
  const uint8_t *a1 = p + 4, *a2 = p + 10, *bssid = p + 16;
  char ap[18], sta[18];
  bool isM1 = false;
  const char *msg = classifyEapol(eapol, eapolLen, &isM1);

  // Direction: for AP->STA frames FromDS=1 so src(addr2)=AP; else STA is src.
  bool fromDS = p[1] & 0x02;
  const uint8_t *apMac  = fromDS ? a2 : a1;
  const uint8_t *staMac = fromDS ? a1 : a2;
  (void)bssid;
  macToStr(apMac, ap);
  macToStr(staMac, sta);

  Serial.printf("\n[EAPOL] %s  ch=%u  AP=%s  STA=%s  rssi=%d\n",
                msg, g_channel, ap, sta, ppkt->rx_ctrl.rssi);

  if (isM1) {
    uint8_t pmkid[16];
    if (extractPmkid(eapol, eapolLen, pmkid)) {
      g_pmkidSeen++;
      Serial.print("  PMKID=");
      printHex(pmkid, 16);
      Serial.println();
      // hashcat -m 16800 style line: PMKID*APMAC*STAMAC*ESSID(hex)
      // ESSID isn't in EAPOL; fill it from a beacon capture (wifi-monitor) offline.
      Serial.print("  16800> ");
      printHex(pmkid, 16); Serial.print("*");
      for (int i = 0; i < 6; i++) Serial.printf("%02x", apMac[i]);  Serial.print("*");
      for (int i = 0; i < 6; i++) Serial.printf("%02x", staMac[i]); Serial.print("*");
      Serial.println("<ESSID_HEX>");
    }
  }

  // Raw EAPOL hex — save these to reconstruct a full hc22000 offline (see README).
  Serial.print("  EAPOL_HEX="); printHex(eapol, eapolLen); Serial.println();
  Serial.printf("  [stats] eapol=%lu pmkid=%lu\n", g_eapolSeen, g_pmkidSeen);
}

// ---------------- Arduino entry points ----------------
void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n[handshake-pmkid-capture] PASSIVE WPA/WPA2 capture — never transmits");
  Serial.println("  Authorized WPA audits only. Crack captured material OFFLINE.");

  WiFi.mode(WIFI_STA);      // init+start the driver (NULL mode is a no-op at boot)
  WiFi.disconnect();        // stay unassociated — we only sniff, never associate
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);

  if (CAPTURE_CHANNEL >= 1 && CAPTURE_CHANNEL <= MAX_CHANNEL) {
    g_channel = CAPTURE_CHANNEL;
    esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
    Serial.printf("  locked to channel %u\n", g_channel);
  } else {
    esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
    Serial.println("  channel-hopping 1..13 (set CAPTURE_CHANNEL to lock)");
  }
  hardeningSetup();
}

void loop() {
  hardeningLoop();
  if (CAPTURE_CHANNEL == 0) {
    uint32_t now = millis();
    if (now - g_lastHop >= HOP_INTERVAL_MS) {
      g_lastHop = now;
      g_channel = (g_channel % MAX_CHANNEL) + 1;
      esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
    }
  }
  delay(2);
}
