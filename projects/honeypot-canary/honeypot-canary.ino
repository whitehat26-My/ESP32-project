/*
 * honeypot-canary  —  low-interaction network tripwire (classic ESP32)
 *
 * Joins your authorized test network and opens a few fake services (SSH/HTTP/Telnet)
 * that do nothing useful except LOG every connection: source IP/port, timestamp, and
 * any bytes the client sends. Drop it on a segment; if anything touches it, you have a
 * high-signal indicator of scanning or lateral movement.
 *
 * It presents banners but never serves real functionality and stores no credentials.
 *
 * Setup: copy config.example.h -> config.h and set WIFI_SSID / WIFI_PASSWORD.
 * Serial: 115200 baud.
 */

#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_random.h>
#include "hardening.h"   // optional device self-defense (off unless -DFIELD_HARDENING=1)

// Real secrets go in config.h (gitignored). A local config.h (same folder) is picked up
// automatically. If you haven't created it yet, the placeholder defaults below let the
// sketch still compile — it just won't connect until you copy config.example.h to
// config.h and fill it in. (The #ifndef guards make this robust even though "config.h"
// is a common header name elsewhere in the SDK.)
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
#ifndef HONEYPOT_HOSTNAME
#  define HONEYPOT_HOSTNAME "printsrv-01"
#endif

// ---- OPSEC (optional) ----
// 1 = associate using a random *locally-administered* MAC instead of the factory
// Espressif MAC, so the assessment device isn't trivially fingerprinted/inventoried by
// its OUI. This is hygiene, not evasion: the honeypot's activity is unchanged and still
// visible. Keep within your engagement's rules.
#ifndef RANDOMIZE_MAC
#define RANDOMIZE_MAC 0
#endif

// Blue-team alerting (see docs/blue-team-deployment.md):
//  ALERT_JSON: also print a machine-readable JSON tripwire line (prefix "ALERT ").
//  ALERT_WEBHOOK_URL: with ALERT_JSON on, POST each alert to this URL (this sensor is
//    already on the network). Requires ALERT_JSON=1; leave "" to disable the POST.
#ifndef ALERT_JSON
#define ALERT_JSON 0
#endif
#ifndef ALERT_WEBHOOK_URL
#define ALERT_WEBHOOK_URL ""
#endif

struct FakeService {
  uint16_t    port;
  const char *name;
  const char *banner;   // sent on connect (nullptr = send nothing)
  WiFiServer *server;
};

// Banners chosen to look like ordinary services to a scanner.
static FakeService g_services[] = {
  { 22, "ssh",    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n", nullptr },
  { 23, "telnet", "\r\nUser Access Verification\r\n\r\nUsername: ",  nullptr },
  { 80, "http",   nullptr, nullptr },  // HTTP handled specially below
};
static const int NUM_SERVICES = sizeof(g_services) / sizeof(g_services[0]);

static const char *HTTP_RESPONSE =
  "HTTP/1.1 401 Unauthorized\r\n"
  "WWW-Authenticate: Basic realm=\"Router Admin\"\r\n"
  "Content-Type: text/html\r\n"
  "Connection: close\r\n"
  "Content-Length: 51\r\n\r\n"
  "<html><body><h1>401 Unauthorized</h1></body></html>";

static uint32_t g_hitCount = 0;

// Defined here (after FakeService) so the Arduino .ino prototype generator doesn't hoist
// FakeService-referencing prototypes above the struct definition on core 2.x.
#if ALERT_JSON
#include <HTTPClient.h>
static void postAlert(const char *json) {
  if (sizeof(ALERT_WEBHOOK_URL) <= 1) return;     // no URL configured
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http;
  http.begin(ALERT_WEBHOOK_URL);
  http.addHeader("Content-Type", "application/json");
  http.POST(String(json));
  http.end();
}
#endif

static void logHit(const char *svc, WiFiClient &c) {
  g_hitCount++;
  Serial.println("\n*** TRIPWIRE: connection to fake service ***");
  Serial.printf("    #%lu  service=%s  from=%s:%u  uptime=%lus\n",
                g_hitCount, svc, c.remoteIP().toString().c_str(),
                c.remotePort(), millis() / 1000);
#if ALERT_JSON
  // Fields are all sensor-controlled (fixed service name, numeric IP/port) — no
  // attacker-supplied text goes into the JSON, so no escaping is needed here.
  char json[192];
  snprintf(json, sizeof(json),
           "{\"sensor\":\"honeypot\",\"type\":\"tcp_touch\",\"service\":\"%s\","
           "\"src_ip\":\"%s\",\"src_port\":%u,\"hit\":%lu,\"uptime_s\":%lu}",
           svc, c.remoteIP().toString().c_str(), (unsigned)c.remotePort(),
           (unsigned long)g_hitCount, (unsigned long)(millis() / 1000));
  Serial.print("ALERT "); Serial.println(json);
  postAlert(json);
#endif
}

static void handleClient(FakeService &s) {
  WiFiClient client = s.server->available();
  if (!client) return;

  logHit(s.name, client);

  if (strcmp(s.name, "http") == 0) {
    // Read (and log) the request line, then return a 401 and close.
    // F2 hardening: the deadline is re-checked INSIDE the inner loop and each pass consumes
    // at most `budget` bytes, so a flooding/slow-loris client can't hold this single-threaded
    // service loop past the deadline and starve the other fake ports.
    const uint32_t DEADLINE = 1500;
    uint32_t start = millis();
    String reqLine;
    while (client.connected() && millis() - start < DEADLINE) {
      int budget = 512;
      while (client.available() && budget-- > 0 && millis() - start < DEADLINE) {
        char ch = client.read();
        if (ch == '\n') { start = 0; break; }
        if (ch != '\r' && reqLine.length() < 200) reqLine += ch;
      }
      if (start == 0) break;
      delay(5);
    }
    if (reqLine.length()) Serial.printf("    http-request: \"%s\"\n", reqLine.c_str());
    client.print(HTTP_RESPONSE);
    client.stop();
    return;
  }

  // SSH/Telnet: send banner, capture a little input, then drop.
  // F2 hardening: same bounded inner loop (deadline re-checked + per-pass byte budget).
  if (s.banner) client.print(s.banner);
  const uint32_t DEADLINE = 4000;
  uint32_t start = millis();
  String buf;
  while (client.connected() && millis() - start < DEADLINE) {
    int budget = 512;
    while (client.available() && budget-- > 0 && millis() - start < DEADLINE) {
      char ch = client.read();
      if (ch >= 32 && ch < 127 && buf.length() < 120) buf += ch;
    }
    delay(10);
  }
  if (buf.length()) Serial.printf("    captured-input: \"%s\"\n", buf.c_str());
  client.stop();
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n[honeypot-canary] low-interaction tripwire");

  WiFi.mode(WIFI_STA);
#if RANDOMIZE_MAC
  {
    uint8_t mac[6];
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)(esp_random() & 0xFF);
    mac[0] = (mac[0] & 0xFE) | 0x02;   // locally-administered (bit1=1), unicast (bit0=0)
    esp_wifi_set_mac(WIFI_IF_STA, mac);
    Serial.printf("[honeypot-canary] using random MAC %02X:%02X:%02X:%02X:%02X:%02X\n",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  }
#endif
#ifdef HONEYPOT_HOSTNAME
  WiFi.setHostname(HONEYPOT_HOSTNAME);   // set after mode(), before begin()
#endif
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.printf("[honeypot-canary] joining \"%s\"…\n", WIFI_SSID);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) {
    delay(400); Serial.print('.');
  }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[honeypot-canary] Wi-Fi FAILED — check config.h. Halting.");
    while (true) delay(1000);
  }
  Serial.printf("[honeypot-canary] online as %s\n", WiFi.localIP().toString().c_str());

  for (int i = 0; i < NUM_SERVICES; i++) {
    g_services[i].server = new WiFiServer(g_services[i].port);
    g_services[i].server->begin();
    g_services[i].server->setNoDelay(true);
    Serial.printf("    listening: %-6s tcp/%u\n", g_services[i].name, g_services[i].port);
  }
  Serial.println("[honeypot-canary] armed — any connection is an alert.");
  hardeningSetup();
}

void loop() {
  hardeningLoop();
  for (int i = 0; i < NUM_SERVICES; i++) handleClient(g_services[i]);
  delay(5);
}
