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
#include "config.h"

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

static void logHit(const char *svc, WiFiClient &c) {
  g_hitCount++;
  Serial.println("\n*** TRIPWIRE: connection to fake service ***");
  Serial.printf("    #%lu  service=%s  from=%s:%u  uptime=%lus\n",
                g_hitCount, svc, c.remoteIP().toString().c_str(),
                c.remotePort(), millis() / 1000);
}

static void handleClient(FakeService &s) {
  WiFiClient client = s.server->available();
  if (!client) return;

  logHit(s.name, client);

  if (strcmp(s.name, "http") == 0) {
    // Read (and log) the request line, then return a 401 and close.
    uint32_t start = millis();
    String reqLine;
    while (client.connected() && millis() - start < 1500) {
      while (client.available()) {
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
  if (s.banner) client.print(s.banner);
  uint32_t start = millis();
  String buf;
  while (client.connected() && millis() - start < 4000) {
    while (client.available()) {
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
}

void loop() {
  for (int i = 0; i < NUM_SERVICES; i++) handleClient(g_services[i]);
  delay(5);
}
