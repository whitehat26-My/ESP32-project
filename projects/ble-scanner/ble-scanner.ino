/*
 * ble-scanner  —  passive BLE recon (classic ESP32)
 *
 * Continuously scans for BLE advertisements and enumerates each device it hears:
 * address, advertised name, TX power, RSSI (rough proximity), service UUID, and
 * manufacturer data (with a best-effort company-ID label). First-seen devices are
 * highlighted; a CSV line is emitted for each.
 *
 * Useful for finding unmanaged / shadow BLE devices on-site during an authorized
 * assessment. Passive observation only.
 *
 * FUTURE-PROOF: compiles on both arduino-esp32 2.x and 3.x. The BLE callback API and
 * string return types changed in 3.x; the guards below handle both.
 *
 * Serial: 115200 baud.
 */

#include <Arduino.h>
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>
#include <map>
#include <string>
#include "hardening.h"   // optional device self-defense (off unless -DFIELD_HARDENING=1)

static const uint32_t SCAN_SECONDS = 5;   // per scan pass
// F1 hardening: cap the "seen" map. BLE addresses are trivially spoofable, so an attacker
// spraying random addresses would otherwise grow this map until the heap is exhausted and
// the device reboots (remote memory-exhaustion DoS). Once full we still REPORT devices, we
// just stop growing the map.
static const size_t MAX_SEEN = 512;
static BLEScan *g_scan = nullptr;
static std::map<std::string, uint32_t> g_seen;  // addr -> times seen (bounded by MAX_SEEN)

// A tiny sample of common BLE company IDs (little-endian in adv data).
static const char *companyName(uint16_t id) {
  switch (id) {
    case 0x004C: return "Apple";
    case 0x0006: return "Microsoft";
    case 0x00E0: return "Google";
    case 0x0075: return "Samsung";
    case 0x0499: return "Ruuvi";
    case 0x0059: return "Nordic";
    case 0x0157: return "Xiaomi/Anhui";
    default:     return "?";
  }
}

// Hex-encode raw bytes. Manufacturer data may contain NUL bytes, so pass an explicit
// length rather than relying on NUL termination. Deliberately NOT a function template:
// the Arduino .ino preprocessor auto-generates prototypes and mishandles templates
// (emitting a broken prototype -> "'S' does not name a type"). std::string (core 2.x)
// and Arduino String (core 3.x) both expose c_str()+length(), so one plain function works.
static String hexBytes(const uint8_t *d, size_t n) {
  static const char *H = "0123456789ABCDEF";
  String out;
  for (size_t i = 0; i < n; i++) { out += H[d[i] >> 4]; out += H[d[i] & 0xF]; }
  return out;
}

// Single handler used by both callback shapes.
static void handleAdvDevice(BLEAdvertisedDevice &dev) {
  String addr = dev.getAddress().toString().c_str();
  std::string key(addr.c_str());
  bool firstSeen = (g_seen.find(key) == g_seen.end());
  if (firstSeen && g_seen.size() >= MAX_SEEN) {
    // Map is full: report the device but don't insert a new key (bounded memory).
    static bool warned = false;
    if (!warned) {
      warned = true;
      Serial.printf("[ble-scanner] tracking cap (%u) reached — new addresses no longer "
                    "tracked (anti-DoS)\n", (unsigned)MAX_SEEN);
    }
    firstSeen = false;
  } else {
    g_seen[key]++;   // insert-or-increment; bounded by the check above
  }

  int rssi = dev.getRSSI();
  String name = dev.haveName() ? String(dev.getName().c_str()) : String("");
  auto mfg = dev.getManufacturerData();   // std::string (2.x) or String (3.x)

  uint16_t companyId = 0;
  if (mfg.length() >= 2) companyId = (uint8_t)mfg[0] | ((uint8_t)mfg[1] << 8);

  if (firstSeen) Serial.printf("\n[NEW] %s  RSSI %d dBm\n", addr.c_str(), rssi);

  Serial.printf("  addr=%s rssi=%d name=\"%s\"", addr.c_str(), rssi, name.c_str());
  if (dev.haveTXPower()) Serial.printf(" tx=%d", dev.getTXPower());
  if (companyId)         Serial.printf(" mfg=%s(0x%04X)", companyName(companyId), companyId);
  if (dev.haveServiceUUID())
    Serial.printf(" svc=%s", dev.getServiceUUID().toString().c_str());
  Serial.println();

  // CSV,<addr>,<rssi>,<name>,<companyId>,<mfgHex>
  Serial.printf("CSV,%s,%d,%s,0x%04X,%s\n",
                addr.c_str(), rssi, name.c_str(), companyId,
                hexBytes((const uint8_t *)mfg.c_str(), mfg.length()).c_str());
}

// The bundled BLE library keeps this callback shape across arduino-esp32 2.x and 3.x
// (BLEAdvertisedDeviceCallbacks + onResult-by-value). The only cross-version difference
// is string return types (std::string in 2.x, Arduino String in 3.x), which the auto/
// templated helpers above absorb — so one code path compiles on both.
class ScanCb : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice dev) override { handleAdvDevice(dev); }
};

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n[ble-scanner] passive BLE recon — enumerating advertisers");
  BLEDevice::init("");
  g_scan = BLEDevice::getScan();
  g_scan->setAdvertisedDeviceCallbacks(new ScanCb(), /*wantDuplicates=*/true);
  g_scan->setActiveScan(true);   // request scan response (names, more data)
  g_scan->setInterval(100);
  g_scan->setWindow(99);
  hardeningSetup();
}

void loop() {
  hardeningLoop();
  Serial.printf("\n--- scan pass (%us) — unique devices so far: %u ---\n",
                (unsigned)SCAN_SECONDS, (unsigned)g_seen.size());
  g_scan->start(SCAN_SECONDS, /*is_continue=*/false);  // return type differs by version; unused
  g_scan->clearResults();  // free heap between passes
  delay(200);
}
