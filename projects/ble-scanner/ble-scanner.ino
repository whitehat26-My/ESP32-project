/*
 * ble-scanner  —  passive BLE recon (classic ESP32)
 *
 * Continuously scans for BLE advertisements and enumerates each device it hears:
 * address, address type, advertised name, TX power, RSSI (rough proximity),
 * service UUIDs, and manufacturer data (with a best-effort company-ID label).
 * First-seen devices are highlighted; a CSV line is emitted for each.
 *
 * Useful for finding unmanaged / shadow BLE devices on-site during an authorized
 * assessment. Passive observation only.
 *
 * Serial: 115200 baud.
 */

#include <Arduino.h>
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>
#include <map>
#include <string>

static const uint32_t SCAN_SECONDS = 5;   // per scan pass
static BLEScan *g_scan = nullptr;
static std::map<std::string, uint32_t> g_seen;  // addr -> times seen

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

static std::string hexOf(const std::string &s) {
  static const char *H = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : s) { out += H[c >> 4]; out += H[c & 0xF]; }
  return out;
}

class ScanCb : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice dev) override {
    std::string addr = dev.getAddress().toString();
    bool firstSeen = g_seen.find(addr) == g_seen.end();
    g_seen[addr]++;

    int rssi = dev.getRSSI();
    std::string name = dev.haveName() ? dev.getName() : std::string("");
    std::string mfg  = dev.haveManufacturerData() ? dev.getManufacturerData() : std::string("");

    uint16_t companyId = 0;
    if (mfg.size() >= 2) companyId = (uint8_t)mfg[0] | ((uint8_t)mfg[1] << 8);

    if (firstSeen) {
      Serial.printf("\n[NEW] %s  RSSI %d dBm\n", addr.c_str(), rssi);
    }
    Serial.printf("  addr=%s rssi=%d name=\"%s\"", addr.c_str(), rssi, name.c_str());
    if (dev.haveTXPower()) Serial.printf(" tx=%d", dev.getTXPower());
    if (companyId)         Serial.printf(" mfg=%s(0x%04X)", companyName(companyId), companyId);
    if (dev.haveServiceUUID())
      Serial.printf(" svc=%s", dev.getServiceUUID().toString().c_str());
    Serial.println();

    // CSV,<addr>,<rssi>,<name>,<companyId>,<mfgHex>
    Serial.printf("CSV,%s,%d,%s,0x%04X,%s\n",
                  addr.c_str(), rssi, name.c_str(), companyId, hexOf(mfg).c_str());
  }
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
}

void loop() {
  Serial.printf("\n--- scan pass (%us) — unique devices so far: %u ---\n",
                (unsigned)SCAN_SECONDS, (unsigned)g_seen.size());
  BLEScanResults results = g_scan->start(SCAN_SECONDS, /*is_continue=*/false);
  (void)results;
  g_scan->clearResults();  // free heap between passes
  delay(200);
}
