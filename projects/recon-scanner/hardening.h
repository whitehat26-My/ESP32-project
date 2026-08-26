/*
 * hardening.h  —  optional ESP32 device self-defense (shared across projects)
 *
 * Protects the DEVICE that runs the tools, without changing what the tools do. Everything
 * here is OFF by default and gated by FIELD_HARDENING, so normal builds are unaffected.
 *
 * Enable per project by adding to platformio.ini:
 *     build_flags = -DFIELD_HARDENING=1
 * (optionally -DHARDENING_WDT_SECONDS=8, -DTAMPER_GPIO=15), or `#define FIELD_HARDENING 1`
 * before including this header in the .ino.
 *
 * Features when enabled:
 *   - Task watchdog: reboots the device if loop() hangs or is wedged by a DoS.
 *   - Anti-tamper wipe: if TAMPER_GPIO reads active-low at boot, erase NVS so seized
 *     hardware yields no stored secrets. (Store your secrets/captures in NVS to benefit.)
 *
 * The strongest protections — Flash Encryption, Secure Boot, JTAG/UART lockdown — are
 * eFuse operations done on the chip; see docs/device-hardening.md. This header is the
 * safe, reversible, code-side layer.
 */
#pragma once
#include <Arduino.h>

#ifndef FIELD_HARDENING
#define FIELD_HARDENING 0
#endif

#ifndef HARDENING_WDT_SECONDS
#define HARDENING_WDT_SECONDS 12        // reboot if loop() stalls this long
#endif

#ifndef TAMPER_GPIO
#define TAMPER_GPIO -1                  // >=0: wipe NVS if this pin is LOW at boot
#endif

#if FIELD_HARDENING
#include <esp_task_wdt.h>
#include <nvs_flash.h>
#endif

// Call once at the END of setup().
static inline void hardeningSetup() {
#if FIELD_HARDENING
#if (TAMPER_GPIO) >= 0
  pinMode((TAMPER_GPIO), INPUT_PULLUP);
  delay(5);
  if (digitalRead((TAMPER_GPIO)) == LOW) {   // tamper jumper present at boot
    nvs_flash_erase();                         // destroy any stored secrets
    nvs_flash_init();                          // re-init a clean NVS and keep running
  }
#endif
  // Task watchdog: panic-reset the chip if the loop task stops feeding it.
#if ESP_ARDUINO_VERSION_MAJOR >= 3
  // IDF5 API: struct config; the core already inits the TWDT, so reconfigure it.
  esp_task_wdt_config_t cfg = { (uint32_t)(HARDENING_WDT_SECONDS) * 1000u, 0u, true };
  if (esp_task_wdt_reconfigure(&cfg) != ESP_OK) esp_task_wdt_init(&cfg);
#else
  // IDF4 API: (timeout_seconds, panic).
  esp_task_wdt_init((uint32_t)(HARDENING_WDT_SECONDS), true);
#endif
  esp_task_wdt_add(NULL);                       // watch the Arduino loop task
#endif
}

// Call once at the TOP of loop().
static inline void hardeningLoop() {
#if FIELD_HARDENING
  esp_task_wdt_reset();
#endif
}
