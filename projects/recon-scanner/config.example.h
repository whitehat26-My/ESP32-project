// config.example.h  —  copy to config.h and fill in for PORTSCAN mode.
// Only needed when SCAN_MODE == MODE_PORTSCAN. config.h is gitignored.
#pragma once

#define WIFI_SSID     "your-authorized-ssid"
#define WIFI_PASSWORD "your-wifi-password"

// Target to scan. Either a single host or a /24 base (last octet swept 1..254).
// Set SCAN_CIDR24 to 1 to sweep the whole /24 of TARGET_HOST's subnet.
#define TARGET_HOST   "10.0.0.10"
#define SCAN_CIDR24   0

// Comma-separated TCP ports to probe on each host.
#define TARGET_PORTS  { 21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389, 8080, 8443 }

// Per-port connect timeout (ms). Lower = faster sweep, more false "closed".
#define CONNECT_TIMEOUT_MS 350
