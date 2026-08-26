# honeypot-canary

A low-interaction network tripwire. The ESP32 joins your authorized network and opens
fake **SSH (22)**, **Telnet (23)**, and **HTTP (80)** services. They present believable
banners but do nothing real — their only job is to **log every connection** as a
high-signal alert. Drop it on a segment; if anything connects, someone is scanning or
moving laterally.

Stores **no credentials**; captures a little client input purely for the alert log.

## Setup (needs Wi-Fi credentials)
```bash
cd projects/honeypot-canary
cp config.example.h config.h        # config.h is gitignored — never commit it
$EDITOR config.h                    # set WIFI_SSID / WIFI_PASSWORD (your test network)
pio run -t upload
pio device monitor -b 115200
```
Arduino IDE: create `config.h` in this folder from `config.example.h` first, then Upload.

> The sketch **compiles without `config.h`** (it falls back to placeholder credentials and
> prints a `#warning`), so CI and a first build succeed out of the box — but it won't
> actually connect until you create `config.h` with a real authorized network.
>
> **OPSEC:** set `#define RANDOMIZE_MAC 1` (top of the `.ino`) to associate with a random
> locally-administered MAC instead of the factory Espressif one. Hygiene, not evasion — the
> honeypot's behavior is unchanged. See the top-level README's *Stealth & OPSEC* section.

## Example output
```
[honeypot-canary] online as 10.0.0.42
    listening: ssh    tcp/22
    listening: telnet tcp/23
    listening: http   tcp/80
[honeypot-canary] armed — any connection is an alert.

*** TRIPWIRE: connection to fake service ***
    #1  service=http  from=10.0.0.9:51544  uptime=37s
    http-request: "GET / HTTP/1.1"
```

## Test it
From another host on the same network:
```bash
nc 10.0.0.42 22          # -> SSH banner, logged
curl -i http://10.0.0.42 # -> 401, logged with the request line
```

## Extending
- **Off-device alerting** (stretch): in `logHit()`, POST to a webhook or publish to MQTT
  so hits reach your SIEM/phone instead of just serial. Add the HTTP client / PubSubClient
  include and your endpoint.
- Add more fake ports (e.g. 3389, 445, 8080) by extending `g_services[]`. Keep banners
  plausible so a scanner engages.
- Tune the read timeouts if you want to capture more/less client chatter.

## Notes
- One board handles a handful of low-rate ports comfortably; it's a canary, not a
  high-throughput sensor.
- Only deploy on networks you're authorized to monitor.
