# recon-scanner

Two recon tools in one sketch. Pick a mode at the top of `recon-scanner.ino`:

```c
#define SCAN_MODE  MODE_PROBE     // or MODE_PORTSCAN
```

## MODE_PROBE — client / preferred-network recon (passive)
Promiscuously logs 802.11 **probe requests**: which client MACs are around and which
SSIDs their devices are actively looking for (their preferred-network list). Great for
scoping an engagement and understanding the human/device landscape. **RX only.**

No config needed. Just build and watch:
```bash
cd projects/recon-scanner
pio run -t upload
pio device monitor -b 115200
```
Output:
```
[PROBE] 3C:AA:BB:11:22:33  wants "HomeNet"     rssi=-58  ch=6
[PROBE] 3C:AA:BB:11:22:33  (broadcast)         rssi=-59  ch=6
CSV,3C:AA:BB:11:22:33,HomeNet,-58
```

## MODE_PORTSCAN — on-network TCP port scan
Joins your authorized network and runs a straightforward **TCP-connect** scan against a
target host (or a whole /24). Ordinary `connect()` scanning — use only on hosts you're
authorized to assess.

Setup:
```bash
cd projects/recon-scanner
cp config.example.h config.h        # gitignored — never commit
$EDITOR config.h                    # WIFI creds + TARGET_HOST + ports + SCAN_CIDR24
# set SCAN_MODE to MODE_PORTSCAN in recon-scanner.ino
pio run -t upload
pio device monitor -b 115200
```
> Compiles **without `config.h`** (placeholder defaults + a `#warning`) so builds/CI pass
> out of the box; create `config.h` to actually run. Set `#define RANDOMIZE_MAC 1` for a
> random locally-administered MAC (OPSEC hygiene — see the top-level README).

Output:
```
[recon-scanner] scanning host 10.0.0.10 …
  OPEN  10.0.0.10:22
  OPEN  10.0.0.10:443
CSV,10.0.0.10,22,open
CSV,10.0.0.10,443,open
[recon-scanner] scan complete.
```

## Config (portscan)
- `TARGET_HOST` — single IP, or the base of a /24 when `SCAN_CIDR24 = 1`.
- `TARGET_PORTS` — the port list to probe.
- `CONNECT_TIMEOUT_MS` — lower = faster sweep but more false "closed" on slow hosts.

## Notes
- Connect scanning is not stealthy (it completes the TCP handshake) — that's fine and
  appropriate for authorized assessment; the ESP32 can't do raw SYN scans without a
  custom IP stack.
- A /24 sweep across many ports takes a while on one board; trim the port list or raise
  timeouts thoughtfully.
- Probe mode only sees devices that actively probe; many modern phones randomize MACs and
  probe less, so treat it as partial visibility.
