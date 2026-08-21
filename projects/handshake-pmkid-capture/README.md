# handshake-pmkid-capture

Passive capture of WPA/WPA2 authentication material for **offline** auditing. The ESP32
watches promiscuously for the EAPOL frames of the 4-way handshake, classifies each
message (M1–M4), extracts the **PMKID** from M1 when present, and dumps the raw EAPOL
bytes + AP/client MACs so you can crack them offline with hashcat.

**This is passive. It never transmits and never deauthenticates anyone.** You capture
what naturally occurs when a client (re)associates. **Authorized WPA audits only.**

## Why passive is enough
The two things that make WPA crackable offline are:
- a **PMKID** (the AP hands it out in M1 — no client even needs to finish associating), or
- a full **4-way handshake** (captured when a client connects).

Neither requires you to knock anyone off the network. If you want to *speed up* capture
in a scoped test by forcing a reassociation, that's a deauth — a DoS technique this repo
deliberately doesn't implement (see the top-level README).

## Build & run
```bash
cd projects/handshake-pmkid-capture
pio run -t upload
pio device monitor -b 115200 | tee capture.log
```
Tip: set `CAPTURE_CHANNEL` (1–13) in the sketch to your target AP's channel so you don't
miss frames while hopping. `0` = hop across all channels.

## Example output
```
[EAPOL] M1 (AP->STA)  ch=6  AP=aa:bb:cc:11:22:33  STA=de:ad:be:ef:00:01  rssi=-52
  PMKID=1a2b3c4d5e6f...
  16800> 1a2b3c...*aabbcc112233*deadbeef0001*<ESSID_HEX>
  EAPOL_HEX=0203007502008a00...
  [stats] eapol=1 pmkid=1
```

## Cracking offline (hashcat)
1. **PMKID (old 16800 line above):** replace `<ESSID_HEX>` with the target SSID in hex
   (`echo -n "CorpWiFi" | xxd -p`). Save as `pmkid.16800`:
   ```bash
   hashcat -m 16800 pmkid.16800 wordlist.txt
   ```
2. **Modern 22000 (recommended):** the robust path is to save the raw frames and let
   `hcxtools` build the hash. Capture beacons with `wifi-monitor` (for the ESSID) and the
   EAPOL hex here, then assemble a `.pcapng`/`.hc22000` with
   [`hcxtools`](https://github.com/ZerBea/hcxtools) → `hcxpcapngtool`, and run:
   ```bash
   hashcat -m 22000 target.hc22000 wordlist.txt
   ```
   > A convenient alternative for full 22000 workflows is capturing with a Wi-Fi adapter in
   > monitor mode + `hcxdumptool`; this sketch gives you the same *material* on ESP32
   > hardware for PMKID and handshake bytes.

## Notes / limitations
- The 16800 line needs the ESSID appended (not present in EAPOL). Grab it from a beacon
  (`wifi-monitor`) for the same BSSID.
- Full automatic `.hc22000` assembly on-device (nonces + MIC + ESSID stitching) is left
  as an extension — the sketch prints every component you need to build it offline.
- Locking to the target channel dramatically improves capture reliability vs. hopping.
- Never run this against networks you aren't authorized to test.
