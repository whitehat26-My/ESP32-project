# ESP32 device hardening — stop anyone from hacking the device itself

The offensive tools are unchanged. This guide protects the **device that runs them** so an
adversary who finds your ESP32 can't read its captured data, reflash it, crash it, or pull
secrets over a debug port.

There are two layers:

1. **Code-side hardening** — reversible, no brick risk. Built into the firmware, off by
   default. Turn it on with build flags. (Section 1.)
2. **Hardware lockdown (eFuses)** — Flash Encryption, Secure Boot, JTAG/UART disable. These
   are the strong protections, but they are **burned into one-time-programmable eFuses**.
   (Section 2.)

---

## ⚠️ Read this before Section 2

> Burning eFuses is **PERMANENT and cannot be undone.** A wrong step, or enabling Secure
> Boot / Flash Encryption *Release* mode, can leave a board that **can never be reflashed**
> or that **won't boot at all** — i.e. bricked.
>
> - **Do not practice on your only board.** Use a spare you can afford to lose.
> - Enable Flash Encryption in **Development** mode first; only go **Release** when you're
>   sure.
> - Keep your **signing keys / encryption keys offline and backed up.** Lose them and you
>   lose the ability to update the device.
> - The exact procedure depends on your **chip revision** and toolchain version. Follow the
>   official Espressif guide for your chip alongside this overview — don't paste commands
>   blind.

Official references (authoritative — follow these for the real procedure):
- Flash Encryption: <https://docs.espressif.com/projects/esp-idf/en/latest/esp32/security/flash-encryption.html>
- Secure Boot v2: <https://docs.espressif.com/projects/esp-idf/en/latest/esp32/security/secure-boot-v2.html>
- eFuse / `espefuse.py`: <https://docs.espressif.com/projects/esptool/en/latest/esp32/espefuse/index.html>

---

## 1. Code-side hardening (safe, reversible)

Provided by `hardening.h` (present in every project). Everything is OFF unless you enable
it, so normal builds are unaffected.

Enable per project via `platformio.ini`:

```ini
[env:esp32dev]
build_flags = -DFIELD_HARDENING=1 -DHARDENING_WDT_SECONDS=8 -DTAMPER_GPIO=15
```

or in the Arduino IDE add `#define FIELD_HARDENING 1` above `#include "hardening.h"`.

| Flag | Effect |
|---|---|
| `FIELD_HARDENING=1` | Master switch. Enables the task **watchdog** — if `loop()` hangs or is wedged by a DoS, the chip panic-reboots instead of staying dead. |
| `HARDENING_WDT_SECONDS=N` | Watchdog timeout (default 12s). |
| `TAMPER_GPIO=N` | If GPIO *N* reads LOW at boot (a tamper jumper/switch), **erase NVS** so a seized device yields no stored secrets. `-1` = disabled. |

> The anti-tamper wipe only helps if you actually store secrets in **NVS**. Credentials that
> are compiled into the sketch (`config.h`) live in the firmware image — protect those with
> **Flash Encryption** (Section 2). Consider moving Wi-Fi creds and captured material to NVS
> so the tamper wipe and flash encryption both cover them.

This layer verifies in CI (the `[hardened]` build lane).

---

## 2. Hardware lockdown (eFuses — permanent)

`espefuse.py` and `esptool.py` ship with the arduino-esp32 core, or install standalone:
`pip install esptool`. First, **always** read the current fuse state:

```bash
espefuse.py --port /dev/ttyUSB0 summary
```

### 2a. Flash Encryption (protects captured data + creds at rest)

Encrypts the firmware and data partitions with an AES-256 key held in an eFuse the CPU can
read but you cannot. A physical flash dump becomes useless.

- Easiest correct path is **ESP-IDF**: in `idf.py menuconfig` →
  *Security features* → *Enable flash encryption on boot*, choose **Development** mode,
  build + flash, verify, then later switch to **Release**.
- Modes: **Development** lets you re-flash a limited number of times (for iteration);
  **Release** locks it down (no plaintext re-flash). Go Release only when done.
- After enabling, also burn the download-mode guards so encryption can't be bypassed over
  serial: `DISABLE_DL_ENCRYPT`, `DISABLE_DL_DECRYPT`, `DISABLE_DL_CACHE`.

### 2b. Secure Boot v2 (only your firmware boots)

The chip verifies an RSA-3072 signature on the bootloader and app; unsigned/modified
firmware is refused.

- **Chip-revision caveat:** Secure Boot **v2** (RSA) requires **ESP32 revision 3 (ECO3)**.
  Check with `esptool.py --port /dev/ttyUSB0 chip_id` / `flash_id` (revision shown in
  `summary`). Older ESP32 revisions only support Secure Boot **v1** (AES) — different flow,
  and generally weaker; prefer a rev3 board (or an ESP32-S3) if Secure Boot matters to you.
- Enable via ESP-IDF menuconfig → *Security features* → *Enable hardware Secure Boot*.
  Generate the signing key with `idf.py secure-generate-signing-key`, **keep it offline**,
  and sign every future build with it.

### 2c. Disable JTAG (no debug readout/control)

```bash
espefuse.py --port /dev/ttyUSB0 burn_efuse JTAG_DISABLE 1
```

### 2d. Disable the UART ROM download mode (no serial readout/reflash)

```bash
# Availability depends on chip revision (later ESP32 silicon). Check `summary` first.
espefuse.py --port /dev/ttyUSB0 burn_efuse UART_DOWNLOAD_DIS 1
```

> **This ends your ability to flash the board over serial. Do it last, and only on a device
> whose firmware is final.** With Flash Encryption + Secure Boot already on, you usually do
> NOT need this as well.

---

## Recommended order

1. Develop and finalize firmware with **Section 1** hardening on (`FIELD_HARDENING=1`).
2. On a **spare** board: enable **Flash Encryption (Development)** → verify tools still run.
3. Enable **Secure Boot v2** (rev3 board) → verify.
4. Move to **Flash Encryption Release** once confident.
5. Optionally **disable JTAG**, then — only if required and truly final — **disable UART
   download**.
6. Store signing/encryption keys offline; label the hardened board; use a tamper-evident
   enclosure.

## Verifying

- `espefuse.py summary` shows the burned fuses (FLASH_CRYPT_CNT set, secure-boot enabled,
  JTAG disabled, etc.).
- A plaintext `esptool.py read_flash` on an encrypted device returns ciphertext.
- An unsigned firmware fails to boot on a Secure-Boot device.

## What this defends against

| Attack on the device | Defense |
|---|---|
| Dump flash → read captures / Wi-Fi creds | Flash Encryption (+ anti-tamper NVS wipe) |
| Reflash with malicious firmware | Secure Boot v2 |
| Read/control via JTAG | JTAG disable |
| Read/reflash via serial bootloader | UART download disable |
| Crash/hang via crafted frames or floods | Watchdog + bounds-checked parsers + DoS caps (Section 1 + firmware) |
