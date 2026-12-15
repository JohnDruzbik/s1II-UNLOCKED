# Lumix S1II (`DC-S1M2`, Firmware `1.3` / `0131`) — Always-On RAW Lite Loader (`v3`)

Disable Panasonic Lumix S1II internal noise reduction and sharpening cleanly — either **temporarily in volatile RAM** (zero flash writes, resets on battery pull) or **automatically on every power-on via an SD / CFexpress card (`S1M2_NR0.BIN`)**.

> **STRICT COMPATIBILITY NOTICE:**  
> This release is built and verified **ONLY for Panasonic Lumix S1II (`DC-S1M2`) running official Firmware `1.3` (`0131`)**.  
> Built-in preflight checks enforce exact firmware identity matching (`0x52800021`), per-address guard words, and FNV-1a checksums before any memory or flash write occurs. **Do NOT use on S1IIE, S1RII, S5II, S5, or any S1II firmware version other than `1.3` (`0131`).**

---

## Two Ways to Use It

### Option 1 — Temporary RAM Mode (Zero Flash Writes — Try This First!)
- Patches **only active DRAM** over USB-C. Zero permanent flash writes, zero EEPROM writes.
- Pulling the camera battery out for **3 seconds** immediately restores **100% factory stock** (`Ver.1.3`).
- Great for one-off A/B camera tests or testing `RAW 1.3` safely before touching permanent flash.

### Option 2 — Always-On SD Card Mode (`v3`, Boot Auto-Loader)
- Installs a tiny verified `1024 B` card loader hook into `PB1` once, then loads your chosen `S1M2_NR0.BIN` profile automatically from your **Slot 2 SD card** (or Slot 1 CFexpress) **3–6 seconds after every power-on or battery swap**.
- **Instant stock fallback:** Power on *without* `S1M2_NR0.BIN` on any card and the camera boots **100% factory stock (`Ver.1.3`)**.
- **Zero flash writes during shooting:** All ISP switches are flipped only in temporary DRAM at boot, so losing power or pulling a battery mid-shoot cannot corrupt flash.

---

## Available Card Profiles (`sd_card_profiles\`)

Copy **`S1M2_NR0.BIN`** from ONE profile folder below to the root directory of your SD card (`B:\S1M2_NR0.BIN`):

| Profile Folder | On-Camera Label (`Firmware Version`) | Sites Disabled | Description |
| :--- | :--- | :---: | :--- |
| `05_FULL_RAW_BAYER` **(Recommended)** | **`RAW 1.3`** | **21 / 21** | Full Raw-Bayer: disables 3-Band Sharpening + EdgeBlend, 2D Spatial NR, 3D Temporal NR, SPNR Y/C, Online Chroma NR (`CSPR`/`CGDK`/`MC`), Skin LPF, and pre-demosaic Bayer NR (`B2B ELF`). |
| `04_DEEP_NO_BAYER` | **`PR0+1.3`** | **17 / 21** | Deep 0% Processing (disables all Core + SPNR + Online Chroma + Skin LPF; leaves pre-demosaic `B2B ELF` Bayer NR stock). |
| `01_ALLMAX_NR0_SHARP0` | **`PR0 1.3`** | **11 / 21** | Core 0% Processing (3-Band Sharpening + 2D Spatial NR + 3D Temporal NR). |
| `02_R2Y_NO_3DNR` | **`R2Y 1.3`** | **7 / 21** | 0% Sharpening + 0% 2D Spatial NR (keeps stock 3D Temporal NR enabled). |
| `03_SHARP_ONLY` | **`SH0 1.3`** | **4 / 21** | 0% 3-Band Sharpening + EdgeBlend only (keeps all factory NR enabled). |

### How to Confirm It Is Active On-Camera
Open **`Menu -> Wrench (Setup) -> Others 1 -> Firmware Version`**:
- **`Body Firmware: Ver.1.3`** -> Factory Stock (not loaded)
- **`Body Firmware: RAW 1.3`** (or `PR0+1.3` / `PR0 1.3` / `R2Y 1.3` / `SH0 1.3`) -> Active!

*(Note: After powering on with Always-On v3 installed, wait **~3–5 seconds** on the normal Live View screen before opening the Firmware Version menu so the post-mount settle counter completes.)*

---

## Requirements & First-Time Setup (Windows)

1. **Python 3.10+** installed with **"Add Python to PATH"** checked (uses built-in Windows WinUSB + COM APIs; zero `pip install` needed).
2. **WinUSB Driver for USB Service Mode (`04DA:2370`):**  
   If Windows doesn't already bind `WinUSB` when your S1II is in Service Mode (`04DA:2370`), install [Zadig](https://zadig.akeo.ie/), click **Options -> List All Devices**, select `04DA:2370` (Interface `0`), and install **WinUSB**. *(Temporary Dev Console `04DA:FFFE` uses Windows' built-in USB serial COM driver.)*
3. **Verify your camera is on Firmware `1.3` (`0131`)** before starting.

---

## Quick Start Guide (Guided Web App)

1. **Format a dedicated Slot 2 SD card** in-camera first (so it has a clean FAT/exFAT filesystem), then copy **`sd_card_profiles\05_FULL_RAW_BAYER\S1M2_NR0.BIN`** (`408 B`) onto the **root folder** of that SD card. *(Never format that SD card in-camera again afterward — shoot and format freely on your Slot 1 CFexpress card! You can flip the physical Lock tab on the SD card if desired.)*
2. Double-click **`Start_Loader_App.bat`** to open the guided loader UI at `http://127.0.0.1:8765/`.
3. Power on your S1II into **USB Service Mode**:
   - Dial on **Single Shot**, insert a card, hold **`PLAYBACK` + `AF-ON` + `DOWN`** while switching Power **ON**, then plug USB-C into your PC (**do not** tap PC Tether / PC Storage on the camera screen).
4. **First try Temporary RAM mode** (1 click) if you want zero flash writes.
5. For **Always-On SD Card mode**:
   - Click **Enable Temp Dev Console (`04DA:FFFE`)**, unplug USB-C for 3s (keep camera **ON**), and replug.
   - Click **Run 1-Click Safe Pre-Check (0 Flash)** -> probes the `PB1` hook live, dry-runs your SD card in RAM (`RAW 1.3`), and confirms `PB1` flash is clean stock.
   - With battery **> 50%** and USB-C untouched, type `YES_INSTALL_PB1_LOADER` and click **Install Always-On Loader to PB1**.
6. Once verified byte-for-byte, unplug USB-C, pull the battery for 5s, put your Slot 2 SD card in, power ON normally, wait ~3–4s on Live View, and verify **`Body Firmware: RAW 1.3`**!

---

## Built-In Cold-Boot & Uninstall Safety Architecture (`v3`)
- **4 Passive Cold-Boot Safety Gates (`PB1_CARD_LOADER`):**
  1. Waits until all post-boot partitions (`PB1..PB5`) have finished loading.
  2. Waits until the internal filesystem RPC client is initialized.
  3. Checks each slot's live drive handle before reading (`Slot A` CFexpress and `Slot B` SD).
  4. Waits `WARMUP_TICKS = 15` Live View ticks (~1–2s after mount) so boot never collides with card mount or display bring-up.
- **Isolated Per-Slot Retry Budgets (`48` retries each):** A fast-mounting CFexpress card in Slot 1 without `S1M2_NR0.BIN` can never consume Slot 2 SD's retry budget across cold battery swaps.
- **Atomic Two-Pass Verification:** Validates FNV-1a checksum, `0x00010131` firmware version, and all 24 instruction/guard pairs *before* patching a single ISP instruction in DRAM.
- **Write Ordering:** Flash install writes and verifies the `1024 B` cave *before* arming the 4-byte hook; upgrading disarms the old 4-byte hook back to stock *before* rewriting the cave; **Uninstall (`uninstall-always-on`)** restores the stock 4-byte hook first, verifies it, then zeroes the cave back to 100% factory bytes.
- **Never Touches Protected Regions:** Never writes `P06`, `PB3`, `PB5` flash, bootloader, or permanent EEPROM.

---

## MANDATORY RULE BEFORE FUTURE PANASONIC FIRMWARE UPDATES
Before installing any future official Panasonic firmware update (`1.4`, `2.0`, etc.):
1. Re-connect to this app over USB-C and run **Uninstall PB1** (`python s1m2_loader_tool.py uninstall-always-on`) to return `PB1` flash to 100% factory stock.
2. Then install Panasonic's official firmware update normally.

---

## CLI Alternative & Offline Verification
Advanced users can also use `S1II_NR0_Menu.bat` or run `s1m2_loader_tool.py` directly:
```bat
python s1m2_loader_tool.py verify-offline
python s1m2_loader_tool.py status
python s1m2_loader_tool.py enable-console
python s1m2_loader_tool.py test-ram --wait 10
python s1m2_loader_tool.py flash-readcheck
python s1m2_loader_tool.py install-always-on --confirm YES_INSTALL_PB1_LOADER
python s1m2_loader_tool.py uninstall-always-on --confirm YES_UNINSTALL
```

---

## Credits & Disclaimer
- Inspired by Riley Deacon's MIT-licensed `s5-unlocker` project & Baxter UI architecture.
- **AS-IS / Use at Your Own Risk:** Modifying camera firmware carries inherent risk even with extensive readback verification and offline simulation. Keep battery > 50%, do not unplug USB-C during permanent `PB1` install/uninstall, and always verify Firmware `1.3` (`0131`) before running.
