# s1II UNLOCKED — Lumix S1II (`DC-S1M2`, FW `1.3` / `0131`) Always-On RAW Lite Loader (`v3`)

Disable Panasonic Lumix S1II internal noise reduction and sharpening cleanly — either **temporarily in volatile RAM** (zero flash writes, resets on battery pull) or **automatically on every power-on via an SD / CFexpress card (`S1M2_NR0.BIN`)**.

> **STRICT COMPATIBILITY NOTICE:**  
> This release is built and verified **ONLY for Panasonic Lumix S1II (`DC-S1M2`) running official Firmware `1.3` (`0131`)**.  
> Built-in preflight checks enforce exact firmware identity matching (`0x52800021`), per-address guard words, and FNV-1a checksums before any memory or flash write occurs. **Do NOT use on S1IIE, S1RII, S5II, S5, or any S1II firmware version other than `1.3` (`0131`).**

---

## Why "RAW Lite"? — Organic, Filmic Cinema Texture Inside the S1II

**RAW Lite (`RAW 1.3`)** turns off all **21 internal noise-reduction, chroma-smoothing, skin-smoothing, and edge-sharpening stages** inside the Lumix S1II's ISP so internal V-Log footage stops looking like an over-sharpened, smeared mirrorless video image. Instead, it preserves **organic, natural, filmic, film-like texture and fine grain** — letting you shoot the **S1II as a true cinema camera internally** with IBIS, autofocus, and compact cards, without rigging an external ProRes RAW recorder.

### Recommended Shooting Modes
- **Internal 4K Downsampled (`400 Mbps ALL-I 10-bit 4:2:2`) — Top Cinema Pick:** Combines full-sensor oversampling with `~2.0 bits/pixel` per frame and `4:2:2` color (`~180 GB/hr`). Preserves natural, frame-to-frame sensor grain cleanly even in high-ISO shadows and fast handheld motion with virtually zero Long-GOP codec starvation.
- **5.1K Open Gate — Best for 3:2 Cinema Framing & Reframing:** Captures rich, organic micro-texture across the full `3:2` sensor height (`~90 GB/hr` at `200 Mbps` HEVC). Shines at base ISO and controlled lighting when you want maximum Open Gate reframing or anamorphic height without losing natural filmic texture.
- **Cinema Pairing Note:** Pairing **RAW Lite (`RAW 1.3`)** with a physical **clip-in OLPF** gives genuine optical anti-aliasing ahead of the sensor *plus* zero internal ISP sharpening/NR — delivering remarkably organic highlight roll-off, natural skin rendering, and cinema-grade grain inside internal S1II codecs.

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

**Download & Updates:** [https://github.com/JohnDruzbik/s1II-UNLOCKED](https://github.com/JohnDruzbik/s1II-UNLOCKED) (grab the latest ZIP from **Releases** or clone the repository).

---

## How It Works

### 1. What the S1II ISP Normally Applies (21 Stages Disabled)
Even in **V-Log**, Panasonic's Socionext Milbeaut image pipeline runs multiple noise-reduction, chroma-smoothing, skin-smoothing, and edge-sharpening passes before encoding your internal `4K 400M ALL-I 10-bit 4:2:2` or `6K Open Gate` file. **`05_FULL_RAW_BAYER` (`RAW 1.3`)** dynamically bypasses all **21 verified ISP stages** in active memory:
- **3-Band Edge Sharpening + EdgeBlend (`4` sites):** Stops high/mid/low-frequency edge haloing and artificial digital crispness.
- **2D Spatial NR (`3` sites):** Disables luminance/chroma spatial smoothing inside `2D NR` and `CNR_OTF_Y`.
- **3D Temporal NR Frame Averaging (`4` sites):** Disables temporal motion/grain blending (`3DNR_Set_Alpha`), restoring crisp, natural frame-to-frame grain with zero temporal smearing.
- **3DNR Spatial (`SPNR Y/C`, `2` sites) + Online Chroma NR (`CSPR`/`CGDK`/`MC`, `3` sites) + Skin LPF (`SLPFCTL`, `1` site):** Prevents flat waxy skin textures and plasticky shadow patches.
- **Pre-Demosaic Bayer NR (`B2B ELF`, `4` sites):** Disables wavelet smoothing right at the raw Bayer stage prior to demosaicing — giving `4K 400M ALL-I` internal recording natural, RAW-like micro-contrast and grain (especially paired with a physical clip-in OLPF).

### 2. Temporary RAM Mode (Zero Flash Writes)
When connected in **USB Service Mode (`04DA:2370`)**, `s1m2_nr0_unlocker.py` verifies the camera's firmware entry word (`0x52800021`), checks the adjacent instruction guard word at every target address, patches only **volatile DRAM**, reads every byte back to confirm, and updates **`Body Firmware`** to **`RAW 1.3`** (`0x12131A178`). Pulling the battery clears DRAM and returns the camera to 100% stock.

### 3. Always-On SD Card Mode (`PB1` v3 Cold-Boot Architecture)
Instead of permanently modifying ISP code in NAND, Always-On installs a single tiny **4-byte branch hook** in `PB1` (`osd_task` @ `0x12120CBE4` -> unused `1024 B` Cortex-A53 zero cave @ `0x12121A200`). On every power-on:
1. **Calls the stock UI function first** and preserves all AArch64 registers, flags, stack pointer, and 64-bit return values (`x0`/`x1`).
2. **Enforces 4 passive cold-boot readiness gates** before touching any card I/O:
   - Gate 1: All post-boot partitions (`PB1..PB5`) have finished loading (`POSTBOOT_STAGE >= 5`).
   - Gate 2: Panasonic's internal filesystem RPC client is initialized (`FS_INIT_FLAG != 0`).
   - Gate 3: At least one unchecked card slot shows a valid mounted drive handle (`Slot A` / `Slot B`).
   - Gate 4: Waits **`WARMUP_TICKS = 15`** display settle ticks (~3–6 seconds from cold boot) so SD mount and Live View bring-up finish cleanly with zero freezes.
3. **Isolated Per-Slot Retries (`48` each):** Slot 1 (CFexpress `A:\`) and Slot 2 (SD `B:\`) keep separate retry budgets (`retries_a` / `retries_b`), so a fast-mounting empty CFexpress card never starves a slower Slot 2 SD card after battery swaps.
4. **Atomic Two-Pass Loader & Fast Path:** Reads `S1M2_NR0.BIN` (up to `512 B`), validates the `S1NR` magic, FW `0131` version, **FNV-1a checksum**, and all **24 instruction + adjacent guard words** *before* writing a single ISP word in DRAM, flushes D-cache & I-cache, flips the `Body Firmware: RAW 1.3` menu indicator, and arms a **4-instruction tail-call fast path** (`done_fast = 1`) for zero runtime overhead for the rest of your shoot.

### 4. Built-In Fail-Safes
- **Never flashes `P06`, `PB3`, `PB5`, bootloader, or permanent EEPROM.**
- **Zero flash writes during shooting or battery swaps** — losing power mid-recording cannot corrupt NAND.
- **No card = 100% stock:** Booting without `S1M2_NR0.BIN` leaves every ISP stage completely factory (`Ver.1.3`).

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

## CLI Alternative, Offline Verification & Developer Context
- **For Developers & Future AI Models:** Read **[AI_CONTEXT_AND_ARCHITECTURE.md](AI_CONTEXT_AND_ARCHITECTURE.md)** for the full FW `0131` memory/flash map, exact `S1NR` v1 binary specification & SHA-256 hashes, `PB1` v3 cold-boot gate design, and 8 critical pitfalls to avoid.
- **Offline `.BIN` Builder & Verifier (No Python Needed):** Opening `s1m2_webusb.html` directly in Chrome/Edge lets you generate a self-verified `408 B` `RAW 1.3` `S1M2_NR0.BIN` (`fnv1a=0x5030ee9f`) and inspect any existing `.BIN` file before copying to your SD card. *(Live USB / Always-On PB1 flashing requires running `Start_Loader_App.bat`.)*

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
