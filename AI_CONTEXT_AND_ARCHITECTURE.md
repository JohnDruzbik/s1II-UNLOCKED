# AI Context & Architecture Guide — `s1II UNLOCKED` (`DC-S1M2`, FW `1.3` / `0131`)

> **Read this entire document before modifying any patch table, card `.BIN` generator, HTML fallback array, or AArch64 loader code.**  
> This guide explains exactly how **RAW Lite (`RAW 1.3`)** and the **`PB1` v3 Always-On SD Card Bootloader** work on the Panasonic Lumix S1II (`DC-S1M2`, Firmware `1.3` / `0131`) — and documents every critical pitfall that can silently break `S1M2_NR0.BIN` loading or hang cold boots if violated.

---

## 1. System Identity & Verified Memory / Flash Map (`FW 0131` ONLY)

- **Target Hardware:** Panasonic Lumix S1II (`DC-S1M2`), SoC `MC8243` (64-bit AArch64 + Socionext Milbeaut ISP).
- **Exact Firmware Requirement:** Official Firmware **`1.3` (`0131`)** ONLY.
  - Firmware entry sentinel: `*(uint32_t *)0x11D276000 == 0x52800021` (`mov w1, #1`).
  - USB Service Mode (`04DA:2370`, `WinUSB` Interface `0`): Service ID `DSCD641`. DRAM translation: `VA_TO_PA = 0x300000000`, `DRAM_BASE = 0x400000000` (`widx = ((va + VA_TO_PA) - DRAM_BASE) >> 1`).
  - Temporary HJ Shell Console (`04DA:FFFE`, USB CDC-ACM `COMx`): enabled strictly in **volatile RAM** by setting config word `9340 = 1` (`0x680` in live config bank; never written to EEPROM banks `0x10`/`0x11`). Battery pull resets `word 9340 = 0`.

### `P06` Post-Boot Partition Table (`0x11F20BED0`)
The cold-boot partition loader (`0x11DAE2C90`) linearly loads `PB1`, `PB3`, and `PB5` from NAND via `FN_NAND_READ` (`0x11DB01A30`) with **zero CRC / SHA / ECDSA signature checks**:

| Partition | NAND Flash Offset | Live RAM VA | Max Size | Role in `s1II UNLOCKED` |
| :--- | :---: | :---: | :---: | :--- |
| **`PB1`** | `0x03CC0000` | `0x121076000` | `0x6A0000` | **Active Always-On host.** Contains `osd_task` UI loop (`0x12120CBE4`) & `1024 B` Cortex-A53 zero cave (`0x12121A200`). |
| `PB2` | `0x04360000` | `0x121716000` | `0x020000` | Untouched (`0`-byte load). |
| `PB3` | `0x04380000` | `0x121736000` | `0x7E0000` | Untouched (playback/DCF hooks were proven dead with `calls=0` at idle/Playback). |
| `PB4` | `0x04B60000` | `0x121F16000` | `0x020000` | Untouched (`0`-byte load). |
| **`PB5`** | `0x04B80000` | `0x121F36000` | `0x1C0000` | **DRAM-ONLY volatile staging** for `FLASH_COMMIT_STUB` (`0x121F36410`). **NEVER flashed.** |

### Verified `PB1` Hook, Code Cave & Menu Indicator Anchors
- **Hook Site (`osd_task` main loop after `rcv_msg`, 20 KB stack, normal priority `0x6f`):**
  - Live VA: `0x12120CBE4` · NAND Flash Offset: `0x03E56BE4`
  - Stock u32: `0x97FD89F7` (`bl 0x12116F3C0`, a 1-instruction `ret` stub)
  - Patched u32: `0x94003587` (`bl 0x12121A200`)
  - Guard `next_u32` (`+4`): `0xB9400A64` (`ldr w4, [x19, #8]`)
- **Code Cave (`1024 B` = 2 aligned 512 B NAND sectors inside a 4092 B Cortex-A53 erratum 843419 zero island):**
  - Live VA: `0x12121A200..0x12121A5FF` · NAND Flash Offset: `0x03E64200`
  - Code + embedded ASCII paths ceiling: `0x12121A200..0x12121A5BF` (**hard limit `960 B`**, currently **`956 B`**!)
  - Live 64-byte Telemetry Block: `0x12121A5C0..0x12121A5FF` (`PB1_TELEM_VA`)
- **`Body Firmware` Menu Indicator (`Menu -> Wrench -> Others 1 -> Firmware Version`):**
  - Loader instruction @ `0x12131A178`: stock `0xFD4556C0` (`"Ver."`) -> patched `0xFD455EC0` (reads 8-byte UTF-16LE slot `@ 0x12131AAB8`, guard `+4 = 0xFD003FE0`).
  - String slot @ `0x12131AAB8..0x12131AABF`: stock `0x00000000, 0x00000000`, guard `@ 0x12131AAC0 = 0xD10403FF`. Writes 4 ASCII chars in UTF-16LE (`"RAW "`, `"PR0+"`, `"PR0 "`, `"R2Y "`, `"SH0 "`) immediately preceding `"1.3"`.

---

## 2. Exact `S1M2_NR0.BIN` (`S1NR` v1) Binary Format & Canonical Hashes

Every `S1M2_NR0.BIN` file is a deterministic little-endian binary read into a `512 B` stack buffer (`FN_READ_CARD_FILE @ 0x11DAE44B0`):

```
Header (24 bytes, <6I):
  +0x00 u32 : 0x524E3153 ("S1NR" magic)
  +0x04 u32 : 0x00010131 (schema v1 + FW 0131)
  +0x08 u32 : 0x52800021 (expected *(0x11D276000) firmware entry word)
  +0x0C u32 : count      (1..30 inclusive; max file length = 24 + 30*16 = 504 B <= 512 B)
  +0x10 u32 : fnv1a_32   (FNV-1a 32-bit, offset 0x811C9DC5, prime 0x01000193, over bytes [0..15] + [20..len))
  +0x14 u32 : flags      (0)

Entries (count * 16 bytes, each <4I):
  +0x00 u32 : p06_offset (target_va - 0x11D276000)
  +0x04 u32 : orig_u32   (expected stock instruction/word at target_va)
  +0x08 u32 : patch_u32  (replacement instruction/word to write at target_va)
  +0x0C u32 : next_u32   (mandatory guard word at target_va + 4)
```

### Canonical Live-Verified Profiles (`s1m2_card_builder.py` & `s1m2_webusb.html`)

Any valid generator (Python CLI, local web app, or standalone `file:///` HTML) **MUST produce these exact byte sizes, FNV-1a checksums, and SHA-256 hashes**:

| Profile Folder | Menu Badge | Size | Entries (ISP + UI) | FNV-1a (`+0x10`) | SHA-256 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `05_FULL_RAW_BAYER` (**RAW Lite**) | **`RAW 1.3`** | **`408 B`** | **24** (21 + 3) | **`0x5030ee9f`** | `dac370b8f828c744436575742f811a1e1730c4d0312f56e827afba571e2d57be` |
| `04_DEEP_NO_BAYER` | `PR0+1.3` | `344 B` | 20 (17 + 3) | `0x5bcee6ab` | `ac9e001819ad351f4d9a167326ac6b0ea7e7fdc344beeba0f799cdade2faf822` |
| `01_ALLMAX_NR0_SHARP0` | `PR0 1.3` | `248 B` | 14 (11 + 3) | `0x49331abb` | `2f8b12a16f4b07f5b89c334a8544de402a64164fc636adaf269ce261dbc8a2e9` |
| `02_R2Y_NO_3DNR` | `R2Y 1.3` | `184 B` | 10 (7 + 3) | `0xed439647` | `08588a02d0fe00e0e583e7490bfb91e4d7c9758ac8ee7fcb291f22424c4b7948` |
| `03_SHARP_ONLY` | `SH0 1.3` | `136 B` | 7 (4 + 3) | `0x643d3c10` | `0b61644fa761bd9d9aa3461f536d98807f2fe79e9c4e0f0311ecad2f8d38cb0e` |

### The 21 Verified Milbeaut ISP Bypass Sites (`s1m2_verified_patches.json`)
- **Sharp (`4` sites):** `R2Y_HighEdge_OFF` (`0x11e4465b0`), `R2Y_MediumEdge_OFF` (`0x11e446b94`), `R2Y_LowEdge_OFF` (`0x11e4473a4`), `R2Y_EdgeBlend_OFF` (`0x11e447f38`).
- **2D Spatial NR (`3` sites):** `R2Y_Ynr_OFF` (`0x11e446468`), `R2Y_ColorNR_OFF` (`0x11e44844c`), `CNR_OTF_Y_OFF` (`0x11e3f09bc`).
- **3D Temporal NR (`4` sites):** `3DNR_AlphaSel_Fix` (`0x11e3e6e14`), `3DNR_AlphaMax_B1..B3` (`0x11e3e6e30`, `0x11e3e6e38`, `0x11e3e6e40`).
- **3DNR Spatial (`2` sites):** `3DNR_Spnr_Y_OFF` (`0x11e3e8500`), `3DNR_Spnr_C_OFF` (`0x11e3e850c`).
- **Online Chroma NR (`3` sites):** `CNR_OTF_C_CSPR_OFF` (`0x11e3f0628`), `CNR_OTF_C_CGDK_OFF` (`0x11e3f0638`), `CNR_OTF_C_MC_OFF` (`0x11e3f0648`).
- **Skin LPF (`1` site):** `R2Y_SkinLpf_OFF` (`0x11e44c4c4`).
- **Pre-Demosaic Bayer NR (`4` sites):** `B2B_ELF_N1_5_OFF` (`0x11e429400`), `B2B_ELF_N5_9_OFF` (`0x11e429408`), `B2B_ELF_F9_OFF` (`0x11e429410`), `B2B_ELF_LUMI_OFF` (`0x11e429420`).

---

## 3. How `PB1_CARD_LOADER` (`v3`) Works Safely Across Cold Boots & Battery Swaps

1. **4-Instruction Zero-Overhead Fast Path (`+0x00..+0x0F`):** Checks `done_fast` (`[PB1_TELEM_VA + 0x28]`). Once `RAW 1.3` is applied (or both slots confirmed absent), branches directly (`b 0x12116F3C0`) preserving `x0..x15`, `x19..x30`, `sp`, and `NZCV`.
2. **Strict ABI Preservation:** Slow path saves `x19..x30`, calls stock `0x12116F3C0` FIRST with untouched `x0..x7`, saves 64-bit return `x0/x1`, and restores them on exit.
3. **4 Passive Read-Only Cold-Boot Readiness Gates:**
   - **Gate 1:** `*(uint32_t *)0x117B3AB78 >= 5` (`POSTBOOT_STAGE_VA`, P06 literal `@ 0x11DAE7A30`) — waits until ALL of `PB1..PB5` finish loading.
   - **Gate 2:** `*(uint8_t *)0x1179A0900 != 0` (`FS_INIT_FLAG_VA`, P06 literal `@ 0x11D7F1288`) — waits until Panasonic's own boot task initializes the FS RPC client (preventing `osd_task` from triggering early FS init `0x11D7F1194`).
   - **Gate 3:** `*(uint64_t *)(0x1179A0C70 + slot*8) != 0` (`FS_DRIVE_HANDLES_VA`, matching live `fs_mount_table @ 0x1179A0560`) — never calls `FN_READ_CARD_FILE` on an empty/unmounted slot.
   - **Gate 4:** `warmup_count >= WARMUP_TICKS` (`15`, stored at `[PB1_TELEM_VA + 0x2C]`) — skips 15 post-mount `osd_task` ticks (~3–6 seconds total from power-on) so Live View and card mount settle completely.
4. **Isolated Per-Slot Retry Budgets (`48` each):**
   - Because Panasonic's `0x11DAE3D50` maps generic/missing-file errors to `0x8000000F`, Slot 1 CFexpress (`A:\`, usually lacking `S1M2_NR0.BIN`) increments **`retries_a`** (`+0x24`), while Slot 2 SD (`B:\`) increments **`retries_b`** (`+0x30`). Slot 1 can **never** exhaust Slot 2's retry budget during a cold battery swap.
5. **Atomic Two-Pass Verification & Cache Coherency:**
   - **Pass 1** verifies EVERY entry's `next_u32` guard (with adjacent-word re-run support for `0x12131AAB8`/`0x12131AABC`) and `cur in {orig_u32, patch_u32}` *before* writing anything. Any single mismatch sets `STATUS_LDER` (`0x5245444C`) and performs **0 writes**.
   - **Pass 2** writes all `count` words to volatile DRAM, calls `FN_DCACHE_CLEAN` (`0x11D277B1C`) + `FN_ICACHE_INVAL` (`0x11D2778DC`), sets `applied_flag = 1`, `done_fast = 1`, `magic_status = STATUS_LDOK` (`0x4B4F444C`), and exits.

### Telemetry Block Layout (`PB1_TELEM_VA = 0x12121A5C0`, `64 B`)
| Offset | Field | Meaning |
| :---: | :--- | :--- |
| `+0x00` | `applied_flag` | `1` once profile applied cleanly |
| `+0x04` | `busy_lock` | Atomic `ldaxr`/`stlxr` re-entry spin lock (always `0` at rest) |
| `+0x08` | `checked_mask` | Bitmask (`1` = Slot A checked, `2` = Slot B checked, `3` = both done) |
| `+0x0C` | `call_count` | Number of post-warmup card check runs |
| `+0x10` | `magic_status` | `0x4B4F444C` (`LDOK`), `0x464E444C` (`LDNF`), `0x5245444C` (`LDER`), `0x5746444C` (`LDFW`) |
| `+0x14` | `slot_used` | `1` = Slot 1 (`A:\`), `2` = Slot 2 (`B:\`) |
| `+0x18` | `patches_applied` | Number of entries written (`24` for `RAW 1.3`) |
| `+0x1C` | `last_ret_a` | Last return value from `FN_READ_CARD_FILE("a:\\S1M2_NR0.BIN")` |
| `+0x20` | `last_ret_b` | Last return value from `FN_READ_CARD_FILE("b:\\S1M2_NR0.BIN")` (`0x198` = `408 B` on success) |
| `+0x24` | `retries_a` | Slot 1 (`A:\`) `0x8000000F`/`0x80000010` retry counter (cap `48`) |
| `+0x28` | `done_fast` | `1` = engage 4-insn tail-call fast path permanently until reboot |
| `+0x2C` | `warmup_count` | Post-mount `osd_task` ticks waited (`0..15`) |
| `+0x30` | `retries_b` | Slot 2 (`B:\`) `0x8000000F`/`0x80000010` retry counter (cap `48`) |

---

## 4. Eight Critical Pitfalls for Future AI Models & Contributors ("WHAT TO LOOK OUT FOR")

1. **TRAP #1 — Atomic All-or-Nothing Failure (`STATUS_LDER`):**  
   If **even ONE** entry in `S1M2_NR0.BIN` has an unverified address, a wrong `orig_u32`, or a wrong `next_u32` guard word (or if someone appends experimental extra patches to `S1M2_NR0.BIN` making it e.g. `456 B` / `488 B` instead of `408 B`), Pass 1 aborts the **entire** file — **0 of 24 `RAW 1.3` entries apply** and the camera stays on `Ver.1.3`. Never append unverified entries to production `S1M2_NR0.BIN` profiles; always test new addresses individually in volatile RAM first and keep `count <= 30`.
2. **TRAP #2 — Exact SD Card Filename (`S1M2_NR0.BIN`) & `file:///` Browser Quirks:**  
   - `PB1_CARD_LOADER` opens **only** `a:\S1M2_NR0.BIN` and `b:\S1M2_NR0.BIN`. If Chrome/Edge downloads `S1M2_NR0 (1).BIN` because an older file already existed in `Downloads`, copying `S1M2_NR0 (1).BIN` onto the SD card will silently do nothing (`LDNF`). Always verify the filename on the SD card root is literally `S1M2_NR0.BIN` (`408 B`, `fnv1a=0x5030ee9f`).
   - Chrome restricts WebUSB (`navigator.usb`) on `file:///` origins. Opening `s1m2_webusb.html` directly via `file:///` works for **offline SD card `.BIN` generation and `.BIN` verification**, whereas live USB / `PB1` installation requires running `Start_Loader_App.bat` (`http://127.0.0.1:8765/`).
3. **TRAP #3 — Keeping All 4 Payload Sources Byte-Synchronized:**  
   `s1m2_verified_patches.json`, `s1m2_card_builder.py`, `s1m2_webusb.html` (`FALLBACK_PATCHES` + `FALLBACK_PROFILES`), and the pre-built `sd_card_profiles/*/S1M2_NR0.BIN` binaries **must stay 100% byte-identical**. Always verify with BOTH `python s1m2_loader_tool.py verify-offline` AND a Node V8 byte-comparison check of `s1m2_webusb.html` after any change.
4. **TRAP #4 — Never Call `FN_READ_CARD_FILE` Before Cold-Boot Readiness Gates:**  
   Because `PB1` loads first (`idx=0`), calling filesystem APIs before `POSTBOOT_STAGE_VA >= 5` and `FS_INIT_FLAG_VA != 0` collides with Panasonic's own boot mount task and causes a cold-boot black screen. *(Recovery if ever triggered in testing: remove SD card + pull battery for 5s -> boots cleanly to `Ver.1.3`.)*
5. **TRAP #5 — Hard `960 B` Code-Size Ceiling in `PB1` Cave:**  
   The `PB1` cave is `1024 B` (`0x12121A200..0x12121A5FF`), and the last `64 B` (`+0x3C0..+0x3FF`) is live telemetry. `PB1_CARD_LOADER` v3 is currently **`956 B`** (`4 B` spare!). Adding even 2 instructions without tightening existing code will overflow `PB1_TELEM_VA` and fail `build_pb1_card_loader()`'s size guard.
6. **TRAP #6 — Mandatory `mode=2 -> mode=1` Power-Loss-Safe Upgrade Order:**  
   Never overwrite the `PB1` cave (`0x03E64200`) while the 4-byte hook (`0x03E56BE4`) still points to `0x12121A200`. Upgrading an existing install MUST run `mode=2` (restore stock `0x97FD89F7` -> verify -> zero cave -> verify) *before* `mode=1` (write new cave -> verify -> write `0x94003587` -> verify).
7. **TRAP #7 — Strict Hardware & Legal / Privacy Boundaries:**  
   - **NEVER** flash `P06`, `PB5`, bootloader, or permanent `EEPROM` (`banks 0x10 / 0x11`).
   - **NEVER** commit Panasonic firmware dumps (`dumps/*.bin`), personal local paths, camera serial numbers, or paid-license (`DMW-SFU3A` ARRI LogC3) bypasses to this repository.
8. **TRAP #8 — Firmware-Specific Addresses (`FW 0131` / Ver `1.3` ONLY):**  
   Every VA and flash offset above belongs strictly to `DC-S1M2` FW `0131`. Porting to future firmware (`1.4`, `2.0`, etc.) requires dumping the new firmware, re-locating all 21 ISP sites, `P06` partition table, `PB1` `osd_task` hook + zero cave, `Body Firmware` badge slot, `FN_READ_CARD_FILE` / `FN_NAND_*` / cache flush addresses, and cold-boot pointers (`POSTBOOT_STAGE_VA`, `FS_INIT_FLAG_VA`, `FS_DRIVE_HANDLES_VA`), and updating `VERSION_FW*` / `EXPECTED_P06_ENTRY`. Always uninstall `PB1` back to stock (`uninstall-always-on`) before installing any future official Panasonic firmware update.

---

## 5. Mandatory Verification Checklist for Any Future Edit

Before committing or sharing any edit to this repository, run ALL checks below and require Exit `0`:

1. **Python syntax + full offline verification (`11/11` AArch64 simulator scenarios + pure-Python `a64_tools.py` disassembly + 5 profile builds):**
   ```powershell
   python -m py_compile a64_tools.py s1m2_a64_asm.py s1m2_a64_loader.py s1m2_card_builder.py s1m2_loader_sim.py s1m2_loader_tool.py s1m2_nr0_unlocker.py s1m2_web_app.py
   python s1m2_loader_tool.py verify-offline
   ```
2. **Standalone `s1m2_webusb.html` V8 byte-match check:** Confirm `buildPayloadBytesJS()` + `verifyS1NRBytes()` produce byte-identical outputs to all 5 `sd_card_profiles/*/S1M2_NR0.BIN` files (`05_FULL_RAW_BAYER` = `408 B`, `fnv1a=0x5030ee9f`) and reject corrupted/non-canonical `.BIN` files.
3. **Hygiene audit:** Confirm `0` files > `200 KB` (no firmware dumps), `0` `__pycache__`/`.pyc` files, and `0` PII/serial numbers.
4. **Live volatile RAM test (`test-ram --wait 10`) BEFORE any flash change:** Must show `status=LDOK (Applied)`, `warmup=15`, `21/21` bypassed, and `Body Firmware: RAW 1.3 (ACTIVE)`.
