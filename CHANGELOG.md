# Changelog — Lumix S1II (`DC-S1M2`, FW `1.3` / `0131`) RAW Lite Loader

## v3 (2026-12-15) — Shareable Release
- **Cold-Boot Timing & Battery-Swap Reliability (`PB1` v3):**
  - Tuned post-mount settle window to `WARMUP_TICKS = 15` (~3–6 seconds total from power-on to `RAW 1.3`, even with camera stationary).
  - Split `Slot 1 (A:\)` and `Slot 2 (B:\)` not-mounted retry counters into independent 48-retry budgets (`retries_a @ +0x24`, `retries_b @ +0x30`), eliminating CFexpress-first starvation across battery swaps.
  - Added Sim 11 cold-boot + late-mounting SD race simulation (`11/11` simulator scenarios passing).
- **Safe `mode=2 -> mode=1` Upgrade Path & Faster Verified Transfers:**
  - Automatically disarms an older `PB1` 4-byte hook back to stock and zeroes the old cave *before* rewriting an updated cave.
  - Added `16 B` batched `dq` readback verification during DRAM staging while preserving 100% byte-for-byte checks.
- **UI & Packaging Cleanup:**
  - Cleaned up `Start_Loader_App.bat`, standalone `a64_tools.py` disassembly support (no firmware dumps required for offline self-test), updated `PB1` documentation, and strict zero-PII/zero-dump release audit.

## v2 (2026-12-15)
- **Fixed Cold-Boot Freeze with SD Card Inserted:**
  - Replaced immediate `osd_task` file reads with 4 passive readiness gates (`postboot_stage >= 5`, `fs_init_flag != 0`, mounted drive handle check, and UI warmup settle ticks).
  - Confirmed 100% clean cold boots with SD card inserted.

## v1 (2026-12-15)
- Migrated from unexecuted `PB3` playback hook (`calls=0`) to live-proven `PB1 osd_task` hook (`0x12120CBE4` -> `1024 B` zero cave `0x12121A200`) via Live Hook Multi-Probe.
- Expanded verified ISP patches from 11 core sites to all 21 Raw-Bayer stages (`05_FULL_RAW_BAYER` / `RAW 1.3`) plus on-camera Body Firmware UI badge indicator (`0x12131A178`).
- Launched local Python bridge + Riley-Deacon-styled 2-page Baxter UI (`127.0.0.1:8765`).
