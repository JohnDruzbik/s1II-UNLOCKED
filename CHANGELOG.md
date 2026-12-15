# Changelog — Lumix S1II (`DC-S1M2`, FW `1.3` / `0131`) RAW Lite Loader

## v3.1 (2026-12-15) — Bulletproof Offline `.BIN` Builder, Verifier & Future-Model Context Doc
- **Standalone `file:///` RAW 1.3 `.BIN` Builder & Verifier (`s1m2_webusb.html`):**
  - Added an automatic offline banner + 1-click **Download Verified RAW 1.3 (`S1M2_NR0.BIN` · `408 B`)** button when `s1m2_webusb.html` is opened directly as a local `file:///` page without Python running.
  - Added strict client-side `verifyS1NRBytes()` self-check verifying magic (`0x524E3153`), version (`0x00010131`), P06 sentinel (`0x52800021`), exact byte size (`408 B`), entry count (`24`), FNV-1a checksum (`0x5030ee9f`), and all per-site guards before saving — plus explicit filename warning against browser auto-renaming (`S1M2_NR0 (1).BIN`).
  - Added an offline **`.BIN` File Inspector** on the **SD Card Builder** tab to verify any existing `S1M2_NR0.BIN` before copying to SD and immediately flag non-canonical / guard-failing binaries.
- **Technical Handoff Document (`AI_CONTEXT_AND_ARCHITECTURE.md`):**
  - Documented the complete FW `0131` architecture, canonical `S1NR` v1 hashes, `PB1` v3 cold-boot safety gates, and 8 critical pitfalls for future AI models and contributors.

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
