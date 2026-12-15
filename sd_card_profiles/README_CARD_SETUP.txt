Lumix S1II (DC-S1M2, FW 0131) — SD / CFexpress Card Profile Setup
====================================================================

1. PICK YOUR PROFILE FILE:
   - 01_ALLMAX_NR0_SHARP0\S1M2_NR0.BIN  -> Core 0% Processing (11 ISP + badge 'PR0 1.3' — daily driver)
   - 02_R2Y_NO_3DNR\S1M2_NR0.BIN        -> 0% Sharpening + 2D NR + badge 'R2Y 1.3' (keeps stock 3DNR)
   - 03_SHARP_ONLY\S1M2_NR0.BIN         -> 0% Sharpening only + badge 'SH0 1.3'
   - 04_DEEP_NO_BAYER\S1M2_NR0.BIN      -> Deep 0% Processing (17 ISP: +SPNR, Chroma OTF, SkinLpf, badge 'PR0+1.3' — test in RAM first!)
   - 05_FULL_RAW_BAYER\S1M2_NR0.BIN     -> Full Raw-Bayer (21 ISP: Deep + Pre-Demosaic B2B ELF, badge 'RAW 1.3' — test in RAM first!)

2. COPY TO THE ROOT OF EITHER CARD:
   - Slot 1 (CFexpress Type B):  A:\S1M2_NR0.BIN
   - Slot 2 (SD Card):           B:\S1M2_NR0.BIN

   HOW TO CONFIRM IT IS LOADED RIGHT ON THE CAMERA (2 SECONDS):
   Open Menu -> Wrench (Setup) -> Others 1 -> Firmware Version
   - Factory Stock (NOT loaded): Body Firmware   Ver.1.3
   - Core Processing OFF:        Body Firmware   PR0 1.3
   - R2Y Active:                 Body Firmware   R2Y 1.3
   - Sharp-Only Active:          Body Firmware   SH0 1.3
   - Deep Processing OFF:        Body Firmware   PR0+1.3
   - Full Raw + Bayer OFF:       Body Firmware   RAW 1.3

   PRO TIP FOR SHOOT DAYS:
   Put a dedicated cheap SD card with ONLY S1M2_NR0.BIN in Slot 2 (B:\), and record
   all your footage to CFexpress in Slot 1 (A:\). That way you can swap/format
   CFexpress cards all day without ever losing S1M2_NR0.BIN!

   TEMPORARY REVERT TO 100% STOCK:
   Remove any card containing S1M2_NR0.BIN (or rename it), then pull the battery
   for 3 seconds. Without S1M2_NR0.BIN present, the camera boots 100% factory stock.

3. SWITCHING PROFILES ON A PHONE OR TABLET (NO LAPTOP):
   Save your preferred S1M2_NR0.BIN profile folders in your iOS Files app or Android file manager.
   Connect a phone/tablet SD card reader, copy your chosen S1M2_NR0.BIN to the root of the Slot 2 SD card,
   and power the S1II ON normally!

4. IMPORTANT:
   - Always-On Card Loader requires PB1 loader installation first (see Start_Loader_App.bat or s1m2_loader_tool.py).
   - Never format the Slot 2 SD card in-camera if it is holding your S1M2_NR0.BIN loader file.
