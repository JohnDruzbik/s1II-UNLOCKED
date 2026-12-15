#!/usr/bin/env python3
"""
Lumix S1II (DC-S1M2, FW 0131) — Declarative S1M2_NR0.BIN Card Payload Builder & Verifier

Binary Format: S1NR v1 (little-endian, max 30 entries = 504B, fits inside a 512B stack buffer)
  Header (24 bytes):
    +0x00 u32: 0x524E3153 ("S1NR")
    +0x04 u32: 0x00010131 (schema v1, FW 0131)
    +0x08 u32: 0x52800021 (expected *(0x11d276000) FW entry word)
    +0x0C u32: count (1..30)
    +0x10 u32: fnv1a_32 checksum over bytes [0..15] + [20..24+count*16)
    +0x14 u32: flags (0 = apply patches)
  Entries (count * 16 bytes):
    +0x00 u32: p06_offset (va - 0x11d276000)
    +0x04 u32: orig_u32
    +0x08 u32: patch_u32
    +0x0C u32: next_u32 (guard word at va + 4)
"""
import argparse
import json
import os
import struct
import sys

MAGIC_S1NR = 0x524E3153
VERSION_FW0131 = 0x00010131
EXPECTED_P06_ENTRY = 0x52800021
P06_BASE = 0x11D276000
PB_BASE = 0x121080000
MAX_ENTRIES = 30

FNV1A_OFFSET = 0x811C9DC5
FNV1A_PRIME = 0x01000193

VERDISP_BADGE_ADDRS = {
    0x12131AAB8: ("UI_VerDisp_StrLo", "ui"),
    0x12131AABC: ("UI_VerDisp_StrHi", "ui"),
    0x12131A178: ("UI_VerDisp_Ldr", "ui"),
}

PROFILE_DEFS = {
    "01_ALLMAX_NR0_SHARP0": {
        "groups": {"sharp", "nr2d", "nr3dmax"},
        "badge": "PR0 ",
        "desc": "Core 0% Processing: 3-Band Sharp + 2D NR + 3DNR (11 ISP + badge 'PR0 1.3')",
    },
    "02_R2Y_NO_3DNR": {
        "groups": {"sharp", "nr2d"},
        "badge": "R2Y ",
        "desc": "0% Sharpening + 0% 2D Spatial NR + badge 'R2Y 1.3' (keeps stock 3DNR)",
    },
    "03_SHARP_ONLY": {
        "groups": {"sharp"},
        "badge": "SH0 ",
        "desc": "0% 3-Band Sharpening + EdgeBlend + badge 'SH0 1.3' (keeps stock NR)",
    },
    "04_DEEP_NO_BAYER": {
        "groups": {"sharp", "nr2d", "nr3dmax", "deep_spnr", "deep_cnrc", "deep_skin"},
        "badge": "PR0+",
        "desc": "Deep 0% Processing (17 ISP: Core + SPNR Y/C + CNR_C + SkinLpf + badge 'PR0+1.3' — RAM-test first)",
    },
    "05_FULL_RAW_BAYER": {
        "groups": {"sharp", "nr2d", "nr3dmax", "deep_spnr", "deep_cnrc", "deep_skin", "deep_b2b"},
        "badge": "RAW ",
        "desc": "Full Raw-Bayer (21 ISP: Deep + Pre-Demosaic B2B ELF + badge 'RAW 1.3' — RAM-test first)",
    },
}


def make_verdisp_badge_entries(badge_4chars: str):
    """Return 3 verified S1NR entries changing Body Firmware 'Ver.1.3' -> '<badge>1.3' in Version Disp."""
    raw_u16 = badge_4chars.encode("utf-16le")
    if len(raw_u16) != 8:
        raise ValueError(f"Badge text must be exactly 4 ASCII chars: {badge_4chars!r}")
    w0, w1 = struct.unpack("<2I", raw_u16)
    return [
        {"name": "UI_VerDisp_StrLo", "group": "ui", "va": "0x12131aab8",
         "orig_u32": "0x00000000", "patch_u32": f"0x{w0:08x}", "next_u32": "0x00000000"},
        {"name": "UI_VerDisp_StrHi", "group": "ui", "va": "0x12131aabc",
         "orig_u32": "0x00000000", "patch_u32": f"0x{w1:08x}", "next_u32": "0xd10403ff"},
        {"name": "UI_VerDisp_Ldr",   "group": "ui", "va": "0x12131a178",
         "orig_u32": "0xfd4556c0", "patch_u32": "0xfd455ec0", "next_u32": "0xfd003fe0"},
    ]


def root_dir() -> str:
    return os.path.dirname(os.path.abspath(__file__))


def fnv1a_32_payload(blob: bytes) -> int:
    """Compute 32-bit FNV-1a over [0..15] + [20..len(blob)) skipping the checksum field."""
    h = FNV1A_OFFSET
    for idx, b in enumerate(blob):
        if 16 <= idx < 20:
            continue
        h ^= b
        h = (h * FNV1A_PRIME) & 0xFFFFFFFF
    return h


def load_verified_patches(json_path: str):
    with open(json_path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("model") != "DC-S1M2" or doc.get("service_id") != "DSCD641":
        raise ValueError("Unexpected patch JSON identity")
    if int(doc["p06_base"], 16) != P06_BASE:
        raise ValueError(f"Unexpected p06_base: {doc['p06_base']}")
    return doc["patches"]


def verify_against_p06_dump(patches, dump_path: str) -> bool:
    """Cross-verify every orig_u32 and next_u32 against the local P06 dump if present."""
    if not os.path.isfile(dump_path):
        return False
    size = os.path.getsize(dump_path)
    with open(dump_path, "rb") as f:
        entry = struct.unpack("<I", f.read(4))[0]
        if entry != EXPECTED_P06_ENTRY:
            raise RuntimeError(f"Dump P06 entry mismatch: {entry:#010x} != {EXPECTED_P06_ENTRY:#010x}")
        for p in patches:
            va = int(p["va"], 16)
            off = va - P06_BASE
            if off < 0 or off + 8 > size:
                raise RuntimeError(f"Offset out of range for {p['name']}: {off:#x}")
            f.seek(off)
            raw_orig, raw_next = struct.unpack("<2I", f.read(8))
            exp_orig = int(p["orig_u32"], 16)
            exp_next = int(p["next_u32"], 16)
            if raw_orig != exp_orig or raw_next != exp_next:
                raise RuntimeError(
                    f"Dump mismatch for {p['name']} @ {va:#x}: "
                    f"got ({raw_orig:#010x}, {raw_next:#010x}), expected ({exp_orig:#010x}, {exp_next:#010x})"
                )
    return True


def build_payload_bytes(patches, groups: set, flags: int = 0, badge_text: str = "PR0 ") -> bytes:
    selected = [p for p in patches if p["group"] in groups]
    if badge_text:
        selected = selected + make_verdisp_badge_entries(badge_text)
    if not (1 <= len(selected) <= MAX_ENTRIES):
        raise ValueError(f"Invalid entry count {len(selected)} (must be 1..{MAX_ENTRIES})")

    entries_buf = bytearray()
    for p in selected:
        va = int(p["va"], 16)
        off = va - P06_BASE
        orig_u32 = int(p["orig_u32"], 16)
        patch_u32 = int(p["patch_u32"], 16)
        next_u32 = int(p["next_u32"], 16)
        entries_buf.extend(struct.pack("<4I", off, orig_u32, patch_u32, next_u32))

    header_draft = struct.pack(
        "<6I",
        MAGIC_S1NR,
        VERSION_FW0131,
        EXPECTED_P06_ENTRY,
        len(selected),
        0,
        flags,
    )
    raw = bytearray(header_draft + entries_buf)
    cksum = fnv1a_32_payload(bytes(raw))
    struct.pack_into("<I", raw, 16, cksum)
    return bytes(raw)


def parse_and_verify_payload(blob: bytes, json_patches=None, dump_path: str = None, pb_dump_path: str = None):
    if len(blob) < 24 or len(blob) > 512:
        raise ValueError(f"Invalid payload length {len(blob)} (expected 24..512)")
    magic, ver, p06_ent, count, cksum, flags = struct.unpack_from("<6I", blob, 0)
    if magic != MAGIC_S1NR:
        raise ValueError(f"Bad magic {magic:#010x} != {MAGIC_S1NR:#010x}")
    if ver != VERSION_FW0131:
        raise ValueError(f"Bad version {ver:#010x} != {VERSION_FW0131:#010x}")
    if p06_ent != EXPECTED_P06_ENTRY:
        raise ValueError(f"Bad p06 entry {p06_ent:#010x} != {EXPECTED_P06_ENTRY:#010x}")
    if not (1 <= count <= MAX_ENTRIES):
        raise ValueError(f"Bad count {count}")
    expected_len = 24 + count * 16
    if len(blob) != expected_len:
        raise ValueError(f"Length {len(blob)} != expected {expected_len}")
    calc_cksum = fnv1a_32_payload(blob)
    if calc_cksum != cksum:
        raise ValueError(f"FNV-1a checksum mismatch: file={cksum:#010x} != calc={calc_cksum:#010x}")

    by_off = {}
    if json_patches:
        by_off = {int(p["va"], 16) - P06_BASE: p for p in json_patches}

    entries = []
    dump_f = open(dump_path, "rb") if (dump_path and os.path.isfile(dump_path)) else None
    pb_f = open(pb_dump_path, "rb") if (pb_dump_path and os.path.isfile(pb_dump_path)) else None
    try:
        for i in range(count):
            off, orig_u32, patch_u32, next_u32 = struct.unpack_from("<4I", blob, 24 + i * 16)
            va = P06_BASE + off
            if va in VERDISP_BADGE_ADDRS:
                name, group = VERDISP_BADGE_ADDRS[va]
            else:
                name = by_off[off]["name"] if off in by_off else f"site_{i}"
                group = by_off[off]["group"] if off in by_off else "?"
            if off in by_off:
                exp_o = int(by_off[off]["orig_u32"], 16)
                exp_p = int(by_off[off]["patch_u32"], 16)
                exp_n = int(by_off[off]["next_u32"], 16)
                if (orig_u32, patch_u32, next_u32) != (exp_o, exp_p, exp_n):
                    raise ValueError(f"JSON mismatch on {name} @ {va:#x}")
            if va >= PB_BASE and pb_f is not None:
                pb_f.seek(va - PB_BASE)
                d_orig, d_next = struct.unpack("<2I", pb_f.read(8))
                if d_orig != orig_u32 or d_next != next_u32:
                    raise ValueError(
                        f"PB dump mismatch on {name} @ {va:#x}: dump=({d_orig:#010x},{d_next:#010x})"
                    )
            elif va < PB_BASE and dump_f is not None:
                dump_f.seek(off)
                d_orig, d_next = struct.unpack("<2I", dump_f.read(8))
                if d_orig != orig_u32 or d_next != next_u32:
                    raise ValueError(
                        f"P06 dump mismatch on {name} @ {va:#x}: dump=({d_orig:#010x},{d_next:#010x})"
                    )
            entries.append({
                "index": i,
                "name": name,
                "group": group,
                "p06_offset": off,
                "va": va,
                "orig_u32": orig_u32,
                "patch_u32": patch_u32,
                "next_u32": next_u32,
            })
    finally:
        if dump_f is not None:
            dump_f.close()
        if pb_f is not None:
            pb_f.close()

    return {
        "magic": magic,
        "version": ver,
        "p06_entry": p06_ent,
        "count": count,
        "checksum": cksum,
        "flags": flags,
        "size": len(blob),
        "entries": entries,
    }


def write_readme(out_dir: str):
    text = """Lumix S1II (DC-S1M2, FW 0131) — SD / CFexpress Card Profile Setup
====================================================================

1. PICK YOUR PROFILE FILE:
   - 01_ALLMAX_NR0_SHARP0\\S1M2_NR0.BIN  -> Core 0% Processing (11 ISP + badge 'PR0 1.3' — daily driver)
   - 02_R2Y_NO_3DNR\\S1M2_NR0.BIN        -> 0% Sharpening + 2D NR + badge 'R2Y 1.3' (keeps stock 3DNR)
   - 03_SHARP_ONLY\\S1M2_NR0.BIN         -> 0% Sharpening only + badge 'SH0 1.3'
   - 04_DEEP_NO_BAYER\\S1M2_NR0.BIN      -> Deep 0% Processing (17 ISP: +SPNR, Chroma OTF, SkinLpf, badge 'PR0+1.3' — test in RAM first!)
   - 05_FULL_RAW_BAYER\\S1M2_NR0.BIN     -> Full Raw-Bayer (21 ISP: Deep + Pre-Demosaic B2B ELF, badge 'RAW 1.3' — test in RAM first!)

2. COPY TO THE ROOT OF EITHER CARD:
   - Slot 1 (CFexpress Type B):  A:\\S1M2_NR0.BIN
   - Slot 2 (SD Card):           B:\\S1M2_NR0.BIN

   HOW TO CONFIRM IT IS LOADED RIGHT ON THE CAMERA (2 SECONDS):
   Open Menu -> Wrench (Setup) -> Others 1 -> Firmware Version
   - Factory Stock (NOT loaded): Body Firmware   Ver.1.3
   - Core Processing OFF:        Body Firmware   PR0 1.3
   - R2Y Active:                 Body Firmware   R2Y 1.3
   - Sharp-Only Active:          Body Firmware   SH0 1.3
   - Deep Processing OFF:        Body Firmware   PR0+1.3
   - Full Raw + Bayer OFF:       Body Firmware   RAW 1.3

   PRO TIP FOR SHOOT DAYS:
   Put a dedicated cheap SD card with ONLY S1M2_NR0.BIN in Slot 2 (B:\\), and record
   all your footage to CFexpress in Slot 1 (A:\\). That way you can swap/format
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
"""
    with open(os.path.join(out_dir, "README_CARD_SETUP.txt"), "w", encoding="utf-8") as f:
        f.write(text)


def cmd_build(args):
    base = root_dir()
    json_path = os.path.join(base, "s1m2_verified_patches.json")
    dump_path = os.path.join(base, "dumps", "s1m2_v0131_compress_pr_11d276000.bin")
    pb_dump_path = os.path.join(base, "dumps", "s1m2_v0131_postboot_121080000.bin")
    patches = load_verified_patches(json_path)
    dump_ok = verify_against_p06_dump(patches, dump_path)
    pb_ok = os.path.isfile(pb_dump_path)

    out_root = os.path.join(base, "sd_card_profiles")
    os.makedirs(out_root, exist_ok=True)

    print(f"Loaded {len(patches)} verified patches (P06 dump: {'PASS' if dump_ok else 'SKIP'}, PB dump: {'PASS' if pb_ok else 'SKIP'})")
    for folder, cfg in PROFILE_DEFS.items():
        pdir = os.path.join(out_root, folder)
        os.makedirs(pdir, exist_ok=True)
        out_file = os.path.join(pdir, "S1M2_NR0.BIN")
        blob = build_payload_bytes(patches, cfg["groups"], flags=0, badge_text=cfg["badge"])
        parsed = parse_and_verify_payload(
            blob,
            patches,
            dump_path if dump_ok else None,
            pb_dump_path if pb_ok else None,
        )
        with open(out_file, "wb") as f:
            f.write(blob)
        print(
            f"  [OK] {folder}/S1M2_NR0.BIN | {parsed['size']} B | "
            f"count={parsed['count']} | fnv1a=0x{parsed['checksum']:08x} | {cfg['desc']}"
        )

    write_readme(out_root)
    print(f"  [OK] sd_card_profiles/README_CARD_SETUP.txt")


def cmd_inspect(args):
    base = root_dir()
    json_path = os.path.join(base, "s1m2_verified_patches.json")
    patches = load_verified_patches(json_path) if os.path.isfile(json_path) else None
    with open(args.file, "rb") as f:
        blob = f.read()
    info = parse_and_verify_payload(blob, patches, None)
    print(f"File: {args.file}")
    print(f"  Magic:   0x{info['magic']:08x} ('S1NR')")
    print(f"  Version: 0x{info['version']:08x} (schema v{info['version'] >> 16}, FW {info['version'] & 0xFFFF:04x})")
    print(f"  Entry:   0x{info['p06_entry']:08x}")
    print(f"  Count:   {info['count']} ({info['size']} bytes)")
    print(f"  FNV-1a:  0x{info['checksum']:08x} [VALID]")
    print(f"  Flags:   0x{info['flags']:08x}")
    for e in info["entries"]:
        print(
            f"  [{e['index']:2d}] {e['name']:20s} ({e['group']:7s}) "
            f"va=0x{e['va']:09x} (+0x{e['p06_offset']:07x}) "
            f"{e['orig_u32']:08x} -> {e['patch_u32']:08x} (next={e['next_u32']:08x})"
        )


def cmd_verify(args):
    base = root_dir()
    json_path = os.path.join(base, "s1m2_verified_patches.json")
    dump_path = os.path.join(base, "dumps", "s1m2_v0131_compress_pr_11d276000.bin")
    pb_dump_path = os.path.join(base, "dumps", "s1m2_v0131_postboot_121080000.bin")
    patches = load_verified_patches(json_path)
    with open(args.file, "rb") as f:
        blob = f.read()
    info = parse_and_verify_payload(
        blob,
        patches,
        dump_path if os.path.isfile(dump_path) else None,
        pb_dump_path if os.path.isfile(pb_dump_path) else None,
    )
    print(
        f"VERIFIED [OK]: {args.file} ({info['size']} B, {info['count']} sites, "
        f"fnv1a=0x{info['checksum']:08x}, dump_check={'YES' if os.path.isfile(dump_path) else 'NO'})"
    )


def main():
    ap = argparse.ArgumentParser(description="Lumix S1II (DC-S1M2) S1M2_NR0.BIN Card Payload Builder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build", help="Generate all sd_card_profiles/*/S1M2_NR0.BIN files")
    p_ins = sub.add_parser("inspect", help="Inspect and verify an S1M2_NR0.BIN file")
    p_ins.add_argument("file")
    p_ver = sub.add_parser("verify", help="Verify S1M2_NR0.BIN against JSON and P06 dump")
    p_ver.add_argument("file")
    args = ap.parse_args()
    if args.cmd == "build":
        cmd_build(args)
    elif args.cmd == "inspect":
        cmd_inspect(args)
    elif args.cmd == "verify":
        cmd_verify(args)


if __name__ == "__main__":
    main()
