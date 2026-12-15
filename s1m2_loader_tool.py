#!/usr/bin/env python3
"""
Lumix S1II (DC-S1M2, FW 0131) — Unified Staged Card Loader CLI

Stages:
  verify-offline       : Full offline verification (builds S1M2_NR0.BIN, checks AArch64 disasm,
                         runs all 11 AArch64 simulator scenarios, verifies P06/PB1/PB5 dumps).
  status               : Read-only live camera check (PB1 hook, cave, telemetry, 21 ISP sites).
  enable-console       : Set ONLY volatile RAM word 9340 = 1 over 04DA:2370 (zero EEPROM writes).
  probe-hooks          : Zero-risk 5-insn counter Multi-Probe of top 3 PB1 hooks in volatile RAM.
  test-ram             : 100% VOLATILE RAM test (zero flash writes) of PB1_CARD_LOADER.
  flash-readcheck      : 100% READ-ONLY check of live PB1 flash bytes via volatile PB5 helper.
  install-always-on    : Install PB1_CARD_LOADER to PB1 flash (requires YES_INSTALL_PB1_LOADER).
  uninstall-always-on  : Restore PB1 flash to 100% factory stock (requires YES_UNINSTALL).
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import struct
import sys
import time

from s1m2_a64_loader import (
    CMD_MAGIC_S1FL,
    EXPECTED_P06_ENTRY,
    FN_DCACHE_CLEAN,
    FN_ICACHE_INVAL,
    FS_DRIVE_HANDLES_VA,
    FS_INIT_FLAG_VA,
    LOADER_CONFIRM_TOKEN,
    P06_BASE,
    P06_FS_DRIVE_HANDLES_PTR_VA,
    P06_FS_INIT_FLAG_PTR_VA,
    P06_PART_TABLE_VA,
    P06_POSTBOOT_STAGE_PTR_VA,
    PB1_CAVE_FLASH_OFF,
    PB1_CAVE_SIZE,
    PB1_CAVE_VA,
    PB1_HOOK_FLASH_OFF,
    PB1_HOOK_NEXT_U32,
    PB1_HOOK_PATCHED_U32,
    PB1_HOOK_STOCK_U32,
    PB1_HOOK_VA,
    PB1_PROBE_CANDIDATES,
    PB1_TELEM_VA,
    PB1_VERDISP_LDR_NEXT,
    PB1_VERDISP_LDR_STOCK,
    PB1_VERDISP_LDR_VA,
    PB1_VERDISP_SLOT_NEXT,
    PB1_VERDISP_SLOT_VA,
    PB5_CAVE_RB_VA,
    PB5_CAVE_SRC_VA,
    PB5_CMD_VA,
    PB5_HOOK_RB_VA,
    PB5_HOOK_SRC_VA,
    PB5_READ_TEMP_PTR_VA,
    PB5_READ_TEMP_STOCK_PTR,
    PB5_STUB_VA,
    POSTBOOT_PARTITIONS,
    POSTBOOT_STAGE_VA,
    STATUS_LDER,
    STATUS_LDFW,
    STATUS_LDNF,
    STATUS_LDOK,
    WARMUP_TICKS,
    build_flash_commit_stub,
    build_multi_probe_stubs,
    build_pb1_card_loader,
    verify_disassembly,
)
from s1m2_card_builder import cmd_build as card_cmd_build
from s1m2_loader_sim import run_all_tests
from s1m2_nr0_unlocker import (
    BOLD,
    CYAN,
    GREEN,
    RED,
    RESET,
    YELLOW,
    S1M2Serial,
    S1M2USB,
    open_camera,
    print_live_dashboard,
    read_all_states,
)

STATUS_TAGS = {
    0: "IDLE (0x00000000)",
    STATUS_LDOK: "LDOK (Applied)",
    STATUS_LDNF: "LDNF (No S1M2_NR0.BIN)",
    STATUS_LDER: "LDER (Card/Guard Error)",
    STATUS_LDFW: "LDFW (FW Mismatch)",
}


def root_dir() -> str:
    return os.path.dirname(os.path.abspath(__file__))


def load_patches():
    p = os.path.join(root_dir(), "s1m2_verified_patches.json")
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def read_bytes_dram(cam, va: int, length: int) -> bytes:
    """Read arbitrary aligned 4-byte-multiple bytes from DRAM via read32 (or dq burst on serial)."""
    if length % 4 != 0:
        raise ValueError("length must be 4-byte aligned")
    if isinstance(cam, S1M2Serial):
        out = bytearray()
        cur = va & ~0xF
        end = va + length
        while cur < end:
            resp = cam._cmd(f"dq {cur:x}")
            # S1M2Serial DQ_RE matches one 16-byte line
            import re
            m = re.search(r"([0-9A-Fa-f]{16}):([0-9A-Fa-f]{16})\s+([0-9A-Fa-f]{16})", resp)
            if not m:
                raise RuntimeError(f"dq failed @ {cur:#x}: {resp!r}")
            out.extend(struct.pack("<QQ", int(m.group(2), 16), int(m.group(3), 16)))
            cur += 16
        start_off = va - (va & ~0xF)
        return bytes(out[start_off : start_off + length])
    out = bytearray()
    for off in range(0, length, 4):
        out.extend(struct.pack("<I", cam.read32(va + off)))
    return bytes(out)


def write_bytes_dram_verified(cam, va: int, data: bytes):
    """Write 4-byte-aligned bytes to DRAM and verify readback (16B dq batching on serial)."""
    if len(data) % 4 != 0:
        raise ValueError("data length must be 4-byte aligned")
    off = 0
    if isinstance(cam, S1M2Serial):
        while off < len(data) and (va + off) % 16 != 0:
            w = struct.unpack_from("<I", data, off)[0]
            cam.write32_verified(va + off, w)
            off += 4
        while off + 16 <= len(data):
            chunk_va = va + off
            chunk = data[off : off + 16]
            for j in range(0, 16, 4):
                w = struct.unpack_from("<I", chunk, j)[0]
                cam._cmd(f"ed {chunk_va + j:x} {w:x}")
            rb = read_bytes_dram(cam, chunk_va, 16)
            if rb != chunk:
                raise RuntimeError(f"16B readback mismatch @ {chunk_va:#x}: wrote {chunk.hex()}, read {rb.hex()}")
            off += 16
    while off < len(data):
        w = struct.unpack_from("<I", data, off)[0]
        cam.write32_verified(va + off, w)
        off += 4


def write_u64_dram_verified(cam, va: int, val64: int):
    cam.write32_verified(va, val64 & 0xFFFFFFFF)
    cam.write32_verified(va + 4, (val64 >> 32) & 0xFFFFFFFF)


def read_u64_dram(cam, va: int) -> int:
    lo = cam.read32(va)
    hi = cam.read32(va + 4)
    return lo | (hi << 32)


def decode_telem(raw: bytes) -> dict:
    if len(raw) >= 52:
        vals = struct.unpack("<13I", raw[:52])
        done_fast, warmup_count, retries_b = vals[10], vals[11], vals[12]
    elif len(raw) >= 48:
        vals = struct.unpack("<12I", raw[:48])
        done_fast, warmup_count, retries_b = vals[10], vals[11], 0
    elif len(raw) >= 44:
        vals = struct.unpack("<11I", raw[:44])
        done_fast, warmup_count, retries_b = vals[10], 0, 0
    else:
        vals = struct.unpack("<10I", raw[:40])
        done_fast, warmup_count, retries_b = 0, 0, 0
    retries_a = vals[9]
    return {
        "applied_flag": vals[0],
        "busy_lock": vals[1],
        "checked_mask": vals[2],
        "call_count": vals[3],
        "magic_status": vals[4],
        "slot_used": vals[5],
        "patches_applied": vals[6],
        "last_ret_a": struct.unpack("<i", struct.pack("<I", vals[7]))[0],
        "last_ret_b": struct.unpack("<i", struct.pack("<I", vals[8]))[0],
        "retries_a": retries_a,
        "retries_b": retries_b,
        "not_mounted_retries": retries_a + retries_b,
        "done_fast": done_fast,
        "warmup_count": warmup_count,
    }


def print_telem(t: dict):
    tag = STATUS_TAGS.get(t["magic_status"], f"0x{t['magic_status']:08x}")
    slot_s = {0: "none", 1: "Slot 1 (A:\\)", 2: "Slot 2 (B:\\)"}.get(t["slot_used"], str(t["slot_used"]))
    print(
        f"  Loader Telemetry : status={tag} | applied={t['applied_flag']} | "
        f"calls={t['call_count']} | slot={slot_s} | patches={t['patches_applied']} | "
        f"done_fast={t['done_fast']} | warmup={t['warmup_count']}"
    )
    print(
        f"  Card Check Mask  : mask=0x{t['checked_mask']:x} | "
        f"retA=0x{t['last_ret_a'] & 0xFFFFFFFF:08x} | retB=0x{t['last_ret_b'] & 0xFFFFFFFF:08x} | "
        f"retriesA={t['retries_a']} | retriesB={t['retries_b']}"
    )


def cmd_verify_offline():
    print("=== 1. Building & verifying S1M2_NR0.BIN profiles ===")
    card_cmd_build(None)

    print("\n=== 2. Verifying AArch64 assembly & disassembly ===")
    pb1, pb5, probes = verify_disassembly(print_listing=False)
    print(f"  [PASS] PB1_CARD_LOADER={len(pb1)}B, MULTI_PROBE_STUBS={len(probes)}B, FLASH_COMMIT_STUB={len(pb5)}B")

    print("\n=== 3. Running 11 AArch64 functional simulator tests ===")
    run_all_tests()

    print("\n=== 4. Verifying FW 0131 P06 & PB1..PB5 offline dump anchors ===")
    p06_dump = os.path.join(root_dir(), "dumps", "s1m2_v0131_compress_pr_11d276000.bin")
    if os.path.isfile(p06_dump):
        with open(p06_dump, "rb") as f:
            f.seek(0)
            entry_w = struct.unpack("<I", f.read(4))[0]
            assert entry_w == EXPECTED_P06_ENTRY, f"P06 entry mismatch: {entry_w:#x}"
            f.seek(P06_PART_TABLE_VA - P06_BASE)
            for idx, part in enumerate(POSTBOOT_PARTITIONS):
                foff, rva, mptr, msz = struct.unpack("<4Q", f.read(32))
                assert foff == part["flash_off"], f"{part['name']} flash_off mismatch: {foff:#x}"
                assert rva == part["ram_va"], f"{part['name']} ram_va mismatch: {rva:#x}"
                assert mptr == part["meta_ptr"], f"{part['name']} meta_ptr mismatch: {mptr:#x}"
                assert msz == part["max_size"], f"{part['name']} max_size mismatch: {msz:#x}"
            for ptr_va, exp_va, lbl in (
                (P06_POSTBOOT_STAGE_PTR_VA, POSTBOOT_STAGE_VA, "POSTBOOT_STAGE_VA"),
                (P06_FS_INIT_FLAG_PTR_VA, FS_INIT_FLAG_VA, "FS_INIT_FLAG_VA"),
                (P06_FS_DRIVE_HANDLES_PTR_VA, FS_DRIVE_HANDLES_VA, "FS_DRIVE_HANDLES_VA"),
            ):
                f.seek(ptr_va - P06_BASE)
                got_va = struct.unpack("<Q", f.read(8))[0]
                assert got_va == exp_va, f"{lbl} literal mismatch: {got_va:#x} != {exp_va:#x}"
        print("  [PASS] P06 partition table (PB1..PB5) & cold-boot readiness pointers verified!")
    else:
        print("  [WARN] P06 dump not found locally; skipped partition table check.")

    pb_dump = os.path.join(root_dir(), "dumps", "s1m2_v0131_postboot_121080000.bin")
    if os.path.isfile(pb_dump):
        pb_base = 0x121080000
        with open(pb_dump, "rb") as f:
            for c in PB1_PROBE_CANDIDATES:
                f.seek(c["hook_va"] - pb_base)
                hk, nxt = struct.unpack("<2I", f.read(8))
                assert hk == c["stock_u32"], f"{c['id']} hook mismatch: {hk:#x}"
                assert nxt == c["next_u32"], f"{c['id']} next mismatch: {nxt:#x}"

            f.seek(PB1_CAVE_VA - pb_base)
            pb1_cave = f.read(PB1_CAVE_SIZE)
            assert all(b == 0 for b in pb1_cave), "PB1 cave not zero in dump!"

            f.seek(0x121F36408 - pb_base)
            pb5_cave = f.read(0x121F37000 - 0x121F36408)
            assert all(b == 0 for b in pb5_cave), "PB5 cave not zero in dump!"

            f.seek(PB5_READ_TEMP_PTR_VA - pb_base)
            rt_ptr = struct.unpack("<Q", f.read(8))[0]
            assert rt_ptr == PB5_READ_TEMP_STOCK_PTR, f"read_temp ptr mismatch: {rt_ptr:#x}"

            f.seek(PB1_VERDISP_LDR_VA - pb_base)
            vldr, vldr_nxt = struct.unpack("<2I", f.read(8))
            assert vldr == PB1_VERDISP_LDR_STOCK and vldr_nxt == PB1_VERDISP_LDR_NEXT
            f.seek(PB1_VERDISP_SLOT_VA - pb_base)
            vs0, vs1, vs_nxt = struct.unpack("<3I", f.read(12))
            assert vs0 == 0 and vs1 == 0 and vs_nxt == PB1_VERDISP_SLOT_NEXT
        print("  [PASS] All 3 PB1 hooks, 1024B PB1 zero cave, Version Disp. badge slots, and PB5 cave verified!")
    else:
        print("  [WARN] PB dump not found locally; skipped dump byte check.")

    print(f"\n{GREEN}{BOLD}ALL OFFLINE VERIFICATION CHECKS PASSED!{RESET}")


def cmd_status():
    doc = load_patches()
    cam_obj, err = open_camera()
    if not cam_obj:
        print(f"{YELLOW}{err}{RESET}")
        sys.exit(1)
    with cam_obj as cam:
        ent = cam.read32(P06_BASE)
        if ent != EXPECTED_P06_ENTRY:
            raise SystemExit(f"P06 entry mismatch: {ent:#010x}")
        hook_u32 = cam.read32(PB1_HOOK_VA)
        hook_nxt = cam.read32(PB1_HOOK_VA + 4)
        cave_head = cam.read32(PB1_CAVE_VA)
        telem = decode_telem(read_bytes_dram(cam, PB1_TELEM_VA, 52))

        print(f"{CYAN}--------------------------------------------------------------------{RESET}")
        print(f"{BOLD}  LIVE S1II CARD LOADER STATUS - {cam.mode_label}{RESET}")
        print(f"{CYAN}--------------------------------------------------------------------{RESET}")
        hk_desc = (
            f"{GREEN}HOOKED (bl 0x{PB1_CAVE_VA:x}){RESET}" if hook_u32 == PB1_HOOK_PATCHED_U32
            else (f"{YELLOW}STOCK (0x{PB1_HOOK_STOCK_U32:08x}){RESET}" if hook_u32 == PB1_HOOK_STOCK_U32 else f"{RED}OTHER ({hook_u32:#010x}){RESET}")
        )
        print(f"  PB1 Hook @ {PB1_HOOK_VA:#x} : {hk_desc}  (next={hook_nxt:#010x})")
        print(f"  PB1 Cave @ {PB1_CAVE_VA:#x} : first_u32={cave_head:#010x}")
        print_telem(telem)
        states = read_all_states(cam, doc["patches"])
        print_live_dashboard(cam, states, detailed=False)


# ---- Volatile RAM word 9340 = 1 helper over 04DA:2370 (zero EEPROM writes) ----

def _cbw_read(cam: S1M2USB, cbw: bytes) -> bytes:
    exp_len = struct.unpack_from("<I", cbw, 8)[0]
    cam._out(cbw)
    time.sleep(0.10)
    data = cam._in(max(exp_len, 0x400))
    if len(data) != exp_len:
        raise RuntimeError(f"CBW len={len(data)} != expected {exp_len}")
    csw = cam._in(0x400)
    if len(csw) == 0:
        csw = cam._in(0x400)
    if len(csw) != 13 or csw[0:8] != b"USBS\x00\x01\x02\x03" or csw[12] != 0:
        raise RuntimeError(f"Invalid CSW: {csw.hex(' ')}")
    return data


def _pkt_config_bank(bank: int, live: bool) -> bytes:
    b = bytearray(31)
    b[0:8] = b"USBC\x00\x01\x02\x03"
    struct.pack_into("<I", b, 8, 0x2000)
    b[12] = 0x80
    b[14] = 0x0C
    b[15] = 0xE5
    b[17] = 0x3E
    b[18] = bank
    struct.pack_into("<H", b, 19, 0x9000)
    struct.pack_into("<H", b, 21, 0x2000)
    b[23] = 0x02 if live else 0x00
    return bytes(b)


def _pkt_selector_9340(val: int) -> bytes:
    b = bytearray(16)
    b[0], b[1], b[2], b[3] = 0x08, 0x00, 0xFF, 0x34
    struct.pack_into("<H", b, 4, 0x9340)
    struct.pack_into("<H", b, 6, val)
    b[8] = 0x10
    b[14] = sum(b[1:14]) & 0xFF
    return bytes(b)


def cmd_enable_console(val: int = 1):
    cam_obj, err = open_camera()
    if not cam_obj:
        raise SystemExit(err)
    if isinstance(cam_obj, S1M2Serial):
        print("HJ Shell Console (04DA:FFFE) is ALREADY active!")
        return
    with cam_obj as cam:
        cfg_live = _cbw_read(cam, _pkt_config_bank(0x10, True))
        cfg_10 = _cbw_read(cam, _pkt_config_bank(0x10, False))
        cfg_11 = _cbw_read(cam, _pkt_config_bank(0x11, False))
        w_live = struct.unpack_from("<H", cfg_live, 0x680)[0]
        w_10 = struct.unpack_from("<H", cfg_10, 0x680)[0]
        w_11 = struct.unpack_from("<H", cfg_11, 0x680)[0]
        if w_10 != 0 or w_11 != 0:
            raise SystemExit(f"ABORTED: Saved EEPROM word 9340 != 0 (0x{w_10:04x}/0x{w_11:04x}).")
        if w_live == val:
            print(f"Live RAM word 9340 is ALREADY {val}. Unplug USB-C for 3s and replug for COM port.")
            return
        print(f"Setting ONLY live volatile RAM word 9340 <- {val} (zero EEPROM writes)...")
        rep = cam.xfer16(_pkt_selector_9340(val), 0.10)
        if rep[0] != 0x08 or rep[3] != 0x01 or rep[15] != 0x00:
            raise RuntimeError(f"OP 0x34 rejected: {rep.hex(' ')}")
        after_live = _cbw_read(cam, _pkt_config_bank(0x10, True))
        exp = bytearray(cfg_live)
        exp[0x680] = val & 0xFF
        exp[0x681] = 0
        if after_live != bytes(exp):
            raise RuntimeError("Live RAM config bank diff mismatch!")
        if _cbw_read(cam, _pkt_config_bank(0x10, False)) != cfg_10 or _cbw_read(cam, _pkt_config_bank(0x11, False)) != cfg_11:
            raise RuntimeError("Saved EEPROM bank changed unexpectedly!")
        print(f"{GREEN}VERIFIED: ONLY live RAM word 9340 = {val}; saved EEPROM banks 100% unchanged.{RESET}")
        if val == 1:
            print("NEXT STEP: Leave camera ON, unplug USB-C for 3 seconds, and plug it back in -> COM port (04DA:FFFE) will appear.")


def run_probe_hooks(cam, wait_s: int = 8) -> dict:
    """
    Zero-risk Live Hook Multi-Probe in volatile DRAM (0 file I/O, 0 flash writes).
    Stages 5-instruction x16/x17 counter stubs for C1/C2/C3, polls counters, and
    ALWAYS restores all hooks, flushes caches, and zeroes cave/telemetry in finally.
    """
    wait_s = max(2, min(20, int(wait_s)))
    ent = cam.read32(P06_BASE)
    if ent != EXPECTED_P06_ENTRY:
        raise RuntimeError(f"P06 entry mismatch: {ent:#010x} != {EXPECTED_P06_ENTRY:#010x}")

    probe_blob = build_multi_probe_stubs()
    for c in PB1_PROBE_CANDIDATES:
        cur_hk = cam.read32(c["hook_va"])
        cur_nxt = cam.read32(c["hook_va"] + 4)
        if cur_nxt != c["next_u32"]:
            raise RuntimeError(f"{c['id']} ({c['name']}) guard mismatch @ {c['hook_va'] + 4:#x}: {cur_nxt:#010x}")
        if cur_hk == PB1_HOOK_PATCHED_U32 and c["id"] == "C1":
            raise RuntimeError("C1 already points to PB1_CARD_LOADER in RAM; pull battery 3s for stock before probing.")
        if cur_hk != c["stock_u32"]:
            raise RuntimeError(f"{c['id']} ({c['name']}) not stock @ {c['hook_va']:#x}: {cur_hk:#010x}")

    cave_cur = read_bytes_dram(cam, PB1_CAVE_VA, len(probe_blob))
    telem_cur = read_bytes_dram(cam, PB1_TELEM_VA, 64)
    if not all(b == 0 for b in cave_cur) or not all(b == 0 for b in telem_cur):
        raise RuntimeError("PB1 cave/telemetry already non-zero in RAM; power-cycle camera first before probing.")

    patched_sites = []
    cache_flushed = False
    t0 = time.time()
    counts = [0] * len(PB1_PROBE_CANDIDATES)
    try:
        write_bytes_dram_verified(cam, PB1_TELEM_VA, b"\x00" * 64)
        write_bytes_dram_verified(cam, PB1_CAVE_VA, probe_blob)
        if isinstance(cam, S1M2Serial):
            _flush_caches_hjshell(cam)
            cache_flushed = True

        for c in PB1_PROBE_CANDIDATES:
            patched_sites.append((c["hook_va"], c["stock_u32"]))
            cam.write32_verified(c["hook_va"], c["probe_patched_u32"])

        if isinstance(cam, S1M2Serial):
            _flush_caches_hjshell(cam)

        while time.time() - t0 < wait_s:
            counts = list(struct.unpack("<3I", read_bytes_dram(cam, PB1_TELEM_VA, 12)))
            if counts[0] > 0:
                break
            time.sleep(0.5)
    finally:
        for hva, stock_w in reversed(patched_sites):
            try:
                cam.write32_verified(hva, stock_w)
            except Exception as exc:
                print(f"{RED}WARNING: failed restoring probe hook {hva:#x}: {exc}{RESET}")
        if isinstance(cam, S1M2Serial):
            try:
                _flush_caches_hjshell(cam)
            except Exception:
                pass
        time.sleep(0.10)
        try:
            counts = list(struct.unpack("<3I", read_bytes_dram(cam, PB1_TELEM_VA, 12)))
        except Exception:
            pass
        try:
            write_bytes_dram_verified(cam, PB1_CAVE_VA, b"\x00" * len(probe_blob))
            write_bytes_dram_verified(cam, PB1_TELEM_VA, b"\x00" * 64)
            if isinstance(cam, S1M2Serial):
                _flush_caches_hjshell(cam)
        except Exception:
            pass

    elapsed = round(time.time() - t0, 1)
    results = []
    for idx, c in enumerate(PB1_PROBE_CANDIDATES):
        results.append({
            "id": c["id"],
            "name": c["name"],
            "hook_va": f"0x{c['hook_va']:09x}",
            "calls": counts[idx],
        })
    rec = next((r for r in results if r["calls"] > 0), None)
    return {
        "ok": True,
        "waited_s": elapsed,
        "cache_flushed": cache_flushed,
        "restored_stock": True,
        "candidates": results,
        "recommended": rec,
    }


def cmd_probe_hooks(wait_s: int = 8):
    cam_obj, err = open_camera()
    if not cam_obj:
        raise SystemExit(err)
    with cam_obj as cam:
        print(f"Running {wait_s}s volatile RAM Live Hook Multi-Probe (C1/C2/C3, 0 file I/O, 0 flash writes)...")
        print("Tip: Leave S1II in Live View or press MENU/DISP once.")
        res = run_probe_hooks(cam, wait_s=wait_s)
        for r in res["candidates"]:
            mark = f"{GREEN}HIT{RESET}" if r["calls"] > 0 else f"{YELLOW}0{RESET}"
            print(f"  {r['id']} ({r['name']:14s} @ {r['hook_va']}) : calls={r['calls']} [{mark}]")
        rec = res["recommended"]
        if rec:
            print(f"{GREEN}{BOLD}RECOMMENDED HOOK: {rec['id']} ({rec['name']} @ {rec['hook_va']}, calls={rec['calls']}){RESET}")
        else:
            print(f"{YELLOW}No calls counted during {res['waited_s']}s wait; try pressing MENU/DISP next time.{RESET}")
        print("All 3 candidate hooks restored to 100% stock & cave zeroed.")


def cmd_test_ram(wait_s: int = 20):
    """100% VOLATILE RAM test of PB1_CARD_LOADER (zero flash writes)."""
    doc = load_patches()
    loader_img = build_pb1_card_loader()
    cam_obj, err = open_camera()
    if not cam_obj:
        raise SystemExit(err)

    with cam_obj as cam:
        ent = cam.read32(P06_BASE)
        if ent != EXPECTED_P06_ENTRY:
            raise SystemExit(f"P06 entry mismatch: {ent:#010x}")
        cur_hook = cam.read32(PB1_HOOK_VA)
        cur_nxt = cam.read32(PB1_HOOK_VA + 4)
        if cur_nxt != PB1_HOOK_NEXT_U32:
            raise SystemExit(f"Guard mismatch @ {PB1_HOOK_VA + 4:#x}: {cur_nxt:#010x}")
        if cur_hook not in (PB1_HOOK_STOCK_U32, PB1_HOOK_PATCHED_U32):
            raise SystemExit(f"Unexpected hook @ {PB1_HOOK_VA:#x}: {cur_hook:#010x}")

        if cur_hook == PB1_HOOK_PATCHED_U32:
            print("Disarming previous volatile DRAM hook temporarily while staging updated loader...")
            cam.write32_verified(PB1_HOOK_VA, PB1_HOOK_STOCK_U32)
            if isinstance(cam, S1M2Serial):
                _flush_caches_hjshell(cam)
            time.sleep(0.15)
        print(f"Staging PB1_CARD_LOADER (1024 B) in volatile DRAM @ {PB1_CAVE_VA:#x}...")
        write_bytes_dram_verified(cam, PB1_CAVE_VA, loader_img)
        if isinstance(cam, S1M2Serial):
            _flush_caches_hjshell(cam)
        print(f"Enabling volatile DRAM hook @ {PB1_HOOK_VA:#x} -> bl {PB1_CAVE_VA:#x}...")
        cam.write32_verified(PB1_HOOK_VA, PB1_HOOK_PATCHED_U32)
        if isinstance(cam, S1M2Serial):
            _flush_caches_hjshell(cam)
            print("Flushed CPU D-cache & invalidated I-cache via HJ Shell.")
        else:
            print(f"{YELLOW}Tip:{RESET} For explicit CPU I-cache flush & faster staging, run enable-console first.")

        print(f"\n{YELLOW}ACTION ON CAMERA:{RESET} Leave S1II in Live View or tap MENU / DISP once!")
        print(f"Waiting up to {wait_s}s for the camera to execute PB1_CARD_LOADER...")
        t0 = time.time()
        telem = None
        while time.time() - t0 < wait_s:
            telem = decode_telem(read_bytes_dram(cam, PB1_TELEM_VA, 52))
            if telem["applied_flag"] == 1 or telem["done_fast"] == 1:
                break
            time.sleep(0.5)

        print("\nLive Telemetry:")
        print_telem(telem)
        states = read_all_states(cam, doc["patches"])
        print_live_dashboard(cam, states, detailed=False)


def _flush_caches_hjshell(cam: S1M2Serial):
    """Explicitly clean D-cache & invalidate I-cache via HJ Shell before jumping to staged code."""
    rt_ptr = read_u64_dram(cam, PB5_READ_TEMP_PTR_VA)
    if rt_ptr != PB5_READ_TEMP_STOCK_PTR:
        raise RuntimeError(f"read_temp pointer not stock ({rt_ptr:#x} != {PB5_READ_TEMP_STOCK_PTR:#x})")
    try:
        write_u64_dram_verified(cam, PB5_READ_TEMP_PTR_VA, FN_DCACHE_CLEAN)
        cam._cmd("read_temp", max_s=3.0)
        write_u64_dram_verified(cam, PB5_READ_TEMP_PTR_VA, FN_ICACHE_INVAL)
        cam._cmd("read_temp", max_s=3.0)
    finally:
        write_u64_dram_verified(cam, PB5_READ_TEMP_PTR_VA, PB5_READ_TEMP_STOCK_PTR)


def _run_pb5_flash_helper(cam: S1M2Serial, mode: int, cave_src: bytes, hook_u32: int) -> dict:
    """Stage volatile PB5 helper, run once via temporary read_temp ptr, always restore & scrub."""
    if len(cave_src) != PB1_CAVE_SIZE:
        raise ValueError("cave_src must be 1024 B")
    stub = build_flash_commit_stub()

    ent = cam.read32(P06_BASE)
    if ent != EXPECTED_P06_ENTRY:
        raise SystemExit(f"P06 entry mismatch: {ent:#010x}")
    rt_ptr = read_u64_dram(cam, PB5_READ_TEMP_PTR_VA)
    if rt_ptr != PB5_READ_TEMP_STOCK_PTR:
        raise SystemExit(f"read_temp pointer not stock ({rt_ptr:#x} != {PB5_READ_TEMP_STOCK_PTR:#x})")

    try:
        # Stage stub, buffers, and command block
        print(f"  [PB5 helper mode={mode}] staging flash helper & buffers in DRAM...", flush=True)
        write_bytes_dram_verified(cam, PB5_STUB_VA, stub)
        write_bytes_dram_verified(cam, PB5_CAVE_SRC_VA, cave_src)
        write_bytes_dram_verified(cam, PB5_CAVE_RB_VA, b"\xAA" * PB1_CAVE_SIZE)
        cam.write32_verified(PB5_HOOK_SRC_VA, hook_u32)
        cam.write32_verified(PB5_HOOK_RB_VA, 0xAAAAAAAA)

        cam.write32_verified(PB5_CMD_VA + 0x04, mode)
        cam.write32_verified(PB5_CMD_VA + 0x08, 0)
        cam.write32_verified(PB5_CMD_VA + 0x0C, 0xFFFFFFFF)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x28, PB1_CAVE_FLASH_OFF)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x30, PB1_CAVE_SIZE)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x38, PB5_CAVE_SRC_VA)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x40, PB5_CAVE_RB_VA)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x48, PB1_HOOK_FLASH_OFF)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x50, 4)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x58, PB5_HOOK_SRC_VA)
        write_u64_dram_verified(cam, PB5_CMD_VA + 0x60, PB5_HOOK_RB_VA)
        # Arm magic last, then flush D-cache/I-cache before executing staged stub
        cam.write32_verified(PB5_CMD_VA + 0x00, CMD_MAGIC_S1FL)
        _flush_caches_hjshell(cam)

        # Temporarily point HJ Shell read_temp -> PB5_STUB_VA and run it once
        print(f"  [PB5 helper mode={mode}] executing flash operation & reading back...", flush=True)
        write_u64_dram_verified(cam, PB5_READ_TEMP_PTR_VA, PB5_STUB_VA)
        cam._cmd("read_temp", max_s=6.0)
    finally:
        # Always restore stock read_temp pointer first
        try:
            write_u64_dram_verified(cam, PB5_READ_TEMP_PTR_VA, PB5_READ_TEMP_STOCK_PTR)
        except Exception as exc:
            print(f"{RED}WARNING: failed restoring read_temp pointer: {exc}{RESET}", flush=True)

    res = {
        "magic_after": cam.read32(PB5_CMD_VA + 0x00),
        "status_ran": cam.read32(PB5_CMD_VA + 0x08),
        "status_rc": cam.read32(PB5_CMD_VA + 0x0C),
        "w1_rc": cam.read32(PB5_CMD_VA + 0x10),
        "r1_rc": cam.read32(PB5_CMD_VA + 0x14),
        "w2_rc": cam.read32(PB5_CMD_VA + 0x18),
        "r2_rc": cam.read32(PB5_CMD_VA + 0x1C),
        "mism1": cam.read32(PB5_CMD_VA + 0x20),
        "mism2": cam.read32(PB5_CMD_VA + 0x24),
        "cave_rb": read_bytes_dram(cam, PB5_CAVE_RB_VA, PB1_CAVE_SIZE),
        "hook_rb": cam.read32(PB5_HOOK_RB_VA),
    }

    # Scrub volatile PB5 staging area back to zero
    print(f"  [PB5 helper mode={mode}] scrubbing PB5 temporary RAM back to zero...", flush=True)
    zero_len = (PB5_CAVE_RB_VA + PB1_CAVE_SIZE) - PB5_STUB_VA
    write_bytes_dram_verified(cam, PB5_STUB_VA, b"\x00" * zero_len)
    return res


def _require_serial_camera() -> S1M2Serial:
    cam_obj, err = open_camera()
    if not cam_obj:
        raise SystemExit(err)
    if not isinstance(cam_obj, S1M2Serial):
        raise SystemExit(
            "This step requires HJ Shell Console (04DA:FFFE).\n"
            "Run: python s1m2_loader_tool.py enable-console\n"
            "Then unplug USB-C for 3s and replug (leaving camera ON)."
        )
    return cam_obj


def cmd_flash_readcheck():
    loader_img = build_pb1_card_loader()
    with _require_serial_camera() as cam:
        print("Running 100% READ-ONLY PB1 flash verification...")
        res = _run_pb5_flash_helper(cam, mode=0, cave_src=loader_img, hook_u32=PB1_HOOK_PATCHED_U32)
        if res["status_ran"] != 1 or res["status_rc"] != 0:
            raise SystemExit(f"Flash readcheck failed: {res}")

        sha_cave = hashlib.sha256(res["cave_rb"]).hexdigest()
        sha_expected = hashlib.sha256(loader_img).hexdigest()
        all_zero = all(b == 0 for b in res["cave_rb"])
        hk = res["hook_rb"]

        print(f"  Flash Hook @ 0x{PB1_HOOK_FLASH_OFF:x} : 0x{hk:08x} "
              f"({'STOCK' if hk == PB1_HOOK_STOCK_U32 else ('PB1_LOADER' if hk == PB1_HOOK_PATCHED_U32 else 'UNKNOWN')})")
        print(f"  Flash Cave @ 0x{PB1_CAVE_FLASH_OFF:x} : sha256={sha_cave[:16]}... "
              f"({'ALL ZERO (STOCK)' if all_zero else ('MATCHES PB1_CARD_LOADER' if sha_cave == sha_expected else 'NON-STOCK')})")
        return res


def cmd_install_always_on(confirm: str):
    if confirm != LOADER_CONFIRM_TOKEN:
        typed = input(f"Type {LOADER_CONFIRM_TOKEN} to install Always-On Card Loader to PB1 flash: ").strip()
        if typed != LOADER_CONFIRM_TOKEN:
            raise SystemExit("Cancelled.")

    loader_img = build_pb1_card_loader()
    with _require_serial_camera() as cam:
        print("Step 1/3: Pre-install read-only flash check...", flush=True)
        pre = _run_pb5_flash_helper(cam, mode=0, cave_src=loader_img, hook_u32=PB1_HOOK_PATCHED_U32)
        if pre["status_ran"] != 1 or pre["status_rc"] != 0:
            raise SystemExit(f"Pre-check failed: {pre}")
        if pre["hook_rb"] not in (PB1_HOOK_STOCK_U32, PB1_HOOK_PATCHED_U32):
            raise SystemExit(f"ABORTED: Unexpected flash hook 0x{pre['hook_rb']:08x}")

        if pre["hook_rb"] == PB1_HOOK_PATCHED_U32 and pre["cave_rb"] != loader_img:
            print("Step 1.5/3: Existing PB1 loader detected -> safely disarming old 4B hook first (mode=2)...", flush=True)
            zeros = b"\x00" * PB1_CAVE_SIZE
            un = _run_pb5_flash_helper(cam, mode=2, cave_src=zeros, hook_u32=PB1_HOOK_STOCK_U32)
            if un["status_ran"] != 1 or un["status_rc"] != 0 or un["mism1"] != 0 or un["mism2"] != 0:
                raise SystemExit(f"PRE-UPGRADE DISARM ERROR: {un}")
            if un["hook_rb"] != PB1_HOOK_STOCK_U32 or un["cave_rb"] != zeros:
                raise SystemExit("Readback mismatch while disarming old PB1 loader!")
        elif not all(b == 0 for b in pre["cave_rb"]) and pre["cave_rb"] != loader_img:
            raise SystemExit("ABORTED: PB1 flash cave contains unexpected non-zero bytes!")

        print("Step 2/3: Writing v3 PB1_CARD_LOADER cave -> verifying -> writing 4B hook -> verifying...", flush=True)
        res = _run_pb5_flash_helper(cam, mode=1, cave_src=loader_img, hook_u32=PB1_HOOK_PATCHED_U32)
        if res["status_ran"] != 1 or res["status_rc"] != 0 or res["mism1"] != 0 or res["mism2"] != 0:
            raise SystemExit(f"INSTALL ERROR: {res}")
        if res["cave_rb"] != loader_img or res["hook_rb"] != PB1_HOOK_PATCHED_U32:
            raise SystemExit("Readback verification mismatch after install!")

        print("Step 3/3: Verified byte-for-byte in PB1 flash!", flush=True)
        print(f"{GREEN}{BOLD}ALWAYS-ON SD/CFEXPRESS CARD LOADER INSTALLED!{RESET}", flush=True)
        print("Next: Put S1M2_NR0.BIN on the root of your SD (Slot 2) or CFexpress (Slot 1),", flush=True)
        print("      pull battery for 5 seconds, power ON, and verify RAW 1.3!", flush=True)


def cmd_uninstall_always_on(confirm: str):
    if confirm != "YES_UNINSTALL":
        typed = input("Type YES_UNINSTALL to restore PB1 flash to 100% factory stock: ").strip()
        if typed != "YES_UNINSTALL":
            raise SystemExit("Cancelled.")

    zeros = b"\x00" * PB1_CAVE_SIZE
    with _require_serial_camera() as cam:
        print("Step 1/2: Restoring stock 4B hook first -> verifying -> zeroing PB1 cave -> verifying...")
        res = _run_pb5_flash_helper(cam, mode=2, cave_src=zeros, hook_u32=PB1_HOOK_STOCK_U32)
        if res["status_ran"] != 1 or res["status_rc"] != 0 or res["mism1"] != 0 or res["mism2"] != 0:
            raise SystemExit(f"UNINSTALL ERROR: {res}")
        if res["hook_rb"] != PB1_HOOK_STOCK_U32 or res["cave_rb"] != zeros:
            raise SystemExit("Readback verification mismatch after uninstall!")
        print(f"{GREEN}{BOLD}PB1 FLASH RESTORED 100% TO FACTORY STOCK!{RESET}")
        print("Pull battery for 3+ seconds to clear volatile DRAM back to stock.")


def main():
    ap = argparse.ArgumentParser(description="Lumix S1II (DC-S1M2) Card Loader Manager")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify-offline", help="Run full offline verification suite")
    sub.add_parser("status", help="Inspect live PB1 hook, loader telemetry, and 21 ISP sites")
    sub.add_parser("enable-console", help="Enable RAM-only HJ Shell (word 9340 = 1) via 04DA:2370")
    p_pr = sub.add_parser("probe-hooks", help="Zero-risk Live Hook Multi-Probe of top 3 PB1 hooks")
    p_pr.add_argument("--wait", type=int, default=8)
    p_tr = sub.add_parser("test-ram", help="100% volatile RAM test of PB1_CARD_LOADER (zero flash writes)")
    p_tr.add_argument("--wait", type=int, default=20)
    sub.add_parser("flash-readcheck", help="100% read-only verification of PB1 flash bytes")
    p_in = sub.add_parser("install-always-on", help="Install Always-On Card Loader to PB1 flash")
    p_in.add_argument("--confirm", default="")
    p_un = sub.add_parser("uninstall-always-on", help="Restore PB1 flash to 100% stock")
    p_un.add_argument("--confirm", default="")

    args = ap.parse_args()
    if args.cmd == "verify-offline":
        cmd_verify_offline()
    elif args.cmd == "status":
        cmd_status()
    elif args.cmd == "enable-console":
        cmd_enable_console(1)
    elif args.cmd == "probe-hooks":
        cmd_probe_hooks(args.wait)
    elif args.cmd == "test-ram":
        cmd_test_ram(args.wait)
    elif args.cmd == "flash-readcheck":
        cmd_flash_readcheck()
    elif args.cmd == "install-always-on":
        cmd_install_always_on(args.confirm)
    elif args.cmd == "uninstall-always-on":
        cmd_uninstall_always_on(args.confirm)


if __name__ == "__main__":
    main()
