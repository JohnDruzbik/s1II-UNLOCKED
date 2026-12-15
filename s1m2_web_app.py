#!/usr/bin/env python3
"""
Lumix S1II (DC-S1M2, FW 0131) — Local Python Bridge & Web UI Server

Serves the Riley-Deacon-styled HTML Loader App on 127.0.0.1:8765 and bridges
both USB Service Mode (04DA:2370 WinUSB) and Temporary HJ Shell Console
(04DA:FFFE COMx) to the browser via verified primitives in s1m2_loader_tool.py.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from s1m2_a64_loader import (
    EXPECTED_P06_ENTRY,
    LOADER_CONFIRM_TOKEN,
    P06_BASE,
    PB1_BASE,
    PB1_CAVE_FLASH_OFF,
    PB1_CAVE_SIZE,
    PB1_CAVE_VA,
    PB1_FLASH_BASE,
    PB1_HOOK_FLASH_OFF,
    PB1_HOOK_NEXT_U32,
    PB1_HOOK_PATCHED_U32,
    PB1_HOOK_STOCK_U32,
    PB1_HOOK_VA,
    PB1_PROBE_CANDIDATES,
    PB1_TELEM_VA,
    POSTBOOT_PARTITIONS,
    build_pb1_card_loader,
)
from s1m2_card_builder import (
    PROFILE_DEFS,
    build_payload_bytes,
    load_verified_patches,
    parse_and_verify_payload,
)
from s1m2_loader_tool import (
    STATUS_TAGS,
    _cbw_read,
    _flush_caches_hjshell,
    _pkt_config_bank,
    _pkt_selector_9340,
    _run_pb5_flash_helper,
    cmd_verify_offline,
    decode_telem,
    read_bytes_dram,
    run_probe_hooks,
    write_bytes_dram_verified,
)
from s1m2_nr0_unlocker import (
    GROUP_LABELS,
    PROFILES,
    S1M2Serial,
    VERDISP_PROFILE_BADGE,
    open_camera,
    read_all_states,
    read_verdisp_badge,
    set_verdisp_badge,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
CAM_LOCK = threading.RLock()
SERVER_PORT = 8765

ALLOWED_SOURCE_FILES = (
    "s1m2_a64_loader.py",
    "s1m2_loader_tool.py",
    "s1m2_card_builder.py",
    "s1m2_verified_patches.json",
)

PROFILE_META = [
    (
        "05_FULL_RAW_BAYER",
        "fullraw",
        "RAW 1.3 — Raw Lite (Full Raw-Bayer)",
        True,
        "21 ISP sites OFF (3-Band Sharp + 2D NR + 3DNR + SPNR + CNR_C + SkinLpf + B2B ELF). Recommended for 4K downsampled 400M ALL-I 4:2:2.",
    ),
    (
        "04_DEEP_NO_BAYER",
        "deep",
        "PR0+ 1.3 — Deep Processing OFF",
        False,
        "17 ISP sites OFF (Core 11 + 3DNR SPNR + Online Chroma NR + SkinLpf; leaves pre-demosaic Bayer B2B ELF stock).",
    ),
    (
        "01_ALLMAX_NR0_SHARP0",
        "allmax",
        "PR0 1.3 — Core 0% Processing (Live-Tested)",
        False,
        "11 live-tested core ISP sites OFF (3-Band Sharpening + EdgeBlend + 2D Spatial NR + 3D Temporal NR).",
    ),
    (
        "02_R2Y_NO_3DNR",
        "r2y",
        "R2Y 1.3 — Sharpening & 2D NR OFF",
        False,
        "7 ISP sites OFF (Sharpening + 2D Spatial NR + CNR_OTF_Y; keeps stock 3D Temporal NR).",
    ),
    (
        "03_SHARP_ONLY",
        "sharp",
        "SH0 1.3 — 3-Band Sharpening OFF Only",
        False,
        "4 ISP sites OFF (High/Med/Low Edge + EdgeBlend; keeps all factory NR active).",
    ),
]


def _patches_path() -> str:
    return os.path.join(BASE_DIR, "s1m2_verified_patches.json")


def _dump_paths():
    p06 = os.path.join(BASE_DIR, "dumps", "s1m2_v0131_compress_pr_11d276000.bin")
    pb = os.path.join(BASE_DIR, "dumps", "s1m2_v0131_postboot_121080000.bin")
    return (p06 if os.path.isfile(p06) else None), (pb if os.path.isfile(pb) else None)


def build_info_payload() -> dict:
    patches = load_verified_patches(_patches_path())
    p06_dump, pb_dump = _dump_paths()
    profiles_out = []
    for folder, key, title, recommended, note in PROFILE_META:
        cfg = PROFILE_DEFS[folder]
        blob = build_payload_bytes(patches, cfg["groups"], flags=0, badge_text=cfg["badge"])
        parsed = parse_and_verify_payload(blob, patches, p06_dump, pb_dump)
        badge_display = f"{cfg['badge'].rstrip()}1.3" if cfg["badge"] == "PR0+" else f"{cfg['badge']}1.3"
        profiles_out.append({
            "folder": folder,
            "key": key,
            "title": title,
            "recommended": recommended,
            "note": note,
            "desc": cfg["desc"],
            "badge_4chars": cfg["badge"],
            "badge_display": badge_display,
            "groups": sorted(cfg["groups"]),
            "size": parsed["size"],
            "count": parsed["count"],
            "isp_count": len([p for p in patches if p["group"] in cfg["groups"]]),
            "fnv1a": f"0x{parsed['checksum']:08x}",
            "download_url": f"/download/{folder}/S1M2_NR0.BIN",
        })

    return {
        "ok": True,
        "model": "DC-S1M2",
        "fw": "0131",
        "partition": "PB1",
        "server_mode": True,
        "profiles": profiles_out,
        "patches": patches,
        "group_labels": GROUP_LABELS,
        "constants": {
            "P06_BASE": f"0x{P06_BASE:09x}",
            "EXPECTED_P06_ENTRY": f"0x{EXPECTED_P06_ENTRY:08x}",
            "PB1_BASE": f"0x{PB1_BASE:09x}",
            "PB1_FLASH_BASE": f"0x{PB1_FLASH_BASE:08x}",
            "PB1_HOOK_VA": f"0x{PB1_HOOK_VA:09x}",
            "PB1_CAVE_VA": f"0x{PB1_CAVE_VA:09x}",
            "PB1_TELEM_VA": f"0x{PB1_TELEM_VA:09x}",
            "PB1_HOOK_FLASH_OFF": f"0x{PB1_HOOK_FLASH_OFF:08x}",
            "PB1_CAVE_FLASH_OFF": f"0x{PB1_CAVE_FLASH_OFF:08x}",
            "PB1_CAVE_SIZE": PB1_CAVE_SIZE,
            "PB1_HOOK_STOCK_U32": f"0x{PB1_HOOK_STOCK_U32:08x}",
            "PB1_HOOK_PATCHED_U32": f"0x{PB1_HOOK_PATCHED_U32:08x}",
            "PB1_HOOK_NEXT_U32": f"0x{PB1_HOOK_NEXT_U32:08x}",
            "CONFIRM_TOKEN": LOADER_CONFIRM_TOKEN,
        },
        "probe_candidates": [
            {
                "id": c["id"],
                "name": c["name"],
                "desc": c["desc"],
                "hook_va": f"0x{c['hook_va']:09x}",
                "flash_off": f"0x{c['flash_off']:08x}",
                "stock_u32": f"0x{c['stock_u32']:08x}",
                "next_u32": f"0x{c['next_u32']:08x}",
                "orig_target_va": f"0x{c['orig_target_va']:09x}",
            }
            for c in PB1_PROBE_CANDIDATES
        ],
        "postboot_partitions": [
            {
                "name": p["name"],
                "flash_off": f"0x{p['flash_off']:08x}",
                "ram_va": f"0x{p['ram_va']:09x}",
                "meta_ptr": f"0x{p['meta_ptr']:09x}",
                "max_size": f"0x{p['max_size']:x}",
            }
            for p in POSTBOOT_PARTITIONS
        ],
    }


def _collect_live_snapshot(cam, patches) -> dict:
    ent = cam.read32(P06_BASE)
    if ent != EXPECTED_P06_ENTRY:
        raise RuntimeError(f"P06 entry mismatch: {ent:#010x} != {EXPECTED_P06_ENTRY:#010x}")

    hook_u32 = cam.read32(PB1_HOOK_VA)
    hook_nxt = cam.read32(PB1_HOOK_VA + 4)
    cave_head = cam.read32(PB1_CAVE_VA)
    telem_raw = read_bytes_dram(cam, PB1_TELEM_VA, 52)
    telem = decode_telem(telem_raw)
    telem["status_tag"] = STATUS_TAGS.get(telem["magic_status"], f"0x{telem['magic_status']:08x}")

    if hook_u32 == PB1_HOOK_PATCHED_U32:
        hook_state = "HOOKED"
    elif hook_u32 == PB1_HOOK_STOCK_U32:
        hook_state = "STOCK"
    else:
        hook_state = "OTHER"

    states = read_all_states(cam, patches)
    verdisp_badge = read_verdisp_badge(cam)

    groups_out = []
    for grp in ("sharp", "nr2d", "nr3dmax", "deep_spnr", "deep_cnrc", "deep_skin", "deep_b2b"):
        items = [s for s in states if s[0]["group"] == grp]
        if not items:
            continue
        n_tot = len(items)
        n_off = sum(1 for s in items if s[5] == "PATCHED")
        n_on = sum(1 for s in items if s[5] == "STOCK")
        groups_out.append({
            "group": grp,
            "label": GROUP_LABELS[grp],
            "total": n_tot,
            "patched": n_off,
            "stock": n_on,
            "state": "OFF" if n_off == n_tot else ("STOCK" if n_on == n_tot else "MIXED"),
        })

    sites_out = [
        {
            "name": e["name"],
            "group": e["group"],
            "va": f"0x{va:09x}",
            "cur": f"0x{cur:08x}",
            "state": st,
        }
        for e, va, _orig, _patch, cur, st in states
    ]

    tot = len(states)
    tot_off = sum(1 for s in states if s[5] == "PATCHED")
    tot_on = sum(1 for s in states if s[5] == "STOCK")
    if tot_off == tot:
        verdict = f"FULL RAW-BAYER + ALL ISP STAGES 100% OFF ({tot_off}/{tot} bypassed)"
    elif tot_on == tot:
        verdict = f"FACTORY STOCK — NR & SHARPENING ENABLED (0/{tot} bypassed)"
    elif tot_off == 17:
        verdict = f"DEEP PR0+ ACTIVE (17/{tot} bypassed; Bayer B2B ELF stock)"
    elif tot_off == 11:
        verdict = f"CORE PR0 ACTIVE (11/{tot} core bypassed)"
    else:
        verdict = f"CUSTOM / PARTIAL BYPASS ({tot_off}/{tot} sites bypassed)"

    return {
        "connected": True,
        "transport": "serial" if isinstance(cam, S1M2Serial) else "usb",
        "mode_label": cam.mode_label,
        "hook_u32": f"0x{hook_u32:08x}",
        "hook_next_u32": f"0x{hook_nxt:08x}",
        "hook_state": hook_state,
        "cave_head": f"0x{cave_head:08x}",
        "telem": telem,
        "verdisp_badge": verdisp_badge,
        "groups": groups_out,
        "sites": sites_out,
        "patched_count": tot_off,
        "total_count": tot,
        "verdict": verdict,
    }


def _open_serial_or_error():
    cam_obj, err = open_camera()
    if not cam_obj:
        raise RuntimeError(err)
    if not isinstance(cam_obj, S1M2Serial):
        raise RuntimeError(
            "HJ Shell Console (04DA:FFFE) is required for this step. "
            "Run 'Enable Temp Console (RAM word 9340=1)' first, unplug USB-C for 3 seconds (leave camera ON), then replug."
        )
    return cam_obj


def handle_detect() -> dict:
    patches = load_verified_patches(_patches_path())
    with CAM_LOCK:
        cam_obj, err = open_camera()
        if not cam_obj:
            return {"ok": True, "connected": False, "message": err}
        with cam_obj as cam:
            snap = _collect_live_snapshot(cam, patches)
            snap["ok"] = True
            return snap


def handle_ram_apply(profile: str) -> dict:
    valid = {"fullraw", "deep", "allmax", "r2y", "sharp", "stock"}
    if profile not in valid:
        raise ValueError(f"Unknown profile {profile!r}; expected one of {sorted(valid)}")

    patches = load_verified_patches(_patches_path())
    target_groups = set() if profile == "stock" else PROFILES[profile]

    with CAM_LOCK:
        cam_obj, err = open_camera()
        if not cam_obj:
            raise RuntimeError(err)
        logs = []
        with cam_obj as cam:
            ent = cam.read32(P06_BASE)
            if ent != EXPECTED_P06_ENTRY:
                raise RuntimeError(f"Firmware P06 base mismatch ({ent:#010x})")

            states = read_all_states(cam, patches)
            if any(s[5] not in ("STOCK", "PATCHED") for s in states):
                raise RuntimeError("Unexpected instruction bytes detected at patch sites; zero writes performed.")

            applied = []
            try:
                for e, va, orig, patch, cur, _st in states:
                    want = patch if e["group"] in target_groups else orig
                    if cur == want:
                        continue
                    cam.write32_verified(va, want)
                    applied.append((va, cur))
                    act = "DISABLED (0%)" if want == patch else "RESTORED (ON)"
                    logs.append(f"{act:14s} {e['name']} @ {va:#x} = {want:#010x}")
            except Exception:
                for r_va, r_prev in reversed(applied):
                    try:
                        cam.write32_verified(r_va, r_prev)
                    except Exception:
                        pass
                raise

            if profile == "stock":
                set_verdisp_badge(cam, None)
                logs.append("RESTORED UI    Version Disp. -> Body Firmware: Ver.1.3")
            else:
                badge_txt = VERDISP_PROFILE_BADGE[profile]
                set_verdisp_badge(cam, badge_txt)
                disp = f"{badge_txt.rstrip()}1.3" if badge_txt == "PR0+" else f"{badge_txt}1.3"
                logs.append(f"UI BADGE SET   Version Disp. -> Body Firmware: {disp}")

            snap = _collect_live_snapshot(cam, patches)
            snap["ok"] = True
            snap["logs"] = logs
            return snap


def handle_enable_console() -> dict:
    with CAM_LOCK:
        cam_obj, err = open_camera()
        if not cam_obj:
            raise RuntimeError(err)
        if isinstance(cam_obj, S1M2Serial):
            return {
                "ok": True,
                "already_active": True,
                "mode_label": cam_obj.mode_label,
                "message": "HJ Shell Console (04DA:FFFE) is already active.",
            }
        with cam_obj as cam:
            cfg_live = _cbw_read(cam, _pkt_config_bank(0x10, True))
            cfg_10 = _cbw_read(cam, _pkt_config_bank(0x10, False))
            cfg_11 = _cbw_read(cam, _pkt_config_bank(0x11, False))
            w_live = struct.unpack_from("<H", cfg_live, 0x680)[0]
            w_10 = struct.unpack_from("<H", cfg_10, 0x680)[0]
            w_11 = struct.unpack_from("<H", cfg_11, 0x680)[0]
            if w_10 != 0 or w_11 != 0:
                raise RuntimeError(f"ABORTED: Saved EEPROM word 9340 != 0 (0x{w_10:04x}/0x{w_11:04x}).")
            if w_live == 1:
                return {
                    "ok": True,
                    "already_set": True,
                    "message": "Live RAM word 9340 is already 1. Leave camera ON, unplug USB-C for 3s, and replug for 04DA:FFFE COM port.",
                }
            rep = cam.xfer16(_pkt_selector_9340(1), 0.10)
            if rep[0] != 0x08 or rep[3] != 0x01 or rep[15] != 0x00:
                raise RuntimeError(f"OP 0x34 rejected: {rep.hex(' ')}")
            after_live = _cbw_read(cam, _pkt_config_bank(0x10, True))
            exp = bytearray(cfg_live)
            exp[0x680] = 1
            exp[0x681] = 0
            if after_live != bytes(exp):
                raise RuntimeError("Live RAM config bank diff mismatch!")
            if _cbw_read(cam, _pkt_config_bank(0x10, False)) != cfg_10 or _cbw_read(cam, _pkt_config_bank(0x11, False)) != cfg_11:
                raise RuntimeError("Saved EEPROM bank changed unexpectedly!")
            return {
                "ok": True,
                "already_active": False,
                "message": "VERIFIED: ONLY live RAM word 9340 = 1 (zero EEPROM writes). Leave camera ON, unplug USB-C for 3s, then replug for 04DA:FFFE COM port.",
            }


def handle_probe_hooks(wait_s: int = 6) -> dict:
    wait_s = max(2, min(20, int(wait_s)))
    with CAM_LOCK:
        cam_obj, err = open_camera()
        if not cam_obj:
            raise RuntimeError(err)
        with cam_obj as cam:
            return run_probe_hooks(cam, wait_s=wait_s)


def handle_test_ram(wait_s: int = 15) -> dict:
    wait_s = max(3, min(30, int(wait_s)))
    patches = load_verified_patches(_patches_path())
    loader_img = build_pb1_card_loader()

    with CAM_LOCK:
        cam_obj, err = open_camera()
        if not cam_obj:
            raise RuntimeError(err)
        with cam_obj as cam:
            ent = cam.read32(P06_BASE)
            if ent != EXPECTED_P06_ENTRY:
                raise RuntimeError(f"P06 entry mismatch: {ent:#010x}")
            cur_hook = cam.read32(PB1_HOOK_VA)
            cur_nxt = cam.read32(PB1_HOOK_VA + 4)
            if cur_nxt != PB1_HOOK_NEXT_U32:
                raise RuntimeError(f"Guard mismatch @ {PB1_HOOK_VA + 4:#x}: {cur_nxt:#010x}")
            if cur_hook not in (PB1_HOOK_STOCK_U32, PB1_HOOK_PATCHED_U32):
                raise RuntimeError(f"Unexpected hook @ {PB1_HOOK_VA:#x}: {cur_hook:#010x}")

            if cur_hook == PB1_HOOK_PATCHED_U32:
                cam.write32_verified(PB1_HOOK_VA, PB1_HOOK_STOCK_U32)
                if isinstance(cam, S1M2Serial):
                    _flush_caches_hjshell(cam)
                time.sleep(0.15)
            write_bytes_dram_verified(cam, PB1_CAVE_VA, loader_img)
            if isinstance(cam, S1M2Serial):
                _flush_caches_hjshell(cam)
            cam.write32_verified(PB1_HOOK_VA, PB1_HOOK_PATCHED_U32)
            cache_flushed = False
            if isinstance(cam, S1M2Serial):
                _flush_caches_hjshell(cam)
                cache_flushed = True

            t0 = time.time()
            telem = None
            while time.time() - t0 < wait_s:
                telem = decode_telem(read_bytes_dram(cam, PB1_TELEM_VA, 52))
                if telem["applied_flag"] == 1 or telem["done_fast"] == 1:
                    break
                time.sleep(0.5)

            snap = _collect_live_snapshot(cam, patches)
            snap["ok"] = True
            snap["cache_flushed"] = cache_flushed
            snap["waited_s"] = round(time.time() - t0, 1)
            return snap


def handle_flash_readcheck() -> dict:
    loader_img = build_pb1_card_loader()
    with CAM_LOCK:
        with _open_serial_or_error() as cam:
            res = _run_pb5_flash_helper(cam, mode=0, cave_src=loader_img, hook_u32=PB1_HOOK_PATCHED_U32)
            if res["status_ran"] != 1 or res["status_rc"] != 0:
                raise RuntimeError(f"Flash readcheck failed: status_ran={res['status_ran']}, rc={res['status_rc']}")
            sha_cave = hashlib.sha256(res["cave_rb"]).hexdigest()
            sha_expected = hashlib.sha256(loader_img).hexdigest()
            all_zero = all(b == 0 for b in res["cave_rb"])
            hk = res["hook_rb"]
            hook_state = "STOCK" if hk == PB1_HOOK_STOCK_U32 else ("PB1_LOADER" if hk == PB1_HOOK_PATCHED_U32 else "UNKNOWN")
            cave_state = "ALL_ZERO_STOCK" if all_zero else ("MATCHES_PB1_LOADER" if sha_cave == sha_expected else "NON_STOCK")
            return {
                "ok": True,
                "hook_u32": f"0x{hk:08x}",
                "hook_state": hook_state,
                "cave_sha256": sha_cave,
                "cave_state": cave_state,
                "status_ran": res["status_ran"],
                "status_rc": res["status_rc"],
            }


def handle_install_always_on(confirm: str) -> dict:
    if confirm != LOADER_CONFIRM_TOKEN:
        raise ValueError(f"Confirmation string must match {LOADER_CONFIRM_TOKEN} exactly.")
    loader_img = build_pb1_card_loader()
    with CAM_LOCK:
        with _open_serial_or_error() as cam:
            pre = _run_pb5_flash_helper(cam, mode=0, cave_src=loader_img, hook_u32=PB1_HOOK_PATCHED_U32)
            if pre["status_ran"] != 1 or pre["status_rc"] != 0:
                raise RuntimeError(f"Pre-check failed: status_ran={pre['status_ran']}, rc={pre['status_rc']}")
            if pre["hook_rb"] not in (PB1_HOOK_STOCK_U32, PB1_HOOK_PATCHED_U32):
                raise RuntimeError(f"ABORTED: Unexpected flash hook 0x{pre['hook_rb']:08x}")
            if pre["hook_rb"] == PB1_HOOK_PATCHED_U32 and pre["cave_rb"] != loader_img:
                zeros = b"\x00" * PB1_CAVE_SIZE
                un = _run_pb5_flash_helper(cam, mode=2, cave_src=zeros, hook_u32=PB1_HOOK_STOCK_U32)
                if un["status_ran"] != 1 or un["status_rc"] != 0 or un["mism1"] != 0 or un["mism2"] != 0:
                    raise RuntimeError(f"PRE-UPGRADE DISARM ERROR: { {k: v for k, v in un.items() if k != 'cave_rb'} }")
                if un["hook_rb"] != PB1_HOOK_STOCK_U32 or un["cave_rb"] != zeros:
                    raise RuntimeError("Readback mismatch while disarming old PB1 loader!")
            elif not all(b == 0 for b in pre["cave_rb"]) and pre["cave_rb"] != loader_img:
                raise RuntimeError("ABORTED: PB1 flash cave contains unexpected non-zero bytes!")

            res = _run_pb5_flash_helper(cam, mode=1, cave_src=loader_img, hook_u32=PB1_HOOK_PATCHED_U32)
            if res["status_ran"] != 1 or res["status_rc"] != 0 or res["mism1"] != 0 or res["mism2"] != 0:
                raise RuntimeError(f"INSTALL ERROR: { {k: v for k, v in res.items() if k != 'cave_rb'} }")
            if res["cave_rb"] != loader_img or res["hook_rb"] != PB1_HOOK_PATCHED_U32:
                raise RuntimeError("Readback verification mismatch after install!")
            return {
                "ok": True,
                "hook_u32": f"0x{res['hook_rb']:08x}",
                "cave_sha256": hashlib.sha256(res["cave_rb"]).hexdigest(),
                "message": "ALWAYS-ON SD/CFEXPRESS CARD LOADER INSTALLED & VERIFIED BYTE-FOR-BYTE IN PB1!",
            }


def handle_uninstall_always_on(confirm: str) -> dict:
    if confirm != "YES_UNINSTALL":
        raise ValueError("Confirmation string must match YES_UNINSTALL exactly.")
    zeros = b"\x00" * PB1_CAVE_SIZE
    with CAM_LOCK:
        with _open_serial_or_error() as cam:
            res = _run_pb5_flash_helper(cam, mode=2, cave_src=zeros, hook_u32=PB1_HOOK_STOCK_U32)
            if res["status_ran"] != 1 or res["status_rc"] != 0 or res["mism1"] != 0 or res["mism2"] != 0:
                raise RuntimeError(f"UNINSTALL ERROR: { {k: v for k, v in res.items() if k != 'cave_rb'} }")
            if res["hook_rb"] != PB1_HOOK_STOCK_U32 or res["cave_rb"] != zeros:
                raise RuntimeError("Readback verification mismatch after uninstall!")
            return {
                "ok": True,
                "hook_u32": f"0x{res['hook_rb']:08x}",
                "cave_state": "ALL_ZERO_STOCK",
                "message": "PB1 FLASH RESTORED 100% TO FACTORY STOCK! Pull battery 3s to clear DRAM.",
            }


class S1M2RequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {fmt % args}\n")

    def _send_bytes(self, code: int, content_type: str, data: bytes, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, code: int, obj: dict):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_bytes(code, "application/json; charset=utf-8", raw)

    def _read_json_body(self) -> dict:
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0:
            return {}
        if n > 65536:
            raise ValueError("Request body too large")
        raw = self.rfile.read(n).decode("utf-8")
        return json.loads(raw) if raw.strip() else {}

    def _check_post_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        allowed = {f"http://127.0.0.1:{SERVER_PORT}", f"http://localhost:{SERVER_PORT}"}
        return origin in allowed

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path in ("/", "/index.html", "/s1m2_webusb.html"):
                html_path = os.path.join(BASE_DIR, "s1m2_webusb.html")
                with open(html_path, "rb") as f:
                    self._send_bytes(200, "text/html; charset=utf-8", f.read())
                return

            if path == "/api/info":
                self._send_json(200, build_info_payload())
                return

            if path == "/api/source":
                files = {}
                for name in ALLOWED_SOURCE_FILES:
                    fp = os.path.join(BASE_DIR, name)
                    with open(fp, "r", encoding="utf-8") as f:
                        files[name] = f.read()
                self._send_json(200, {"ok": True, "files": files})
                return

            if path == "/api/detect":
                self._send_json(200, handle_detect())
                return

            m = re.fullmatch(r"/download/([A-Za-z0-9_]+)/S1M2_NR0\.BIN", path)
            if m:
                folder = m.group(1)
                if folder not in PROFILE_DEFS:
                    self._send_json(404, {"ok": False, "error": f"Unknown profile folder: {folder}"})
                    return
                patches = load_verified_patches(_patches_path())
                p06_dump, pb_dump = _dump_paths()
                cfg = PROFILE_DEFS[folder]
                blob = build_payload_bytes(patches, cfg["groups"], flags=0, badge_text=cfg["badge"])
                parse_and_verify_payload(blob, patches, p06_dump, pb_dump)
                self._send_bytes(
                    200,
                    "application/octet-stream",
                    blob,
                    {"Content-Disposition": 'attachment; filename="S1M2_NR0.BIN"'},
                )
                return

            self._send_json(404, {"ok": False, "error": f"Not found: {path}"})
        except (Exception, SystemExit) as exc:
            self._send_json(500, {"ok": False, "error": str(exc)})

    def do_POST(self):
        if not self._check_post_origin():
            self._send_json(403, {"ok": False, "error": "Blocked cross-origin POST"})
            return

        path = urlparse(self.path).path
        try:
            body = self._read_json_body()

            if path == "/api/verify-offline":
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cmd_verify_offline()
                clean = ANSI_RE.sub("", buf.getvalue())
                self._send_json(200, {"ok": True, "output": clean})
                return

            if path in ("/api/ram-apply", "/api/enable-console", "/api/probe-hooks", "/api/test-ram", "/api/flash-readcheck", "/api/install-always-on", "/api/uninstall-always-on"):
                if not CAM_LOCK.acquire(blocking=False):
                    self._send_json(409, {"ok": False, "error": "Camera bus busy with another operation."})
                    return
                try:
                    if path == "/api/ram-apply":
                        self._send_json(200, handle_ram_apply(str(body.get("profile", ""))))
                    elif path == "/api/enable-console":
                        self._send_json(200, handle_enable_console())
                    elif path == "/api/probe-hooks":
                        self._send_json(200, handle_probe_hooks(int(body.get("wait_s", 6))))
                    elif path == "/api/test-ram":
                        self._send_json(200, handle_test_ram(int(body.get("wait_s", 15))))
                    elif path == "/api/flash-readcheck":
                        self._send_json(200, handle_flash_readcheck())
                    elif path == "/api/install-always-on":
                        confirm = str(body.get("confirm", ""))
                        if confirm != LOADER_CONFIRM_TOKEN:
                            self._send_json(400, {"ok": False, "error": f"Type {LOADER_CONFIRM_TOKEN} exactly to confirm."})
                            return
                        self._send_json(200, handle_install_always_on(confirm))
                    elif path == "/api/uninstall-always-on":
                        confirm = str(body.get("confirm", ""))
                        if confirm != "YES_UNINSTALL":
                            self._send_json(400, {"ok": False, "error": "Type YES_UNINSTALL exactly to confirm."})
                            return
                        self._send_json(200, handle_uninstall_always_on(confirm))
                finally:
                    CAM_LOCK.release()
                return

            self._send_json(404, {"ok": False, "error": f"Not found: {path}"})
        except (Exception, SystemExit) as exc:
            self._send_json(500, {"ok": False, "error": str(exc)})


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main():
    global SERVER_PORT
    ap = argparse.ArgumentParser(description="Lumix S1II Web Loader App (127.0.0.1)")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    SERVER_PORT = args.port
    srv = ReusableThreadingHTTPServer(("127.0.0.1", SERVER_PORT), S1M2RequestHandler)
    print(f"Lumix S1II Loader Web App running at http://127.0.0.1:{SERVER_PORT}/", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
