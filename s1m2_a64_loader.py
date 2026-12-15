#!/usr/bin/env python3
"""
Lumix S1II (DC-S1M2, FW 0131) — Card Loader, Multi-Probe & Storage Helper Code Builder

Builds verified AArch64 binary routines from FW 0131 addresses:
  1. PB1_CARD_LOADER   (@ 0x12121A200, 1024 B padded, flash offset 0x03E64200)
     Hooked at osd_task @ 0x12120CBE4 (flash offset 0x03E56BE4, stock 0x97FD89F7 -> 0x94003587).
     Includes 4-instruction tail-call fast path once applied or exhausted, strict ABI
     preservation (x0..x7 into callee, callee x0/x1 return, x19..x30, sp), and retry on
     both ERR_NOT_MOUNTED_FS (0x8000000F) and ERR_NOT_MOUNTED (0x80000010).
  2. MULTI_PROBE_STUBS (@ 0x12121A200, 3x 32B slots -> counters @ 0x12121A5C0..0x12121A5C8)
     Zero-risk volatile RAM 5-instruction probes for C1/C2/C3 PB1 hooks.
  3. FLASH_COMMIT_STUB (@ 0x121F36410, volatile PB5 DRAM staging only, NEVER flashed)
     Command block at 0x121F36700; triggered temporarily via HJ Shell table slot 0x122049E08.
"""
import os
import struct
import sys

from s1m2_a64_asm import A64Builder

# Verified DC-S1M2 FW 0131 addresses
P06_BASE = 0x11D276000
EXPECTED_P06_ENTRY = 0x52800021
P06_PART_TABLE_VA = 0x11F20BED0  # 5 entries x 32B <4Q>: flash_off, ram_va, meta_ptr, max_size

POSTBOOT_PARTITIONS = (
    {"name": "PB1", "flash_off": 0x03CC0000, "ram_va": 0x121076000, "meta_ptr": 0x11F68A2E0, "max_size": 0x6A0000},
    {"name": "PB2", "flash_off": 0x04360000, "ram_va": 0x121716000, "meta_ptr": 0x11F68A318, "max_size": 0x020000},
    {"name": "PB3", "flash_off": 0x04380000, "ram_va": 0x121736000, "meta_ptr": 0x11F68A350, "max_size": 0x7E0000},
    {"name": "PB4", "flash_off": 0x04B60000, "ram_va": 0x121F16000, "meta_ptr": 0x11F68A388, "max_size": 0x020000},
    {"name": "PB5", "flash_off": 0x04B80000, "ram_va": 0x121F36000, "meta_ptr": 0x11F68A3C0, "max_size": 0x1C0000},
)


def encode_bl(from_va: int, to_va: int) -> int:
    """Encode a 4-byte AArch64 BL instruction from from_va to to_va."""
    delta = to_va - from_va
    if delta % 4 != 0:
        raise ValueError(f"Unaligned BL delta: {from_va:#x} -> {to_va:#x}")
    imm26 = delta >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"BL out of 26-bit range: {from_va:#x} -> {to_va:#x}")
    return 0x94000000 | (imm26 & 0x03FFFFFF)


# PB1 auto-boot UI / Live View / Menu partition (osd_task)
PB1_BASE = 0x121076000
PB1_FLASH_BASE = 0x03CC0000

PB1_HOOK_VA = 0x12120CBE4  # osd_task main loop immediately after rcv_msg (20 KB stack, normal prio 0x6f)
PB1_HOOK_FLASH_OFF = PB1_FLASH_BASE + (PB1_HOOK_VA - PB1_BASE)  # 0x03E56BE4
PB1_HOOK_STOCK_U32 = 0x97FD89F7  # bl 0x12116f3c0 (1-instruction ret stub)
PB1_HOOK_NEXT_U32 = 0xB9400A64   # ldr w4, [x19, #8]
PB1_ORIG_TARGET_VA = 0x12116F3C0

PB1_CAVE_VA = 0x12121A200        # Inside 4092B Cortex-A53 erratum 843419 zero island (0 refs in P06+PB)
PB1_CAVE_SIZE = 0x400            # 1024 B (2 aligned 512B sectors)
PB1_CAVE_FLASH_OFF = PB1_FLASH_BASE + (PB1_CAVE_VA - PB1_BASE)  # 0x03E64200
PB1_TELEM_VA = 0x12121A5C0       # 64 B telemetry block at end of cave (+0x28 = done_fast)
PB1_HOOK_PATCHED_U32 = encode_bl(PB1_HOOK_VA, PB1_CAVE_VA)  # 0x94003587

# Partition-agnostic loader aliases (active partition = PB1)
LOADER_PART_NAME = "PB1"
LOADER_BASE = PB1_BASE
LOADER_FLASH_BASE = PB1_FLASH_BASE
LOADER_HOOK_VA = PB1_HOOK_VA
LOADER_HOOK_FLASH_OFF = PB1_HOOK_FLASH_OFF
LOADER_HOOK_STOCK_U32 = PB1_HOOK_STOCK_U32
LOADER_HOOK_NEXT_U32 = PB1_HOOK_NEXT_U32
LOADER_ORIG_TARGET_VA = PB1_ORIG_TARGET_VA
LOADER_CAVE_VA = PB1_CAVE_VA
LOADER_CAVE_SIZE = PB1_CAVE_SIZE
LOADER_CAVE_FLASH_OFF = PB1_CAVE_FLASH_OFF
LOADER_TELEM_VA = PB1_TELEM_VA
LOADER_HOOK_PATCHED_U32 = PB1_HOOK_PATCHED_U32
LOADER_CONFIRM_TOKEN = "YES_INSTALL_PB1_LOADER"

# Top 3 verified PB1 hook candidates for Live Hook Multi-Probe (volatile RAM only)
PB1_PROBE_CANDIDATES = (
    {
        "id": "C1",
        "name": "osd_task_msg",
        "desc": "osd_task infinite message loop after rcv_msg (20 KB stack, fires on boot/UI events)",
        "hook_va": 0x12120CBE4,
        "flash_off": PB1_FLASH_BASE + (0x12120CBE4 - PB1_BASE),
        "stock_u32": 0x97FD89F7,
        "next_u32": 0xB9400A64,
        "orig_target_va": 0x12116F3C0,
        "stub_va": PB1_CAVE_VA + 0x00,
        "counter_va": PB1_TELEM_VA + 0x00,
        "probe_patched_u32": encode_bl(0x12120CBE4, PB1_CAVE_VA + 0x00),
    },
    {
        "id": "C2",
        "name": "osd_task_draw",
        "desc": "osd_task redraw path inside same 20 KB UI task",
        "hook_va": 0x12120CCB4,
        "flash_off": PB1_FLASH_BASE + (0x12120CCB4 - PB1_BASE),
        "stock_u32": 0x97FFF3DB,
        "next_u32": 0x97FD89C6,
        "orig_target_va": 0x121209C20,
        "stub_va": PB1_CAVE_VA + 0x20,
        "counter_va": PB1_TELEM_VA + 0x04,
        "probe_patched_u32": encode_bl(0x12120CCB4, PB1_CAVE_VA + 0x20),
    },
    {
        "id": "C3",
        "name": "osd_ovg_draw",
        "desc": "osd_trans_ovg.c Live-View/Menu draw helper (987 PB1 + 16 P06 callers)",
        "hook_va": 0x12121D6C4,
        "flash_off": PB1_FLASH_BASE + (0x12121D6C4 - PB1_BASE),
        "stock_u32": 0x97FF894F,
        "next_u32": 0x72001C1F,
        "orig_target_va": 0x1211FFC00,
        "stub_va": PB1_CAVE_VA + 0x40,
        "counter_va": PB1_TELEM_VA + 0x08,
        "probe_patched_u32": encode_bl(0x12121D6C4, PB1_CAVE_VA + 0x40),
    },
)

# Firmware API entry points (verified from offline dumps)
FN_READ_CARD_FILE = 0x11DAE44B0  # int(const char *path, void *buf, uint32_t max_bytes)
FN_DCACHE_CLEAN = 0x11D277B1C    # void(void)
FN_ICACHE_INVAL = 0x11D2778DC    # void(void)
FN_NAND_READ = 0x11DB01A30       # int(uint64_t flash_off, void *dst_ram, uint32_t byte_len)
FN_NAND_WRITE = 0x11DB01750      # int(const void *src_ram, uint64_t flash_off, uint32_t byte_len)

# PB5 DRAM-only staging constants (never written to PB5 flash; cave is 0x121f36408..0x121f37000)
PB5_STUB_VA = 0x121F36410
PB5_CMD_VA = 0x121F36700
PB5_HOOK_SRC_VA = 0x121F36780
PB5_HOOK_RB_VA = 0x121F36790
PB5_CAVE_SRC_VA = 0x121F367B0
PB5_CAVE_RB_VA = 0x121F36BC0
PB5_READ_TEMP_PTR_VA = 0x122049E08
PB5_READ_TEMP_STOCK_PTR = 0x121F43DD0

# PB1 "Menu -> Wrench -> Others 1 -> Firmware Version" Body Firmware badge anchors
PB1_VERDISP_LDR_VA = 0x12131A178
PB1_VERDISP_LDR_STOCK = 0xFD4556C0  # ldr d0, [x22, #0xaa8] ("Ver.")
PB1_VERDISP_LDR_PATCH = 0xFD455EC0  # ldr d0, [x22, #0xab8] (8B badge @ 0x12131aab8)
PB1_VERDISP_LDR_NEXT = 0xFD003FE0   # str d0, [sp, #0x78]
PB1_VERDISP_SLOT_VA = 0x12131AAB8   # 8 unused zero bytes (+0, +4), guard +8 == 0xD10403FF
PB1_VERDISP_SLOT_NEXT = 0xD10403FF  # sub sp, sp, #0x100

CMD_MAGIC_S1FL = 0x4C463153  # "S1FL"
MAGIC_S1NR = 0x524E3153      # "S1NR"
VER_FW0131 = 0x00010131
ERR_NOT_MOUNTED_FS = 0x8000000F  # Rewritten negative error from 0x11dae3d50 @ 0x11dae3e1c
ERR_NOT_MOUNTED = 0x80000010     # Unmounted error from 0x11dae45a0
MAX_NOT_MOUNTED_RETRIES = 48

# Cold-boot readiness gates (all 3 literal pointers verified in P06 @ FW 0131 & live S1II)
P06_POSTBOOT_STAGE_PTR_VA = 0x11DAE7A30
POSTBOOT_STAGE_VA = 0x117B3AB78      # u32 >= 5 once PB1..PB5 partitions finished loading
P06_FS_INIT_FLAG_PTR_VA = 0x11D7F1288
FS_INIT_FLAG_VA = 0x1179A0900        # u8 != 0 once FS RPC client is initialized
P06_FS_DRIVE_HANDLES_PTR_VA = 0x11D7FAAD8
FS_DRIVE_HANDLES_VA = 0x1179A0C70    # u64[4]: +0x0 = Slot A (CFexpress), +0x8 = Slot B (SD)
WARMUP_TICKS = 15                    # Skip first 15 post-mount osd_task ticks (~1-2s Live View settling)

STATUS_LDOK = 0x4B4F444C  # "LDOK"
STATUS_LDNF = 0x464E444C  # "LDNF"
STATUS_LDER = 0x5245444C  # "LDER"
STATUS_LDFW = 0x5746444C  # "LDFW"


def build_pb1_card_loader(
    orig_target_va: int = PB1_ORIG_TARGET_VA,
    cave_va: int = PB1_CAVE_VA,
    telem_va: int = PB1_TELEM_VA,
) -> bytes:
    """
    Build the 1024-byte PB1 card settings loader block (code + 64B zeroed telemetry).
    Telemetry layout @ telem_va:
      +0x00 u32 applied_flag
      +0x04 u32 busy_lock
      +0x08 u32 checked_mask (bit0 = Slot A done, bit1 = Slot B done)
      +0x0C u32 call_count
      +0x10 u32 magic_status (LDOK/LDNF/LDER/LDFW)
      +0x14 u32 slot_used (1=A:\\, 2=B:\\)
      +0x18 u32 patches_applied
      +0x1C u32 last_ret_a
      +0x20 u32 last_ret_b
      +0x24 u32 not_mounted_retries_a
      +0x28 u32 done_fast (1 -> execute 4-insn tail-call fast path directly)
      +0x2C u32 warmup_count (ticks waited after PB1..PB5 + FS + card mount ready)
      +0x30 u32 not_mounted_retries_b
    """
    a = A64Builder(cave_va)

    # 4-instruction zero-overhead fast path once applied or both slots exhausted
    a.adr_abs(16, telem_va)
    a.ldr_u32(17, 16, 40)         # done_fast (+0x28)
    a.cbz(17, "slow_path")
    a.b_abs(orig_target_va)       # tail call preserving x0..x15, x19..x30, sp, NZCV

    # Slow path prologue: 128B 16-byte aligned frame preserving x19..x30 & sp
    a.label("slow_path")
    a.stp64_pre(19, 20, 31, -128)
    a.stp64(21, 22, 31, 16)
    a.stp64(23, 24, 31, 32)
    a.stp64(25, 26, 31, 48)
    a.stp64(27, 28, 31, 64)
    a.stp64(29, 30, 31, 80)

    # Run original stock target FIRST with untouched incoming x0..x7, then save return x0/x1
    a.bl_abs(orig_target_va)
    a.stp64(0, 1, 31, 96)

    # x19 = telemetry block
    a.adr_abs(19, telem_va)

    # Fast check 1: already applied -> exit immediately
    a.ldr_u32(0, 19, 0)
    a.cbnz(0, "fast_exit")

    # Fast check 2: both slots checked and absent -> exit immediately
    a.ldr_u32(0, 19, 8)
    a.cmp_imm(0, 3)
    a.b_cond("eq", "fast_exit")

    # Passive cold-boot readiness gate 1: PB1..PB5 all finished loading (stage >= 5)
    a.mov_imm64(0, POSTBOOT_STAGE_VA)
    a.ldr_u32(0, 0, 0)
    a.cmp_imm(0, 5)
    a.b_cond("lt", "fast_exit")

    # Passive cold-boot readiness gate 2: Panasonic FS RPC client initialized
    a.mov_imm64(23, FS_INIT_FLAG_VA)
    a.ldr_u32(0, 23, 0)
    a.and_imm32(0, 0, 0xFF)
    a.cbz(0, "fast_exit")

    # Passive cold-boot readiness gate 3: at least one unchecked slot handle is mounted (!= 0)
    a.ldr_u32(2, 19, 8)
    a.add_imm(23, 23, FS_DRIVE_HANDLES_VA - FS_INIT_FLAG_VA)  # x23 = FS_DRIVE_HANDLES_VA (0x1179A0C70)
    a.tst_imm32(2, 1)
    a.b_cond("ne", "chk_slot_b_ready")
    a.ldr_u64(0, 23, 0)
    a.cbnz(0, "has_ready_slot", is64=True)
    a.label("chk_slot_b_ready")
    a.tst_imm32(2, 2)
    a.b_cond("ne", "fast_exit")
    a.ldr_u64(0, 23, 8)
    a.cbz(0, "fast_exit", is64=True)
    a.label("has_ready_slot")

    # Passive cold-boot readiness gate 4: skip first WARMUP_TICKS UI ticks so Live View settles
    a.ldr_u32(0, 19, 44)
    a.cmp_imm(0, WARMUP_TICKS)
    a.b_cond("ge", "warmup_done")
    a.add_imm(0, 0, 1, is64=False)
    a.str_u32(0, 19, 44)
    a.b_label("fast_exit")
    a.label("warmup_done")

    # Acquire atomic re-entry lock at [x19 + 4]
    a.add_imm(20, 19, 4)
    a.label("lock_try")
    a.ldaxr_u32(0, 20)
    a.cbnz(0, "fast_exit")
    a.movz(1, 1)
    a.stlxr_u32(2, 1, 20)
    a.cbnz(2, "lock_try")

    # call_count++
    a.ldr_u32(0, 19, 12)
    a.add_imm(0, 0, 1, is64=False)
    a.str_u32(0, 19, 12)

    # Verify firmware identity word *(0x11d276000) == 0x52800021
    a.mov_imm64(21, P06_BASE)
    a.ldr_u32(0, 21, 0)
    a.mov_imm32(1, EXPECTED_P06_ENTRY)
    a.cmp_reg(0, 1)
    a.b_cond("eq", "fw_ok")

    a.mov_imm32(0, STATUS_LDFW)
    a.str_u32(0, 19, 16)
    a.movz(0, 3)
    a.str_u32(0, 19, 8)
    a.movz(0, 1)
    a.str_u32(0, 19, 40)        # done_fast = 1
    a.b_label("unlock_exit")

    a.label("fw_ok")
    # Allocate 512-byte stack buffer (x22 = sp; must use add_imm because mov_reg reads xzr for 31)
    a.sub_imm(31, 31, 0x200)
    a.add_imm(22, 31, 0)

    # Try slot 1 (A:\) then slot 2 (B:\); w24 = slot index & bitmask (1 or 2)
    a.movz(24, 1)
    a.label("slot_loop")
    a.ldr_u32(0, 19, 8)
    a.and_reg(0, 0, 24)
    a.cbnz(0, "next_slot")

    a.cmp_imm(24, 1)
    a.b_cond("ne", "pick_b")
    a.ldr_u64(0, 23, 0)
    a.cbz(0, "next_slot", is64=True)
    a.adr_label(0, "str_path_a")
    a.b_label("do_read")
    a.label("pick_b")
    a.ldr_u64(0, 23, 8)
    a.cbz(0, "next_slot", is64=True)
    a.adr_label(0, "str_path_b")

    a.label("do_read")
    a.mov_reg(1, 22)
    a.movz(2, 512)
    a.bl_abs(FN_READ_CARD_FILE)

    # Record return code in last_ret_a (+0x1C) or last_ret_b (+0x20) via x19 + 24 + (slot << 2)
    a.add_reg(2, 19, 24, is64=True, lsl=2)
    a.str_u32(0, 2, 24)

    a.label("check_ret")
    a.tbnz(0, 31, "read_err")
    a.cmp_imm(0, 24)
    a.b_cond("lt", "mark_not_found")
    a.mov_reg(25, 0, is64=False)  # w25 = bytes_read

    # Validate header: magic, version, p06_entry, count (1..30), exact length
    a.ldr_u32(0, 22, 0)
    a.mov_imm32(1, MAGIC_S1NR)
    a.cmp_reg(0, 1)
    a.b_cond("ne", "bad_hdr")

    a.ldr_u32(0, 22, 4)
    a.mov_imm32(1, VER_FW0131)
    a.cmp_reg(0, 1)
    a.b_cond("ne", "bad_hdr")

    a.ldr_u32(0, 22, 8)
    a.mov_imm32(1, EXPECTED_P06_ENTRY)
    a.cmp_reg(0, 1)
    a.b_cond("ne", "bad_hdr")

    a.ldr_u32(26, 22, 12)  # w26 = count
    a.cmp_imm(26, 1)
    a.b_cond("lt", "bad_hdr")
    a.cmp_imm(26, 30)
    a.b_cond("gt", "bad_hdr")

    a.lsl_imm32(2, 26, 4)
    a.add_imm(2, 2, 24, is64=False)  # w2 = expected_len
    a.cmp_reg(25, 2)
    a.b_cond("lt", "bad_hdr")

    # Verify FNV-1a 32-bit over [0..15] + [20..expected_len)
    a.mov_imm32(27, 0x811C9DC5)  # acc
    a.mov_imm32(28, 0x01000193)  # prime
    a.movz(1, 0)                 # idx
    a.label("fnv_loop")
    a.cmp_imm(1, 16)
    a.b_cond("ne", "fnv_byte")
    a.add_imm(1, 1, 4, is64=False)
    a.label("fnv_byte")
    a.ldrb_reg(3, 22, 1)
    a.eor_reg(27, 27, 3)
    a.mul(27, 27, 28)
    a.add_imm(1, 1, 1, is64=False)
    a.cmp_reg(1, 2)
    a.b_cond("lt", "fnv_loop")

    a.ldr_u32(3, 22, 16)
    a.cmp_reg(27, 3)
    a.b_cond("ne", "bad_hdr")

    # Pass 1: verify every site's next_u32 guard and cur in {orig_u32, patch_u32}
    a.add_imm(3, 22, 24)
    a.mov_reg(4, 26, is64=False)
    a.label("p1_loop")
    a.ldr_u32(5, 3, 0)    # p06_offset
    a.ldr_u32(6, 3, 4)    # orig_u32
    a.ldr_u32(7, 3, 8)    # patch_u32
    a.ldr_u32(8, 3, 12)   # next_u32
    a.add_reg(9, 21, 5)
    a.ldr_u32(10, 9, 4)
    a.cmp_reg(10, 8)
    a.b_cond("eq", "p1_next_ok")
    # Allow adjacent-word pairs when next word was already patched on an earlier pass
    a.cmp_imm(4, 1)
    a.b_cond("le", "bad_hdr")
    a.ldr_u32(12, 3, 16)
    a.add_imm(13, 5, 4, is64=False)
    a.cmp_reg(12, 13)
    a.b_cond("ne", "bad_hdr")
    a.ldr_u32(12, 3, 24)
    a.cmp_reg(10, 12)
    a.b_cond("ne", "bad_hdr")
    a.label("p1_next_ok")
    a.ldr_u32(11, 9, 0)
    a.cmp_reg(11, 6)
    a.b_cond("eq", "p1_ok")
    a.cmp_reg(11, 7)
    a.b_cond("ne", "bad_hdr")
    a.label("p1_ok")
    a.add_imm(3, 3, 16)
    a.sub_imm(4, 4, 1, is64=False)
    a.cbnz(4, "p1_loop")

    # Pass 2: write all entries
    a.add_imm(3, 22, 24)
    a.mov_reg(4, 26, is64=False)
    a.label("p2_loop")
    a.ldr_u32(5, 3, 0)
    a.ldr_u32(7, 3, 8)
    a.add_reg(9, 21, 5)
    a.str_u32(7, 9, 0)
    a.add_imm(3, 3, 16)
    a.sub_imm(4, 4, 1, is64=False)
    a.cbnz(4, "p2_loop")

    # Flush caches and publish success status + enable 4-insn fast path
    a.bl_abs(FN_DCACHE_CLEAN)
    a.bl_abs(FN_ICACHE_INVAL)

    a.movz(0, 1)
    a.str_u32(0, 19, 0)         # applied_flag = 1
    a.str_u32(0, 19, 40)        # done_fast = 1
    a.mov_imm32(0, STATUS_LDOK)
    a.str_u32(0, 19, 16)
    a.str_u32(24, 19, 20)
    a.str_u32(26, 19, 24)
    a.b_label("free_stack_unlock")

    a.label("read_err")
    a.mov_imm32(1, ERR_NOT_MOUNTED)
    a.cmp_reg(0, 1)
    a.b_cond("eq", "retry_not_mounted")
    a.sub_imm(1, 1, 1, is64=False)  # ERR_NOT_MOUNTED_FS = ERR_NOT_MOUNTED - 1
    a.cmp_reg(0, 1)
    a.b_cond("ne", "mark_not_found")
    a.label("retry_not_mounted")
    a.add_imm(2, 19, 36)
    a.cmp_imm(24, 1)
    a.b_cond("eq", "got_retry_ptr")
    a.add_imm(2, 19, 48)
    a.label("got_retry_ptr")
    a.ldr_u32(1, 2, 0)
    a.add_imm(1, 1, 1, is64=False)
    a.str_u32(1, 2, 0)
    a.cmp_imm(1, MAX_NOT_MOUNTED_RETRIES)
    a.b_cond("lt", "next_slot")

    a.label("mark_not_found")
    a.ldr_u32(1, 19, 8)
    a.orr_reg(1, 1, 24)
    a.str_u32(1, 19, 8)
    a.ldr_u32(0, 19, 16)
    a.cbnz(0, "next_slot")
    a.mov_imm32(0, STATUS_LDNF)
    a.str_u32(0, 19, 16)
    a.b_label("next_slot")

    a.label("bad_hdr")
    a.mov_imm32(0, STATUS_LDER)
    a.str_u32(0, 19, 16)
    a.ldr_u32(1, 19, 8)
    a.orr_reg(1, 1, 24)
    a.str_u32(1, 19, 8)

    a.label("next_slot")
    a.add_imm(24, 24, 1, is64=False)
    a.cmp_imm(24, 2)
    a.b_cond("le", "slot_loop")

    # Once both slots are checked/absent (checked_mask == 3), engage 4-insn fast path
    a.ldr_u32(0, 19, 8)
    a.cmp_imm(0, 3)
    a.b_cond("ne", "free_stack_unlock")
    a.movz(0, 1)
    a.str_u32(0, 19, 40)

    a.label("free_stack_unlock")
    a.add_imm(31, 31, 0x200)

    a.label("unlock_exit")
    a.stlr_u32(31, 20)

    a.label("fast_exit")
    a.ldp64(0, 1, 31, 96)
    a.ldp64(29, 30, 31, 80)
    a.ldp64(27, 28, 31, 64)
    a.ldp64(25, 26, 31, 48)
    a.ldp64(23, 24, 31, 32)
    a.ldp64(21, 22, 31, 16)
    a.ldp64_post(19, 20, 31, 128)
    a.ret()

    # Embedded ASCII card paths
    a.label("str_path_a")
    a.emit_str("a:\\S1M2_NR0.BIN")
    a.label("str_path_b")
    a.emit_str("b:\\S1M2_NR0.BIN")
    a.align(4)

    code_bytes = a.build()
    max_code = telem_va - cave_va
    if len(code_bytes) > max_code:
        raise RuntimeError(f"PB1_CARD_LOADER too large: {len(code_bytes)} > {max_code}")
    return code_bytes.ljust(PB1_CAVE_SIZE, b"\x00")


build_card_loader = build_pb1_card_loader


def build_multi_probe_stubs(candidates=PB1_PROBE_CANDIDATES, cave_va: int = PB1_CAVE_VA) -> bytes:
    """
    Build zero-risk 5-instruction volatile RAM probe stubs (x16/x17 counter increments -> b orig_target).
    Preserves x0..x15, x19..x30, sp, and NZCV flags cleanly for live multi-hook counting.
    """
    out = bytearray()
    for c in candidates:
        expected_off = c["stub_va"] - cave_va
        if expected_off != len(out):
            raise RuntimeError(f"Probe stub offset mismatch for {c['id']}: {expected_off} != {len(out)}")
        a = A64Builder(c["stub_va"])
        a.adr_abs(16, c["counter_va"])
        a.ldr_u32(17, 16, 0)
        a.add_imm(17, 17, 1, is64=False)
        a.str_u32(17, 16, 0)
        a.b_abs(c["orig_target_va"])
        stub = a.build()
        if len(stub) != 20:
            raise RuntimeError(f"Unexpected probe stub size {len(stub)} != 20")
        out.extend(stub.ljust(0x20, b"\x00"))
    if cave_va + len(out) > PB1_TELEM_VA:
        raise RuntimeError("Probe stubs overflow PB1 telemetry region")
    return bytes(out)


def build_flash_commit_stub() -> bytes:
    """
    Build volatile PB5 DRAM storage helper (@ 0x121f36410).
    Command block at 0x121f36600:
      +0x00 u32 magic (0x4C463153, cleared immediately on entry)
      +0x04 u32 mode  (0=read-only, 1=install cave-then-hook, 2=uninstall hook-then-cave)
      +0x08 u32 status_ran
      +0x0C u32 status_rc
      +0x10 u32 w1_rc | +0x14 r1_rc | +0x18 w2_rc | +0x1C r2_rc | +0x20 mism1 | +0x24 mism2
      +0x28 u64 cave_flash_off | +0x30 u64 cave_len | +0x38 u64 cave_src_va | +0x40 u64 cave_rb_va
      +0x48 u64 hook_flash_off | +0x50 u64 hook_len | +0x58 u64 hook_src_va | +0x60 u64 hook_rb_va
    """
    a = A64Builder(PB5_STUB_VA)

    a.stp64_pre(19, 20, 31, -64)
    a.stp64(21, 22, 31, 16)
    a.stp64(23, 24, 31, 32)
    a.str_u64(30, 31, 48)

    a.mov_imm64(19, PB5_CMD_VA)
    a.ldr_u32(0, 19, 0)
    a.str_u32(31, 19, 0)  # Self-disarm immediately
    a.mov_imm32(1, CMD_MAGIC_S1FL)
    a.cmp_reg(0, 1)
    a.b_cond("eq", "magic_ok")

    a.movz(0, 0xE001)
    a.str_u32(0, 19, 12)
    a.b_label("done")

    a.label("magic_ok")
    a.ldr_u32(20, 19, 4)   # mode
    a.str_u32(31, 19, 12)
    a.str_u32(31, 19, 16)
    a.str_u32(31, 19, 20)
    a.str_u32(31, 19, 24)
    a.str_u32(31, 19, 28)
    a.str_u32(31, 19, 32)
    a.str_u32(31, 19, 36)

    a.cbz(20, "mode_read")
    a.cmp_imm(20, 1)
    a.b_cond("eq", "mode_install")
    a.cmp_imm(20, 2)
    a.b_cond("eq", "mode_uninstall")
    a.movz(0, 0xE002)
    a.str_u32(0, 19, 12)
    a.b_label("done")

    # Mode 0: strictly read-only verification
    a.label("mode_read")
    a.ldr_u64(0, 19, 0x28)
    a.ldr_u64(1, 19, 0x40)
    a.ldr_u32(2, 19, 0x30)
    a.bl_abs(FN_NAND_READ)
    a.str_u32(0, 19, 0x14)
    a.mov_reg(21, 0, is64=False)

    a.ldr_u64(0, 19, 0x48)
    a.ldr_u64(1, 19, 0x60)
    a.ldr_u32(2, 19, 0x50)
    a.bl_abs(FN_NAND_READ)
    a.str_u32(0, 19, 0x1C)
    a.orr_reg(0, 21, 0)
    a.str_u32(0, 19, 12)
    a.b_label("done")

    # Mode 1: write cave first, read back & compare, only then write hook, read back & compare
    a.label("mode_install")
    a.ldr_u64(0, 19, 0x38)
    a.ldr_u64(1, 19, 0x28)
    a.ldr_u32(2, 19, 0x30)
    a.bl_abs(FN_NAND_WRITE)
    a.str_u32(0, 19, 0x10)
    a.cbnz(0, "err_step1_w")

    a.ldr_u64(0, 19, 0x28)
    a.ldr_u64(1, 19, 0x40)
    a.ldr_u32(2, 19, 0x30)
    a.bl_abs(FN_NAND_READ)
    a.str_u32(0, 19, 0x14)
    a.cbnz(0, "err_step1_r")

    a.ldr_u64(0, 19, 0x38)
    a.ldr_u64(1, 19, 0x40)
    a.ldr_u32(2, 19, 0x30)
    a.bl_label("cmp_mem")
    a.str_u32(0, 19, 0x20)
    a.cbnz(0, "err_step1_cmp")

    a.ldr_u64(0, 19, 0x58)
    a.ldr_u64(1, 19, 0x48)
    a.ldr_u32(2, 19, 0x50)
    a.bl_abs(FN_NAND_WRITE)
    a.str_u32(0, 19, 0x18)
    a.cbnz(0, "err_step2_w")

    a.ldr_u64(0, 19, 0x48)
    a.ldr_u64(1, 19, 0x60)
    a.ldr_u32(2, 19, 0x50)
    a.bl_abs(FN_NAND_READ)
    a.str_u32(0, 19, 0x1C)
    a.cbnz(0, "err_step2_r")

    a.ldr_u64(0, 19, 0x58)
    a.ldr_u64(1, 19, 0x60)
    a.ldr_u32(2, 19, 0x50)
    a.bl_label("cmp_mem")
    a.str_u32(0, 19, 0x24)
    a.cbnz(0, "err_step2_cmp")
    a.b_label("done")

    # Mode 2: restore stock hook FIRST, read back & compare, THEN zero cave, read back & compare
    a.label("mode_uninstall")
    a.ldr_u64(0, 19, 0x58)
    a.ldr_u64(1, 19, 0x48)
    a.ldr_u32(2, 19, 0x50)
    a.bl_abs(FN_NAND_WRITE)
    a.str_u32(0, 19, 0x18)
    a.cbnz(0, "err_step2_w")

    a.ldr_u64(0, 19, 0x48)
    a.ldr_u64(1, 19, 0x60)
    a.ldr_u32(2, 19, 0x50)
    a.bl_abs(FN_NAND_READ)
    a.str_u32(0, 19, 0x1C)
    a.cbnz(0, "err_step2_r")

    a.ldr_u64(0, 19, 0x58)
    a.ldr_u64(1, 19, 0x60)
    a.ldr_u32(2, 19, 0x50)
    a.bl_label("cmp_mem")
    a.str_u32(0, 19, 0x24)
    a.cbnz(0, "err_step2_cmp")

    a.ldr_u64(0, 19, 0x38)
    a.ldr_u64(1, 19, 0x28)
    a.ldr_u32(2, 19, 0x30)
    a.bl_abs(FN_NAND_WRITE)
    a.str_u32(0, 19, 0x10)
    a.cbnz(0, "err_step1_w")

    a.ldr_u64(0, 19, 0x28)
    a.ldr_u64(1, 19, 0x40)
    a.ldr_u32(2, 19, 0x30)
    a.bl_abs(FN_NAND_READ)
    a.str_u32(0, 19, 0x14)
    a.cbnz(0, "err_step1_r")

    a.ldr_u64(0, 19, 0x38)
    a.ldr_u64(1, 19, 0x40)
    a.ldr_u32(2, 19, 0x30)
    a.bl_label("cmp_mem")
    a.str_u32(0, 19, 0x20)
    a.cbnz(0, "err_step1_cmp")
    a.b_label("done")

    for err_lbl, err_code in [
        ("err_step1_w", 0xE011), ("err_step1_r", 0xE012), ("err_step1_cmp", 0xE013),
        ("err_step2_w", 0xE014), ("err_step2_r", 0xE015), ("err_step2_cmp", 0xE016),
    ]:
        a.label(err_lbl)
        a.movz(0, err_code)
        a.str_u32(0, 19, 12)
        a.b_label("done")

    a.label("done")
    a.movz(0, 1)
    a.str_u32(0, 19, 8)  # status_ran = 1
    a.movz(0, 0)         # return 0 to HJ Shell
    a.ldr_u64(30, 31, 48)
    a.ldp64(23, 24, 31, 32)
    a.ldp64(21, 22, 31, 16)
    a.ldp64_post(19, 20, 31, 64)
    a.ret()

    # Helper: uint32_t cmp_mem(const void *a, const void *b, uint32_t len) -> mismatch count
    a.label("cmp_mem")
    a.movz(3, 0)  # mism = 0
    a.movz(4, 0)  # idx = 0
    a.cbz(2, "cmp_done")
    a.label("cmp_loop")
    a.ldrb_reg(5, 0, 4)
    a.ldrb_reg(6, 1, 4)
    a.cmp_reg(5, 6)
    a.b_cond("eq", "cmp_next")
    a.add_imm(3, 3, 1, is64=False)
    a.label("cmp_next")
    a.add_imm(4, 4, 1, is64=False)
    a.cmp_reg(4, 2)
    a.b_cond("lt", "cmp_loop")
    a.label("cmp_done")
    a.mov_reg(0, 3, is64=False)
    a.ret()

    stub_bytes = a.build()
    max_stub = PB5_CMD_VA - PB5_STUB_VA
    if len(stub_bytes) > max_stub:
        raise RuntimeError(f"FLASH_COMMIT_STUB too large: {len(stub_bytes)} > {max_stub}")
    return stub_bytes


def verify_disassembly(print_listing: bool = False):
    """Decode every instruction in PB1_CARD_LOADER, MULTI_PROBE_STUBS, and FLASH_COMMIT_STUB."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if os.path.isfile(os.path.join(base_dir, "a64_tools.py")):
        if base_dir not in sys.path:
            sys.path.insert(0, base_dir)
    else:
        audit_dir = os.path.join(base_dir, "tools_dev", "offline_audit")
        if audit_dir not in sys.path:
            sys.path.insert(0, audit_dir)
    import a64_tools as a64

    pb1 = build_pb1_card_loader()
    probes = build_multi_probe_stubs()
    pb5 = build_flash_commit_stub()

    # Check PB1 instructions up to the ASCII strings at the tail
    pb1_str_off = pb1.find(b"a:\\S1M2_NR0.BIN")
    if pb1_str_off < 0 or pb1_str_off % 4 != 0:
        raise RuntimeError("Could not locate aligned ASCII strings in PB1_CARD_LOADER")

    if print_listing:
        print(f"=== PB1_CARD_LOADER ({pb1_str_off} B code, {len(pb1)} B total) ===")
    for off in range(0, pb1_str_off, 4):
        w = struct.unpack_from("<I", pb1, off)[0]
        va = PB1_CAVE_VA + off
        asm = a64.disasm_one(va, w)
        if asm.startswith(".word") and w not in (
            0x885FFC00 | (20 << 5) | 0,               # ldaxr w0, [x20]
            0x8800FC00 | (2 << 16) | (20 << 5) | 1,   # stlxr w2, w1, [x20]
            0x889FFC00 | (20 << 5) | 31,              # stlr wzr, [x20]
            0x1B007C00 | (28 << 16) | (27 << 5) | 27, # mul w27, w27, w28
            0x38606800 | (1 << 16) | (22 << 5) | 3,   # ldrb w3, [x22, x1]
        ):
            raise RuntimeError(f"Unexpected undecoded instruction @ {va:#x}: {w:#010x}")
        if print_listing:
            print(f"  0x{va:09x}: {w:08x}  {asm}")

    if print_listing:
        print(f"\n=== MULTI_PROBE_STUBS ({len(probes)} B) ===")
    for c in PB1_PROBE_CANDIDATES:
        slot_off = c["stub_va"] - PB1_CAVE_VA
        for i in range(0, 20, 4):
            w = struct.unpack_from("<I", probes, slot_off + i)[0]
            va = c["stub_va"] + i
            asm = a64.disasm_one(va, w)
            if asm.startswith(".word"):
                raise RuntimeError(f"Undecoded probe instruction @ {va:#x}: {w:#010x}")
            if print_listing:
                print(f"  [{c['id']}] 0x{va:09x}: {w:08x}  {asm}")

    if print_listing:
        print(f"\n=== FLASH_COMMIT_STUB ({len(pb5)} B code) ===")
    for off in range(0, len(pb5), 4):
        w = struct.unpack_from("<I", pb5, off)[0]
        va = PB5_STUB_VA + off
        asm = a64.disasm_one(va, w)
        if asm.startswith(".word") and w not in (
            0x38606800 | (4 << 16) | (0 << 5) | 5,    # ldrb w5, [x0, x4]
            0x38606800 | (4 << 16) | (1 << 5) | 6,    # ldrb w6, [x1, x4]
        ):
            raise RuntimeError(f"Undecoded instruction in FLASH_COMMIT_STUB @ {va:#x}: {w:#010x}")
        if print_listing:
            print(f"  0x{va:09x}: {w:08x}  {asm}")

    return pb1, pb5, probes


if __name__ == "__main__":
    pb1, pb5, probes = verify_disassembly(print_listing=True)
    print(f"\nDisassembly verification PASS: PB1={len(pb1)}B, PROBES={len(probes)}B, PB5={len(pb5)}B")

