#!/usr/bin/env python3
"""
Instruction-level AArch64 functional simulator & test suite for:
  - PB1_CARD_LOADER   (0x12121A200, osd_task hook @ 0x12120CBE4)
  - MULTI_PROBE_STUBS (0x12121A200, C1/C2/C3 PB1 probe counters)
  - FLASH_COMMIT_STUB (0x121F36410, volatile PB5 DRAM helper)

Executes the actual emitted AArch64 machine code bytes against simulated S1II DRAM,
flash storage, and Slot A / Slot B card files across all 10 scenarios.
"""
import os
import struct
import sys

from s1m2_a64_loader import (
    CMD_MAGIC_S1FL,
    ERR_NOT_MOUNTED,
    ERR_NOT_MOUNTED_FS,
    EXPECTED_P06_ENTRY,
    FN_DCACHE_CLEAN,
    FN_ICACHE_INVAL,
    FN_NAND_READ,
    FN_NAND_WRITE,
    FN_READ_CARD_FILE,
    FS_DRIVE_HANDLES_VA,
    FS_INIT_FLAG_VA,
    MAX_NOT_MOUNTED_RETRIES,
    P06_BASE,
    PB1_CAVE_FLASH_OFF,
    PB1_CAVE_SIZE,
    PB1_CAVE_VA,
    PB1_HOOK_FLASH_OFF,
    PB1_HOOK_PATCHED_U32,
    PB1_HOOK_STOCK_U32,
    PB1_ORIG_TARGET_VA,
    PB1_PROBE_CANDIDATES,
    PB1_TELEM_VA,
    PB1_VERDISP_LDR_NEXT,
    PB1_VERDISP_LDR_PATCH,
    PB1_VERDISP_LDR_STOCK,
    PB1_VERDISP_LDR_VA,
    PB1_VERDISP_SLOT_NEXT,
    PB1_VERDISP_SLOT_VA,
    PB5_CAVE_RB_VA,
    PB5_CAVE_SRC_VA,
    PB5_CMD_VA,
    PB5_HOOK_RB_VA,
    PB5_HOOK_SRC_VA,
    PB5_STUB_VA,
    POSTBOOT_STAGE_VA,
    STATUS_LDER,
    STATUS_LDFW,
    STATUS_LDNF,
    STATUS_LDOK,
    WARMUP_TICKS,
    build_flash_commit_stub,
    build_multi_probe_stubs,
    build_pb1_card_loader,
)
from s1m2_card_builder import build_payload_bytes, load_verified_patches


def sign_ext(val: int, bits: int) -> int:
    s = 1 << (bits - 1)
    return (val & (s - 1)) - (val & s)


class A64Sim:
    """Minimal deterministic AArch64 subset simulator covering every emitted instruction."""
    def __init__(self):
        self.regs = [0] * 31  # x0..x30
        self.sp = 0x110010000
        self.pc = 0
        self.n = self.z = self.c = self.v = 0
        self.mem = {}  # addr -> byte (sparse byte-addressable RAM)
        self.hooks = {}  # va -> python callback(sim) -> None (sets x0 and returns to x30)
        self.exclusive_addr = None

    def write_bytes(self, addr: int, data: bytes):
        for i, b in enumerate(data):
            self.mem[addr + i] = b

    def read_bytes(self, addr: int, length: int) -> bytes:
        return bytes(self.mem.get(addr + i, 0) for i in range(length))

    def read_u8(self, addr: int) -> int:
        return self.mem.get(addr, 0)

    def write_u8(self, addr: int, v: int):
        self.mem[addr] = v & 0xFF

    def read_u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read_bytes(addr, 4))[0]

    def write_u32(self, addr: int, v: int):
        self.write_bytes(addr, struct.pack("<I", v & 0xFFFFFFFF))

    def read_u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read_bytes(addr, 8))[0]

    def write_u64(self, addr: int, v: int):
        self.write_bytes(addr, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def read_cstr(self, addr: int, limit: int = 128) -> str:
        out = bytearray()
        for i in range(limit):
            b = self.read_u8(addr + i)
            if b == 0:
                break
            out.append(b)
        return out.decode("ascii", "replace")

    def r_get(self, r: int, is64: bool = True, sp: bool = False) -> int:
        if r == 31:
            v = self.sp if sp else 0
        else:
            v = self.regs[r]
        return v & (0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF)

    def r_set(self, r: int, val: int, is64: bool = True, sp: bool = False):
        if r == 31:
            if sp:
                self.sp = val & 0xFFFFFFFFFFFFFFFF
            return
        self.regs[r] = val & (0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF)

    def set_flags_add(self, a: int, b: int, res: int, bits: int):
        mask = (1 << bits) - 1
        ua, ub, ur = a & mask, b & mask, res & mask
        self.n = (ur >> (bits - 1)) & 1
        self.z = 1 if ur == 0 else 0
        self.c = 1 if (ua + ub) > mask else 0
        sa = (ua >> (bits - 1)) & 1
        sb = (ub >> (bits - 1)) & 1
        sr = (ur >> (bits - 1)) & 1
        self.v = 1 if (sa == sb and sr != sa) else 0

    def set_flags_sub(self, a: int, b: int, bits: int):
        mask = (1 << bits) - 1
        ua, ub = a & mask, b & mask
        res = (ua - ub) & mask
        self.n = (res >> (bits - 1)) & 1
        self.z = 1 if res == 0 else 0
        self.c = 1 if ua >= ub else 0
        sa = (ua >> (bits - 1)) & 1
        sb = (ub >> (bits - 1)) & 1
        sr = (res >> (bits - 1)) & 1
        self.v = 1 if (sa != sb and sr != sa) else 0

    def cond_ok(self, cond: int) -> bool:
        return {
            0x0: self.z == 1,
            0x1: self.z == 0,
            0x2: self.c == 1,
            0x3: self.c == 0,
            0x4: self.n == 1,
            0x5: self.n == 0,
            0x6: self.v == 1,
            0x7: self.v == 0,
            0x8: self.c == 1 and self.z == 0,
            0x9: not (self.c == 1 and self.z == 0),
            0xA: self.n == self.v,
            0xB: self.n != self.v,
            0xC: self.z == 0 and self.n == self.v,
            0xD: not (self.z == 0 and self.n == self.v),
            0xE: True,
        }[cond]

    def call(self, entry_va: int, max_steps: int = 50000):
        sentinel = 0xDEAD000000000000
        self.regs[30] = sentinel
        self.pc = entry_va
        steps = 0
        while self.pc != sentinel:
            steps += 1
            if steps > max_steps:
                raise RuntimeError(f"Step limit exceeded at pc=0x{self.pc:x}")
            if self.pc in self.hooks:
                self.hooks[self.pc](self)
                self.pc = self.regs[30]
                continue

            insn = self.read_u32(self.pc)
            next_pc = self.pc + 4

            if insn == 0xD503201F:  # nop
                pass
            elif (insn & 0xFFFFFC1F) == 0xD65F0000:  # ret
                next_pc = self.r_get((insn >> 5) & 0x1F, True)
            elif (insn & 0x7C000000) == 0x14000000:  # b / bl
                if (insn >> 31) & 1:
                    self.regs[30] = next_pc
                next_pc = self.pc + sign_ext(insn & 0x03FFFFFF, 26) * 4
            elif (insn & 0xFF000010) == 0x54000000:  # b.cond
                if self.cond_ok(insn & 0xF):
                    next_pc = self.pc + sign_ext((insn >> 5) & 0x7FFFF, 19) * 4
            elif (insn & 0x7E000000) == 0x34000000:  # cbz / cbnz
                is64 = bool((insn >> 31) & 1)
                op = (insn >> 24) & 1
                v = self.r_get(insn & 0x1F, is64)
                if (v != 0) if op else (v == 0):
                    next_pc = self.pc + sign_ext((insn >> 5) & 0x7FFFF, 19) * 4
            elif (insn & 0x7E000000) == 0x36000000:  # tbz / tbnz
                b5 = (insn >> 31) & 1
                op = (insn >> 24) & 1
                bit = (b5 << 5) | ((insn >> 19) & 0x1F)
                v = self.r_get(insn & 0x1F, bool(b5))
                if (((v >> bit) & 1) != 0) if op else (((v >> bit) & 1) == 0):
                    next_pc = self.pc + sign_ext((insn >> 5) & 0x3FFF, 14) * 4
            elif (insn & 0x1F000000) == 0x10000000:  # adr / adrp
                is_adrp = (insn >> 31) & 1
                imm = sign_ext((((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3), 21)
                rd = insn & 0x1F
                tgt = ((self.pc & ~0xFFF) + (imm << 12)) if is_adrp else (self.pc + imm)
                self.r_set(rd, tgt, True)
            elif (insn & 0x1F000000) == 0x11000000:  # add / sub imm
                is64 = bool((insn >> 31) & 1)
                is_sub = bool((insn >> 30) & 1)
                sf = bool((insn >> 29) & 1)
                sh = (insn >> 22) & 3
                imm12 = ((insn >> 10) & 0xFFF) << (12 if sh == 1 else 0)
                rn, rd = (insn >> 5) & 0x1F, insn & 0x1F
                a = self.r_get(rn, is64, True)
                if is_sub:
                    res = a - imm12
                    if sf:
                        self.set_flags_sub(a, imm12, 64 if is64 else 32)
                else:
                    res = a + imm12
                    if sf:
                        self.set_flags_add(a, imm12, res, 64 if is64 else 32)
                self.r_set(rd, res, is64, sp=not sf)
            elif (insn & 0x1F800000) == 0x12000000:  # logical imm (and/orr/eor/ands/tst)
                is64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 3
                n_bit = (insn >> 22) & 1
                immr = (insn >> 16) & 0x3F
                imms = (insn >> 10) & 0x3F
                rn, rd = (insn >> 5) & 0x1F, insn & 0x1F
                assert not is64 and n_bit == 0, f"Only 32-bit N=0 logical imm supported @ 0x{self.pc:x}"
                ones = (1 << (imms + 1)) - 1
                imm = ((ones >> immr) | (ones << (32 - immr))) & 0xFFFFFFFF
                va = self.r_get(rn, False)
                if opc == 0:
                    self.r_set(rd, va & imm, False)
                elif opc == 1:
                    self.r_set(rd, va | imm, False)
                elif opc == 2:
                    self.r_set(rd, va ^ imm, False)
                else:
                    res = (va & imm) & 0xFFFFFFFF
                    self.n = (res >> 31) & 1
                    self.z = 1 if res == 0 else 0
                    self.c = 0
                    self.v = 0
                    if rd != 31:
                        self.r_set(rd, res, False)
            elif (insn & 0x1F800000) == 0x12800000:  # movz / movk
                is64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 3
                hw = ((insn >> 21) & 3) * 16
                imm16 = (insn >> 5) & 0xFFFF
                rd = insn & 0x1F
                if opc == 2:
                    self.r_set(rd, imm16 << hw, is64)
                elif opc == 3:
                    cur = self.r_get(rd, is64)
                    cur = (cur & ~(0xFFFF << hw)) | (imm16 << hw)
                    self.r_set(rd, cur, is64)
                else:
                    raise NotImplementedError(f"mov opc={opc} @ 0x{self.pc:x}")
            elif (insn & 0x1F000000) == 0x0A000000:  # logical shifted reg
                is64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 3
                rm, rn, rd = (insn >> 16) & 0x1F, (insn >> 5) & 0x1F, insn & 0x1F
                va, vb = self.r_get(rn, is64), self.r_get(rm, is64)
                if opc == 0:
                    res = va & vb
                elif opc == 1:
                    res = va | vb
                elif opc == 2:
                    res = va ^ vb
                else:
                    raise NotImplementedError(f"logical opc={opc}")
                self.r_set(rd, res, is64)
            elif (insn & 0x1F200000) == 0x0B000000:  # add/sub reg (shifted)
                is64 = bool((insn >> 31) & 1)
                is_sub = bool((insn >> 30) & 1)
                sf = bool((insn >> 29) & 1)
                sh_type = (insn >> 22) & 3
                sh_amt = (insn >> 10) & 0x3F
                rm, rn, rd = (insn >> 16) & 0x1F, (insn >> 5) & 0x1F, insn & 0x1F
                va, vb = self.r_get(rn, is64), self.r_get(rm, is64)
                if sh_amt:
                    bits = 64 if is64 else 32
                    mask = (1 << bits) - 1
                    if sh_type == 0:
                        vb = (vb << sh_amt) & mask
                    elif sh_type == 1:
                        vb = vb >> sh_amt
                    elif sh_type == 2:
                        vb = (sign_ext(vb, bits) >> sh_amt) & mask
                    else:
                        raise NotImplementedError(f"Unsupported add/sub shift type {sh_type}")
                if is_sub:
                    res = va - vb
                    if sf:
                        self.set_flags_sub(va, vb, 64 if is64 else 32)
                else:
                    res = va + vb
                self.r_set(rd, res, is64)
            elif (insn & 0x7FE0FC00) == 0x1B007C00:  # mul
                is64 = bool((insn >> 31) & 1)
                rm, rn, rd = (insn >> 16) & 0x1F, (insn >> 5) & 0x1F, insn & 0x1F
                self.r_set(rd, self.r_get(rn, is64) * self.r_get(rm, is64), is64)
            elif (insn & 0x1F800000) == 0x13000000:  # ubfm (lsl)
                is64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 3
                immr, imms = (insn >> 16) & 0x3F, (insn >> 10) & 0x3F
                rn, rd = (insn >> 5) & 0x1F, insn & 0x1F
                assert opc == 2 and imms + 1 == immr
                sh = (64 if is64 else 32) - immr
                self.r_set(rd, self.r_get(rn, is64) << sh, is64)
            elif (insn & 0x3A000000) == 0x28000000:  # stp / ldp
                opc = (insn >> 30) & 3
                mode = (insn >> 23) & 3
                is_load = bool((insn >> 22) & 1)
                is64 = (opc == 2)
                scale = 8 if is64 else 4
                off = sign_ext((insn >> 15) & 0x7F, 7) * scale
                rt2, rn, rt = (insn >> 10) & 0x1F, (insn >> 5) & 0x1F, insn & 0x1F
                base = self.r_get(rn, True, True)
                addr = base if mode == 1 else (base + off)
                if is_load:
                    self.r_set(rt, self.read_u64(addr) if is64 else self.read_u32(addr), is64)
                    self.r_set(rt2, self.read_u64(addr + scale) if is64 else self.read_u32(addr + scale), is64)
                else:
                    if is64:
                        self.write_u64(addr, self.r_get(rt, True))
                        self.write_u64(addr + 8, self.r_get(rt2, True))
                    else:
                        self.write_u32(addr, self.r_get(rt, False))
                        self.write_u32(addr + 4, self.r_get(rt2, False))
                if mode == 3:
                    self.r_set(rn, base + off, True, True)
                elif mode == 1:
                    self.r_set(rn, base + off, True, True)
            elif (insn & 0x3B000000) == 0x39000000:  # ldr/str imm
                size = (insn >> 30) & 3
                opc = (insn >> 22) & 3
                off = ((insn >> 10) & 0xFFF) << size
                rn, rt = (insn >> 5) & 0x1F, insn & 0x1F
                addr = self.r_get(rn, True, True) + off
                if size == 2 and opc == 1:
                    self.r_set(rt, self.read_u32(addr), False)
                elif size == 2 and opc == 0:
                    self.write_u32(addr, self.r_get(rt, False))
                elif size == 3 and opc == 1:
                    self.r_set(rt, self.read_u64(addr), True)
                elif size == 3 and opc == 0:
                    self.write_u64(addr, self.r_get(rt, True))
                else:
                    raise NotImplementedError(f"ldr/str size={size} opc={opc}")
            elif (insn & 0xFFE0FC00) == 0x38606800:  # ldrb wt, [xn, xm]
                rm, rn, rt = (insn >> 16) & 0x1F, (insn >> 5) & 0x1F, insn & 0x1F
                addr = self.r_get(rn, True, True) + self.r_get(rm, True)
                self.r_set(rt, self.read_u8(addr), False)
            elif (insn & 0xFFFFFFE0) == 0x885FFC00 | ((insn >> 5) & 0x1F) * 32:
                rn, rt = (insn >> 5) & 0x1F, insn & 0x1F
                self.exclusive_addr = self.r_get(rn, True, True)
                self.r_set(rt, self.read_u32(self.exclusive_addr), False)
            elif (insn & 0xFFE0FC00) == 0x8800FC00:  # stlxr
                rs, rn, rt = (insn >> 16) & 0x1F, (insn >> 5) & 0x1F, insn & 0x1F
                addr = self.r_get(rn, True, True)
                if self.exclusive_addr == addr:
                    self.write_u32(addr, self.r_get(rt, False))
                    self.r_set(rs, 0, False)
                    self.exclusive_addr = None
                else:
                    self.r_set(rs, 1, False)
            elif (insn & 0xFFFFFC00) == 0x889FFC00:  # stlr
                rn, rt = (insn >> 5) & 0x1F, insn & 0x1F
                self.write_u32(self.r_get(rn, True, True), self.r_get(rt, False))
            else:
                raise NotImplementedError(f"Unsupported insn 0x{insn:08x} @ 0x{self.pc:x}")

            self.pc = next_pc


def setup_pb1_sim(
    patches,
    files_by_path,
    ret_x0: int = 0x1234,
    ret_x1: int = 0x5678,
    boot_ready: bool = True,
    slot_a_mounted: bool = True,
    slot_b_mounted: bool = True,
    prewarm: bool = True,
):
    sim = A64Sim()
    loader = build_pb1_card_loader()
    sim.write_bytes(PB1_CAVE_VA, loader)

    # Populate cold-boot readiness flags
    sim.write_u32(POSTBOOT_STAGE_VA, 5 if boot_ready else 0)
    sim.write_u32(FS_INIT_FLAG_VA, 1 if boot_ready else 0)
    sim.write_u64(FS_DRIVE_HANDLES_VA + 0, 0x423BFD440 if slot_a_mounted else 0)
    sim.write_u64(FS_DRIVE_HANDLES_VA + 8, 0x423BFD880 if slot_b_mounted else 0)
    if prewarm:
        sim.write_u32(PB1_TELEM_VA + 44, WARMUP_TICKS)

    # Populate P06 entry + all 21 verified stock instructions and next_u32 guards
    sim.write_u32(P06_BASE, EXPECTED_P06_ENTRY)
    for p in patches:
        va = int(p["va"], 16)
        sim.write_u32(va, int(p["orig_u32"], 16))
        sim.write_u32(va + 4, int(p["next_u32"], 16))
    # Populate PB1 Version Disp. stock anchors
    sim.write_u32(PB1_VERDISP_LDR_VA, PB1_VERDISP_LDR_STOCK)
    sim.write_u32(PB1_VERDISP_LDR_VA + 4, PB1_VERDISP_LDR_NEXT)
    sim.write_u32(PB1_VERDISP_SLOT_VA, 0)
    sim.write_u32(PB1_VERDISP_SLOT_VA + 4, 0)
    sim.write_u32(PB1_VERDISP_SLOT_VA + 8, PB1_VERDISP_SLOT_NEXT)

    events = {"orig_calls": 0, "read_calls": [], "dcache": 0, "icache": 0, "seen_args": []}
    out_ptr = 0x110008000

    def hk_orig(s):
        events["orig_calls"] += 1
        assert s.regs[0] == out_ptr, f"Original x0 arg not preserved: {s.regs[0]:#x} != {out_ptr:#x}"
        events["seen_args"].append(list(s.regs[:8]))
        s.write_u32(out_ptr, 0x1234)
        s.regs[0] = ret_x0
        s.regs[1] = ret_x1

    def hk_read(s):
        path = s.read_cstr(s.regs[0])
        buf_va = s.regs[1]
        max_len = s.regs[2] & 0xFFFFFFFF
        events["read_calls"].append(path)
        res = files_by_path.get(path)
        if callable(res):
            res = res(events)
        if isinstance(res, int):
            s.regs[0] = res & 0xFFFFFFFF
            return
        if res is None:
            s.regs[0] = 0x80000011  # file not found
            return
        data = res[:max_len]
        s.write_bytes(buf_va, data)
        s.regs[0] = len(data)

    def hk_dc(s):
        events["dcache"] += 1

    def hk_ic(s):
        events["icache"] += 1

    sim.hooks[PB1_ORIG_TARGET_VA] = hk_orig
    sim.hooks[FN_READ_CARD_FILE] = hk_read
    sim.hooks[FN_DCACHE_CLEAN] = hk_dc
    sim.hooks[FN_ICACHE_INVAL] = hk_ic
    sim.regs[0] = out_ptr
    return sim, events, out_ptr


setup_pb3_sim = setup_pb1_sim


def read_telem(sim):
    vals = struct.unpack("<13I", sim.read_bytes(PB1_TELEM_VA, 52))
    return {
        "applied_flag": vals[0],
        "busy_lock": vals[1],
        "checked_mask": vals[2],
        "call_count": vals[3],
        "magic_status": vals[4],
        "slot_used": vals[5],
        "patches_applied": vals[6],
        "last_ret_a": vals[7],
        "last_ret_b": vals[8],
        "retries_a": vals[9],
        "done_fast": vals[10],
        "warmup_count": vals[11],
        "retries_b": vals[12],
        "not_mounted_retries": vals[9] + vals[12],
    }


def run_all_tests():
    base = os.path.dirname(os.path.abspath(__file__))
    patches = load_verified_patches(os.path.join(base, "s1m2_verified_patches.json"))
    core_patches = [p for p in patches if p["group"] in ("sharp", "nr2d", "nr3dmax")]
    deep_patches = [p for p in patches if p["group"] not in ("sharp", "nr2d", "nr3dmax")]

    allmax_bin = build_payload_bytes(patches, {"sharp", "nr2d", "nr3dmax"}, badge_text="PR0 ")
    fullraw_bin = build_payload_bytes(
        patches,
        {"sharp", "nr2d", "nr3dmax", "deep_spnr", "deep_cnrc", "deep_skin", "deep_b2b"},
        badge_text="RAW ",
    )

    # Test 1: Drive not mounted initially (0x80000010), then Slot B mounts Core PR0 (11 ISP + PR0 badge = 14)
    files1 = {
        "a:\\S1M2_NR0.BIN": lambda ev: ERR_NOT_MOUNTED if len(ev["read_calls"]) < 2 else 0x80000011,
        "b:\\S1M2_NR0.BIN": lambda ev: ERR_NOT_MOUNTED if len(ev["read_calls"]) < 3 else allmax_bin,
    }
    sim, ev, out_ptr = setup_pb1_sim(patches, files1)
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert (
        ev["orig_calls"] == 1
        and t["applied_flag"] == 0
        and t["checked_mask"] == 0
        and t["retries_a"] == 1
        and t["retries_b"] == 1
        and t["not_mounted_retries"] == 2
        and t["done_fast"] == 0
    )
    sim.regs[0] = out_ptr
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert t["applied_flag"] == 1 and t["done_fast"] == 1 and t["magic_status"] == STATUS_LDOK and t["slot_used"] == 2 and t["patches_applied"] == 14
    assert ev["dcache"] == 1 and ev["icache"] == 1 and t["busy_lock"] == 0
    for p in core_patches:
        assert sim.read_u32(int(p["va"], 16)) == int(p["patch_u32"], 16)
    for p in deep_patches:
        assert sim.read_u32(int(p["va"], 16)) == int(p["orig_u32"], 16)
    assert sim.read_bytes(PB1_VERDISP_SLOT_VA, 8) == "PR0 ".encode("utf-16le")
    assert sim.read_u32(PB1_VERDISP_LDR_VA) == PB1_VERDISP_LDR_PATCH
    print("  [PASS] Sim 1: Not-mounted retry -> Slot B applies 11 Core ISP + 'PR0 1.3' (deep sites left stock)")

    # Test 2: Slot A valid Full Raw-Bayer (21 ISP + RAW badge = 24 entries) + re-run adjacent guard check
    sim, ev, out_ptr = setup_pb1_sim(patches, {"a:\\S1M2_NR0.BIN": fullraw_bin})
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert t["applied_flag"] == 1 and t["done_fast"] == 1 and t["magic_status"] == STATUS_LDOK and t["slot_used"] == 1 and t["patches_applied"] == 24
    assert ev["read_calls"] == ["a:\\S1M2_NR0.BIN"]
    for p in patches:
        assert sim.read_u32(int(p["va"], 16)) == int(p["patch_u32"], 16)
    assert sim.read_bytes(PB1_VERDISP_SLOT_VA, 8) == "RAW ".encode("utf-16le")
    assert sim.read_u32(PB1_VERDISP_LDR_VA) == PB1_VERDISP_LDR_PATCH
    # Re-run on already-patched RAM (adjacent word already holds "W ")
    sim.write_bytes(PB1_TELEM_VA, b"\x00" * 64)
    sim.write_u32(PB1_TELEM_VA + 44, WARMUP_TICKS)
    sim.regs[0] = out_ptr
    sim.call(PB1_CAVE_VA)
    assert read_telem(sim)["magic_status"] == STATUS_LDOK
    # Corrupt adjacent word and verify Pass 1 rejects atomically
    sim.write_bytes(PB1_TELEM_VA, b"\x00" * 64)
    sim.write_u32(PB1_TELEM_VA + 44, WARMUP_TICKS)
    sim.write_u32(PB1_VERDISP_SLOT_VA + 4, 0xDEADBEEF)
    sim.regs[0] = out_ptr
    sim.call(PB1_CAVE_VA)
    assert read_telem(sim)["magic_status"] == STATUS_LDER
    print("  [PASS] Sim 2: Slot A applies all 24 entries (21 ISP + 'RAW 1.3'), re-run OK, corrupt adjacent aborts")

    # Test 3: Slot B valid when Slot A missing
    sim, ev, _ = setup_pb1_sim(patches, {"b:\\S1M2_NR0.BIN": fullraw_bin})
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert t["applied_flag"] == 1 and t["done_fast"] == 1 and t["slot_used"] == 2 and t["checked_mask"] == 1 and t["patches_applied"] == 24
    assert ev["read_calls"] == ["a:\\S1M2_NR0.BIN", "b:\\S1M2_NR0.BIN"]
    print("  [PASS] Sim 3: Slot B fallback (b:\\S1M2_NR0.BIN) applies all 21 ISP sites + UI badge")

    # Test 4: Both slots missing + 4-insn fast-path on repeated calls
    sim, ev, out_ptr = setup_pb1_sim(patches, {})
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert t["applied_flag"] == 0 and t["checked_mask"] == 3 and t["done_fast"] == 1 and t["magic_status"] == STATUS_LDNF
    n_reads = len(ev["read_calls"])
    sim.regs[0] = out_ptr
    sim.call(PB1_CAVE_VA)
    assert len(ev["read_calls"]) == n_reads and ev["orig_calls"] == 2
    for p in patches:
        assert sim.read_u32(int(p["va"], 16)) == int(p["orig_u32"], 16)
    print("  [PASS] Sim 4: Both slots missing -> 100% stock & 4-insn zero-I/O fast path")

    # Test 5: Corrupted FNV-1a checksum rejected
    bad_bin = bytearray(fullraw_bin)
    bad_bin[24] ^= 0x01
    sim, ev, _ = setup_pb1_sim(patches, {"a:\\S1M2_NR0.BIN": bytes(bad_bin)})
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert t["applied_flag"] == 0 and t["magic_status"] == STATUS_LDER
    for p in patches:
        assert sim.read_u32(int(p["va"], 16)) == int(p["orig_u32"], 16)
    print("  [PASS] Sim 5: Corrupted FNV-1a checksum rejected with zero writes")

    # Test 6: Bad next_u32 guard word on LAST ISP entry (#21) aborts ALL writes atomically
    sim, ev, _ = setup_pb1_sim(patches, {"a:\\S1M2_NR0.BIN": fullraw_bin})
    last_va = int(patches[-1]["va"], 16)
    sim.write_u32(last_va + 4, 0xDEADBEEF)
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert t["applied_flag"] == 0 and t["magic_status"] == STATUS_LDER
    for p in patches:
        assert sim.read_u32(int(p["va"], 16)) == int(p["orig_u32"], 16)
    print("  [PASS] Sim 6: Guard word mismatch on entry #21 aborts atomically (0/21 writes)")

    # Test 7: Already-applied 4-insn fast path skips file I/O
    sim, ev, out_ptr = setup_pb1_sim(patches, {"a:\\S1M2_NR0.BIN": fullraw_bin})
    sim.call(PB1_CAVE_VA)
    assert read_telem(sim)["call_count"] == 1 and read_telem(sim)["done_fast"] == 1
    sim.regs[0] = out_ptr
    sim.call(PB1_CAVE_VA)
    t = read_telem(sim)
    assert t["call_count"] == 1 and len(ev["read_calls"]) == 1 and ev["orig_calls"] == 2
    print("  [PASS] Sim 7: Already-applied 4-insn fast path avoids redundant file reads")

    # Test 8: FLASH_COMMIT_STUB Modes 0, 1, 2 + readback failure safety ordering (PB1 flash offsets)
    flash = bytearray(0x5000000)
    struct.pack_into("<I", flash, PB1_HOOK_FLASH_OFF, PB1_HOOK_STOCK_U32)
    stub = build_flash_commit_stub()
    loader_img = build_pb1_card_loader()

    def make_flash_sim(corrupt_cave_readback=False, corrupt_hook_readback=False):
        fs = A64Sim()
        fs.write_bytes(PB5_STUB_VA, stub)
        ops = []

        def hk_nr(s):
            off, dst, ln = s.regs[0], s.regs[1], s.regs[2] & 0xFFFFFFFF
            ops.append(("read", off, ln))
            data = bytearray(flash[off : off + ln])
            if corrupt_cave_readback and off == PB1_CAVE_FLASH_OFF and len(data) > 10:
                data[10] ^= 0xFF
            if corrupt_hook_readback and off == PB1_HOOK_FLASH_OFF and len(data) == 4:
                data[0] ^= 0xFF
            fs.write_bytes(dst, bytes(data))
            s.regs[0] = 0

        def hk_nw(s):
            src, off, ln = s.regs[0], s.regs[1], s.regs[2] & 0xFFFFFFFF
            ops.append(("write", off, ln))
            flash[off : off + ln] = fs.read_bytes(src, ln)
            s.regs[0] = 0

        fs.hooks[FN_NAND_READ] = hk_nr
        fs.hooks[FN_NAND_WRITE] = hk_nw
        return fs, ops

    def write_cmd(fs, mode, cave_src_bytes, hook_u32):
        fs.write_bytes(PB5_CAVE_SRC_VA, cave_src_bytes)
        fs.write_u32(PB5_HOOK_SRC_VA, hook_u32)
        fs.write_u32(PB5_CMD_VA + 0x00, CMD_MAGIC_S1FL)
        fs.write_u32(PB5_CMD_VA + 0x04, mode)
        fs.write_u32(PB5_CMD_VA + 0x08, 0)
        fs.write_u32(PB5_CMD_VA + 0x0C, 0)
        fs.write_u64(PB5_CMD_VA + 0x28, PB1_CAVE_FLASH_OFF)
        fs.write_u64(PB5_CMD_VA + 0x30, PB1_CAVE_SIZE)
        fs.write_u64(PB5_CMD_VA + 0x38, PB5_CAVE_SRC_VA)
        fs.write_u64(PB5_CMD_VA + 0x40, PB5_CAVE_RB_VA)
        fs.write_u64(PB5_CMD_VA + 0x48, PB1_HOOK_FLASH_OFF)
        fs.write_u64(PB5_CMD_VA + 0x50, 4)
        fs.write_u64(PB5_CMD_VA + 0x58, PB5_HOOK_SRC_VA)
        fs.write_u64(PB5_CMD_VA + 0x60, PB5_HOOK_RB_VA)

    # 8a: Mode 0 read-only
    fs, ops = make_flash_sim()
    write_cmd(fs, 0, loader_img, PB1_HOOK_PATCHED_U32)
    fs.call(PB5_STUB_VA)
    assert fs.read_u32(PB5_CMD_VA + 0x00) == 0  # self-disarmed
    assert fs.read_u32(PB5_CMD_VA + 0x08) == 1 and fs.read_u32(PB5_CMD_VA + 0x0C) == 0
    assert all(op[0] == "read" for op in ops)
    assert fs.read_u32(PB5_HOOK_RB_VA) == PB1_HOOK_STOCK_U32

    # 8b: Mode 1 cave readback error -> hook stays untouched!
    fs, ops = make_flash_sim(corrupt_cave_readback=True)
    write_cmd(fs, 1, loader_img, PB1_HOOK_PATCHED_U32)
    fs.call(PB5_STUB_VA)
    assert fs.read_u32(PB5_CMD_VA + 0x0C) == 0xE013
    assert struct.unpack_from("<I", flash, PB1_HOOK_FLASH_OFF)[0] == PB1_HOOK_STOCK_U32

    # 8c: Mode 1 clean install
    fs, ops = make_flash_sim()
    write_cmd(fs, 1, loader_img, PB1_HOOK_PATCHED_U32)
    fs.call(PB5_STUB_VA)
    assert fs.read_u32(PB5_CMD_VA + 0x0C) == 0
    assert ops == [
        ("write", PB1_CAVE_FLASH_OFF, PB1_CAVE_SIZE),
        ("read", PB1_CAVE_FLASH_OFF, PB1_CAVE_SIZE),
        ("write", PB1_HOOK_FLASH_OFF, 4),
        ("read", PB1_HOOK_FLASH_OFF, 4),
    ]
    assert flash[PB1_CAVE_FLASH_OFF : PB1_CAVE_FLASH_OFF + PB1_CAVE_SIZE] == loader_img
    assert struct.unpack_from("<I", flash, PB1_HOOK_FLASH_OFF)[0] == PB1_HOOK_PATCHED_U32

    # 8d: Mode 2 hook readback error -> cave stays intact!
    fs, ops = make_flash_sim(corrupt_hook_readback=True)
    write_cmd(fs, 2, b"\x00" * PB1_CAVE_SIZE, PB1_HOOK_STOCK_U32)
    fs.call(PB5_STUB_VA)
    assert fs.read_u32(PB5_CMD_VA + 0x0C) == 0xE016
    assert flash[PB1_CAVE_FLASH_OFF : PB1_CAVE_FLASH_OFF + PB1_CAVE_SIZE] == loader_img

    # 8e: Mode 2 clean uninstall (hook first, then zero cave)
    fs, ops = make_flash_sim()
    write_cmd(fs, 2, b"\x00" * PB1_CAVE_SIZE, PB1_HOOK_STOCK_U32)
    fs.call(PB5_STUB_VA)
    assert fs.read_u32(PB5_CMD_VA + 0x0C) == 0
    assert ops == [
        ("write", PB1_HOOK_FLASH_OFF, 4),
        ("read", PB1_HOOK_FLASH_OFF, 4),
        ("write", PB1_CAVE_FLASH_OFF, PB1_CAVE_SIZE),
        ("read", PB1_CAVE_FLASH_OFF, PB1_CAVE_SIZE),
    ]
    assert struct.unpack_from("<I", flash, PB1_HOOK_FLASH_OFF)[0] == PB1_HOOK_STOCK_U32
    assert flash[PB1_CAVE_FLASH_OFF : PB1_CAVE_FLASH_OFF + PB1_CAVE_SIZE] == b"\x00" * PB1_CAVE_SIZE
    print("  [PASS] Sim 8: PB1 flash commit helper Modes 0/1/2 + strict power-loss ordering verified")

    # Test 9: Strict ABI preservation (x0..x7 args + callee 64-bit return x0/x1 + x19..x29 + sp)
    #         plus BOTH ERR_NOT_MOUNTED_FS (0x8000000F) and ERR_NOT_MOUNTED (0x80000010) retry & cap at 48
    ret64_x0 = 0xCAFEBABE12345678
    ret64_x1 = 0x0123456789ABCDEF
    files9 = {
        "a:\\S1M2_NR0.BIN": ERR_NOT_MOUNTED_FS,
        "b:\\S1M2_NR0.BIN": ERR_NOT_MOUNTED,
    }
    sim, ev, out_ptr = setup_pb1_sim(patches, files9, ret_x0=ret64_x0, ret_x1=ret64_x1)
    expected_args = [out_ptr] + [0x1111000000000000 | i for i in range(1, 8)]
    callee_saved = [0x9900000000000000 | r for r in range(19, 30)]

    def strict_orig(s):
        events_ok = [s.regs[i] for i in range(8)]
        assert events_ok == expected_args, f"Incoming args clobbered: {events_ok}"
        for r in range(2, 16):
            s.regs[r] = 0xBAD0000000000000 | r
        s.regs[0] = ret64_x0
        s.regs[1] = ret64_x1
        ev["orig_calls"] += 1

    sim.hooks[PB1_ORIG_TARGET_VA] = strict_orig
    init_sp = sim.sp
    calls_needed = MAX_NOT_MOUNTED_RETRIES  # Both slots decrement independently once per call
    for step in range(calls_needed):
        for i in range(8):
            sim.regs[i] = expected_args[i]
        for idx_r, r in enumerate(range(19, 30)):
            sim.regs[r] = callee_saved[idx_r]
        sim.call(PB1_CAVE_VA)
        assert sim.regs[0] == ret64_x0, f"Callee x0 return clobbered on call {step+1}: {sim.regs[0]:#x}"
        assert sim.regs[1] == ret64_x1, f"Callee x1 return clobbered on call {step+1}: {sim.regs[1]:#x}"
        assert [sim.regs[r] for r in range(19, 30)] == callee_saved
        assert sim.sp == init_sp

    t = read_telem(sim)
    assert t["retries_a"] == MAX_NOT_MOUNTED_RETRIES and t["retries_b"] == MAX_NOT_MOUNTED_RETRIES
    assert t["not_mounted_retries"] == 2 * MAX_NOT_MOUNTED_RETRIES
    assert t["checked_mask"] == 3 and t["magic_status"] == STATUS_LDNF and t["done_fast"] == 1

    # Verify next call uses 4-insn tail-call fast path preserving NZCV, x0..x7, x19..x29, sp, and 0 file reads
    reads_before_fast = len(ev["read_calls"])
    sim.n, sim.z, sim.c, sim.v = 1, 0, 1, 0

    def fast_orig(s):
        assert [s.regs[i] for i in range(8)] == expected_args
        assert (s.n, s.z, s.c, s.v) == (1, 0, 1, 0), "NZCV flags modified on fast path!"
        s.regs[0] = ret64_x0
        s.regs[1] = ret64_x1
        ev["orig_calls"] += 1

    sim.hooks[PB1_ORIG_TARGET_VA] = fast_orig
    for i in range(8):
        sim.regs[i] = expected_args[i]
    for idx_r, r in enumerate(range(19, 30)):
        sim.regs[r] = callee_saved[idx_r]
    sim.call(PB1_CAVE_VA)
    assert len(ev["read_calls"]) == reads_before_fast
    assert sim.regs[0] == ret64_x0 and sim.regs[1] == ret64_x1
    assert [sim.regs[r] for r in range(19, 30)] == callee_saved and sim.sp == init_sp
    print("  [PASS] Sim 9: Strict ABI preservation (64-bit x0/x1 + x0..x7 + x19..x29 + sp) + 0x8000000F/10 cap=48")

    # Test 10: Live Hook Multi-Probe 5-insn stubs (C1/C2/C3 counters + zero register/flag/sp perturbation)
    psim = A64Sim()
    psim.write_bytes(PB1_CAVE_VA, build_multi_probe_stubs())
    psim.write_bytes(PB1_TELEM_VA, b"\x00" * 64)
    for idx_c, cand in enumerate(PB1_PROBE_CANDIDATES):
        saved_x = [0x2222000000000000 | (idx_c << 8) | r for r in range(16)]
        saved_callee = [0x8888000000000000 | (idx_c << 8) | r for r in range(19, 30)]
        expected_ret = 0xA5A50000 | idx_c

        def make_probe_target(sx, sc, ret_v):
            def _hk(s):
                for r in range(16):
                    assert s.regs[r] == sx[r], f"Probe clobbered x{r}: {s.regs[r]:#x} != {sx[r]:#x}"
                for ir, r in enumerate(range(19, 30)):
                    assert s.regs[r] == sc[ir]
                assert (s.n, s.z, s.c, s.v) == (1, 0, 1, 0), "Probe stub modified NZCV flags!"
                s.regs[0] = ret_v
            return _hk

        psim.hooks[cand["orig_target_va"]] = make_probe_target(saved_x, saved_callee, expected_ret)
        init_sp_p = psim.sp
        for _hit in range(2):
            for r in range(16):
                psim.regs[r] = saved_x[r]
            for ir, r in enumerate(range(19, 30)):
                psim.regs[r] = saved_callee[ir]
            psim.n, psim.z, psim.c, psim.v = 1, 0, 1, 0
            psim.call(cand["stub_va"])
            assert psim.regs[0] == expected_ret
            assert [psim.regs[r] for r in range(19, 30)] == saved_callee and psim.sp == init_sp_p

        assert psim.read_u32(cand["counter_va"]) == 2
    assert struct.unpack("<3I", psim.read_bytes(PB1_TELEM_VA, 12)) == (2, 2, 2)
    print("  [PASS] Sim 10: Live Hook Multi-Probe C1/C2/C3 counter stubs preserve all regs/NZCV/sp")

    # Test 11: Cold-boot readiness gates (stage>=5, fs_init, mount, 15 warmup) + isolated Slot A/B retries
    b_reads = [0]

    def sim11_slot_b(_ev):
        b_reads[0] += 1
        return ERR_NOT_MOUNTED_FS if b_reads[0] <= 2 else fullraw_bin

    sim11, ev11, out11 = setup_pb1_sim(
        patches,
        {
            "a:\\S1M2_NR0.BIN": ERR_NOT_MOUNTED_FS,
            "b:\\S1M2_NR0.BIN": sim11_slot_b,
        },
        boot_ready=False,
        slot_a_mounted=False,
        slot_b_mounted=False,
        prewarm=False,
    )
    sim11.write_u32(POSTBOOT_STAGE_VA, 1)
    for _ in range(3):
        sim11.regs[0] = out11
        sim11.call(PB1_CAVE_VA)
    t11 = read_telem(sim11)
    assert ev11["read_calls"] == [] and t11["warmup_count"] == 0 and t11["call_count"] == 0

    sim11.write_u32(POSTBOOT_STAGE_VA, 5)
    for _ in range(3):
        sim11.regs[0] = out11
        sim11.call(PB1_CAVE_VA)
    t11 = read_telem(sim11)
    assert ev11["read_calls"] == [] and t11["warmup_count"] == 0

    sim11.write_u32(FS_INIT_FLAG_VA, 1)
    for _ in range(3):
        sim11.regs[0] = out11
        sim11.call(PB1_CAVE_VA)
    t11 = read_telem(sim11)
    assert ev11["read_calls"] == [] and t11["warmup_count"] == 0

    # Mount Slot A only -> waits WARMUP_TICKS (15) iterations before first FS read
    sim11.write_u64(FS_DRIVE_HANDLES_VA + 0, 0x423BFD440)
    for _ in range(WARMUP_TICKS):
        sim11.regs[0] = out11
        sim11.call(PB1_CAVE_VA)
    t11 = read_telem(sim11)
    assert ev11["read_calls"] == [] and t11["warmup_count"] == WARMUP_TICKS and t11["call_count"] == 0

    # Slot A exhausts ALL 48 of its own retries without consuming ANY of Slot B's retry budget
    for _ in range(MAX_NOT_MOUNTED_RETRIES):
        sim11.regs[0] = out11
        sim11.call(PB1_CAVE_VA)
    t11 = read_telem(sim11)
    assert t11["retries_a"] == MAX_NOT_MOUNTED_RETRIES and t11["retries_b"] == 0
    assert t11["checked_mask"] == 1 and t11["done_fast"] == 0 and t11["applied_flag"] == 0

    # Extra call while Slot B is still unmounted does ZERO reads
    reads_before_slot_b = len(ev11["read_calls"])
    sim11.regs[0] = out11
    sim11.call(PB1_CAVE_VA)
    assert len(ev11["read_calls"]) == reads_before_slot_b

    # Mount Slot B late: 2x ERR_NOT_MOUNTED_FS retries then 3rd read loads RAW 1.3 cleanly
    sim11.write_u64(FS_DRIVE_HANDLES_VA + 8, 0x423BFD880)
    for expected_b in (1, 2):
        sim11.regs[0] = out11
        sim11.call(PB1_CAVE_VA)
        t11 = read_telem(sim11)
        assert t11["retries_b"] == expected_b and t11["checked_mask"] == 1 and t11["done_fast"] == 0

    sim11.regs[0] = out11
    sim11.call(PB1_CAVE_VA)
    t11 = read_telem(sim11)
    assert t11["applied_flag"] == 1 and t11["done_fast"] == 1 and t11["magic_status"] == STATUS_LDOK
    assert t11["patches_applied"] == 24 and t11["retries_b"] == 2
    assert sim11.read_bytes(PB1_VERDISP_SLOT_VA, 8) == "RAW ".encode("utf-16le")
    print(f"  [PASS] Sim 11: Cold-boot gates ({WARMUP_TICKS} warmup) + isolated Slot A/B retries + late SD apply")


if __name__ == "__main__":
    print("Running AArch64 functional simulator tests...")
    run_all_tests()
    print("ALL 11 AArch64 SIMULATOR SCENARIOS PASSED!")
