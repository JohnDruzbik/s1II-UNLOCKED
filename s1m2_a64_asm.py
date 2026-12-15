#!/usr/bin/env python3
"""
Minimal AArch64 instruction encoder for Lumix S1II (DC-S1M2, FW 0131) camera utilities.
Provides label resolution, strict range checks, and deterministic little-endian emission.
"""
import struct

COND_CODES = {
    "eq": 0x0, "ne": 0x1, "cs": 0x2, "hs": 0x2, "cc": 0x3, "lo": 0x3,
    "mi": 0x4, "pl": 0x5, "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
    "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD, "al": 0xE,
}


def _check_reg(r: int, allow_sp: bool = False) -> int:
    if not (0 <= r <= 31):
        raise ValueError(f"Register out of range: {r}")
    if r == 31 and not allow_sp:
        pass
    return r


def _check_signed(val: int, bits: int, name: str):
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    if not (lo <= val <= hi):
        raise ValueError(f"{name}={val} out of signed {bits}-bit range [{lo}, {hi}]")


class A64Builder:
    def __init__(self, base_va: int):
        self.base_va = base_va
        self.items = []   # (offset, kind, payload)
        self.labels = {}  # name -> byte offset
        self.cursor = 0

    def here(self) -> int:
        return self.base_va + self.cursor

    def label(self, name: str):
        if name in self.labels:
            raise ValueError(f"Duplicate label: {name}")
        self.labels[name] = self.cursor

    def align(self, n: int):
        while self.cursor % n != 0:
            self.emit_u8(0)

    def emit_u8(self, b: int):
        self.items.append((self.cursor, "bytes", bytes([b & 0xFF])))
        self.cursor += 1

    def emit_bytes(self, data: bytes):
        self.items.append((self.cursor, "bytes", bytes(data)))
        self.cursor += len(data)

    def emit_u32(self, w: int):
        self.items.append((self.cursor, "u32", w & 0xFFFFFFFF))
        self.cursor += 4

    def emit_u64(self, q: int):
        self.items.append((self.cursor, "u64", q & 0xFFFFFFFFFFFFFFFF))
        self.cursor += 8

    def emit_str(self, text: str):
        self.emit_bytes(text.encode("ascii") + b"\x00")

    def nop(self):
        self.emit_u32(0xD503201F)

    def ret(self, rn: int = 30):
        self.emit_u32(0xD65F0000 | ((_check_reg(rn) & 0x1F) << 5))

    def blr(self, rn: int):
        self.emit_u32(0xD63F0000 | ((_check_reg(rn) & 0x1F) << 5))

    def mov_reg(self, rd: int, rn: int, is64: bool = True):
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x2A0003E0 | ((rn & 0x1F) << 16) | (rd & 0x1F))

    def movz(self, rd: int, imm16: int, hw: int = 0, is64: bool = False):
        if hw not in (0, 16, 32, 48) or (not is64 and hw > 16):
            raise ValueError(f"Invalid hw={hw}")
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x52800000 | ((hw // 16) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F))

    def movk(self, rd: int, imm16: int, hw: int = 16, is64: bool = False):
        if hw not in (0, 16, 32, 48) or (not is64 and hw > 16):
            raise ValueError(f"Invalid hw={hw}")
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x72800000 | ((hw // 16) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F))

    def mov_imm32(self, rd: int, val: int, is64: bool = False):
        val &= 0xFFFFFFFF
        lo = val & 0xFFFF
        hi = (val >> 16) & 0xFFFF
        self.movz(rd, lo, 0, is64=is64)
        if hi:
            self.movk(rd, hi, 16, is64=is64)

    def mov_imm64(self, rd: int, val: int):
        val &= 0xFFFFFFFFFFFFFFFF
        parts = [(val >> (16 * i)) & 0xFFFF for i in range(4)]
        first = True
        for i, p in enumerate(parts):
            if p != 0 or (i == 3 and first):
                if first:
                    self.movz(rd, p, i * 16, is64=True)
                    first = False
                else:
                    self.movk(rd, p, i * 16, is64=True)

    def add_imm(self, rd: int, rn: int, imm12: int, is64: bool = True):
        if not (0 <= imm12 <= 0xFFF):
            raise ValueError(f"add_imm out of range: {imm12}")
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x11000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def sub_imm(self, rd: int, rn: int, imm12: int, is64: bool = True):
        if not (0 <= imm12 <= 0xFFF):
            raise ValueError(f"sub_imm out of range: {imm12}")
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x51000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def cmp_imm(self, rn: int, imm12: int, is64: bool = False):
        if not (0 <= imm12 <= 0xFFF):
            raise ValueError(f"cmp_imm out of range: {imm12}")
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x7100001F | (imm12 << 10) | ((rn & 0x1F) << 5))

    def add_reg(self, rd: int, rn: int, rm: int, is64: bool = True, lsl: int = 0):
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x0B000000 | ((rm & 0x1F) << 16) | ((lsl & 0x3F) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def cmp_reg(self, rn: int, rm: int, is64: bool = False):
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x6B00001F | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5))

    def orr_imm32(self, rd: int, rn: int, bit_val: int):
        # Single-bit or contiguous-mask encoder for common masks like 1, 2, 3, 0xff
        # Specifically supports powers-of-two bitmasks (1,2,4,8...) and 0xff
        if bit_val == 1:
            n, immr, imms = 0, 0, 0
        elif bit_val == 2:
            n, immr, imms = 0, 31, 0
        elif bit_val == 0xFF:
            n, immr, imms = 0, 0, 7
        else:
            raise ValueError(f"Unsupported orr_imm32 mask: {bit_val:#x}")
        self.emit_u32(0x32000000 | (n << 22) | (immr << 16) | (imms << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def eor_reg(self, rd: int, rn: int, rm: int, is64: bool = False):
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x4A000000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def orr_reg(self, rd: int, rn: int, rm: int, is64: bool = False):
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x2A000000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def and_reg(self, rd: int, rn: int, rm: int, is64: bool = False):
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x0A000000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def mul(self, rd: int, rn: int, rm: int, is64: bool = False):
        sf = 1 if is64 else 0
        self.emit_u32((sf << 31) | 0x1B007C00 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def and_imm32(self, rd: int, rn: int, mask: int):
        # Supports contiguous low bitmasks (0xff -> imms=7, 1 -> imms=0, 3 -> imms=1)
        if mask <= 0 or (mask & (mask + 1)) != 0:
            raise ValueError(f"Mask must be 2^k - 1: {mask:#x}")
        imms = mask.bit_length() - 1
        self.emit_u32(0x12000000 | (imms << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def tst_imm32(self, rn: int, mask: int):
        if mask == 1:
            immr, imms = 0, 0
        elif mask == 2:
            immr, imms = 31, 0
        else:
            raise ValueError(f"Unsupported tst_imm32 mask: {mask:#x}")
        self.emit_u32(0x7200001F | (immr << 16) | (imms << 10) | ((rn & 0x1F) << 5))

    def lsl_imm32(self, rd: int, rn: int, shift: int):
        immr = (32 - shift) & 31
        imms = 31 - shift
        self.emit_u32(0x53000000 | (immr << 16) | (imms << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))

    def ldr_u32(self, rt: int, rn: int, offset: int = 0):
        if offset % 4 != 0 or not (0 <= offset // 4 <= 0xFFF):
            raise ValueError(f"ldr_u32 offset invalid: {offset}")
        self.emit_u32(0xB9400000 | ((offset // 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def str_u32(self, rt: int, rn: int, offset: int = 0):
        if offset % 4 != 0 or not (0 <= offset // 4 <= 0xFFF):
            raise ValueError(f"str_u32 offset invalid: {offset}")
        self.emit_u32(0xB9000000 | ((offset // 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def ldr_u64(self, rt: int, rn: int, offset: int = 0):
        if offset % 8 != 0 or not (0 <= offset // 8 <= 0xFFF):
            raise ValueError(f"ldr_u64 offset invalid: {offset}")
        self.emit_u32(0xF9400000 | ((offset // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def str_u64(self, rt: int, rn: int, offset: int = 0):
        if offset % 8 != 0 or not (0 <= offset // 8 <= 0xFFF):
            raise ValueError(f"str_u64 offset invalid: {offset}")
        self.emit_u32(0xF9000000 | ((offset // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def ldrb_reg(self, rt: int, rn: int, rm: int):
        # ldrb wt, [xn, xm] (option=3 LSL 0)
        self.emit_u32(0x38606800 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def strb_reg(self, rt: int, rn: int, rm: int):
        self.emit_u32(0x38206800 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def stp64_pre(self, rt1: int, rt2: int, rn: int, offset: int):
        if offset % 8 != 0:
            raise ValueError("stp64_pre unaligned")
        imm7 = offset // 8
        _check_signed(imm7, 7, "stp64_pre")
        self.emit_u32(0xA9800000 | ((imm7 & 0x7F) << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt1 & 0x1F))

    def ldp64_post(self, rt1: int, rt2: int, rn: int, offset: int):
        if offset % 8 != 0:
            raise ValueError("ldp64_post unaligned")
        imm7 = offset // 8
        _check_signed(imm7, 7, "ldp64_post")
        self.emit_u32(0xA8C00000 | ((imm7 & 0x7F) << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt1 & 0x1F))

    def stp64(self, rt1: int, rt2: int, rn: int, offset: int):
        if offset % 8 != 0:
            raise ValueError("stp64 unaligned")
        imm7 = offset // 8
        _check_signed(imm7, 7, "stp64")
        self.emit_u32(0xA9000000 | ((imm7 & 0x7F) << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt1 & 0x1F))

    def ldp64(self, rt1: int, rt2: int, rn: int, offset: int):
        if offset % 8 != 0:
            raise ValueError("ldp64 unaligned")
        imm7 = offset // 8
        _check_signed(imm7, 7, "ldp64")
        self.emit_u32(0xA9400000 | ((imm7 & 0x7F) << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt1 & 0x1F))

    def ldaxr_u32(self, rt: int, rn: int):
        self.emit_u32(0x885FFC00 | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def stlxr_u32(self, rs: int, rt: int, rn: int):
        self.emit_u32(0x8800FC00 | ((rs & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def stlr_u32(self, rt: int, rn: int):
        self.emit_u32(0x889FFC00 | ((rn & 0x1F) << 5) | (rt & 0x1F))

    def bl_abs(self, target_va: int):
        self.items.append((self.cursor, "bl_abs", target_va))
        self.cursor += 4

    def b_abs(self, target_va: int):
        self.items.append((self.cursor, "b_abs", target_va))
        self.cursor += 4

    def bl_label(self, target_label: str):
        self.items.append((self.cursor, "bl_label", target_label))
        self.cursor += 4

    def b_label(self, target_label: str):
        self.items.append((self.cursor, "b_label", target_label))
        self.cursor += 4

    def b_cond(self, cond: str, target_label: str):
        self.items.append((self.cursor, "b_cond", (COND_CODES[cond.lower()], target_label)))
        self.cursor += 4

    def cbz(self, rt: int, target_label: str, is64: bool = False):
        self.items.append((self.cursor, "cbz", (1 if is64 else 0, 0, rt & 0x1F, target_label)))
        self.cursor += 4

    def cbnz(self, rt: int, target_label: str, is64: bool = False):
        self.items.append((self.cursor, "cbz", (1 if is64 else 0, 1, rt & 0x1F, target_label)))
        self.cursor += 4

    def tbnz(self, rt: int, bit: int, target_label: str):
        self.items.append((self.cursor, "tbz", (1, bit, rt & 0x1F, target_label)))
        self.cursor += 4

    def adr_label(self, rd: int, target_label: str):
        self.items.append((self.cursor, "adr_label", (rd & 0x1F, target_label)))
        self.cursor += 4

    def adr_abs(self, rd: int, target_va: int):
        self.items.append((self.cursor, "adr_abs", (rd & 0x1F, target_va)))
        self.cursor += 4

    def build(self) -> bytes:
        out = bytearray()
        for off, kind, payload in self.items:
            pc = self.base_va + off
            if kind == "bytes":
                out.extend(payload)
            elif kind == "u32":
                out.extend(struct.pack("<I", payload))
            elif kind == "u64":
                out.extend(struct.pack("<Q", payload))
            elif kind == "bl_abs":
                delta = payload - pc
                if delta % 4 != 0:
                    raise ValueError(f"Unaligned BL target {payload:#x} from {pc:#x}")
                imm26 = delta >> 2
                _check_signed(imm26, 26, "bl_abs")
                out.extend(struct.pack("<I", 0x94000000 | (imm26 & 0x03FFFFFF)))
            elif kind == "b_abs":
                delta = payload - pc
                if delta % 4 != 0:
                    raise ValueError(f"Unaligned B target {payload:#x} from {pc:#x}")
                imm26 = delta >> 2
                _check_signed(imm26, 26, "b_abs")
                out.extend(struct.pack("<I", 0x14000000 | (imm26 & 0x03FFFFFF)))
            elif kind == "bl_label":
                tgt = self.base_va + self.labels[payload]
                imm26 = (tgt - pc) >> 2
                _check_signed(imm26, 26, f"bl {payload}")
                out.extend(struct.pack("<I", 0x94000000 | (imm26 & 0x03FFFFFF)))
            elif kind == "b_label":
                tgt = self.base_va + self.labels[payload]
                imm26 = (tgt - pc) >> 2
                _check_signed(imm26, 26, f"b {payload}")
                out.extend(struct.pack("<I", 0x14000000 | (imm26 & 0x03FFFFFF)))
            elif kind == "b_cond":
                cond, lbl = payload
                tgt = self.base_va + self.labels[lbl]
                imm19 = (tgt - pc) >> 2
                _check_signed(imm19, 19, f"b.cond {lbl}")
                out.extend(struct.pack("<I", 0x54000000 | ((imm19 & 0x7FFFF) << 5) | cond))
            elif kind == "cbz":
                sf, op, rt, lbl = payload
                tgt = self.base_va + self.labels[lbl]
                imm19 = (tgt - pc) >> 2
                _check_signed(imm19, 19, f"cbz/cbnz {lbl}")
                out.extend(struct.pack("<I", (sf << 31) | 0x34000000 | (op << 24) | ((imm19 & 0x7FFFF) << 5) | rt))
            elif kind == "tbz":
                op, bit, rt, lbl = payload
                tgt = self.base_va + self.labels[lbl]
                imm14 = (tgt - pc) >> 2
                _check_signed(imm14, 14, f"tbz/tbnz {lbl}")
                b5 = (bit >> 5) & 1
                b40 = bit & 0x1F
                out.extend(struct.pack("<I", (b5 << 31) | 0x36000000 | (op << 24) | (b40 << 19) | ((imm14 & 0x3FFF) << 5) | rt))
            elif kind == "adr_label":
                rd, lbl = payload
                tgt = self.base_va + self.labels[lbl]
                delta = tgt - pc
                _check_signed(delta, 21, f"adr {lbl}")
                immlo = delta & 3
                immhi = (delta >> 2) & 0x7FFFF
                out.extend(struct.pack("<I", 0x10000000 | (immlo << 29) | (immhi << 5) | rd))
            elif kind == "adr_abs":
                rd, tgt = payload
                delta = tgt - pc
                _check_signed(delta, 21, f"adr {tgt:#x}")
                immlo = delta & 3
                immhi = (delta >> 2) & 0x7FFFF
                out.extend(struct.pack("<I", 0x10000000 | (immlo << 29) | (immhi << 5) | rd))
            else:
                raise ValueError(f"Unknown item kind: {kind}")
        return bytes(out)
