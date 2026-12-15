#!/usr/bin/env python3
"""
Pure-Python AArch64 disassembler & cross-reference analyzer for S1II (DC-S1M2) FW 0131 dumps.
"""
import array
import os
import struct
from typing import Dict, List, Optional, Tuple

_DUMPS_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "dumps"))

P06_PATH = os.path.join(_DUMPS_DIR, "s1m2_v0131_compress_pr_11d276000.bin")
P06_BASE = 0x11D276000

PB_PATH = os.path.join(_DUMPS_DIR, "s1m2_v0131_postboot_121080000.bin")
PB_BASE = 0x121080000

CONDS = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]


def sign_ext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def reg_name(r: int, is64: bool, sp: bool = False) -> str:
    if r == 31:
        return ("sp" if is64 else "wsp") if sp else ("xzr" if is64 else "wzr")
    return f"{'x' if is64 else 'w'}{r}"


def decode_logical_imm(n: int, imms: int, immr: int, is64: bool) -> Optional[int]:
    val_len = 64 if is64 else 32
    comb = (n << 6) | (~imms & 0x3F)
    if comb == 0:
        return None
    highest = comb.bit_length() - 1
    esize = 1 << highest
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    if s == levels:
        return None
    welem = (1 << (s + 1)) - 1
    if r != 0:
        welem = ((welem >> r) | (welem << (esize - r))) & ((1 << esize) - 1)
    res = 0
    for i in range(0, val_len, esize):
        res |= welem << i
    return res


def disasm_one(va: int, insn: int) -> str:
    if insn == 0xD503201F:
        return "nop"
    if (insn & 0xFFFFFC1F) == 0xD65F0000:
        rn = (insn >> 5) & 0x1F
        return "ret" if rn == 30 else f"ret x{rn}"
    if (insn & 0xFFFFFC1F) == 0xD63F0000:
        rn = (insn >> 5) & 0x1F
        return f"blr x{rn}"
    if (insn & 0xFFFFFC1F) == 0xD61F0000:
        rn = (insn >> 5) & 0x1F
        return f"br x{rn}"

    # B / BL
    if (insn & 0x7C000000) == 0x14000000:
        is_bl = (insn >> 31) & 1
        imm26 = sign_ext(insn & 0x03FFFFFF, 26) * 4
        tgt = va + imm26
        return f"{'bl' if is_bl else 'b'} 0x{tgt:x}"

    # B.cond
    if (insn & 0xFF000010) == 0x54000000:
        imm19 = sign_ext((insn >> 5) & 0x7FFFF, 19) * 4
        cond = CONDS[insn & 0xF]
        return f"b.{cond} 0x{va + imm19:x}"

    # CBZ / CBNZ
    if (insn & 0x7E000000) == 0x34000000:
        is64 = (insn >> 31) & 1
        op = (insn >> 24) & 1
        imm19 = sign_ext((insn >> 5) & 0x7FFFF, 19) * 4
        rt = reg_name(insn & 0x1F, bool(is64))
        return f"{'cbnz' if op else 'cbz'} {rt}, 0x{va + imm19:x}"

    # TBZ / TBNZ
    if (insn & 0x7E000000) == 0x36000000:
        b5 = (insn >> 31) & 1
        op = (insn >> 24) & 1
        b40 = (insn >> 19) & 0x1F
        bit = (b5 << 5) | b40
        imm14 = sign_ext((insn >> 5) & 0x3FFF, 14) * 4
        rt = reg_name(insn & 0x1F, bool(b5))
        return f"{'tbnz' if op else 'tbz'} {rt}, #{bit}, 0x{va + imm14:x}"

    # ADR / ADRP
    if (insn & 0x1F000000) == 0x10000000:
        is_adrp = (insn >> 31) & 1
        immlo = (insn >> 29) & 3
        immhi = (insn >> 5) & 0x7FFFF
        imm = sign_ext((immhi << 2) | immlo, 21)
        rd = reg_name(insn & 0x1F, True)
        if is_adrp:
            tgt = (va & ~0xFFF) + (imm << 12)
            return f"adrp {rd}, 0x{tgt:x}"
        else:
            tgt = va + imm
            return f"adr {rd}, 0x{tgt:x}"

    # ADD / SUB (immediate)
    if (insn & 0x1F000000) == 0x11000000:
        is64 = bool((insn >> 31) & 1)
        is_sub = bool((insn >> 30) & 1)
        set_flags = bool((insn >> 29) & 1)
        sh = (insn >> 22) & 3
        imm12 = (insn >> 10) & 0xFFF
        if sh == 1:
            imm12 <<= 12
        rn = (insn >> 5) & 0x1F
        rd = insn & 0x1F
        if is_sub and set_flags and rd == 31:
            return f"cmp {reg_name(rn, is64, True)}, #0x{imm12:x}"
        if not is_sub and set_flags and rd == 31:
            return f"cmn {reg_name(rn, is64, True)}, #0x{imm12:x}"
        if not is_sub and not set_flags and imm12 == 0 and (rn == 31 or rd == 31):
            return f"mov {reg_name(rd, is64, True)}, {reg_name(rn, is64, True)}"
        mnem = ("sub" if is_sub else "add") + ("s" if set_flags else "")
        return f"{mnem} {reg_name(rd, is64, not set_flags)}, {reg_name(rn, is64, True)}, #0x{imm12:x}"

    # MOVN / MOVZ / MOVK
    if (insn & 0x1F800000) == 0x12800000:
        is64 = bool((insn >> 31) & 1)
        opc = (insn >> 29) & 3
        hw = ((insn >> 21) & 3) * 16
        imm16 = (insn >> 5) & 0xFFFF
        rd = reg_name(insn & 0x1F, is64)
        if opc == 2 and (imm16 != 0 or hw == 0):
            return f"mov {rd}, #0x{imm16 << hw:x}"
        if opc == 0:
            val = ~(imm16 << hw) & ((1 << (64 if is64 else 32)) - 1)
            return f"movn {rd}, #0x{imm16:x}, lsl #{hw} ; =0x{val:x}"
        mnem = {0: "movn", 2: "movz", 3: "movk"}.get(opc, "mov?")
        return f"{mnem} {rd}, #0x{imm16:x}, lsl #{hw}"

    # Logical (immediate)
    if (insn & 0x1F800000) == 0x12000000:
        is64 = bool((insn >> 31) & 1)
        opc = (insn >> 29) & 3
        n = (insn >> 22) & 1
        immr = (insn >> 16) & 0x3F
        imms = (insn >> 10) & 0x3F
        rn = (insn >> 5) & 0x1F
        rd = insn & 0x1F
        limm = decode_logical_imm(n, imms, immr, is64)
        imm_s = f"#0x{limm:x}" if limm is not None else f"#(n={n},r={immr},s={imms})"
        if opc == 3 and rd == 31:
            return f"tst {reg_name(rn, is64)}, {imm_s}"
        if opc == 1 and rn == 31:
            return f"mov {reg_name(rd, is64, True)}, {imm_s}"
        mnem = {0: "and", 1: "orr", 2: "eor", 3: "ands"}[opc]
        return f"{mnem} {reg_name(rd, is64, opc != 3)}, {reg_name(rn, is64)}, {imm_s}"

    # Bitfield (SBFM / BFM / UBFM)
    if (insn & 0x1F800000) == 0x13000000:
        is64 = bool((insn >> 31) & 1)
        opc = (insn >> 29) & 3
        immr = (insn >> 16) & 0x3F
        imms = (insn >> 10) & 0x3F
        rn = reg_name((insn >> 5) & 0x1F, is64)
        rd = reg_name(insn & 0x1F, is64)
        if opc == 2:
            if imms == (63 if is64 else 31):
                return f"lsr {rd}, {rn}, #{immr}"
            if imms + 1 == immr:
                shift = (64 if is64 else 32) - immr
                return f"lsl {rd}, {rn}, #{shift}"
            if immr == 0 and imms == 7:
                return f"uxtb {rd}, {reg_name((insn >> 5) & 0x1F, False)}"
            if immr == 0 and imms == 15:
                return f"uxth {rd}, {reg_name((insn >> 5) & 0x1F, False)}"
        if opc == 0 and immr == 0:
            if imms == 7:
                return f"sxtb {rd}, {reg_name((insn >> 5) & 0x1F, False)}"
            if imms == 15:
                return f"sxth {rd}, {reg_name((insn >> 5) & 0x1F, False)}"
            if imms == 31 and is64:
                return f"sxtw {rd}, {reg_name((insn >> 5) & 0x1F, False)}"
        mnem = {0: "sbfm", 1: "bfm", 2: "ubfm"}.get(opc, "bfm?")
        return f"{mnem} {rd}, {rn}, #{immr}, #{imms}"

    # Logical shifted register (incl. MOV reg)
    if (insn & 0x1F000000) == 0x0A000000:
        is64 = bool((insn >> 31) & 1)
        opc = (insn >> 29) & 3
        inv = (insn >> 21) & 1
        shift = (insn >> 22) & 3
        rm = (insn >> 16) & 0x1F
        imm6 = (insn >> 10) & 0x3F
        rn = (insn >> 5) & 0x1F
        rd = insn & 0x1F
        sh_name = ["lsl", "lsr", "asr", "ror"][shift]
        sh_s = f", {sh_name} #{imm6}" if imm6 else ""
        if opc == 1 and not inv and rn == 31 and imm6 == 0:
            return f"mov {reg_name(rd, is64)}, {reg_name(rm, is64)}"
        if opc == 3 and not inv and rd == 31:
            return f"tst {reg_name(rn, is64)}, {reg_name(rm, is64)}{sh_s}"
        mnem = {(0, 0): "and", (0, 1): "bic", (1, 0): "orr", (1, 1): "orn",
                (2, 0): "eor", (2, 1): "eon", (3, 0): "ands", (3, 1): "bics"}[(opc, inv)]
        return f"{mnem} {reg_name(rd, is64)}, {reg_name(rn, is64)}, {reg_name(rm, is64)}{sh_s}"

    # ADD / SUB shifted/extended register
    if (insn & 0x1F200000) == 0x0B000000:
        is64 = bool((insn >> 31) & 1)
        is_sub = bool((insn >> 30) & 1)
        set_flags = bool((insn >> 29) & 1)
        shift = (insn >> 22) & 3
        rm = (insn >> 16) & 0x1F
        imm6 = (insn >> 10) & 0x3F
        rn = (insn >> 5) & 0x1F
        rd = insn & 0x1F
        sh_name = ["lsl", "lsr", "asr", "??"][shift]
        sh_s = f", {sh_name} #{imm6}" if imm6 else ""
        if is_sub and set_flags and rd == 31:
            return f"cmp {reg_name(rn, is64)}, {reg_name(rm, is64)}{sh_s}"
        mnem = ("sub" if is_sub else "add") + ("s" if set_flags else "")
        return f"{mnem} {reg_name(rd, is64)}, {reg_name(rn, is64)}, {reg_name(rm, is64)}{sh_s}"

    # Conditional select (CSEL / CSINC / CSINV / CSNEG)
    if (insn & 0x1FE00000) == 0x1A800000:
        is64 = bool((insn >> 31) & 1)
        op = (insn >> 30) & 1
        s2 = (insn >> 10) & 3
        rm = (insn >> 16) & 0x1F
        cond = CONDS[(insn >> 12) & 0xF]
        rn = (insn >> 5) & 0x1F
        rd = insn & 0x1F
        mnem = {(0, 0): "csel", (0, 1): "csinc", (1, 0): "csinv", (1, 1): "csneg"}.get((op, s2 & 1), "csel?")
        if mnem == "csinc" and rn == 31 and rm == 31:
            inv_cond = CONDS[((insn >> 12) & 0xF) ^ 1]
            return f"cset {reg_name(rd, is64)}, {inv_cond}"
        return f"{mnem} {reg_name(rd, is64)}, {reg_name(rn, is64)}, {reg_name(rm, is64)}, {cond}"

    # Load/Store Pair (STP / LDP)
    if (insn & 0x3A000000) == 0x28000000:
        opc = (insn >> 30) & 3
        v = (insn >> 26) & 1
        mode = (insn >> 23) & 3
        is_load = (insn >> 22) & 1
        imm7 = sign_ext((insn >> 15) & 0x7F, 7)
        rt2 = (insn >> 10) & 0x1F
        rn = (insn >> 5) & 0x1F
        rt = insn & 0x1F
        if not v:
            is64 = (opc == 2)
            scale = 8 if is64 else 4
            off = imm7 * scale
            mnem = "ldp" if is_load else "stp"
            if opc == 1 and is_load:
                mnem = "ldpsw"
                is64 = True
                scale = 4
                off = imm7 * 4
            r1 = reg_name(rt, is64)
            r2 = reg_name(rt2, is64)
            rb = reg_name(rn, True, True)
            if mode == 1:
                return f"{mnem} {r1}, {r2}, [{rb}], #{off}"
            elif mode == 3:
                return f"{mnem} {r1}, {r2}, [{rb}, #{off}]!"
            else:
                return f"{mnem} {r1}, {r2}, [{rb}, #{off}]"

    # Load/Store unsigned immediate
    if (insn & 0x3B000000) == 0x39000000:
        size = (insn >> 30) & 3
        v = (insn >> 26) & 1
        opc = (insn >> 22) & 3
        imm12 = ((insn >> 10) & 0xFFF) << size
        rn = reg_name((insn >> 5) & 0x1F, True, True)
        rt_num = insn & 0x1F
        if not v:
            table = {
                (0, 0): ("strb", False), (0, 1): ("ldrb", False), (0, 2): ("ldrsb", True), (0, 3): ("ldrsb", False),
                (1, 0): ("strh", False), (1, 1): ("ldrh", False), (1, 2): ("ldrsh", True), (1, 3): ("ldrsh", False),
                (2, 0): ("str", False),  (2, 1): ("ldr", False),  (2, 2): ("ldrsw", True),
                (3, 0): ("str", True),   (3, 1): ("ldr", True),
            }
            if (size, opc) in table:
                mnem, is64 = table[(size, opc)]
                off_s = f", #0x{imm12:x}" if imm12 else ""
                return f"{mnem} {reg_name(rt_num, is64)}, [{rn}{off_s}]"

    # Load/Store unscaled / pre / post / register offset
    if (insn & 0x3B200000) == 0x38000000:
        size = (insn >> 30) & 3
        v = (insn >> 26) & 1
        opc = (insn >> 22) & 3
        mode = (insn >> 10) & 3
        rn = reg_name((insn >> 5) & 0x1F, True, True)
        rt_num = insn & 0x1F
        if not v:
            table = {
                (0, 0): ("strb", False), (0, 1): ("ldrb", False), (0, 2): ("ldrsb", True), (0, 3): ("ldrsb", False),
                (1, 0): ("strh", False), (1, 1): ("ldrh", False), (1, 2): ("ldrsh", True), (1, 3): ("ldrsh", False),
                (2, 0): ("str", False),  (2, 1): ("ldr", False),  (2, 2): ("ldrsw", True),
                (3, 0): ("str", True),   (3, 1): ("ldr", True),
            }
            if (size, opc) in table:
                mnem, is64 = table[(size, opc)]
                if (insn & (1 << 21)) == 0:
                    imm9 = sign_ext((insn >> 12) & 0x1FF, 9)
                    if mode == 0:
                        mnem_u = mnem.replace("ldr", "ldur").replace("str", "stur")
                        return f"{mnem_u} {reg_name(rt_num, is64)}, [{rn}, #{imm9}]"
                    elif mode == 1:
                        return f"{mnem} {reg_name(rt_num, is64)}, [{rn}], #{imm9}"
                    elif mode == 3:
                        return f"{mnem} {reg_name(rt_num, is64)}, [{rn}, #{imm9}]!"
                elif mode == 2:
                    rm = (insn >> 16) & 0x1F
                    opt = (insn >> 13) & 7
                    s_bit = (insn >> 12) & 1
                    rm_is64 = opt in (3, 7)
                    ext = {2: "uxtw", 3: "lsl", 6: "sxtw", 7: "sxtx"}.get(opt, f"opt{opt}")
                    sh = f" #{size}" if s_bit else ""
                    return f"{mnem} {reg_name(rt_num, is64)}, [{rn}, {reg_name(rm, rm_is64)}, {ext}{sh}]"

    # LDR literal
    if (insn & 0x3B000000) == 0x18000000:
        opc = (insn >> 30) & 3
        v = (insn >> 26) & 1
        imm19 = sign_ext((insn >> 5) & 0x7FFFF, 19) * 4
        rt_num = insn & 0x1F
        if not v and opc in (0, 1, 2):
            is64 = opc in (1, 2)
            mnem = "ldrsw" if opc == 2 else "ldr"
            return f"{mnem} {reg_name(rt_num, is64)}, 0x{va + imm19:x}"

    return f".word 0x{insn:08x}"


class BinaryImage:
    def __init__(self, path: str, base_va: int):
        with open(path, "rb") as f:
            self.data = f.read()
        self.base = base_va
        self.end = base_va + len(self.data)
        self.words = array.array("I")
        self.words.frombytes(self.data[: len(self.data) & ~3])

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.data, va - self.base)[0]

    def u64(self, va: int) -> int:
        return struct.unpack_from("<Q", self.data, va - self.base)[0]

    def cstr(self, va: int, max_len: int = 128) -> Optional[str]:
        if not (self.base <= va < self.end):
            return None
        off = va - self.base
        chunk = self.data[off : off + max_len]
        nul = chunk.find(0)
        if nul <= 0:
            return None
        raw = chunk[:nul]
        if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
            return raw.decode("ascii")
        return None

    def disasm_range(self, start_va: int, end_va: int) -> List[str]:
        out = []
        last_adrp: Dict[int, int] = {}
        for va in range(start_va, end_va, 4):
            if not (self.base <= va <= self.end - 4):
                break
            insn = self.u32(va)
            txt = disasm_one(va, insn)
            note = ""
            # Track ADRP + ADD/LDR annotations
            if (insn & 0x9F000000) == 0x90000000:
                rd = insn & 0x1F
                immlo = (insn >> 29) & 3
                immhi = (insn >> 5) & 0x7FFFF
                imm = sign_ext((immhi << 2) | immlo, 21)
                last_adrp[rd] = (va & ~0xFFF) + (imm << 12)
            elif (insn & 0xFF800000) == 0x91000000:  # ADD xD, xN, #imm12
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                imm12 = (insn >> 10) & 0xFFF
                if ((insn >> 22) & 3) == 1:
                    imm12 <<= 12
                if rn in last_adrp:
                    full = last_adrp[rn] + imm12
                    s = self.cstr(full)
                    note = f"  ; -> 0x{full:x}" + (f" {s!r}" if s else "")
                    if rd == rn:
                        del last_adrp[rn]
            elif (insn & 0x3B000000) == 0x39000000 and not ((insn >> 26) & 1):
                rn = (insn >> 5) & 0x1F
                rt = insn & 0x1F
                size = (insn >> 30) & 3
                imm12 = ((insn >> 10) & 0xFFF) << size
                if rn in last_adrp:
                    full = last_adrp[rn] + imm12
                    note = f"  ; [0x{full:x}]"
                    if self.base <= full <= self.end - 8 and size == 3 and ((insn >> 22) & 3) == 1:
                        note += f" = 0x{self.u64(full):x}"
                    elif self.base <= full <= self.end - 4 and size == 2 and ((insn >> 22) & 3) == 1:
                        note += f" = 0x{self.u32(full):x}"
                    if rt == rn:
                        del last_adrp[rn]
            out.append(f"  0x{va:09x}: {insn:08x}  {txt}{note}")
        return out

    def find_func_start(self, va: int, max_back: int = 0x2000) -> int:
        """Scan backwards for STP x29, x30, [sp, #-...]! or PACIASP or RET/UDF boundary."""
        limit = max(self.base, (va & ~3) - max_back)
        for cur in range(va & ~3, limit - 4, -4):
            w = self.u32(cur)
            # PACIASP = 0xD503233F
            if w == 0xD503233F:
                return cur
            # STP x29, x30, [sp, #-imm]!  or STP x.., x.., [sp, #-imm]!
            if (w & 0xFFC003E0) == 0xA98003E0:  # 64-bit pre-indexed stp ..., [sp, #...]!
                return cur
            # SUB sp, sp, #imm followed by STP ..., [sp, ...]
            if (w & 0xFF0003FF) == 0xD10003FF and cur + 4 <= va:
                nw = self.u32(cur + 4)
                if (nw & 0xFFC003E0) == 0xA90003E0:
                    return cur
            # Previous instruction is RET or unconditional B or 0x00000000 padding
            if cur > self.base:
                pw = self.u32(cur - 4)
                if pw == 0xD65F03C0 or pw == 0:
                    # Only treat as func start if current isn't literal pool data
                    return cur
        return limit

    def find_branches_to(self, target_va: int) -> List[Tuple[int, str]]:
        """Find all B and BL instructions in the binary targeting target_va."""
        hits = []
        base = self.base
        for idx, w in enumerate(self.words):
            if (w & 0x7C000000) == 0x14000000:
                va = base + idx * 4
                imm26 = sign_ext(w & 0x03FFFFFF, 26) * 4
                if va + imm26 == target_va:
                    hits.append((va, "bl" if (w >> 31) else "b"))
        return hits

    def find_adrp_refs(self, target_va: int, window: int = 0) -> List[Tuple[int, int]]:
        """Find ADRP+ADD or ADRP+LDR/STR referencing [target_va .. target_va + window]."""
        t_lo = target_va
        t_hi = target_va + window
        page_lo = t_lo & ~0xFFF
        page_hi = t_hi & ~0xFFF
        hits = []
        base = self.base
        words = self.words
        n = len(words)
        for idx, w in enumerate(words):
            if (w & 0x9F000000) == 0x90000000:
                va = base + idx * 4
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                page = (va & ~0xFFF) + (sign_ext((immhi << 2) | immlo, 21) << 12)
                if page_lo <= page <= page_hi:
                    rd = w & 0x1F
                    for j in range(1, 8):
                        if idx + j >= n:
                            break
                        w2 = words[idx + j]
                        if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                            imm12 = (w2 >> 10) & 0xFFF
                            if ((w2 >> 22) & 3) == 1:
                                imm12 <<= 12
                            full = page + imm12
                            if t_lo <= full <= t_hi:
                                hits.append((va, full))
                        elif (w2 & 0x3B000000) == 0x39000000 and not ((w2 >> 26) & 1) and ((w2 >> 5) & 0x1F) == rd:
                            size = (w2 >> 30) & 3
                            imm12 = ((w2 >> 10) & 0xFFF) << size
                            full = page + imm12
                            if t_lo <= full <= t_hi:
                                hits.append((va, full))
                        # stop if rd overwritten without using rd
        return hits

    def find_pointers_to(self, target_va: int) -> List[int]:
        """Find 64-bit little-endian pointers to target_va."""
        needle = struct.pack("<Q", target_va)
        hits = []
        pos = 0
        while True:
            idx = self.data.find(needle, pos)
            if idx < 0:
                break
            hits.append(self.base + idx)
            pos = idx + 4
        return hits
