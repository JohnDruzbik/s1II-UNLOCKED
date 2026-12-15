#!/usr/bin/env python3
"""
Lumix S1II (DC-S1M2) - 100% Volatile DRAM 0% NR & 0% Sharpening Unlocker (Windows)
Automatically supports BOTH:
  - USB Service Mode (04DA:2370 via native WinUSB)
  - Temporary HJ Shell Serial Console (04DA:FFFE via Win32 COMx)
Zero pip dependencies. Zero Flash/EEPROM/NVRAM writes.
"""
import argparse, ctypes, ctypes.wintypes as wt, json, os, re, struct, sys, time, uuid, winreg

sys.stdout.reconfigure(line_buffering=True)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
try:
    h_out = k32.GetStdHandle(-11)
    mode = wt.DWORD()
    if k32.GetConsoleMode(h_out, ctypes.byref(mode)):
        k32.SetConsoleMode(h_out, mode.value | 0x0004)
except Exception:
    pass

GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

DRAM_BASE = 0x400000000
VA_TO_PA = 0x300000000
EP_OUT, EP_IN = 0x01, 0x81
PTR = ctypes.sizeof(ctypes.c_void_p)
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

PROFILES = {
    "allmax":  {"sharp", "nr2d", "nr3dmax"},
    "r2y":     {"sharp", "nr2d"},
    "sharp":   {"sharp"},
    "nr2d":    {"nr2d"},
    "nr3dmax": {"nr3dmax"},
    "deep":    {"sharp", "nr2d", "nr3dmax", "deep_spnr", "deep_cnrc", "deep_skin"},
    "fullraw": {"sharp", "nr2d", "nr3dmax", "deep_spnr", "deep_cnrc", "deep_skin", "deep_b2b"},
}

GROUP_LABELS = {
    "sharp":     "3-Band Sharpening + EdgeBlend",
    "nr2d":      "2D Spatial NR (Luma/Chroma/OTF)",
    "nr3dmax":   "3D Temporal NR (Frame Averaging)",
    "deep_spnr": "3DNR Spatial NR (SPNR0/SPNR1)",
    "deep_cnrc": "Online Chroma NR (CSPR/CGDK/MC)",
    "deep_skin": "Skin-Tone Smoothing LPF (SLPFCTL)",
    "deep_b2b":  "Pre-Demosaic Bayer NR (B2B ELF)",
}

VERDISP_LDR_VA = 0x12131A178
VERDISP_LDR_STOCK = 0xFD4556C0
VERDISP_LDR_PATCH = 0xFD455EC0
VERDISP_LDR_NEXT = 0xFD003FE0
VERDISP_SLOT_VA = 0x12131AAB8
VERDISP_SLOT_NEXT = 0xD10403FF

VERDISP_PROFILE_BADGE = {
    "allmax":  "PR0 ",
    "r2y":     "R2Y ",
    "sharp":   "SH0 ",
    "nr2d":    "PR0 ",
    "nr3dmax": "PR0 ",
    "deep":    "PR0+",
    "fullraw": "RAW ",
}


def read_verdisp_badge(cam) -> str:
    """Read Menu -> Wrench -> Others 1 -> Firmware Version Body Firmware UI prefix."""
    ldr = cam.read32(VERDISP_LDR_VA)
    ldr_nxt = cam.read32(VERDISP_LDR_VA + 4)
    w0 = cam.read32(VERDISP_SLOT_VA)
    w1 = cam.read32(VERDISP_SLOT_VA + 4)
    slot_nxt = cam.read32(VERDISP_SLOT_VA + 8)
    if ldr_nxt != VERDISP_LDR_NEXT or slot_nxt != VERDISP_SLOT_NEXT:
        return f"UNKNOWN (guards {ldr_nxt:#010x}/{slot_nxt:#010x})"
    if ldr == VERDISP_LDR_STOCK:
        return "Ver.1.3 (Factory Stock)"
    if ldr == VERDISP_LDR_PATCH:
        try:
            txt = struct.pack("<2I", w0, w1).decode("utf-16le").rstrip("\x00")
            return f"{txt}1.3 (ACTIVE)"
        except Exception:
            return f"CUSTOM ({w0:#010x} {w1:#010x})"
    return f"OTHER ({ldr:#010x})"


def set_verdisp_badge(cam, badge_4chars: str):
    """Set Body Firmware display prefix to '<badge_4chars>1.3', or None to restore stock 'Ver.1.3'."""
    if cam.read32(VERDISP_LDR_VA + 4) != VERDISP_LDR_NEXT or cam.read32(VERDISP_SLOT_VA + 8) != VERDISP_SLOT_NEXT:
        raise RuntimeError("Version Disp. guard mismatch — skipped UI badge write")
    if badge_4chars is None:
        cam.write32_verified(VERDISP_LDR_VA, VERDISP_LDR_STOCK)
        cam.write32_verified(VERDISP_SLOT_VA, 0)
        cam.write32_verified(VERDISP_SLOT_VA + 4, 0)
        return
    raw = badge_4chars.encode("utf-16le")
    if len(raw) != 8:
        raise ValueError(f"Badge must be 4 ASCII chars: {badge_4chars!r}")
    w0, w1 = struct.unpack("<2I", raw)
    cam.write32_verified(VERDISP_SLOT_VA, w0)
    cam.write32_verified(VERDISP_SLOT_VA + 4, w1)
    cam.write32_verified(VERDISP_LDR_VA, VERDISP_LDR_PATCH)

setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
winusb = ctypes.WinDLL("winusb", use_last_error=True)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD), ("Data4", ctypes.c_ubyte * 8)]
    @classmethod
    def parse(cls, text):
        u = uuid.UUID(text)
        g = cls()
        g.Data1, g.Data2, g.Data3 = u.time_low, u.time_mid, u.time_hi_version
        for i, b in enumerate(u.bytes[8:]):
            g.Data4[i] = b
        return g


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("InterfaceClassGuid", GUID), ("Flags", wt.DWORD), ("Reserved", ctypes.c_void_p)]


class WINUSB_SETUP_PACKET(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("RequestType", ctypes.c_ubyte), ("Request", ctypes.c_ubyte), ("Value", ctypes.c_ushort), ("Index", ctypes.c_ushort), ("Length", ctypes.c_ushort)]


class DCB(ctypes.Structure):
    _fields_ = [
        ("DCBlength", ctypes.c_ulong), ("BaudRate", ctypes.c_ulong),
        ("fBinary", ctypes.c_ulong, 1), ("fParity", ctypes.c_ulong, 1),
        ("fOutxCtsFlow", ctypes.c_ulong, 1), ("fOutxDsrFlow", ctypes.c_ulong, 1),
        ("fDtrControl", ctypes.c_ulong, 2), ("fDsrSensitivity", ctypes.c_ulong, 1),
        ("fTXContinueOnXoff", ctypes.c_ulong, 1), ("fOutX", ctypes.c_ulong, 1),
        ("fInX", ctypes.c_ulong, 1), ("fErrorChar", ctypes.c_ulong, 1),
        ("fNull", ctypes.c_ulong, 1), ("fRtsControl", ctypes.c_ulong, 2),
        ("fAbortOnError", ctypes.c_ulong, 1), ("fDummy2", ctypes.c_ulong, 17),
        ("wReserved", ctypes.c_ushort), ("XonLim", ctypes.c_ushort),
        ("XoffLim", ctypes.c_ushort), ("ByteSize", ctypes.c_ubyte),
        ("Parity", ctypes.c_ubyte), ("StopBits", ctypes.c_ubyte),
        ("XonChar", ctypes.c_char), ("XoffChar", ctypes.c_char),
        ("ErrorChar", ctypes.c_char), ("EofChar", ctypes.c_char),
        ("EvtChar", ctypes.c_char), ("wReserved1", ctypes.c_ushort),
    ]


class COMMTIMEOUTS(ctypes.Structure):
    _fields_ = [
        ("ReadIntervalTimeout", ctypes.c_ulong), ("ReadTotalTimeoutMultiplier", ctypes.c_ulong),
        ("ReadTotalTimeoutConstant", ctypes.c_ulong), ("WriteTotalTimeoutMultiplier", ctypes.c_ulong),
        ("WriteTotalTimeoutConstant", ctypes.c_ulong),
    ]


setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
setupapi.SetupDiEnumDeviceInterfaces.restype = wt.BOOL
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wt.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]
setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wt.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
setupapi.SetupDiDestroyDeviceInfoList.restype = wt.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

k32.CreateFileW.restype = ctypes.c_void_p
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.GetCommState.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
k32.SetCommState.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
k32.SetCommTimeouts.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
k32.PurgeComm.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
k32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
k32.WriteFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]

winusb.WinUsb_Initialize.restype = wt.BOOL
winusb.WinUsb_Initialize.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
winusb.WinUsb_SetPipePolicy.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, wt.ULONG, wt.ULONG, ctypes.c_void_p]
winusb.WinUsb_ControlTransfer.restype = wt.BOOL
winusb.WinUsb_ControlTransfer.argtypes = [ctypes.c_void_p, WINUSB_SETUP_PACKET, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p]
winusb.WinUsb_WritePipe.restype = wt.BOOL
winusb.WinUsb_WritePipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p]
winusb.WinUsb_ReadPipe.restype = wt.BOOL
winusb.WinUsb_ReadPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p]

USB_DEVICE_GUID = GUID.parse("A5DCBF10-6530-11D2-901F-00C04FB951ED")
DQ_RE = re.compile(r"([0-9A-Fa-f]{16}):([0-9A-Fa-f]{16})\s+([0-9A-Fa-f]{16})")


def scan_panasonic_usb():
    h = setupapi.SetupDiGetClassDevsW(ctypes.byref(USB_DEVICE_GUID), None, None, 0x12)
    if not h or h == (2 ** (8 * PTR)) - 1:
        raise OSError(f"SetupDiGetClassDevsW failed: {ctypes.get_last_error()}")
    did = SP_DEVICE_INTERFACE_DATA()
    did.cbSize = ctypes.sizeof(did)
    idx, service_paths, console_present, other_pids = 0, [], False, []
    try:
        while setupapi.SetupDiEnumDeviceInterfaces(h, None, ctypes.byref(USB_DEVICE_GUID), idx, ctypes.byref(did)):
            need = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(h, ctypes.byref(did), None, 0, ctypes.byref(need), None)
            if need.value:
                buf = ctypes.create_string_buffer(need.value)
                struct.pack_into("<I", buf, 0, 8 if PTR == 8 else 6)
                if setupapi.SetupDiGetDeviceInterfaceDetailW(h, ctypes.byref(did), buf, need.value, ctypes.byref(need), None):
                    path = buf.raw[4:].decode("utf-16-le", "replace").split("\x00")[0]
                    low = path.lower()
                    if "vid_04da&pid_2370" in low:
                        service_paths.append(path)
                    elif "vid_04da&pid_fffe" in low:
                        console_present = True
                    elif "vid_04da&pid_" in low:
                        i = low.find("vid_04da&pid_")
                        other_pids.append(low[i + 13 : i + 17].upper())
            idx += 1
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(h)
    return service_paths, console_present, other_pids


def find_usbser_com_ports():
    out = []
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM")
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, i)
            except OSError:
                break
            if "USBSER" in name.upper():
                out.append(value)
            i += 1
    except OSError:
        pass
    return out


def pkt_short(cmd: int) -> bytes:
    b = bytearray(16)
    b[0], b[1], b[2], b[3] = 0x08, 0x00, 0xFF, cmd & 0xFF
    b[14] = sum(b[1:14]) & 0xFF
    return bytes(b)


def pkt_op75(widx: int) -> bytes:
    b = bytearray(16)
    b[0], b[1], b[2], b[3] = 0x08, 0x00, 0xFF, 0x75
    struct.pack_into("<I", b, 4, widx & 0xFFFFFFFF)
    b[14] = sum(b[1:14]) & 0xFF
    return bytes(b)


def pkt_op76(widx: int, val16: int, cksum_at_15: bool = True) -> bytes:
    b = bytearray(16)
    b[0], b[1], b[2], b[3] = 0x08, 0x00, 0xFF, 0x76
    struct.pack_into("<I", b, 4, widx & 0xFFFFFFFF)
    struct.pack_into("<H", b, 8, val16 & 0xFFFF)
    if cksum_at_15:
        b[15] = sum(b[1:15]) & 0xFF
    else:
        b[14] = sum(b[1:14]) & 0xFF
    return bytes(b)


class S1M2USB:
    """Transport 1: 04DA:2370 Service Mode (WinUSB)."""
    def __init__(self, path: str, read_gap=0.025, write_gap=0.020):
        self.path, self.hdev, self.hwu = path, None, None
        self.read_gap, self.write_gap, self.cksum_15 = read_gap, write_gap, None
        self.mode_label = "Service Mode (04DA:2370 WinUSB)"

    def __enter__(self):
        h = k32.CreateFileW(self.path, 0xC0000000, 0x03, None, 3, 0x40000080, None)
        if not h or h == INVALID_HANDLE_VALUE:
            raise OSError(f"CreateFileW failed (err={ctypes.get_last_error()})")
        self.hdev = h
        hwu = ctypes.c_void_p()
        if not winusb.WinUsb_Initialize(self.hdev, ctypes.byref(hwu)):
            err = ctypes.get_last_error()
            k32.CloseHandle(self.hdev)
            raise OSError(f"WinUsb_Initialize failed (err={err})")
        self.hwu = hwu
        t_ctrl, t_bulk = wt.ULONG(1500), wt.ULONG(2000)
        winusb.WinUsb_SetPipePolicy(self.hwu, 0x00, 0x03, 4, ctypes.byref(t_ctrl))
        winusb.WinUsb_SetPipePolicy(self.hwu, EP_OUT, 0x03, 4, ctypes.byref(t_bulk))
        winusb.WinUsb_SetPipePolicy(self.hwu, EP_IN, 0x03, 4, ctypes.byref(t_bulk))
        id_rep = self.xfer16(pkt_short(0x02), 0.05)
        ident = id_rep[4:11].decode("ascii", "replace")
        if ident != "DSCD641":
            raise RuntimeError(f"Unexpected camera service identity {ident!r}")
        return self

    def __exit__(self, *exc):
        if self.hwu:
            winusb.WinUsb_Free(self.hwu)
        if self.hdev:
            k32.CloseHandle(self.hdev)

    def _ctl(self, idx: int):
        sp = WINUSB_SETUP_PACKET(0x40, 0x00, 0x0000, idx, 0)
        xfer = wt.ULONG(0)
        if not winusb.WinUsb_ControlTransfer(self.hwu, sp, None, 0, ctypes.byref(xfer), None):
            raise OSError(f"ControlTransfer({idx}) failed (err={ctypes.get_last_error()})")

    def _out(self, data: bytes):
        buf = ctypes.create_string_buffer(data, len(data))
        xfer = wt.ULONG(0)
        if not winusb.WinUsb_WritePipe(self.hwu, EP_OUT, buf, len(data), ctypes.byref(xfer), None):
            raise OSError(f"WritePipe failed (err={ctypes.get_last_error()})")

    def _in(self, length: int) -> bytes:
        buf = ctypes.create_string_buffer(length)
        xfer = wt.ULONG(0)
        if not winusb.WinUsb_ReadPipe(self.hwu, EP_IN, buf, length, ctypes.byref(xfer), None):
            raise OSError(f"ReadPipe failed (err={ctypes.get_last_error()})")
        return buf.raw[:xfer.value]

    def xfer16(self, frame: bytes, gap: float) -> bytes:
        self._ctl(0); self._out(frame); time.sleep(gap); self._ctl(1)
        tbyte = self._in(1)
        if len(tbyte) != 1 or tbyte[0] != 0x08:
            raise RuntimeError(f"Unexpected type byte: {tbyte.hex(' ')}")
        self._ctl(1)
        rep = self._in(16)
        if len(rep) != 16:
            raise RuntimeError(f"Short reply ({len(rep)}B): {rep.hex(' ')}")
        return rep

    @staticmethod
    def widx(va: int) -> int:
        return ((va + VA_TO_PA) - DRAM_BASE) >> 1

    def read16(self, va: int) -> int:
        rep = self.xfer16(pkt_op75(self.widx(va)), self.read_gap)
        if rep[0] != 0x08 or rep[3] != 0x36 or rep[15] != 0x00:
            raise RuntimeError(f"OP75 failed @ {va:#x}: {rep.hex(' ')}")
        return rep[4] | (rep[5] << 8)

    def read32(self, va: int) -> int:
        return self.read16(va) | (self.read16(va + 2) << 16)

    def write16(self, va: int, val16: int):
        modes = [self.cksum_15] if self.cksum_15 is not None else [True, False]
        last = None
        for mode in modes:
            rep = self.xfer16(pkt_op76(self.widx(va), val16, mode), self.write_gap)
            last = rep
            if rep[0] == 0x08 and rep[3] == 0x01 and rep[15] == 0x00 and (rep[4] | (rep[5] << 8)) == 0:
                self.cksum_15 = mode
                time.sleep(0.010)
                return
        raise RuntimeError(f"OP76 rejected @ {va:#x}: {last.hex(' ')}")

    def write32_verified(self, va: int, val32: int):
        lo, hi = val32 & 0xFFFF, (val32 >> 16) & 0xFFFF
        if self.read16(va) != lo:
            self.write16(va, lo)
        if self.read16(va + 2) != hi:
            self.write16(va + 2, hi)
        rb = self.read32(va)
        if rb != val32:
            raise RuntimeError(f"Readback mismatch @ {va:#x}: wrote {val32:#010x}, read {rb:#010x}")


class S1M2Serial:
    """Transport 2: 04DA:FFFE Temporary HJ Shell Console (COMx)."""
    def __init__(self, port: str):
        self.port, self.h = port, None
        self.mode_label = f"HJ Shell Console (04DA:FFFE on {port})"

    def __enter__(self):
        h = k32.CreateFileW("\\\\.\\" + self.port, 0xC0000000, 0, None, 3, 0x80, None)
        if not h or h == INVALID_HANDLE_VALUE:
            raise OSError(f"Could not open {self.port} (err={ctypes.get_last_error()})")
        self.h = h
        dcb = DCB()
        dcb.DCBlength = ctypes.sizeof(DCB)
        k32.GetCommState(ctypes.c_void_p(self.h), ctypes.byref(dcb))
        dcb.BaudRate, dcb.ByteSize, dcb.Parity, dcb.StopBits = 115200, 8, 0, 0
        dcb.fBinary, dcb.fParity = 1, 0
        dcb.fOutxCtsFlow = dcb.fOutxDsrFlow = dcb.fOutX = dcb.fInX = 0
        dcb.fDtrControl = dcb.fRtsControl = 1
        k32.SetCommState(ctypes.c_void_p(self.h), ctypes.byref(dcb))
        k32.SetCommTimeouts(ctypes.c_void_p(self.h), ctypes.byref(COMMTIMEOUTS(20, 0, 100, 0, 1000)))
        k32.PurgeComm(ctypes.c_void_p(self.h), 0x000F)
        self._cmd("")
        ver = self._cmd("version")
        if "DC-S1M2" not in ver:
            raise RuntimeError(f"Port {self.port} is not DC-S1M2")
        return self

    def __exit__(self, *exc):
        if self.h:
            k32.CloseHandle(ctypes.c_void_p(self.h))

    def _cmd(self, text: str, max_s: float = 2.0) -> str:
        raw = (text + "\r").encode("ascii")
        n = ctypes.c_ulong()
        k32.WriteFile(ctypes.c_void_p(self.h), ctypes.create_string_buffer(raw, len(raw)), len(raw), ctypes.byref(n), None)
        buf = bytearray()
        cbuf = ctypes.create_string_buffer(4096)
        t0 = time.time()
        while time.time() - t0 < max_s:
            ok = k32.ReadFile(ctypes.c_void_p(self.h), cbuf, 4096, ctypes.byref(n), None)
            if ok and n.value:
                buf.extend(cbuf.raw[:n.value])
                if buf.endswith(b">"):
                    break
        return buf.decode("utf-8", "replace")

    def read32(self, va: int) -> int:
        base = va & ~0xF
        off = va - base
        out = self._cmd(f"dq {base:x}")
        m = DQ_RE.search(out)
        if not m:
            raise RuntimeError(f"dq failed @ {va:#x}: {out!r}")
        raw16 = struct.pack("<QQ", int(m.group(2), 16), int(m.group(3), 16))
        return struct.unpack_from("<I", raw16, off)[0]

    def write32_verified(self, va: int, val32: int):
        self._cmd(f"ed {va:x} {val32:x}")
        rb = self.read32(va)
        if rb != val32:
            raise RuntimeError(f"Readback mismatch @ {va:#x}: wrote {val32:#010x}, read {rb:#010x}")


def read_all_states(cam, all_entries):
    states = []
    for e in all_entries:
        va = int(e["va"], 16)
        orig, patch, nxt = int(e["orig_u32"], 16), int(e["patch_u32"], 16), int(e["next_u32"], 16)
        cur = cam.read32(va)
        cur_nxt = cam.read32(va + 4)
        if cur_nxt != nxt:
            st = "CONTEXT_ERR"
        elif cur == orig:
            st = "STOCK"
        elif cur == patch:
            st = "PATCHED"
        else:
            st = f"OTHER({cur:#010x})"
        states.append((e, va, orig, patch, cur, st))
    return states


def print_live_dashboard(cam, states, detailed=False):
    print(f"{CYAN}--------------------------------------------------------------------{RESET}")
    print(f"{BOLD}  LIVE S1II HARDWARE ISP DETECTION - {cam.mode_label}{RESET}")
    print(f"{CYAN}--------------------------------------------------------------------{RESET}")

    for grp in ("sharp", "nr2d", "nr3dmax", "deep_spnr", "deep_cnrc", "deep_skin", "deep_b2b"):
        g_items = [s for s in states if s[0]["group"] == grp]
        if not g_items:
            continue
        n_tot = len(g_items)
        n_off = sum(1 for s in g_items if s[5] == "PATCHED")
        n_on  = sum(1 for s in g_items if s[5] == "STOCK")
        label = GROUP_LABELS[grp]

        if n_off == n_tot:
            badge = f"{GREEN}{BOLD}OFF / BYPASSED (0% - {n_off}/{n_tot} sites patched){RESET}"
        elif n_on == n_tot:
            note = "  [Reset by Photo mode?]" if grp == "nr3dmax" and any(s[5] == "PATCHED" for s in states) else ""
            badge = f"{YELLOW}{BOLD}STILL ENABLED  (Factory Stock - {n_on}/{n_tot} stock){note}{RESET}"
        else:
            badge = f"{RED}{BOLD}PARTIAL / MIXED ({n_off}/{n_tot} bypassed, {n_on}/{n_tot} stock){RESET}"
        print(f"  * {label:34s}: {badge}")

    core_items = [s for s in states if s[0]["group"] in ("sharp", "nr2d", "nr3dmax")]
    core_off = sum(1 for s in core_items if s[5] == "PATCHED")
    tot = len(states)
    tot_off = sum(1 for s in states if s[5] == "PATCHED")
    tot_on  = sum(1 for s in states if s[5] == "STOCK")

    print("")
    try:
        badge_str = read_verdisp_badge(cam)
    except Exception:
        badge_str = None
    if badge_str:
        bcol = GREEN if "ACTIVE" in badge_str else YELLOW
        print(f"  * {'Version Disp. Menu Indicator':34s}: {bcol}{BOLD}Body Firmware: {badge_str}{RESET}")
    if tot_off == tot:
        print(f"  {GREEN}{BOLD}>>> VERDICT: FULL RAW-BAYER + ALL ISP STAGES 100% OFF ({tot_off}/{tot} bypassed){RESET}")
    elif tot_on == tot:
        print(f"  {YELLOW}{BOLD}>>> VERDICT: NR & SHARPENING ARE STILL ENABLED (100% FACTORY STOCK: 0/{tot} bypassed){RESET}")
    elif core_off == len(core_items) and tot_off == 17:
        print(f"  {GREEN}{BOLD}>>> VERDICT: DEEP PR0+ ACTIVE (17/{tot} bypassed; Bayer B2B ELF left stock){RESET}")
    elif core_off == len(core_items) and tot_off == len(core_items):
        print(f"  {GREEN}{BOLD}>>> VERDICT: CORE PR0 ACTIVE ({core_off}/{len(core_items)} core ISP sites OFF; {tot - core_off} deep optional){RESET}")
    else:
        print(f"  {CYAN}{BOLD}>>> VERDICT: CUSTOM / PARTIAL BYPASS ACTIVE ({tot_off}/{tot} sites bypassed){RESET}")
    print(f"{CYAN}--------------------------------------------------------------------{RESET}")

    if detailed:
        print("\n  Per-Instruction Breakdown:")
        for e, va, orig, patch, cur, st in states:
            tag = "0% BYPASSED" if st == "PATCHED" else ("STOCK (ON)" if st == "STOCK" else st)
            col = GREEN if st == "PATCHED" else (YELLOW if st == "STOCK" else RED)
            print(f"    [{col}{tag:11s}{RESET}] {e['name']:20s} @ {va:#x} = {cur:#010x}")


def open_camera():
    service_paths, console_present, other_pids = scan_panasonic_usb()
    if service_paths:
        return S1M2USB(service_paths[0]), None
    if console_present:
        ports = find_usbser_com_ports()
        if ports:
            return S1M2Serial(ports[0]), None
        return None, "Detected 04DA:FFFE console, but no COM port found yet. Wait 2 sec and press [R]."
    if "2382" in other_pids or "2372" in other_pids:
        return None, (
            f"Connected in Normal USB Mode (04DA:{other_pids[0]}), NOT Service Mode.\n"
            "  * If you just pulled the battery, NR & Sharpening are 100% FACTORY ON (Stock).\n"
            "  * To enter Service Mode: unplug USB, turn OFF, hold [PLAYBACK]+[AF-ON]+[DOWN] while turning ON, then plug USB in."
        )
    return None, "No Lumix S1II detected on USB (asleep or unplugged). Wake camera or plug USB-C in Service Mode."


def main():
    ap = argparse.ArgumentParser(description="Lumix S1II Volatile DRAM 0% NR & Sharpening Unlocker")
    ap.add_argument("cmd", choices=["detect", "status", "install", "uninstall"])
    ap.add_argument("--profile", choices=list(PROFILES.keys()), default="allmax")
    args = ap.parse_args()

    json_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "s1m2_verified_patches.json")
    doc = json.load(open(json_path, encoding="utf-8"))
    all_entries = doc["patches"]

    cam_obj, err_msg = open_camera()
    if not cam_obj:
        print(f"{YELLOW}--------------------------------------------------------------------{RESET}")
        print(f"  {YELLOW}{BOLD}CAMERA STATUS: {err_msg}{RESET}")
        print(f"{YELLOW}--------------------------------------------------------------------{RESET}")
        if args.cmd == "detect":
            return
        sys.exit(1)

    try:
        with cam_obj as cam:
            ent = cam.read32(int(doc["p06_base"], 16))
            if ent != 0x52800021:
                raise SystemExit(f"ERROR: Firmware P06 base mismatch ({ent:#010x}) - different FW version?")

            states = read_all_states(cam, all_entries)
            if args.cmd in ("detect", "status"):
                print_live_dashboard(cam, states, detailed=(args.cmd == "status"))
                return

            if any(s[5] not in ("STOCK", "PATCHED") for s in states):
                print_live_dashboard(cam, states, detailed=True)
                raise SystemExit("\nABORTED: Unexpected instruction bytes detected. Zero writes performed.")

            target_groups = PROFILES[args.profile]
            if args.cmd == "install":
                print(f"\nApplying profile '{args.profile}' to volatile DRAM (zero flash writes)...")
                applied = []
                try:
                    for e, va, orig, patch, cur, st in states:
                        want = patch if e["group"] in target_groups else orig
                        if cur == want:
                            continue
                        cam.write32_verified(va, want)
                        applied.append((va, cur))
                        action = "DISABLED (0%)" if want == patch else "RESTORED (ON)"
                        print(f"  -> {action:14s} {e['name']:20s} @ {va:#x} = {want:#010x}")
                except Exception as exc:
                    print(f"\nERROR ({exc}) - rolling back...")
                    for r_va, r_prev in reversed(applied):
                        try:
                            cam.write32_verified(r_va, r_prev)
                        except Exception:
                            pass
                    raise

                badge_txt = VERDISP_PROFILE_BADGE[args.profile]
                set_verdisp_badge(cam, badge_txt)
                print(f"  -> UI BADGE SET   Version Disp. -> 'Body Firmware: {badge_txt}1.3'")

                print("\nRe-verifying live camera RAM...")
                print_live_dashboard(cam, read_all_states(cam, all_entries), detailed=False)

            elif args.cmd == "uninstall":
                print(f"\nRestoring all {len(all_entries)} ISP sites to 100% Factory Stock (NR & Sharpening ON)...")
                set_verdisp_badge(cam, None)
                print("  -> RESTORED UI    Version Disp. -> 'Body Firmware: Ver.1.3'")
                for e, va, orig, patch, cur, st in states:
                    if st == "STOCK":
                        continue
                    cam.write32_verified(va, orig)
                    print(f"  -> RESTORED STOCK {e['name']:20s} @ {va:#x} = {orig:#010x}")

                print("\nRe-verifying live camera RAM...")
                print_live_dashboard(cam, read_all_states(cam, all_entries), detailed=False)

    except Exception as e:
        print(f"{RED}Communication error ({e}). Unplug USB-C for 3 seconds, plug back in, and press [R].{RESET}")
        if args.cmd != "detect":
            sys.exit(1)


if __name__ == "__main__":
    main()
