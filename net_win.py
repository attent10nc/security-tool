"""Соединения в Windows."""
import ctypes, functools, ipaddress, pathlib, socket, struct
from ctypes import wintypes
from lang import t

LISTEN, ESTABLISHED = 2, 5
k32 = ctypes.WinDLL("kernel32")
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


def table(family):
    size = wintypes.DWORD(0)
    get = ctypes.windll.iphlpapi.GetExtendedTcpTable
    get(None, ctypes.byref(size), False, family, 5, 0)
    for _ in range(4):   # между вызовами таблица может вырасти
        buf = ctypes.create_string_buffer(size.value)
        code = get(buf, ctypes.byref(size), False, family, 5, 0)
        if code != 122:
            return buf.raw if code == 0 else b"\0" * 4
    return b"\0" * 4


def entries(raw, family):
    """(состояние, pid, свой адрес, свой порт, чужой адрес, чужой порт) по строкам таблицы."""
    (n,) = struct.unpack_from("<I", raw)
    fmt, step = ("<I4sI4sII", 24) if family == 2 else ("<16sII16sIIII", 56)
    for i in range(n):
        row = struct.unpack_from(fmt, raw, 4 + i * step)
        if family == 2:
            state, mine, myport, addr, port, pid = row
        else:
            mine, _, myport, addr, _, port, state, pid = row
        yield (state, pid, ipaddress.ip_address(mine), socket.ntohs(myport & 0xFFFF),
               ipaddress.ip_address(addr), socket.ntohs(port & 0xFFFF))


def parse(raw, family):
    """[(pid, адрес, порт)] установленных соединений."""
    return [(pid, str(addr), port) for state, pid, _, _, addr, port in entries(raw, family) if state == ESTABLISHED]


def waiting():
    """[(программа, порт)], которые ждут подключений не только с этого компьютера."""
    return sorted({(process(pid), port) for fam in (2, 23) for state, pid, mine, port, _, _ in entries(table(fam), fam)
                   if state == LISTEN and not mine.is_loopback})


def listening():
    """Порты, на которых хоть кто-то ждёт подключений, включая только этот компьютер."""
    return {port for fam in (2, 23) for state, _, _, port, _, _ in entries(table(fam), fam) if state == LISTEN}


@functools.lru_cache(4096)
def process(pid):
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return t("система", "system")
    buf, n = ctypes.create_unicode_buffer(1024), wintypes.DWORD(1024)
    ok = k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n))
    k32.CloseHandle(h)
    return pathlib.PureWindowsPath(buf.value).name if ok else t("система", "system")


def established():
    return [c for fam in (2, 23) for c in parse(table(fam), fam)]
