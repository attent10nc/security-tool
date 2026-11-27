"""Экран для консоли Windows (conhost): свой шрифт, своя палитра, кадры без разрывов."""
import ctypes, os, subprocess, sys, time
from ctypes import wintypes as w
import numpy as np
import host
from grid import MIN_COLS, MIN_ROWS, fit_cells

FONT_PX = 10            # высота шрифта в окне: мельче 10 ClearType красит символы в синий и рыжий
LEVELS = 16             # градаций серого: вся палитра консоли
WIDE = 480              # больше столбцов не рисуем: на 4K шрифт крупнее, зато кадры успевают
k32 = ctypes.windll.kernel32

class FONT(ctypes.Structure):
    _fields_ = [("cb", w.ULONG), ("n", w.DWORD), ("size", w._COORD), ("family", w.UINT), ("weight", w.UINT), ("face", w.WCHAR * 32)]


class INFO(ctypes.Structure):
    _fields_ = [("cb", w.ULONG), ("size", w._COORD), ("cursor", w._COORD), ("attr", w.WORD), ("win", w.SMALL_RECT),
                ("maxwin", w._COORD), ("popup", w.WORD), ("full", w.BOOL), ("palette", w.DWORD * 16)]


class CURSOR(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("visible", w.BOOL)]


k32.GetStdHandle.restype = k32.CreateConsoleScreenBuffer.restype = w.HANDLE
k32.GetStdHandle.argtypes = [w.DWORD]
k32.GetConsoleWindow.restype = w.HWND


BARS = 0x300000             # полосы прокрутки в стиле окна
SETTLE = 0.25               # столько секунд окно должно постоять, прежде чем подгонять буферы


class Screen:
    """Два скрытых буфера: кадр рисуется в невидимый и показывается целиком одним переключением."""

    original = None     # исходная палитра консоли, она одна на все буферы
    first_font = None   # исходный шрифт

    def __init__(self, font_px=FONT_PX, palette=None, limit=WIDE):
        self.palette = palette or [(round(i * 255 / (LEVELS - 1)),) * 3 for i in range(LEVELS)]
        self.old, self.inp = w.HANDLE(k32.GetStdHandle(0xFFFFFFF5)), w.HANDLE(k32.GetStdHandle(0xFFFFFFF6))
        self.mode = w.DWORD()
        k32.GetConsoleMode(self.inp, ctypes.byref(self.mode))
        k32.SetConsoleMode(self.inp, (self.mode.value | 0x80) & ~0x40)  # клик мышью не ставит на паузу
        self.was = FONT(); self.was.cb = ctypes.sizeof(FONT)
        k32.GetCurrentConsoleFontEx(self.old, False, ctypes.byref(self.was))
        if Screen.original is None:
            info = INFO(); info.cb = ctypes.sizeof(INFO)
            k32.GetConsoleScreenBufferInfoEx(self.old, ctypes.byref(info))
            Screen.original, Screen.first_font = [(c & 255, c >> 8 & 255, c >> 16 & 255) for c in info.palette], self.was
        self.was = Screen.first_font
        self.font = FONT(ctypes.sizeof(FONT), 0, w._COORD(0, font_px), 54, 400, "Consolas")
        self.win = w.HWND(k32.GetConsoleWindow())
        user = ctypes.windll.user32
        k32.SetConsoleTextAttribute(self.old, 0)
        if not user.IsZoomed(self.win):
            k32.SetCurrentConsoleFontEx(self.old, False, ctypes.byref(self.font))
            user.ShowWindow(self.win, 3)
            user.SetForegroundWindow(self.win)
            time.sleep(0.35)
        if k32.GetConsoleOutputCP() in (932, 936, 949, 950):    # в восточных кодировках рамки и полублоки вдвое шире
            k32.SetConsoleOutputCP(437)
        px, width = font_px, self._area()[0]
        while width // max(px // 2, 1) > limit:
            px += 2
        self.scale = px / font_px
        self.font = FONT(ctypes.sizeof(FONT), 0, w._COORD(0, px), 54, 400, "Consolas")
        self.vt = True
        self.buffers = [self._buffer() for _ in range(2)]
        self._fit_all()
        while host.kbhit():
            host.getwch()

    def _hide_bars(self):
        if ctypes.windll.user32.GetWindowLongW(self.win, -16) & BARS:
            ctypes.windll.user32.ShowScrollBar(self.win, 3, False)

    def _outer(self):
        r = w.RECT()
        ctypes.windll.user32.GetWindowRect(self.win, ctypes.byref(r))
        return r.right - r.left, r.bottom - r.top

    def _area(self):
        """Место под текст в пикселях, как если бы полос прокрутки не было."""
        user, r = ctypes.windll.user32, w.RECT()
        self._hide_bars()
        user.GetClientRect(self.win, ctypes.byref(r))
        style = user.GetWindowLongW(self.win, -16)
        return (r.right + (user.GetSystemMetrics(2) if style & 0x200000 else 0),
                r.bottom + (user.GetSystemMetrics(3) if style & 0x100000 else 0))

    def _fit_all(self):
        """Оба буфера под окно и одинаковые: при разных размерах каждая смена буфера дёргает окно."""
        area = self._area()     # до переключения: показ буфера сам меняет размер окна
        for _ in range(3):
            sizes = []
            for h in (self.buffers[1], self.buffers[0]):
                self._fit(h, self.palette, area=area)   # примерно, пока не виден: меньше скачок окна
                k32.SetConsoleActiveScreenBuffer(h)
                # Размер шрифта Windows отдаёт только для видимого буфера: сначала показать, потом мерить.
                k32.SetCurrentConsoleFontEx(h, False, ctypes.byref(self.font))
                sizes.append(self._fit(h, self.palette, area=area))
            if sizes[0] == sizes[1]:
                break
        self._hide_bars()
        self.cols, self.rows = (min(v) for v in zip(*sizes))
        self.back = 1
        self.outer, self.moved = self._outer(), 0.0

    def _steady(self):
        """False, пока окно двигают, тянут или оно свёрнуто. Когда успокоилось, подгоняет буферы заново."""
        user, size = ctypes.windll.user32, self._outer()
        if size != self.outer:
            self.outer, self.moved = size, time.perf_counter()
        if not self.moved:
            return True
        held = (user.GetAsyncKeyState(1) | user.GetAsyncKeyState(2)) & 0x8000
        if user.IsIconic(self.win) or held or time.perf_counter() - self.moved < SETTLE:
            return False
        self._fit_all()
        return True

    def _fit(self, h, palette, scroll=0, area=None, retry=True):
        """Размер буфера по пикселям окна: разворачивать окно заново не нужно, поэтому нет мигания."""
        cur = FONT(); cur.cb = ctypes.sizeof(FONT)
        k32.GetCurrentConsoleFontEx(h, False, ctypes.byref(cur))
        rect = w.RECT()
        ctypes.windll.user32.GetClientRect(self.win, ctypes.byref(rect))
        width, height = area or (rect.right - (20 if scroll else 0), rect.bottom)
        fy = cur.size.Y or self.font.size.Y
        fx = cur.size.X or max(round(fy / 2), 1)
        cols, rows = max(width // fx, MIN_COLS), max(height // fy, MIN_ROWS)
        info = INFO(); info.cb = ctypes.sizeof(INFO)
        k32.GetConsoleScreenBufferInfoEx(h, ctypes.byref(info))
        info.size = w._COORD(cols, max(rows, scroll))
        info.win = w.SMALL_RECT(0, 0, cols, rows)   # правый и нижний край Windows считает не включительно
        info.cursor = w._COORD(0, 0)
        for i, (r, g, b) in enumerate(palette):
            info.palette[i] = r | g << 8 | b << 16
        k32.SetConsoleScreenBufferInfoEx(h, ctypes.byref(info))
        # Верим только тому, что консоль реально показала.
        k32.GetConsoleScreenBufferInfoEx(h, ctypes.byref(info))
        got = info.win.Right - info.win.Left + 1, info.win.Bottom - info.win.Top + 1
        if area and retry and (got[0] < cols or got[1] < rows):
            # Масштаб экрана не целый: текст не влез. Буфер по тому, что влезло, иначе появятся полосы прокрутки.
            fit = got[0] * fx, got[1] * fy
            return self._fit(h, palette, area=fit, retry=False)
        return got

    def _buffer(self):
        h = w.HANDLE(k32.CreateConsoleScreenBuffer(0xC0000000, 3, None, 1, None))
        k32.SetCurrentConsoleFontEx(h, False, ctypes.byref(self.font))
        info = INFO(); info.cb = ctypes.sizeof(INFO)
        k32.GetConsoleScreenBufferInfoEx(h, ctypes.byref(info))
        for i, (r, g, b) in enumerate(self.palette):
            info.palette[i] = r | g << 8 | b << 16
        info.attr = 0
        if not k32.SetConsoleScreenBufferInfoEx(h, ctypes.byref(info)):
            sys.exit("Нужна обычная консоль: запусти security-tool.bat")
        self.vt = bool(k32.SetConsoleMode(h, 0x1 | 0x4 | 0x8)) and self.vt  # VT-цвета, без переноса строк. В старой консоли их нет
        k32.SetConsoleCursorInfo(h, ctypes.byref(CURSOR(1, False)))
        return h

    def show(self, cells, vt):
        steady = self._steady()
        if cells.shape != (self.rows, self.cols):
            cells, vt = fit_cells(cells, self.rows, self.cols), ""   # заплатка глаза рассчитана на другой размер
        # Пока окно двигают, рисуем сразу в видимый буфер: переключение буферов спорит с Windows за размер окна.
        h = self.buffers[self.back if steady else self.back ^ 1]
        rows, cols = cells.shape
        cells = np.ascontiguousarray(cells)
        region = w.SMALL_RECT(0, 0, cols - 1, rows - 1)
        ok = k32.WriteConsoleOutputW(h, ctypes.c_void_p(cells.ctypes.data), w._COORD(cols, rows), w._COORD(0, 0), ctypes.byref(region))
        if vt and self.vt:
            n = w.DWORD()
            k32.WriteConsoleW(h, ctypes.c_wchar_p(vt), len(vt), ctypes.byref(n), None)
            ok = ok and n.value == len(vt)
        if steady:
            k32.SetConsoleActiveScreenBuffer(h)
            self._hide_bars()
            self.back ^= 1
        return bool(ok)

    def to_text(self, font_px=None):
        """Показывает обычный экран с прокруткой, шрифт свой или исходный. Окно то же."""
        font = FONT.from_buffer_copy(self.was)
        if font_px:
            font = FONT(ctypes.sizeof(FONT), 0, w._COORD(0, round(font_px * self.scale)), 54, 400, "Consolas")
        k32.SetConsoleTextAttribute(self.old, 7)
        os.system("cls")  # постоянная строка, внешнего ввода нет
        k32.SetConsoleMode(self.inp, self.mode)
        mode = w.DWORD()
        k32.GetConsoleMode(self.old, ctypes.byref(mode))
        k32.SetConsoleMode(self.old, mode.value | 4)
        k32.SetCurrentConsoleFontEx(self.old, False, ctypes.byref(font))
        k32.SetConsoleActiveScreenBuffer(self.old)
        k32.SetCurrentConsoleFontEx(self.old, False, ctypes.byref(font))
        self._fit(self.old, Screen.original, scroll=3000)

    def to_art(self):
        """Возвращает рисованный экран после to_text."""
        k32.SetConsoleMode(self.inp, (self.mode.value | 0x80) & ~0x40)
        self._fit_all()

    def close(self, text=True):
        # Чёрный экран заставки сменяется чёрным экраном программы: то же окно, тот же размер.
        while host.kbhit():
            host.getwch()
        if text:
            self.to_text()
        for h in self.buffers:
            k32.CloseHandle(h)


def real_console():
    """False в Windows Terminal: там нельзя менять шрифт и палитру."""
    name = ctypes.create_unicode_buffer(64)
    ctypes.windll.user32.GetClassNameW(w.HWND(k32.GetConsoleWindow()), name, 64)
    return name.value == "ConsoleWindowClass"


def ensure_console():
    """Из Windows Terminal перезапускает программу в обычной консоли."""
    if sys.getwindowsversion().build < 14393:
        print("Нужна Windows 10 версии 1607 или новее.  /  Windows 10 version 1607 or newer is required.")
        host.getwch()
        sys.exit(1)
    if not real_console():
        subprocess.Popen(["conhost.exe", sys.executable, *sys.orig_argv[1:]], creationflags=subprocess.CREATE_NEW_CONSOLE)
        sys.exit()
