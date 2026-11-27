"""Экран для терминалов Linux и macOS. Тот же набор методов, что у экрана Windows.

Шлёт только изменившиеся клетки и просит терминал показать кадр целиком. Размер шрифта терминала программа
не меняет: мельче его делает запуск (security-tool.sh, security-tool.command).
"""
import atexit, os, re, signal, sys
import numpy as np
import host
from grid import MIN_COLS, MIN_ROWS, fit_cells
from lang import t

WIDE = 480
BEGIN, FINISH = "\x1b[?2026h", "\x1b[0m\x1b[?2026l"
ART, TEXT = "\x1b[?1049h\x1b[?7l\x1b[?25l\x1b[0m\x1b[2J", "\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l"


def truecolor():
    env = os.environ
    if env.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return True
    return env.get("TERM_PROGRAM") in ("iTerm.app", "WezTerm", "ghostty", "vscode", "Hyper") or any(
        w in env.get("TERM", "") for w in ("kitty", "alacritty", "foot", "direct", "ghostty", "konsole"))


def to256(r, g, b):
    """Ближайший цвет из 256: серые по своей шкале, остальные по кубу."""
    if max(r, g, b) - min(r, g, b) < 12:
        v = (r + g + b) // 3
        return 16 if v < 4 else 231 if v > 246 else 232 + min(max(round((v - 8) / 10), 0), 23)
    level = [0 if v < 48 else 1 if v < 115 else (v - 35) // 40 for v in (r, g, b)]
    return 16 + 36 * level[0] + 6 * level[1] + level[2]


def restore():
    """Обычный вид терминала, что бы ни случилось с программой."""
    try:
        sys.stdout.write(TEXT)
        sys.stdout.flush()
    except (OSError, ValueError):
        pass
    host.raw(False)


class Screen:
    ready = False       # терминал уже подготовлен в этом процессе

    def __init__(self, font_px=10, palette=None, limit=WIDE):
        self.palette = palette or [(round(i * 255 / 15),) * 3 for i in range(16)]
        self.deep, self.limit = truecolor(), limit
        paint = (lambda c: "2;%d;%d;%d" % c) if self.deep else (lambda c: f"5;{to256(*c)}")
        self.codes = [f"\x1b[38;{paint(self.palette[at & 15])};48;{paint(self.palette[at >> 4])}m" for at in range(256)]
        if not Screen.ready:
            Screen.ready = True
            atexit.register(restore)
            for sig in (signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, lambda *_: sys.exit(1))
            signal.signal(signal.SIGTSTP, signal.SIG_IGN)
            # Просьба развернуть окно. Терминал, который не умеет, её пропустит.
            sys.stdout.write("\x1b[9;1t" if not host.SSH else "")
        self.term = (0, 0)
        self.to_art()

    def _follow(self):
        """Размер терминала мог измениться в любой момент."""
        try:
            size = tuple(os.get_terminal_size(sys.stdout.fileno()))
        except OSError:
            size = (80, 24)
        if size != self.term:
            self.term, self.prev = size, None
            self.cols, self.rows = max(min(size[0], self.limit), MIN_COLS), max(size[1], MIN_ROWS)
            self._write("\x1b[0m\x1b[2J")

    @staticmethod
    def _write(text):
        sys.stdout.write(text)
        sys.stdout.flush()

    def show(self, cells, vt):
        self._follow()
        cols, rows = self.term
        if cells.shape != (rows, cols):
            cells, vt = fit_cells(cells, rows, cols), ""    # заплатка глаза рассчитана на другой размер
        if cols < MIN_COLS or rows < MIN_ROWS:
            note = t(f"Увеличь окно до {MIN_COLS}x{MIN_ROWS}", f"Enlarge the window to {MIN_COLS}x{MIN_ROWS}")[:cols]
            cells["ch"][0, :len(note)], cells["attr"][0, :len(note)] = [ord(c) for c in note], 15
        ch, at = cells["ch"], cells["attr"] & 0xFF
        changed = np.ones(ch.shape, bool) if self.prev is None else (ch != self.prev[0]) | (at != self.prev[1])
        for y in self.dirty:
            if y < rows:
                changed[y] = True       # здесь поверх клеток рисовалась заплатка
        out = [BEGIN]
        for y in np.flatnonzero(changed.any(1)):
            xs = np.flatnonzero(changed[y])
            x0, x1 = int(xs[0]), int(xs[-1]) + 1
            colors = at[y, x0:x1]
            text = ch[y, x0:x1].astype("<u2").tobytes().decode("utf-16-le", "replace")
            out.append(f"\x1b[{y + 1};{x0 + 1}H")
            start = 0
            for cut in [*(np.flatnonzero(np.diff(colors.astype(np.int16))) + 1).tolist(), len(text)]:
                out.append(self.codes[int(colors[start])])
                out.append(text[start:cut])
                start = cut
        if vt and not self.deep:
            vt = re.sub(r"([34]8);2;(\d+);(\d+);(\d+)", lambda m: f"{m[1]};5;{to256(int(m[2]), int(m[3]), int(m[4]))}", vt)
        out += [vt, FINISH]
        self.prev = ch.copy(), at.copy()
        self.dirty = {int(r) - 1 for r in re.findall(r"\x1b\[(\d+);\d+H", vt)} if vt else set()
        self._write("".join(out))
        return True

    def to_text(self, font_px=None):
        """Обычный экран с прокруткой и вводом."""
        host.raw(False)
        self._write(TEXT + "\x1b[2J\x1b[H")

    def to_art(self):
        host.raw(True)
        self.prev, self.dirty = None, set()
        self._write(ART)
        self._follow()

    def close(self, text=True):
        while host.kbhit():
            host.getwch()
        if text:
            self.to_text()


def ensure_console():
    """Без терминала рисовать негде."""
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    if not (sys.stdin.isatty() and sys.stdout.isatty()) or os.environ.get("TERM", "dumb") == "dumb":
        sys.exit("Запусти в терминале: ./security-tool.sh  /  Run it in a terminal: ./security-tool.sh")
