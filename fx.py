"""Анимации анонимности: шифр вместо текста, дождь знаков и отпечаток пальца, который рассыпается в шифр."""
import threading, time
import numpy as np
from PIL import Image
import host
from lang import t

GLYPHS = "0123456789ABCDEF#$%&@*+=<>/\\|?§¤×÷ΔΛΞΣΨΩ"
CODES = np.array([ord(c) for c in GLYPHS], "<u2")


def decode(text, k, now):
    """Текст проступает из шифра: k <= 0 одни знаки, k >= 1 готовый текст."""
    if k >= 1:
        return text
    tick = int(now * 20)
    return "".join(c if c == " " or (i * 37 + 11) % 64 / 64 < k else GLYPHS[(i * 31 + tick * 17 + ord(c)) % len(GLYPHS)]
                   for i, c in enumerate(text))


def bar(m, cells, x, y, width, part, level):
    n = int(width * part * 2) / 2
    for k in range(width):
        m.put(cells, x + k, y, "═" if k + 1 <= n else "─", max(int(level * (0.45 + 0.55 * k / max(n, 1))), 2) if k < n else 2)


def noise(rng, w, h, step):
    """Плавный шум -0.5..0.5 с пятнами примерно в step точек."""
    small = Image.fromarray((rng.random((max(h // step, 2), max(w // step, 2))) * 255).astype(np.uint8))
    return np.asarray(small.resize((w, h), Image.BICUBIC), np.float32) / 255 - 0.5


class Rain:
    """Падающие столбцы знаков. Рисуется только по чёрным клеткам, рисунок остаётся поверх."""

    def __init__(self, cols, rows):
        rng = np.random.default_rng(4)
        self.rows = rows
        self.speed, self.size, self.phase = rng.uniform(5, 15, cols), rng.uniform(6, 20, cols), rng.uniform(0, 400, cols)
        self.on = rng.random(cols) < 0.35
        self.glyph = rng.integers(0, len(CODES), (rows, cols))
        self.y = np.arange(rows)[:, None]

    def paint(self, cells, now, power, box=None):
        """box: (верх, низ, лево, право), внутри остаётся чисто, чтобы текст читался."""
        d = (now * self.speed + self.phase) % (self.rows + 30) - self.y
        lv = np.round(np.where((d >= 0) & (d < self.size) & self.on, power * (1 - d / self.size), 0)).astype("<u2")
        free = (lv >= 1) & ((cells["attr"] & 0xFF) == 0)
        if box:
            free[max(box[0], 0):box[1], max(box[2], 0):box[3]] = False
        codes = CODES[(self.glyph * 7 + (now * 4 + self.glyph * 0.13).astype(int)) % len(CODES)]
        cells["ch"][free] = codes[free]
        cells["attr"][free] = lv[free]


class Finger:
    """Отпечаток пальца в полублоках. p = 0 целый, 1 стёрт."""

    def __init__(self, m, cols, rows):
        self.m = m
        W, H = cols, rows * 2
        rng = np.random.default_rng(21)
        b = min(H * 0.31, cols * 0.26)
        a = b * 0.74
        Y, X = np.mgrid[0:H, 0:W].astype(np.float32)
        x, y = (X - W / 2) / a, (Y - H * 0.35) / b
        big, fine = noise(rng, W, H, 26), noise(rng, W, H, 3)
        core = np.hypot(x * 1.12, (y + 0.12) * 0.92)
        # Завиток в середине, книзу линии распрямляются в дуги.
        phase = 2 * np.pi * core * b / 4.8 + np.arctan2(y + 0.12, x) + 5.5 * big
        arch = 2 * np.pi * (y * b - 0.30 * b * x * x) / 4.8 + 5.5 * big
        low = m.smooth(y + 0.1 * big, 0.35, 0.75)
        ridge = (0.5 + 0.5 * np.cos(phase)) * (1 - low) + (0.5 + 0.5 * np.cos(arch)) * low
        edge = 1 - m.smooth(np.hypot(x, y) + 0.35 * big, 0.86, 1.02)
        self.ink = m.smooth(ridge, 0.38, 0.72) * edge * (fine > -0.36) * (0.8 + 0.5 * fine)
        self.cell = np.maximum(self.ink[0::2], self.ink[1::2])
        self.when = np.clip(0.5 + y * 0.42 + big * 0.55 + fine * 0.18, 0, 1)      # в какой момент точка стирается
        self.hash = rng.random((rows, cols))
        self.glyph = rng.integers(0, len(CODES), (rows, cols))

    def render(self, now, p):
        m, age = self.m, p * 1.22 - 0.02 - self.when       # больше нуля: стёрто
        lv = np.where(age < 0, self.ink * (8.2 + 0.8 * np.sin(now * 2.2)), 0)
        lv = np.where((age < 0) & (age > -0.035) & (self.ink > 0.2) & (p > 0.001), m.TOP, lv)
        cells = m.to_screen(np.clip(np.round(lv), 0, m.TOP).astype(np.uint8))
        old = age[0::2]
        fresh = (old >= 0) & (old < 0.2) & (self.cell > 0.25)
        dust = (old >= 0.2) & (self.cell > 0.25) & ((self.hash + now * 0.11) % 1 < 0.10)
        level = np.where(fresh, np.clip(10 * (1 - old / 0.2), 1, 10), 2).astype("<u2")
        codes = CODES[(self.glyph + (now * 14 + self.hash * 9).astype(int)) % len(CODES)]
        for mask in (fresh, dust):
            cells["ch"][mask], cells["attr"][mask] = codes[mask], level[mask]
        return cells


class Job(threading.Thread):
    """Работа в фоне. job(on) зовёт on(название, сделано, всего) и возвращает (выполнено, ошибки, итоги)."""

    def __init__(self, job, count):
        super().__init__()          # не daemon: закрытие окна программы не бросает правки на середине
        self.job, self.count = job, max(count, 1)
        self.name_, self.n, self.total, self.index, self.result = None, 0, 0, -1, None

    def on(self, name, n, total):
        if name != self.name_:
            self.index += 1
        self.name_, self.n, self.total = name, n, total

    def part(self):
        return min((self.index + self.n / self.total) / self.count, 1.0) if self.total else 0.0

    def run(self):
        try:
            self.result = self.job(self.on)
        except Exception as e:
            self.result = (False, [str(e) or type(e).__name__], [])


def frame(m, finger, rain, job, title, undo, now, shown, ended, offset):
    """Кадр экрана работы. ended: сколько секунд назад всё закончилось, None пока идёт."""
    rows, cols = rain.glyph.shape
    cells = finger.render(now, 1 - shown if undo else shown)
    y = int(rows * 0.70)
    width = min(cols - 16, 84)
    x = (cols - width) // 2
    rain.paint(cells, now, 1.0 + 2.5 * (1 - shown if undo else shown), (y - 1, rows, x - 3, x + width + 3))

    def line(yy, text, fg):
        m.put(cells, (cols - len(text)) // 2, yy, text, fg)

    line(y, decode(" ".join(title.upper()), now * 1.2, now), m.WHITE)
    bar(m, cells, x, y + 2, width, shown, m.TOP - 1)
    if ended is None:
        if job.name_ is None:
            line(y + 4, t("жду подтверждения", "waiting for confirmation"), m.TEXT)
        else:
            line(y + 4, f"{job.name_}   {job.n}/{job.total}", m.TEXT)
        line(rows - 2, t("дождись конца, окно не закрывай", "wait for the end, keep the window open"), m.DARK)
        return cells, 0
    ok, errors, hints = job.result
    if not ok:
        head = t("НЕ ЗАВЕРШЕНО", "NOT FINISHED")
    elif undo:
        head = t("ВСЁ ВОЗВРАЩЕНО", "EVERYTHING IS BACK")
    else:
        head = t("СЛЕД СТЁРТ", "TRACE ERASED")
    line(y + 4, decode(" ".join(head), ended * 1.3, now), m.WHITE)
    if ok:
        for i, hint in enumerate(hints[:3] if undo is False else []):
            line(y + 7 + i, str(hint)[:cols - 8], m.WHITE)
        note = t("Перезагрузи компьютер и перезапусти браузеры, чтобы всё вступило в силу.",
                 "Restart the computer and the browsers for everything to take effect.")
        line(y + 6, note, m.TEXT)
    base = y + 8 + min(len(hints), 3)
    room = max(rows - base - 4, 1)
    offset = max(min(offset, len(errors) - room), 0)
    if errors:
        line(base, t(f"Не получилось: {len(errors)}", f"Failed: {len(errors)}"), m.WHITE)
        for i, e in enumerate(errors[offset:offset + room]):
            line(base + 1 + i, e[:cols - 8], m.DIM)
    keys = ("↑ ↓  " + t("список", "list") + "     " if len(errors) > room else "") + "Enter  " + t("в меню", "menu")
    line(rows - 2, keys, m.DARK)
    return cells, offset


def work(scr, title, run, undo=False, count=1):
    """Показывает работу run(on) до конца и ждёт Enter. Прервать на середине нельзя."""
    import menu as m
    job = Job(run, count)
    job.start()
    start = nxt = time.perf_counter()
    size, shown, ended, offset = None, 0.0, None, 0
    while True:
        try:
            if size != (scr.cols, scr.rows):
                size = scr.cols, scr.rows
                finger, rain = Finger(m, *size), Rain(*size)
            now = time.perf_counter() - start
            done = job.result is not None
            goal = 1.0 if done and job.result[0] else job.part()
            shown += (goal - shown) * 0.07
            if done and ended is None and (not job.result[0] or shown > 0.985):
                ended = now
            cells, offset = frame(m, finger, rain, job, title, undo, now, shown, None if ended is None else now - ended, offset)
            scr.show(cells, "")
            nxt = max(nxt + 1 / 30, time.perf_counter() - 1 / 30)
            time.sleep(max(nxt - time.perf_counter(), 0))
            while host.kbhit():
                c = host.getwch()
                if c in ("\x00", "\xe0"):
                    offset = max(offset + {"H": -1, "P": 1}.get(host.getwch(), 0), 0)
                elif c in ("\r", "\x1b", "\x03") and ended is not None:
                    return job.result
        except KeyboardInterrupt:
            if ended is not None:
                return job.result
