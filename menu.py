"""Меню программы: стекающая кровью надпись сверху, функции снизу. Запуск: security-tool.bat

Список функций лежит в functions.py. Стрелки или W/S выбирают, Enter входит, Esc возвращает и выходит.
"""
import functools, subprocess, sys, time, traceback
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont
import fx
import host
import lang
import play
from lang import t as _t
from play import CELL, HALF, HERE, Screen, smooth

TITLE = "security tool"
FONT_PX = 16
FPS = 30
# 0 чёрный, 1..9 кровь от тёмной к яркой, 10..11 блики, 12..15 серые для текста
COLOR = "gray"          # "gray" или "red": цвет надписи и всего меню
INK = {"red": [(16, 0, 2), (32, 0, 4), (52, 0, 6), (76, 0, 8), (104, 1, 10), (134, 3, 12), (164, 6, 15), (196, 12, 20),
               (226, 30, 34), (250, 104, 96), (255, 206, 198)],
       "gray": [(v, v, v) for v in (14, 26, 42, 60, 80, 101, 122, 144, 168, 206, 248)]}
PALETTE = [(0, 0, 0)] + INK[COLOR] + [(62, 58, 58), (138, 130, 130), (188, 182, 182), (238, 234, 234)]
TOP = 11                # самый яркий цвет крови
DARK, DIM, TEXT, WHITE = 12, 13, 14, 15


def blur(a, r):
    im = Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8))
    return np.asarray(im.filter(ImageFilter.GaussianBlur(r)), np.float32) / 255


@functools.lru_cache(1)  # подменю не пересчитывает ту же надпись
def blood_for(cols, rows):
    return Blood(cols, rows)


class Blood:
    """Надпись из густой крови. Считается в полублоках, потёки живут по времени t."""

    def __init__(self, cols, rows):
        self.W, self.H = cols, rows * 2
        rng = np.random.default_rng(11)
        size = 10
        while True:  # самая крупная надпись, которая влезает
            font = ImageFont.truetype(str(HERE / "title.ttf"), size + 1)
            box = font.getbbox(TITLE)
            if box[2] - box[0] > self.W * 0.66 or box[3] - box[1] > self.H * 0.30:
                break
            size += 1
        font = ImageFont.truetype(str(HERE / "title.ttf"), size)
        box = font.getbbox(TITLE)
        S = 4
        big = Image.new("L", (self.W * S, self.H * S), 0)
        self.top = int(self.H * 0.07)
        x0 = (self.W - (box[2] - box[0])) / 2 - box[0]
        ImageDraw.Draw(big).text((x0 * S, (self.top - box[1]) * S), TITLE, font=font.font_variant(size=size * S), fill=255)
        self.mask = np.asarray(big.resize((self.W, self.H), Image.BOX), np.float32) / 255
        self.bottom = int(np.flatnonzero(self.mask.max(1) > 0.4)[-1])
        self.limit = int(self.H * 0.56)          # ниже стекают только редкие капли
        body = self.mask > 0.5
        # Откуда течёт: нижние края штрихов в нижней трети букв.
        low = self.top + (self.bottom - self.top) * 0.55
        starts = [(x, y) for x in range(self.W) for y in range(int(low), self.bottom + 1)
                  if body[y, x] and not body[y + 1:y + 5, x].any()]
        rng.shuffle(starts)
        self.drips, used = [], []
        for x, y in starts:
            if all(abs(x - u) > 4.2 for u in used):
                used.append(x)
                long = rng.random() < 0.35
                reach = (self.limit - y) * (rng.uniform(0.45, 0.85) if long else rng.uniform(0.10, 0.34))
                self.drips.append(dict(x=x + rng.uniform(-.3, .3), y=y, reach=reach, w=rng.uniform(0.85, 1.35) if long else rng.uniform(0.6, 1.0),
                                       period=rng.uniform(5.5, 9.5), phase=rng.uniform(0, 1), sway=rng.uniform(0, 6.28)))
        self.Y, self.X = np.mgrid[0:self.H, 0:self.W].astype(np.float32)
        # Медленный рисунок для струй внутри букв.
        n = blur(rng.random((self.H * 2, self.W)).astype(np.float32), 0.6)
        n = np.asarray(Image.fromarray((n * 255).astype(np.uint8)).resize((self.W, self.H * 4), Image.BICUBIC), np.float32) / 255
        self.noise = (n - n.mean()) / n.std()
        self.halo = blur(blur(self.mask, 9) * 1.0, 6)
        bayer = np.array([[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]]) / 16 - .47
        self.dither = np.tile(bayer, (self.H // 4 + 1, self.W // 4 + 1))[:self.H, :self.W] * 0.95

    def field(self, t, grow):
        """Плотность крови 0..1: буквы, струйки с каплей на конце, оторвавшиеся капли."""
        f = self.mask.copy()
        for d in self.drips:
            p = (t / d["period"] + d["phase"]) % 1
            # 0..0.62 набухает и тянется, дальше капля отрывается, струйка подсыхает и втягивается.
            stretch = smooth(p, 0.0, 0.62) ** 1.6
            back = smooth(p, 0.66, 1.0)
            length = d["reach"] * (0.22 + 0.78 * stretch * (1 - 0.9 * back)) * grow
            x = d["x"] + 0.25 * np.sin(t * 0.7 + d["sway"])
            xs = slice(max(int(x) - 4, 0), min(int(x) + 6, self.W))
            X, Y = self.X[:, xs], self.Y[:, xs]
            end = d["y"] + length
            s = np.clip((Y - d["y"] + 3) / (length + 3.01), 0, 1)
            half = d["w"] * (1.25 - 0.75 * s) * (1 - 0.25 * back)
            bulb = d["w"] * (0.85 + 0.75 * smooth(p, 0.1, 0.6) * (1 - back))
            stem = np.clip(half + 0.5 - np.abs(X - x), 0, 1) * (Y >= d["y"] - 3) * np.clip(end - Y + 0.5, 0, 1)
            drop = np.clip(bulb + 0.5 - np.hypot(X - x, (Y - end) * 0.8), 0, 1)
            f[:, xs] = np.maximum(f[:, xs], np.maximum(stem, drop))
            if p > 0.64 and grow > 0.99:
                fall = (p - 0.64) * d["period"]
                yy = d["y"] + d["reach"] + 46 * fall * fall
                fade = 1 - smooth(yy, self.limit * 0.96, self.limit * 1.14)
                if fade > 0:
                    r = d["w"] * 1.15
                    tail = np.clip(r * np.clip(1 - (yy - Y) / 5, 0, 1) + 0.5 - np.abs(X - x), 0, 1) * (Y <= yy) * (Y > yy - 5)
                    ball = np.clip(r + 0.5 - np.hypot(X - x, Y - yy), 0, 1)
                    f[:, xs] = np.maximum(f[:, xs], np.maximum(ball, tail) * fade)
        return f

    def render(self, t, grow=1.0):
        """Уровни палитры 0..TOP по полублокам."""
        f = self.field(t, grow)
        soft = blur(f, 1.3)
        gy, gx = np.gradient(soft)
        # Объём: свет сверху слева, мокрый блик, тёмный край снизу справа.
        shade = 0.60 + 1.20 * (gx * 0.45 + gy)
        roll = int(t * 9) % (self.H * 2)
        part = (t * 9) % 1
        flow = self.noise[(np.arange(self.H) - roll) % (self.H * 4)] * (1 - part) + self.noise[(np.arange(self.H) - roll - 1) % (self.H * 4)] * part
        shade += 0.055 * flow
        shade += 0.10 * (1 - (self.Y - self.top) / max(self.bottom - self.top, 1)).clip(-0.6, 1)
        spec = smooth(gx * 0.5 + gy, 0.16, 0.34) * smooth(flow, -0.4, 1.4)
        v = np.clip(shade, 0.20, 0.94) * 9
        v = np.where(spec > 0.25, np.maximum(v, 9 + spec * 2), v)
        glow = self.halo * (1.9 + 0.25 * np.sin(t * 1.7)) * grow + blur(f, 3.0) * 1.1
        out = np.where(f > 0.10, v * f + glow * (1 - f), np.clip(glow * 1.5, 0, 2.6))
        out = np.where(out < 3.5, out + self.dither, out)  # мягкий край свечения
        return np.clip(np.round(out), 0, TOP).astype(np.uint8)


def to_screen(levels):
    cells = np.empty((levels.shape[0] // 2, levels.shape[1]), CELL)
    cells["ch"] = ord(HALF)
    top, bot = levels[0::2].astype("<u2"), levels[1::2].astype("<u2")
    cells["attr"] = top | (bot << 4)
    return cells


def put(cells, x, y, text, fg, bg=0):
    if 0 <= y < cells.shape[0]:
        for c in text:
            if 0 <= x < cells.shape[1]:
                cells[y, x] = (ord(c), fg | bg << 4)
            x += 1


class Menu:
    def __init__(self, scr, items, esc):
        self.scr, self.items, self.esc = scr, items, esc
        self.sel, self.slide = 0, 0.0
        self.hinted, self.hint_at = None, 0.0    # у какого пункта подсказка и когда она появилась
        self.layout()

    def layout(self):
        self.cols, self.rows = self.scr.cols, self.scr.rows
        self.blood = blood_for(self.cols, self.rows)
        self.y0 = int(self.rows * 0.62)
        self.step = next((k for k in (3, 2) if self.y0 + len(self.items) * k + 4 < self.rows), 1)
        self.fit = max((self.rows - self.y0 - 4) // self.step, 1)
        self.width = max([len(n) * 2 for n, _, _ in self.items] + [36]) + 24

    def frame(self, t, grow=1.0, alpha=1.0):
        cells = to_screen(self.blood.render(t, grow))
        self.slide += (self.sel - self.slide) * 0.35
        first = min(max(self.sel - self.fit + 1, 0), max(len(self.items) - self.fit, 0))
        for row, i in enumerate(range(first, min(first + self.fit, len(self.items)))):
            name = " ".join(self.items[i][0].upper())
            y = self.y0 + row * self.step
            near = max(0.0, 1 - abs(i - self.slide))
            x = (self.cols - len(name)) // 2
            color = WHITE if near > 0.6 else TEXT if near > 0.2 else DIM
            if alpha < 0.7:
                color = DARK
            if alpha < 0.25:
                continue
            put(cells, x, y, fx.decode(name, alpha * 1.4 - 0.4 * row / len(self.items), t), color)
            if i == self.sel:
                beat = int(4 + 4 * near + 0.9 * np.sin(t * 4))
                bar = int((self.width - len(name)) / 2 * near)
                for k in range(bar):  # кровавые мазки по бокам, к краям тают
                    lv = max(int(beat * (1 - k / max(bar, 1))), 1)
                    put(cells, x - 3 - k, y, "─" if k else "►", lv)
                    put(cells, x + len(name) + 2 + k, y, "─" if k else "◄", lv)
        if alpha > 0.5:
            if self.hinted != self.sel:
                self.hinted, self.hint_at = self.sel, t
            hint = fx.decode(self.items[self.sel][1], (t - self.hint_at) * 4, t)
            y = min(self.y0 + self.fit * self.step, self.y0 + len(self.items) * self.step) + (1 if self.step < 3 else 0)
            put(cells, (self.cols - len(hint)) // 2, y, hint, 7)
            keys = "↑ ↓  " + _t("выбор", "select") + "     Enter  " + _t("войти", "open") + "     Esc  " + self.esc
            put(cells, (self.cols - len(keys)) // 2, self.rows - 2, keys, DARK)
        return cells

    def curtain(self, cells, k, t):
        """Кровь заливает экран сверху вниз, k = 0..1."""
        x = np.arange(self.cols)
        edge = np.sin(x * 0.11 + 1) * 5 + np.sin(x * 0.29 + t) * 3 + np.sin(x * 0.63) * 1.6
        line = (k * (self.rows * 2 + 30) - 14 + edge)[None, :]
        y = np.arange(self.rows * 2)[:, None]
        depth = line - y
        lv = np.where(depth > 0, np.clip(9 - depth * 0.16, 1, 9), 0)
        lv = np.where((depth > 0) & (depth < 1.5), 10, lv)
        lv = np.round(lv * (1 - smooth(k, 0.72, 1.0))).astype(np.uint8) if k > 0.72 else np.round(lv).astype(np.uint8)
        blood = to_screen(lv)
        cover = np.maximum(depth[0::2], depth[1::2]) > 0
        out = cells.copy()
        out[cover] = blood[cover]
        return out

    def run(self, seconds=None, keys=None):
        start = time.perf_counter()
        ease = start
        nxt = start
        self.stats = [0, 0, 0.0]
        while True:
            now = time.perf_counter()
            t = now - start
            if seconds and t > seconds:
                return None
            if (self.scr.cols, self.scr.rows) != (self.cols, self.rows):
                self.layout()
            a = time.perf_counter()
            intro = now - ease
            ok = self.scr.show(self.frame(t + 20, float(smooth(intro, 0.1, 2.2)), float(smooth(intro, 0.2, 1.0))), "")
            self.stats[0] += 1; self.stats[1] += ok; self.stats[2] = max(self.stats[2], time.perf_counter() - a)
            nxt = max(nxt + 1 / FPS, time.perf_counter() - 1 / FPS)
            time.sleep(max(nxt - time.perf_counter(), 0))
            while host.kbhit():
                c = host.getwch().lower()
                if c in ("\x00", "\xe0"):
                    c = {"H": "up", "P": "down", "G": "home", "O": "end"}.get(host.getwch(), "")
                if c in ("up", "w", "ц"):
                    self.sel = (self.sel - 1) % len(self.items)
                elif c in ("down", "s", "ы"):
                    self.sel = (self.sel + 1) % len(self.items)
                elif c == "home":
                    self.sel = 0
                elif c == "end":
                    self.sel = len(self.items) - 1
                elif c.isdigit() and c != "" and 0 < int(c) <= len(self.items):
                    self.sel = int(c) - 1
                elif c == "\r":
                    self.wipe(t)
                    return self.sel
                elif c in ("\x1b", "\x03"):
                    self.sel = len(self.items) - 1
                    self.wipe(t)
                    return self.sel

    def wipe(self, t):
        begin = time.perf_counter()
        while (k := (time.perf_counter() - begin) / 0.75) < 1:
            self.scr.show(self.curtain(self.frame(t + 20), k, t), "")
            time.sleep(1 / 60)
        self.scr.show(to_screen(np.zeros((self.rows * 2, self.cols), np.uint8)), "")


def enter(scr, name, action):
    """Вход в функцию: обычный экран в том же окне. Ошибка или Ctrl+C возвращают в меню."""
    scr.to_text(18)
    red, off = "\x1b[38;2;%d;%d;%dm" % INK[COLOR][8], "\x1b[0m"
    print(f"\n  {red}{TITLE}{off}  /  {name}\n  {red}{'─' * 40}{off}\n", flush=True)
    try:
        if callable(action):
            if action() == "back":
                scr.to_art()
                return
        else:
            subprocess.run(action)
    except KeyboardInterrupt:
        print("\n  " + _t("Остановлено", "Stopped"))
    except SystemExit:
        pass
    except Exception:
        traceback.print_exc()
    print(f"\n  {red}{'─' * 40}{off}\n  " + _t("Esc или Enter: вернуться в меню", "Esc or Enter: back to the menu"), flush=True)
    while host.kbhit():
        host.getwch()
    try:
        while host.getwch() not in ("\r", "\x1b", "\x03"):
            pass
    except KeyboardInterrupt:
        pass
    scr.to_art()


SCREEN = None


def replay_intro():
    SCREEN.to_art()
    play.play(HERE / "intro.gif", True, art_next=True)


def browse(scr, items, esc):
    """Меню до выхода из него. Последний пункт без действия закрывает меню, действие-список открывает подменю."""
    menu = Menu(scr, items, esc)
    while True:
        name, _, action = items[menu.run()]
        if action is None:
            return
        if isinstance(action, list) and isinstance(action[0], tuple):
            browse(scr, action + [(_t("Назад", "Back"), _t("в главное меню", "to the main menu"), None)], _t("назад", "back"))
        elif getattr(action, "art", False):
            action(scr)
        else:
            enter(scr, name, action)
        host.title(TITLE)


def ask_language(scr):
    """True, если язык выбран."""
    codes = ["ru", "en"]
    items = [("Русский", "выбери язык", "ru"), ("English", "choose a language", "en"), ("Выход / Exit", "", None)]
    n = Menu(scr, items, "выход / exit").run()
    if n < len(codes):
        lang.set_lang(codes[n])
    return n < len(codes)


def main():
    global SCREEN
    import functions
    play.ensure_console()
    if "--no-intro" not in sys.argv:
        play.intro(art_next=True)
    host.title(TITLE)
    SCREEN = scr = Screen(FONT_PX, PALETTE, limit=260)
    host.timer(True)
    try:
        if ask_language(scr):
            browse(scr, functions.build() + [(_t("Выход", "Exit"), _t("закрыть программу", "close the program"), None)], _t("выход", "exit"))
    except KeyboardInterrupt:
        pass
    finally:
        host.timer(False)
        scr.close()


if __name__ == "__main__":
    sys.modules["menu"] = sys.modules["__main__"]  # functions.py видит этот же модуль
    try:
        main()
    except Exception:   # без этого окно закрылось бы молча
        log = host.DATA / "error.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {host.version()}  Python {sys.version}\n\n{traceback.format_exc()}", "utf-8")
        host.alert(_t(f"Программа остановилась из-за ошибки.\nЖурнал: {log}", f"The program stopped because of an error.\nLog: {log}"), TITLE)
