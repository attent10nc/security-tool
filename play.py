"""Символьная анимация GIF в консоли. Запуск: play.bat [файл.gif]. Выход: Q, Esc или Ctrl+C. На Linux и macOS: security-tool.sh, security-tool.command.

Рядом с файл.gif может лежать файл.eye.json: [x, y, поворот] глаза для каждого кадра, он светится красным.
--intro: заставка по хронологии ниже, любая клавиша пропускает.

Программа в том же окне:  intro.bat my.exe  или в Python первой строкой:  import play; play.intro()
"""
import hashlib, json, os, sys, time, zipfile
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageFilter
import host
from grid import CELL, HALF, fit_cells
if host.WIN:
    from screen_win import Screen, ensure_console
else:
    from screen_unix import Screen, ensure_console

HERE = Path(__file__).resolve().parent
CACHE = host.DATA / "cache"   # папка программы может быть только для чтения
BUILD = 1               # увеличить, если меняется перевод картинки в символы: старый кэш станет негодным
CHARS = r""" .'`,:;-_~^!|/\()<>+=*icvxLTYJsozunrtfk7C1aeXZOQ0U#%&8BWM@$"""
MONO = ("DejaVuSansMono.ttf", "LiberationMono-Regular.ttf", "NotoSansMono-Regular.ttf", "UbuntuMono-R.ttf", "Menlo.ttc", "Monaco.ttf")
CW, CH = 8, 16          # сетка, на которой сравниваются формы символов
LEVELS = 16             # градаций серого: вся палитра консоли

# Хронология заставки, секунды
TEXT = "attention prod"
FADE_IN = 0.8           # проявление из черноты
FLICKER = 3.0           # до этого глаз горит ровно, потом чуть мерцает
TEXT_AT = 3.2           # появление надписи
FADE_AT = 5.2           # картинка гаснет, остаются глаз и надпись
BLACK_AT = 6.2          # гаснет всё
END = 7.0
TEXT_Y = 0.60           # высота надписи: 0.5 = середина экрана


# ---------- картинка в символы ----------

def system_font(size, *names):
    """Первый шрифт из списка, который есть на этом компьютере, иначе свой title.ttf."""
    folder = Path(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts")
    for file in [*(folder / n if host.WIN else n for n in names), HERE / "title.ttf"]:     # вне Windows Pillow сам ищет по папкам шрифтов
        try:
            return ImageFont.truetype(str(file), size)
        except OSError:
            pass
    return ImageFont.load_default(size)


def glyphs():
    font = system_font(14, "consola.ttf", "cour.ttf", *MONO)
    out = []
    for c in CHARS:
        im = Image.new("L", (CW, CH), 0)
        ImageDraw.Draw(im).text((0, 0), c, font=font, fill=255)
        out.append(np.asarray(im.filter(ImageFilter.GaussianBlur(0.7)), np.float32).ravel() / 255)
    return np.array(out)


def load(path):
    """Кадры (серые) и длительности. Кадры с чужой цветной полосой внизу отбрасываются."""
    frames, times = [], []
    with Image.open(path) as im:
        for i in range(getattr(im, "n_frames", 1)):
            im.seek(i)
            frames.append(im.convert("RGB"))
            times.append(max(im.info.get("duration", 0) or 100, 20) / 1000)

    def tint(f):
        a = np.asarray(f, np.int16)[-max(f.height // 20, 1):]
        return float(np.percentile(a.max(2) - a.min(2), 80))
    t = np.array([tint(f) for f in frames])
    keep = t <= np.median(t) + 25
    if keep.sum() >= 2:
        frames = [f for f, k in zip(frames, keep) if k]
        times = [x for x, k in zip(times, keep) if k]
    return [f.convert("L") for f in frames], times


def ink_side(w, h, seed):
    """Бок в манга-стиле, шов слева: (тёмная тушь, светлые пряди), обе 0..1. Рисуется с запасом под тряску."""
    rng = np.random.default_rng(seed)
    S, M = 3, 30
    dark, light = (Image.new("L", ((w + 2 * M) * S, (h + 2 * M) * S), 0) for _ in range(2))

    def stroke(layer, p, width, tone):
        t = np.linspace(0, 1, 700)[:, None]
        curve = (1 - t) ** 3 * p[0] + 3 * (1 - t) ** 2 * t * p[1] + 3 * (1 - t) * t ** 2 * p[2] + t ** 3 * p[3]
        d = ImageDraw.Draw(layer)
        for (x, y), k in zip((curve + M) * S, t[:, 0]):
            r = max(width * S * np.sin(np.pi * min(k * 0.93 + 0.05, 1)) ** 0.8 / 2, 0.4)
            d.ellipse([x - r, y - r, x + r, y + r], fill=int(tone))
    # Пряди дугами вокруг фигуры, как справа на исходном рисунке: низ у края экрана, верх загибается к шву.
    for n in range(30):
        x0 = rng.uniform(0.15, 1.25) * w
        y0 = h * rng.uniform(0.55, 1.15)
        rise = h * rng.uniform(0.35, 0.85)
        bend = w * rng.uniform(0.10, 0.75)
        p = np.array([[x0, y0], [x0 + w * rng.uniform(0.05, 0.35), y0 - rise * 0.4],
                      [x0 + w * rng.uniform(-0.1, 0.2), y0 - rise * 0.8], [x0 - bend, y0 - rise]])
        stroke(light if n % 8 == 0 else dark, p, rng.uniform(0.9, 5.5) * rng.uniform(0.4, 1), rng.uniform(90, 215))
    for _ in range(7):  # широкие мазки
        x0 = rng.uniform(0.25, 1.0) * w
        y0 = rng.uniform(0.15, 0.9) * h
        a = rng.uniform(-1.9, -1.2)
        step = rng.uniform(0.25, 0.5) * h
        d = np.array([np.cos(a), np.sin(a)]) * step
        p = np.array([[x0, y0], [x0 + d[0] * .4 + 6, y0 + d[1] * .3], [x0 + d[0] * .8 - 5, y0 + d[1] * .7], [x0 + d[0], y0 + d[1]]])
        stroke(dark, p, rng.uniform(5, 11), rng.uniform(70, 130))
    for _ in range(60):  # брызги
        x, y, r = rng.uniform(0.05, 1) * w, rng.uniform(0, 1) * h, rng.exponential(0.7) + 0.35
        c = [(x + M - r) * S, (y + M - r) * S, (x + M + r) * S, (y + M + r) * S]
        ImageDraw.Draw(dark).ellipse(c, fill=int(rng.uniform(120, 230)))
    return [np.asarray(i.resize((w + 2 * M, h + 2 * M), Image.LANCZOS), np.float32) / 255 for i in (dark, light)]


def widen(grays, eyes, aspect):
    """Дорисовывает бока до ширины экрана: фон продолжается от кадра, поверх тушь, всё двигается с тряской."""
    W, H = grays[0].size
    pad = (int(H * aspect + .5) - W) // 2
    if pad < 4:
        return grays, 0
    M = 30
    sides = [ink_side(pad, H, 5), ink_side(pad, H, 9)]
    dist = np.arange(pad, dtype=np.float32)[None, :] / pad          # 0 у шва, 1 у края экрана
    ramp = smooth(dist, 0.06, 0.60)
    out = []
    rng = np.random.default_rng(3)
    for n, g in enumerate(grays):
        a = np.asarray(g, np.float32)
        dx, dy = (np.array(eyes[n][:2]) - np.array(eyes[0][:2])) * 0.7 if eyes else (0, 0)
        sway = 2.2 * np.sin(2 * np.pi * n / len(grays))
        parts = []
        for k, (dark, light) in enumerate(sides):
            im = a if k else a[:, ::-1]                             # бок строится вправо, левый потом отражается
            # Отражение кадра, которое чем дальше от шва, тем сильнее размыто: тон продолжается без повторов рисунка.
            mirror = Image.fromarray(np.concatenate([im, im[:, ::-1]], 1).astype(np.uint8))
            layers = [np.asarray(mirror.filter(ImageFilter.GaussianBlur(s)), np.float32)[:, W:W + pad] for s in (0.8, 7, 24)]
            near, far = smooth(dist, 0.0, 0.10), smooth(dist, 0.08, 0.45)
            base = (layers[0] * (1 - near) + layers[1] * near) * (1 - far) + layers[2] * far
            sx, sy = int(round(M - (dx if k else -dx) - sway)), int(round(M - dy))
            sx, sy = min(max(sx, 0), 2 * M), min(max(sy, 0), 2 * M)
            d, l = dark[sy:sy + H, sx:sx + pad], light[sy:sy + H, sx:sx + pad]
            base = base * (1 - 0.72 * d * ramp) + (235 - base) * 0.25 * l * ramp * (base / 255 + 0.1)
            base += rng.normal(0, 4.0, base.shape)                  # зерно, как у исходника
            base *= 1 - 0.88 * smooth(dist, 0.10, 1.05)             # к краю экрана уходит в темноту
            parts.append(base if k else base[:, ::-1])
        out.append(Image.fromarray(np.clip(np.concatenate([parts[0], a, parts[1]], 1), 0, 255).astype(np.uint8)))
    return out, pad


def convert(gray_im, cols, rows, G, lo, hi):
    """(символ, серое символа, серое фона) по клеткам и яркость по полублокам, всё 0..1."""
    im = gray_im.resize((cols * CW, rows * CH), Image.LANCZOS).filter(ImageFilter.UnsharpMask(6, 120, 2))
    a = np.clip((np.asarray(im, np.float32) - lo) / (hi - lo), 0, 1) ** 1.15
    half = a.reshape(rows * 2, CH // 2, cols, CW).mean((1, 3))
    cells = a.reshape(rows, CH, cols, CW).transpose(0, 2, 1, 3).reshape(-1, CH * CW)
    # Символ = форма клетки, плюс отдельно совпадение общей яркости.
    mean = cells.mean(1)
    cover = G.mean(1) / G.mean(1).max()
    norm = np.sqrt((G * G).sum(1)) + 1e-3
    shape = (cells @ G.T) / norm / (np.sqrt((cells ** 2).sum(1, keepdims=True)) + 1e-3)
    score = shape * 0.55 - np.abs(mean[:, None] - cover[None])
    score[:, 0] = -np.abs(mean)
    idx = np.where(mean < 0.035, 0, score.argmax(1))
    fg = np.where(mean < 0.035, 0, 0.22 + 0.78 * mean)
    bg = np.clip(mean - 0.04, 0, 1) * 0.66
    return [x.reshape(rows, cols) for x in (idx, fg, bg)] + [half]


def build_stamp(path, eyes):
    """Метка кэша по содержимому, а не по времени файла: после копирования на другой компьютер она та же."""
    return f"{BUILD}-{hashlib.sha1(path.read_bytes() + json.dumps(eyes).encode()).hexdigest()}"


def build(path, cols, rows, eyes, on=None):
    """Кадры и длительности. Результат кэшируется, поэтому второй запуск мгновенный. on(доля) показывает ход первого."""
    path = Path(path)
    stamp = build_stamp(path, eyes)
    name = f"{path.stem}.{cols}x{rows}.npz"
    for cache in (path.with_name(name), CACHE / name):
        try:
            with np.load(cache) as z:
                if str(z["stamp"]) == stamp:
                    return [z[k] for k in ("idx", "fg", "bg", "half")], z["times"].tolist(), tuple(z["size"]), int(z["pad"])
        except (OSError, ValueError, KeyError, EOFError, zipfile.BadZipFile):
            pass
    grays, times = load(path)
    px = np.concatenate([np.asarray(g).ravel()[::17] for g in grays])
    lo, hi = np.percentile(px, [6, 99])
    grays, pad = widen(grays, eyes if len(eyes) == len(grays) else [], cols / rows / 2)
    G = glyphs()
    done = []
    for g in grays:
        done.append(convert(g, cols, rows, G, float(lo), float(max(hi, lo + 1))))
        if on:
            on(len(done) / len(grays))
    idx, fg, bg, half = (np.array(x) for x in zip(*done))
    data = [idx.astype(np.uint8), fg.astype(np.float16), bg.astype(np.float16), half.astype(np.float16)]
    try:    # без кэша программа просто чуть дольше запускается
        CACHE.mkdir(parents=True, exist_ok=True)
        part = CACHE / f"{name}.{os.getpid()}.part.npz"
        np.savez_compressed(part, idx=data[0], fg=data[1], bg=data[2], half=data[3], times=np.array(times),
                            size=np.array(grays[0].size), pad=np.array(pad), stamp=np.array(stamp))
        os.replace(part, CACHE / name)
    except OSError:
        pass
    return data, times, grays[0].size, pad


# ---------- сцена ----------

CODES = np.array([ord(c) for c in CHARS], "<u2")


def smooth(x, a, b):
    t = np.clip((x - a) / (b - a), 0, 1)
    return t * t * (3 - 2 * t)


def levels(v):
    return np.clip(v * (LEVELS - 1) + .5, 0, LEVELS - 1).astype("<u2")


def flicker(t):
    """Яркость глаза: ровно, потом лёгкое неровное мерцание."""
    if t < FLICKER:
        return 1.0
    s = np.sin(t * 19) * 0.5 + np.sin(t * 31 + 1) * 0.3 + np.sin(t * 7.3) * 0.2
    return float(0.80 + 0.20 * s) * min(1, 1 - 0.1 * smooth(t, FLICKER, FLICKER + 0.4))


def eye_patch(frame, eye, size, power, dim, ox, oy):
    """Полноцветная заплатка вокруг глаза: VT-строка. Рисунок остаётся, на него только ложится свет."""
    idx, fg, bg, half = frame
    rows, cols = idx.shape
    W, H = size
    ex, ey, rot = eye
    sx, sy = cols / W, rows / H
    reach = 34
    c0, c1 = max(int((ex - reach) * sx), 0), min(int((ex + reach) * sx) + 1, cols)
    r0, r1 = max(int((ey - reach * .8) * sy), 0), min(int((ey + reach * .8) * sy) + 1, rows)
    X, Y = np.meshgrid((np.arange(c0, c1) + .5) / sx - ex, (np.arange(r0 * 2, r1 * 2) + .5) / sy / 2 - ey)
    a = np.radians(22 - rot)  # глаз нарисован с наклоном
    u, v = X * np.cos(a) + Y * np.sin(a), -X * np.sin(a) + Y * np.cos(a)
    r = np.hypot(u, v * 1.1)
    art = half[r0 * 2:r1 * 2, c0:c1].astype(np.float32)

    # Свет на рисунке: у глаза заметный, к краю исчезает без границы.
    halo = (0.62 * np.exp(-((u / 9) ** 2 + (v / 7) ** 2)) + 0.26 * np.exp(-((u / 18) ** 2 + (v / 14) ** 2))) * power
    air = 0.10 * np.exp(-((u / 11) ** 2 + (v / 8) ** 2)) * power          # свечение воздуха, видно и на чёрном
    ray = 0.20 * np.exp(-(v / 0.9) ** 2) * np.exp(-(u / 9) ** 2) * power  # тонкий блик вдоль разреза

    def lit(g, h, e):
        g = g * dim
        red = np.clip(g * (1 + 0.15 * h) + e, 0, 1)
        rest = g * (1 - np.clip(h * 1.25, 0, 0.96))
        return np.stack([red, rest + e * 0.10, rest + e * 0.10], -1)

    # Радужка внутри нарисованного разреза: ресницы и веко остаются чёрными линиями.
    lid = 4.0 * np.clip(1 - (u / 9.5) ** 2, 0, None)
    opening = smooth(lid - np.abs(v), -0.6, 0.9) * (np.abs(u) < 9.5)
    iris = smooth(4.4 - r, -0.8, 1.2)
    glow = opening * iris * (0.55 + 0.45 * np.exp(-((r - 2.6) / 1.4) ** 2)) * (0.55 + 0.45 * smooth(art, 0.05, 0.5))
    hot = opening * np.exp(-(r / 1.15) ** 2)
    white = opening * (1 - iris) * 0.16
    e = np.clip(np.maximum(glow, white) * power, 0, 1)
    pix = lit(art, np.maximum(halo, opening * 0.95 * min(power * 1.2, 1)), air + ray)
    pix[..., 0] = np.maximum(pix[..., 0], e)
    pix[..., 1] = np.maximum(pix[..., 1], e ** 2.2 * 0.16)
    pix[..., 2] = np.maximum(pix[..., 2], e ** 2.2 * 0.13)
    pix += (hot * power)[..., None] * np.array([0.3, 0.62, 0.5])
    pix = (np.clip(pix, 0, 1) * 255 + .5).astype(int)

    h2 = (halo[0::2] + halo[1::2]) / 2
    e2 = (air + ray)[0::2] / 2 + (air + ray)[1::2] / 2
    F = (np.clip(lit(fg[r0:r1, c0:c1].astype(np.float32), h2, e2), 0, 1) * 255 + .5).astype(int)
    B = (np.clip(lit(bg[r0:r1, c0:c1].astype(np.float32), h2, e2), 0, 1) * 255 + .5).astype(int)
    solid = np.maximum(opening[0::2], opening[1::2]) > 0.25
    touch = (h2 + e2 > 0.012) | solid
    out = []
    for y in range(r1 - r0):
        xs = np.flatnonzero(touch[y])
        if not len(xs):
            continue
        out.append(f"\x1b[{oy + r0 + y + 1};{ox + c0 + xs[0] + 1}H")
        for x in range(xs[0], xs[-1] + 1):
            f, b = (pix[y * 2, x], pix[y * 2 + 1, x]) if solid[y, x] else (F[y, x], B[y, x])
            c = HALF if solid[y, x] else CHARS[idx[r0 + y, c0 + x]]
            out.append(f"\x1b[38;2;{f[0]};{f[1]};{f[2]};48;2;{b[0]};{b[1]};{b[2]}m{c}")
    return "".join(out)


class Text:
    """Сглаженная надпись: буквы проявляются по очереди, под ними мягкая тень."""

    def __init__(self, tc, tr):
        font = system_font(max(int(tc * 0.052), 10), "bahnschrift.ttf", "segoeui.ttf", "arial.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf",
                           "NotoSans-Regular.ttf", "Helvetica.ttc")
        gap = font.size * 0.30
        x = (tc - sum(font.getlength(c) + gap for c in TEXT) + gap) / 2
        self.letters, soft = [], Image.new("L", (tc, tr * 2), 0)
        for c in TEXT:
            im = Image.new("L", (tc, tr * 2), 0)
            for layer in (im, soft):
                ImageDraw.Draw(layer).text((x, tr * 2 * TEXT_Y), c, font=font, fill=255, anchor="lm")
            x += font.getlength(c) + gap
            self.letters.append(np.asarray(im, np.float32) / 255)
        wide = soft.filter(ImageFilter.MaxFilter(5)).filter(ImageFilter.GaussianBlur(font.size * 0.22))
        self.shade = np.clip(np.asarray(wide, np.float32) / 255 * 1.5, 0, 0.85)
        ys = np.flatnonzero(self.shade.max(1) > 0.04)
        self.r0, self.r1 = ys[0] // 2, ys[-1] // 2 + 1
        cut = slice(self.r0 * 2, self.r1 * 2)
        self.letters = [m[cut] for m in self.letters]
        self.shade = self.shade[cut]

    def paint(self, screen, under, t):
        seen = [smooth(t - i * 0.055, 0, 0.45) for i in range(len(self.letters))]
        ink = sum(m * s for m, s in zip(self.letters, seen))
        dark = self.shade * smooth(t, 0, 0.6)
        part = screen[self.r0:self.r1]
        # Тень: символы рисунка остаются и темнеют. Сами буквы: сглаженные полублоки.
        k = 1 - (dark[0::2] + dark[1::2]) / 2
        at = part["attr"]
        part["attr"] = levels((at & 15) / (LEVELS - 1) * k) | (levels((at >> 4) / (LEVELS - 1) * k) << 4)
        v = np.maximum(under[self.r0 * 2:self.r1 * 2] * (1 - dark) * 0.7, ink)
        lv = levels(v)
        mask = (ink[0::2] > 0.06) | (ink[1::2] > 0.06)
        part["ch"][mask] = ord(HALF)
        part["attr"][mask] = (lv[0::2] | (lv[1::2] << 4))[mask]


class Scene:
    def __init__(self, path, tc, tr, intro, on=None):
        with Image.open(path) as im:
            ratio = im.width / im.height * 2
        rows = min(tr, int(tc / ratio)); cols = tc      # по высоте как есть, бока дорисованы на всю ширину
        eye_file = Path(path).with_suffix(".eye.json")
        eyes = json.loads(eye_file.read_text()) if eye_file.exists() else []
        self.data, times, self.size, pad = build(path, cols, rows, eyes, on)
        self.cum = np.cumsum(times)
        self.tc, self.tr, self.rows, self.cols = tc, tr, rows, cols
        self.oy, self.ox = (tr - rows) // 2, (tc - cols) // 2
        self.eyes = [[x + pad, y, r] for x, y, r in eyes] if len(eyes) == len(times) else []
        self.intro = intro
        self.text = Text(tc, tr) if intro else None

    def render(self, t):
        """Экран в серых CHAR_INFO и полноцветная заплатка глаза."""
        i = min(int(np.searchsorted(self.cum, t % self.cum[-1], "right")), len(self.cum) - 1)
        frame = [d[i] for d in self.data]
        dim = power = 1.0
        if self.intro:
            dim = float(smooth(t, 0.15, FADE_IN) * (1 - smooth(t, FADE_AT, FADE_AT + 0.9)))
            power = flicker(t) * float(smooth(t, 0, 0.5) * (1 - smooth(t, BLACK_AT, END - 0.25)))
        idx, fg, bg, half = frame
        screen = np.zeros((self.tr, self.tc), CELL)
        screen["ch"] = 32
        part = screen[self.oy:self.oy + self.rows, self.ox:self.ox + self.cols]
        part["ch"] = CODES[idx]
        part["attr"] = levels(fg.astype(np.float32) * dim) | (levels(bg.astype(np.float32) * dim) << 4)
        if self.intro and t >= TEXT_AT:
            under = np.zeros((self.tr * 2, self.tc), np.float32)
            under[self.oy * 2:(self.oy + self.rows) * 2, self.ox:self.ox + self.cols] = half * dim
            self.text.paint(screen, under, t - TEXT_AT)
            if t > BLACK_AT:
                k = 1 - smooth(t, BLACK_AT, END - 0.25)
                at = screen["attr"]
                screen["attr"] = ((at & 15) * k).astype("<u2") | (((at >> 4) * k).astype("<u2") << 4)
        vt = ""
        if self.eyes and power > 0.01:
            vt = eye_patch(frame, self.eyes[i], self.size, power, dim, self.ox, self.oy)
        return screen, vt


def intro(path=HERE / "intro.gif", art_next=False):
    """Заставка в начале Python-программы. Из Windows Terminal программа перезапускается в обычной консоли."""
    ensure_console()
    play(path, True, art_next=art_next)


def play(path, intro=False, seconds=None, art_next=False):
    path = Path(path)
    if not path.exists():
        sys.exit(f"Нет файла: {path}")
    limit = seconds or (END if intro else None)
    host.title(TEXT)
    scr = Screen()
    stats = ""
    host.timer(True)
    try:
        t0 = time.perf_counter()

        def loading(part):      # только первый запуск при таком размере экрана
            cells = np.zeros((scr.rows, scr.cols), CELL)
            cells["ch"] = 32
            width = min(60, scr.cols - 4)
            x = (scr.cols - width) // 2
            cells["ch"][scr.rows // 2, x:x + width] = ord("─")
            cells["ch"][scr.rows // 2, x:x + round(width * part)] = ord("═")
            cells["attr"][scr.rows // 2, x:x + width] = 5
            cells["attr"][scr.rows // 2, x:x + round(width * part)] = 11
            scr.show(cells, "")
        scene = Scene(path, scr.cols, scr.rows, intro, loading)
        prep = time.perf_counter() - t0
        shown = ok = 0
        worst = 0.0
        start = nxt = time.perf_counter()
        while True:
            t = time.perf_counter() - start
            if limit is not None and t >= limit:
                break
            a = time.perf_counter()
            ok += scr.show(*scene.render(t)); shown += 1
            worst = max(worst, time.perf_counter() - a)
            nxt = max(nxt + 1 / 30, time.perf_counter() - 1 / 30)
            time.sleep(max(nxt - time.perf_counter(), 0))
            if host.kbhit():
                key = host.getwch().lower()
                if (intro and t > 0.5) or key in ("q", "\x1b", "\x03"):
                    break
        stats = (f"term {scr.cols}x{scr.rows} img {scene.cols}x{scene.rows} at {scene.ox},{scene.oy} prep {prep:.2f}s "
                 f"draws/s {shown / (time.perf_counter() - start):.1f} drawn {ok}/{shown} worst {worst * 1000:.0f} ms")
    except KeyboardInterrupt:
        pass
    finally:
        scr.close(text=not art_next)
        host.timer(False)
        if seconds:
            (HERE / "test.log").write_text(stats)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    seconds = next((float(a[10:]) for a in sys.argv if a.startswith("--seconds=")), None)
    play(Path(args[0]) if args else HERE / "intro.gif", "--intro" in sys.argv, seconds)


if __name__ == "__main__":
    main()
