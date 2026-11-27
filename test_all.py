"""Проверки без изменения системы: таблицы, разбор скриптов, экраны, очистка на временной папке.

python -X utf8 test_all.py [папка для картинок экранов]
"""
import collections, os, pathlib, re, struct, subprocess, sys, tempfile, time
import numpy as np
from PIL import Image, ImageDraw, ImageFont
import json
import admin, clean, functions, fx, host, lang, menu, net, pack, photo, play, scan, tweaks, tweaks_unix

SID, RUN = "S-1-5-21-1-2-3-1001", "0" * 32
OUT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else None
CYR = re.compile("[а-яА-Я]")


def test_tables():
    ops = [op for g in tweaks.GROUPS.values() for op in g[4]]
    keys = [tuple(s.lower() for s in (op[1:4] if op[0] == "reg" else op)) for op in ops]
    assert not [k for k, n in collections.Counter(keys).items() if n > 1], "одна настройка в двух местах"
    engine = (admin.HERE / "engine.ps1").read_text("utf-8")
    wanted = {m for c in scan.CHECKS for m in re.findall("твик «([^»]+)»", c[3][0])}
    assert wanted <= {g[0][0] for g in tweaks.GROUPS.values()}, wanted
    for op in ops:
        assert op[0] in ("reg", "svc", "task", "hosts", "ps")
        if op[0] == "reg":
            assert op[1] in ("HKLM", "HKCU") and op[2][0] != "\\" and op[2][-1] != "\\"
        if op[0] == "ps":
            assert f"function {op[1]} " in engine
    assert tweaks.MANUAL <= set(tweaks.GROUPS) and len(tweaks.TRACKERS) == len(set(tweaks.TRACKERS))
    for op in ops:
        if op[0] == "reg" and op[4] == "DWord":
            assert 0 <= op[5] < 2**31, op
    for d in tweaks.TRACKERS:
        assert re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d) and not re.search(r"microsoft|msn|bing|live\.com|windows", d), d
    for bad in ("S-1-5'; calc", ""):
        try:
            tweaks.build_apply(["ads"], bad, RUN)
        except ValueError:
            continue
        raise AssertionError("принят плохой SID")


def test_unix_tables():     # таблицы Linux и macOS собираются на любой системе
    engine = (admin.HERE / "engine_unix.py").read_text("utf-8")
    known = set(re.findall(r'"(\w+)": (?:put|cmd)_\w+', engine))
    for groups in (tweaks_unix.linux(), tweaks_unix.macos()):
        assert tweaks_unix.MANUAL <= set(groups)
        ops = [op for g in groups.values() for op in g[4]]
        assert {op[0] for op in ops} <= known, {op[0] for op in ops} - known
        json.dumps(ops)
        keys = [op[:2] if op[0] in ("sysctl", "hosts", "dns") else op[:4] if op[0] in ("gset", "kde", "def") else op[:3] if op[0] in ("svc", "kv") else op[:2] for op in ops]
        assert len(keys) == len(set(keys)), [k for k, n in collections.Counter(keys).items() if n > 1]
        for name, hint, what, risk, _ in groups.values():
            assert all(len(pair) == 2 for pair in (name, hint, *what, *risk))
    for b in tweaks_unix.ETC:
        for g in ("internet", "browser", "telemetry"):
            got = tweaks_unix.chromium(b, g)
            assert got and all(isinstance(v, (bool, int, str)) for v in got.values())
    chrome = tweaks_unix.chromium("Chrome", "internet")
    assert chrome["BlockThirdPartyCookies"] is True and chrome["NetworkPredictionOptions"] == 2 and chrome["SearchSuggestEnabled"] is False
    assert tweaks_unix.firefox("internet")["Cookies"]["Behavior"] and tweaks_unix.firefox("browser")["Preferences"]
    compile(engine, "engine", "exec")


def test_powershell_syntax():   # только разбор, без запуска
    aliases = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-Alias).Name"], capture_output=True, text=True).stdout.lower().split()
    names = re.findall(r"^function ([\w-]+)", (admin.HERE / "engine.ps1").read_text("utf-8"), re.M)
    assert len(names) > 20 and not set(n.lower() for n in names) & set(aliases)
    for script in (tweaks.build_apply(list(tweaks.GROUPS), SID, RUN), tweaks.build_undo(list(tweaks.GROUPS), SID, RUN),
                   clean.build_system(SID, RUN), scan.COLLECT_PS, scan.TLS_PS):
        assert len(script) > 50
        with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8-sig") as f:
            f.write(script)
        cmd = ("$e=$null;[void][Management.Automation.Language.Parser]::ParseFile('" + f.name
               + "',[ref]$null,[ref]$e);$e|%{ \"$($_.Extent.StartLineNumber) $_\" }")
        out = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, errors="replace").stdout
        os.remove(f.name)
        assert not out.strip(), out


class FakeScreen:
    cols, rows = 240, 90


def text_of(cells):
    return "\n".join("".join(map(chr, row)) for row in cells["ch"])


def save(cells, name):
    if not OUT:
        return
    rows, cols = cells.shape
    pal = np.array(menu.PALETTE, np.uint8)
    im = Image.new("RGB", (cols * 8, rows * 16))
    dr, font = ImageDraw.Draw(im), ImageFont.truetype("consola.ttf", 15)
    for y in range(rows):
        for x in range(cols):
            ch, at = chr(cells["ch"][y, x]), int(cells["attr"][y, x])
            fg, bg = tuple(map(int, pal[at & 15])), tuple(map(int, pal[at >> 4 & 15]))
            dr.rectangle([x * 8, y * 16, x * 8 + 7, y * 16 + 15], fill=bg)
            if ch == menu.HALF:
                dr.rectangle([x * 8, y * 16, x * 8 + 7, y * 16 + 7], fill=fg)
            elif ch != " ":
                dr.text((x * 8, y * 16), ch, font=font, fill=fg)
    im.save(OUT / (name + ".png"))


def test_menus():
    for code in ("ru", "en"):
        lang.set_lang(code)
        for name, items in (("main", functions.build()), ("tweaks", tweaks.section()), ("clean", clean.section())):
            for cols, rows in ((170, 48), (240, 67), (240, 90)):
                FakeScreen.cols, FakeScreen.rows = cols, rows
                m = menu.Menu(FakeScreen, items + [("Z", "z", None)], "esc")
                cells = m.frame(30.0)
                text = text_of(cells)
                shown = [n for n, _, _ in m.items[:m.fit] if " ".join(n.upper()) in text]
                assert len(shown) == min(m.fit, len(m.items)), (name, rows, shown)
                assert code == "ru" or not CYR.search(text), text
            save(cells, f"{name}_{code}")


class FakeFacts(scan.Facts):
    sys = {"alias": "wg0", "desc": "WireGuard Tunnel", "hw": False, "dns": ["9.9.9.9"], "doh": ["9.9.9.9"], "firewall": 0, "profiles": ["Public"],
           "diag": "Stopped", "bitlocker": 1, "media": "802.3", "guid": "{x}"}
    ip = {"ip": "203.0.113.7", "country": "Netherlands", "org": "Example VPN", "asn": 1, "tz": "Europe/Amsterdam"}
    ip6, resolvers, tls, tor = {}, [{"org": "Example VPN", "asn": 1}], "CN=WE1, O=Google Trust Services, C=US", False
    browsers, stun, real, ip_ru, rep, ptr = {}, "203.0.113.7", {}, "203.0.113.7", {"is_vpn": True}, ""
    hijack, open_trackers, processes, waiting = False, [], {"explorer.exe"}, [("system", 445)]
    exits, dns_beside, open_proxy, clock = {"ipify": "203.0.113.7"}, [], [], 0.1


class Exposed(FakeFacts):
    sys = FakeFacts.sys | {"alias": "Ethernet", "desc": "Realtek", "hw": True, "dns": ["192.0.2.1"], "doh": [], "diag": "Running", "firewall": 1}
    ip, resolvers = FakeFacts.ip | {"org": "Home ISP", "asn": 2}, [{"org": "Home ISP", "asn": 2}]
    ptr, hijack, open_trackers, processes = "host-7.example.net", True, list(scan.TRACKER_SAMPLE), {"anydesk.exe"}


class Leaky(FakeFacts):     # VPN включён, но настоящий адрес всё равно виден
    real, stun, ip_ru = {"ip": "198.51.100.9", "org": "Home ISP", "asn": 2}, "198.51.100.9", "198.51.100.9"
    resolvers = [{"org": "Home ISP", "asn": 2}]
    exits, dns_beside, open_proxy, clock = {"ipify": "198.51.100.9"}, ["192.168.1.1"], ["SOCKS 10808"], -7.0
    sys = FakeFacts.sys | {"routes": ["8.8.8.0/24", "192.168.5.0/24"], "nets": ["5.5.5.5/24"], "phys6": ["2001:db8::1"], "mtu": 1420}


class Offline(scan.Facts):
    sys, ip, ip6, resolvers, tls, tor, browsers = {}, {}, {}, [], "", False, {}
    stun, real, ip_ru, rep, ptr, hijack, open_trackers, processes, waiting = "", {}, "", {}, "", None, [], set(), None
    exits, dns_beside, open_proxy, clock = {}, [], [], None


def test_scan():
    assert scan.percent([("net", 1, 1), ("net", 3, 0), ("sys", 9, None)]) == 25 and scan.percent([]) == 0
    score = {}
    for cls in (Offline, Exposed, Leaky, FakeFacts):
        for code in ("ru", "en"):
            lang.set_lang(code)
            w = scan.Worker(cls())
            w.run()
            assert w.done and len(w.out) == len(scan.CHECKS) and w.progress() == 1
            score[cls] = scan.percent([(g, wt, s) for g, wt, s, _, _ in w.out], "net")
            FakeScreen.cols, FakeScreen.rows = 240, 90
            v = scan.View(FakeScreen)
            save(v.scanning(w, 3.3, 0.62), f"scan_{code}")
            cells, _ = v.result(w, 9.0, 0)
            save(cells, f"result_{cls.__name__}_{code}")
            assert code == "ru" or not CYR.search(text_of(cells)), text_of(cells)
            assert len(w.dossier) > 10
            cells = v.paper(w, 9.0)
            save(cells, f"dossier_{cls.__name__}_{code}")
            assert code == "ru" or not CYR.search(text_of(cells)), text_of(cells)
    lang.set_lang("en")
    facts = {cls: {label: seen for label, _, seen in scan.dossier(cls())} for cls in (Exposed, Leaky, FakeFacts)}
    assert facts[Exposed]["Real IP"] and facts[Leaky]["Real IP"] and facts[FakeFacts]["Real IP"] is False, facts
    for check in (scan.c_stun, scan.c_kill, scan.c_split, scan.c_resolver, scan.c_routes, scan.c_homenet, scan.c_open_proxy, scan.c_clock):
        assert check(Leaky())[0] == 0 and check(FakeFacts())[0] == 1, check
    assert score[FakeFacts] > score[Leaky]
    assert score[FakeFacts] > score[Exposed] + 25, score
    for cols, rows in ((120, 30), (170, 48)):
        FakeScreen.cols, FakeScreen.rows = cols, rows
        v = scan.View(FakeScreen)
        v.scanning(w, 3.3, 0.62)
        save(v.result(w, 9.0, 99)[0], f"result_{cols}")
    FakeScreen.cols, FakeScreen.rows = 320, 100
    v = scan.View(FakeScreen)
    a = time.perf_counter()
    for k in range(20):
        v.scanning(w, 3 + k / 30, 0.6)
    print(f"кадр проверки {(time.perf_counter() - a) * 50:.0f} мс")


def test_probes():
    tid = bytes(range(12))
    attr = struct.pack(">HHBBHI", 0x20, 8, 0, 1, 0, 0xCB007107 ^ 0x2112A442)
    data = struct.pack(">HHI", 0x101, len(attr), 0x2112A442) + tid + attr
    assert scan.stun_parse(data, tid) == "203.0.113.7"
    assert not scan.stun_parse(data, bytes(12)) and not scan.stun_parse(data[:22], tid) and not scan.stun_parse(b"", tid)
    assert scan.dns_question("a.bc", 7) == b"\0\7\1\0\0\1\0\0\0\0\0\0\1a\2bc\0\0\1\0\1"
    stamp = lambda sec: struct.pack(">II", int(sec) + 2208988800, int(sec % 1 * 2 ** 32))
    reply = bytes(32) + stamp(1000.5) + stamp(1000.5)
    assert abs(scan.ntp_offset(reply, 998.0, 998.0) - 2.5) < 0.01
    assert scan.local_net("192.168.0.0/16") and scan.local_net("100.64.3.0/24") and not scan.local_net("8.8.8.0/24")
    bad = [(g, w, 0.0, n, "") for g, w, n, _, _ in scan.CHECKS]
    good = [(g, w, 1.0, n, "") for g, w, n, _, _ in scan.CHECKS]
    assert {"internet", "leaks", "browser", "crypto"} <= set(scan.repairs(bad)) and not scan.repairs(good)
    assert not set(scan.repairs(bad)) & tweaks.MANUAL
    assert scan.mask("anna@example.com") == "a***@example.com" and scan.fewer(0, 5) == 1 and scan.fewer(9, 5) == 0 and scan.fewer(-3, 5) == 1


def test_fx():
    assert fx.decode("a b", 1, 3) == "a b" and fx.decode("a b", 0, 3)[1] == " " and len(fx.decode("привет", 0.5, 3)) == 6
    for shape in ((10, 20), (40, 120), (63, 240)):      # кадр чужого размера обрезается или дополняется, а не падает
        assert play.fit_cells(np.zeros(shape, play.CELL), 30, 100).shape == (30, 100)
    lang.set_lang("ru")
    for cols, rows in ((100, 30), (240, 63)):
        finger, rain = fx.Finger(menu, cols, rows), fx.Rain(cols, rows)
        job = fx.Job(None, 2)
        for name, n in (("Реклама", 10), ("Реклама", 40), ("Следы", 20)):
            job.on(name, n, 40)
        assert job.part() == 0.75
        for k, p in enumerate((0.0, 0.35, 0.7, 1.0)):
            cells, _ = fx.frame(menu, finger, rain, job, "Всё сразу", False, 5.0, p, None, 0)
            save(cells, f"finger_{cols}_{k}")
        for job.result in ((True, [], []), (True, ["ошибка"] * 40, []), (False, ["отказ"], [])):
            cells, offset = fx.frame(menu, finger, rain, job, "Всё сразу", False, 9.0, 1.0, 3.0, 99)
            save(cells, f"done_{cols}_{len(job.result[1])}")
    a = time.perf_counter()
    for k in range(20):
        finger.render(k / 30, k / 20)
    print(f"кадр отпечатка {(time.perf_counter() - a) * 50:.0f} мс")


def test_net():
    raw = (struct.pack("<I", 2) + struct.pack("<I4sI4sII", 5, bytes(4), 0, bytes((8, 8, 8, 8)), 0xBB01, 42)
           + struct.pack("<I4sI4sII", 2, bytes(4), 0, bytes(4), 0, 1))
    assert net.parse(raw, 2) == [(42, "8.8.8.8", 443)]
    raw = struct.pack("<I", 1) + struct.pack("<16sII16sIIII", bytes(16), 0, 0, bytes.fromhex("26064700") + bytes(11) + b"\x11", 0, 0xBB01, 5, 7)
    assert net.parse(raw, 23) == [(7, "2606:4700::11", 443)]
    assert not net.outside("192.168.1.1") and not net.outside("::1") and not net.outside("::ffff:10.0.0.1") and net.outside("1.1.1.1")
    net.connections()
    listen = struct.pack("<I", 1) + struct.pack("<I4sI4sII", 2, bytes(4), 0xBD01, bytes(4), 0, 4)
    assert [(s, pid, str(a), port) for s, pid, a, port, _, _ in net.entries(listen, 2)] == [(2, 4, "0.0.0.0", 445)]
    seen = {(os.getpid(), "1.1.1.1", 443): [0, None], (4, "8.8.8.8", 443): [8, None], (4, "9.9.9.9", 80): [5, 9]}
    cells, _ = net.frame(menu, 240, 60, seen, net.Names(), 9.5, 0)
    assert "1.1.1.1:443" in text_of(cells)
    save(cells, "net")


def test_clean():
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
        d, outside = pathlib.Path(d), pathlib.Path(outside)
        (d / "a" / "b").mkdir(parents=True)
        (d / "keepme").mkdir()
        (outside / "precious.txt").write_text("x")
        old = time.time() - 9 * 86400
        for p in (d / "a" / "b" / "old.tmp", d / "keepme" / "old.tmp", d / "ro.tmp", d / "busy.tmp", d / "new.tmp", outside / "precious.txt"):
            p.write_text("12345")
            if p.name != "new.tmp":
                os.utime(p, (old, old))
        os.chmod(d / "ro.tmp", 0o400)
        subprocess.run(["cmd", "/c", "mklink", "/J", str(d / "link"), str(outside)], capture_output=True, check=True)
        for p in (d / "a" / "b", d / "a"):
            os.utime(p, (old, old))
        files, dirs = clean.walk(d, 3, {"keepme"})
        assert sorted(pathlib.Path(p).name for p, _ in files) == ["busy.tmp", "old.tmp", "ro.tmp"], files
        with open(d / "busy.tmp"):
            freed, skipped = clean.delete(files, dirs)
        assert (freed, skipped) == (10, 1), (freed, skipped)
        assert (outside / "precious.txt").exists() and (d / "new.tmp").exists() and (d / "keepme" / "old.tmp").exists() and not (d / "a").exists()
        os.rmdir(d / "link")


def test_photo():
    with tempfile.TemporaryDirectory() as d:
        src = pathlib.Path(d, "a.jpg")
        im = Image.new("RGB", (40, 20), (200, 30, 30))
        exif = Image.Exif()
        exif[0x0112], exif[0x010F] = 6, "Camera"      # повёрнут, есть производитель
        im.save(src, exif=exif, comment=b"secret")
        made = photo.clean(src)
        assert made != src and src.exists() and b"Camera" not in made.read_bytes() and b"secret" not in made.read_bytes()
        with Image.open(made) as out:
            assert out.size == (20, 40) and not out.getexif()
        assert photo.clean(src) != made       # второй раз не затирает


def test_pack():
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d).resolve()
        for name, text in {"helper.py": "import yaml\n", "pkg/__init__.py": "", "pkg/x.py": "from . import y\nimport requests\n",
                           "pkg/y.py": "import bs4\n", "assets/a.txt": "hi", ".env": "KEY=1"}.items():
            (d / name).parent.mkdir(exist_ok=True)
            (d / name).write_text(text)
        main = d / "main.py"
        main.write_text("import os, helper, multiprocessing\nfrom pkg import x\nimport importlib\nimportlib.import_module('numpy')\n"
                        "a='assets/a.txt'; b='.env'; c='../evil'; e='nope.txt'\nif __name__ == '__main__':\n    print(1)\n", "utf-8")
        i = pack.scan(main)
        assert i.third == {"yaml", "requests", "bs4", "numpy"} and i.hidden == {"numpy"}, i.third
        assert [p.name for p in i.data] == ["a.txt"] and [p.name for p in i.secret] == [".env"]
        assert not i.gui and i.multi and not i.freeze and i.guard
        assert any(r.startswith("numpy==") for r in pack.requirements(main, i)[0])
        (d / "w").mkdir()
        text = pack.prepared(main, i, d / "w").read_text("utf-8")
        assert text.index("freeze_support") < text.index("if __name__") and compile(text, "x", "exec")


for name, f in list(globals().items()):
    if name.startswith("test_"):
        f()
        print("ok", name)
