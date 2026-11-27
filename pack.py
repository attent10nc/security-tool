"""py в exe: сам находит зависимости, окно или консоль, значок и файлы данных, собирает в чистом окружении.

Результат: папка <имя>_exe рядом с программой. Сама программа при сборке не запускается.
"""
import ast, hashlib, importlib.metadata, os, pathlib, re, shutil, subprocess, sys, time
import host
from admin import key
from lang import t

# имя импорта -> имя пакета, если они разные
ALIASES = {"cv2": "opencv-python", "PIL": "Pillow", "bs4": "beautifulsoup4", "yaml": "PyYAML", "sklearn": "scikit-learn",
           "skimage": "scikit-image", "Crypto": "pycryptodome", "dotenv": "python-dotenv", "telebot": "pyTelegramBotAPI",
           "telegram": "python-telegram-bot", "win32api": "pywin32", "win32gui": "pywin32", "win32con": "pywin32", "win32com": "pywin32",
           "pythoncom": "pywin32", "serial": "pyserial", "usb": "pyusb", "fitz": "PyMuPDF", "docx": "python-docx", "pptx": "python-pptx",
           "dateutil": "python-dateutil", "jwt": "PyJWT", "discord": "discord.py", "OpenGL": "PyOpenGL", "wx": "wxPython",
           "pkg_resources": "setuptools", "speech_recognition": "SpeechRecognition", "vk_api": "vk-api", "magic": "python-magic"}
GUI = {"tkinter", "customtkinter", "ttkbootstrap", "PyQt5", "PyQt6", "PySide2", "PySide6", "wx", "kivy", "pygame", "arcade", "pyglet",
       "flet", "dearpygui", "webview", "eel", "PySimpleGUI"}
COLLECT = {"customtkinter", "ttkbootstrap", "sv_ttk", "mediapipe", "streamlit", "gradio", "flet", "eel", "kivymd", "whisper", "vosk", "tkinterdnd2",
           "playwright", "ultralytics", "rapidocr_onnxruntime", "easyocr", "pymorphy3", "pymorphy3_dicts_ru", "escpos", "babel"}
SKIP_DIRS = {"dist", "build", "venv", ".venv", "env", "__pycache__", ".git", "node_modules"}
SECRET = re.compile(r"(^\.env|\.session$|\.pem$|\.key$|^id_rsa|token|secret|password|credential)", re.I)
MAX_DATA = 300 * 2 ** 20


class Info:
    def __init__(self):
        self.third, self.local, self.hidden, self.data, self.secret = set(), set(), set(), set(), set()
        self.gui = self.console = self.guard = self.multi = self.freeze = False
        self.guard_line = 0


def scan(script):
    """Разбирает программу и её соседние модули, ничего не запуская."""
    root, info, todo, seen = script.parent, Info(), [script], set()
    found = set()
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        tree = ast.parse(path.read_bytes(), str(path))
        base = path.parent
        names = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                names |= {a.name for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                if n.level:
                    here = base
                    for _ in range(n.level - 1):
                        here = here.parent
                    for part in ([n.module] if n.module else [a.name for a in n.names]):
                        for p in (here / (part.replace(".", "/") + ".py"), here / part.replace(".", "/") / "__init__.py"):
                            if p.is_file():
                                todo.append(p)
                elif n.module:
                    names.add(n.module)
                    names |= {f"{n.module}.{a.name}" for a in n.names if (root / n.module.split(".")[0]).is_dir()}
            elif isinstance(n, ast.Call):
                f = n.func
                name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
                if name in ("import_module", "__import__") and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                    names.add(n.args[0].value)
                    info.hidden.add(n.args[0].value)
                info.console |= name == "input"
                info.freeze |= name == "freeze_support"
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and 0 < len(n.value) < 200:
                data = local_data(root, n.value, script)
                if data:
                    (info.secret if SECRET.search(data.name) else info.data).add(data)
        if path == script:
            for n in tree.body:
                if isinstance(n, ast.If) and "__name__" in ast.dump(n.test):
                    info.guard, info.guard_line = True, n.lineno
        for name in names:
            top = name.split(".")[0]
            files = [root / (name.replace(".", "/") + ".py"), root / name.replace(".", "/") / "__init__.py", root / (top + ".py"), root / top / "__init__.py"]
            mine = [p for p in files if p.is_file()]
            if mine:
                info.local.add(top)
                todo += mine
            elif (root / top).is_dir() and any((root / top).glob("*.py")):
                info.local.add(top)
            else:
                found.add(top)
    info.third = {m for m in found if m not in sys.stdlib_module_names and m not in info.local and m != "__main__"}
    info.gui = bool(found & GUI) or script.suffix.lower() == ".pyw"
    info.multi = bool(found & {"multiprocessing", "concurrent"})
    return info


def local_data(root, text, script):
    """Файл или папка рядом с программой, на которые указывает строка."""
    if text.strip() in ("", ".", "..") or re.search(r'[<>:"|?*\n]', text):
        return None
    try:
        p = (root / text).resolve()
        rel = p.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    if not rel.parts or rel.parts[0].lower() in SKIP_DIRS or p == script or p.suffix.lower() in (".py", ".pyw", ".pyc", ".exe", ".bat", ".log"):
        return None
    if p.is_dir() and any(p.glob("*.py")):
        return None
    return p if p.exists() else None


def weight(p):
    return p.stat().st_size if p.is_file() else sum(f.stat().st_size for f in p.rglob("*") if f.is_file())


def requirements(script, info):
    """(строки для pip, имена без уверенности). Версии берутся из этого Python: с ними программа и работала."""
    installed, sure, unsure = importlib.metadata.packages_distributions(), {}, []
    for mod in sorted(info.third):
        dists = installed.get(mod)
        if dists:
            for d in set(dists):
                sure[d] = f"{d}=={importlib.metadata.version(d)}"
        elif mod in ALIASES:
            sure[ALIASES[mod]] = ALIASES[mod]
        else:
            unsure.append(mod)
    listed = script.parent / "requirements.txt"
    if listed.is_file():
        lines = listed.read_text("utf-8", "replace").lower()
        unsure = [m for m in unsure if not re.search(rf"^\s*{re.escape(m.lower().replace('_', '-'))}\b", lines.replace("_", "-"), re.M)]
    return sorted(sure.values()), unsure


def icon(script):
    icons = list(script.parent.glob("*.icns" if host.MAC else "*.ico"))
    for p in icons:
        if p.stem.lower() in (script.stem.lower(), "icon", "app", "logo"):
            return p
    return icons[0] if len(icons) == 1 else None


def prepared(script, info, work):
    """Программа с multiprocessing без freeze_support в exe плодит свои копии: вставляем вызов в копию исходника."""
    if not info.multi or info.freeze or not info.guard:
        return script
    raw = script.read_bytes()
    text = raw.decode("utf-8-sig")
    lines = text.splitlines(keepends=True)
    lines.insert(info.guard_line - 1, "import multiprocessing as _mp; _mp.freeze_support()\n")
    copy = work / script.name
    copy.write_text("".join(lines), "utf-8", newline="")
    return copy


def command(py, script, source, info, work, ico, data, hidden):
    name = script.stem
    args = [py, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--noupx", "--name", name, "--distpath", str(work / "dist"),
            "--workpath", str(work / "build"), "--specpath", str(work), "--paths", str(script.parent),
            "--windowed" if info.gui and not info.console else "--console"]
    if ico:
        args += ["--icon", str(ico)]
    for p in data:
        rel = p.relative_to(script.parent.resolve())
        args += ["--add-data", f"{p}{os.pathsep}{rel if p.is_dir() else rel.parent}"]
    for m in sorted(hidden):
        args += ["--hidden-import", m]
    for m in sorted(info.third & COLLECT):
        args += ["--collect-all", m]
    return args + [str(source)]


def step(label, args, log, env=None):
    """Запускает команду с бегущей полосой. Возвращает True при успехе, весь вывод в журнале."""
    start, spin = time.time(), 0
    with open(log, "ab") as out:
        out.write(("\n> " + " ".join(args) + "\n").encode("utf-8"))
        out.flush()
        proc = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, cwd=log.parent)
        try:
            while proc.poll() is None:
                cells = "".join("█" if (k - spin) % 28 < 6 else "░" for k in range(28))
                print(f"\r  {label:<26} {cells}  {time.time() - start:.0f} " + t("с", "s") + "  ", end="", flush=True)
                spin += 1
                time.sleep(0.1)
        except KeyboardInterrupt:
            proc.kill()
            proc.wait()
            print()
            raise
    ok = proc.returncode == 0
    print(f"\r  {label:<26} " + ("█" * 28 if ok else "×" + " " * 27) + f"  {time.time() - start:.0f} " + t("с", "s") + "  ", flush=True)
    if not ok:
        print("\n" + "\n".join("  " + s for s in log.read_text("utf-8", "replace").splitlines()[-12:]))
        print("\n  " + t("Журнал: ", "Log: ") + str(log))
    return ok


def missing(work, name, info):
    """Модули, которые PyInstaller не нашёл, из тех, что программа импортирует сама."""
    warn = work / "build" / name / f"warn-{name}.txt"
    text = warn.read_text("utf-8", "replace") if warn.is_file() else ""
    return sorted({m for m in re.findall(r"missing module named '?([\w.]+)", text) if m in info.third | info.local})


def build(script, info, reqs, data, out):
    """Собирает exe в папку out. Возвращает путь к exe или None."""
    tag = hashlib.sha1(str(script).lower().encode()).hexdigest()[:12]
    work = host.DATA / "build" / tag
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)
    log, py = work / "build.log", str(work / "venv" / ("Scripts/python.exe" if host.WIN else "bin/python"))
    maker = sys.executable if not getattr(sys, "frozen", False) else shutil.which("python") or "python"
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")} | {"PYTHONUTF8": "1"}
    pip = [py, "-m", "pip", "install", "--disable-pip-version-check", "--no-input"]
    if not step(t("Чистое окружение", "Clean environment"), [maker, "-m", "venv", str(work / "venv")], log, env):
        return None
    if not step("PyInstaller", pip + ["pyinstaller", "pyinstaller-hooks-contrib"], log, env):
        return None
    listed = script.parent / "requirements.txt"
    if listed.is_file() and not step("requirements.txt", pip + ["-r", str(listed)], log, env):
        return None
    if reqs and not step(t("Зависимости", "Dependencies"), pip + reqs, log, env):
        return None
    source = prepared(script, info, work)
    if not step(t("Сборка exe", "Building exe"), command(py, script, source, info, work, icon(script), data, info.hidden), log, env):
        return None
    made = work / "dist" / (script.stem + (".exe" if host.WIN else ""))
    if not made.is_file():
        print("  " + t("exe не появился, журнал: ", "no exe was produced, log: ") + str(log))
        return None
    out.mkdir(exist_ok=True)
    exe = out / made.name
    shutil.copy2(made, exe)
    for p in data:   # рядом с exe тоже: программа может открывать файл по относительному пути
        to = out / p.relative_to(script.parent.resolve())
        to.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(p, to, dirs_exist_ok=True) if p.is_dir() else shutil.copy2(p, to)
    for m in missing(work, script.stem, info):
        print("  ! " + t("не найден модуль ", "module not found: ") + m)
    shutil.rmtree(work / "venv", ignore_errors=True)
    shutil.rmtree(work / "build", ignore_errors=True)
    return exe


def choose():
    try:
        import tkinter
        from tkinter import filedialog
        if host.LINUX and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            raise OSError("no display")
        top = tkinter.Tk()
        top.withdraw()
        top.attributes("-topmost", True)
        path = filedialog.askopenfilename(parent=top, title=t("Программа на Python", "Python program"), filetypes=[("Python", "*.py *.pyw")])
        top.destroy()
    except Exception:   # Python без tkinter
        path = input("  " + t("Перетащи сюда .py и нажми Enter: ", "Drop a .py file here and press Enter: ")).strip().strip('"')
    return pathlib.Path(path).resolve() if path else None


def run():
    print("  " + t("Выбери программу в открывшемся окне.", "Pick a program in the window that opens."), flush=True)
    script = choose()
    if not script:
        return "back"
    if not script.is_file() or script.suffix.lower() not in (".py", ".pyw"):
        print("  " + t("Нужен файл .py или .pyw.", "A .py or .pyw file is needed."))
        return
    try:
        info = scan(script)
    except (SyntaxError, ValueError) as e:
        print("  " + t("Ошибка в коде: ", "Error in the code: ") + str(e))
        return
    reqs, unsure = requirements(script, info)
    data = sorted(p for p in info.data if not any(q != p and q in p.parents for q in info.data))
    size, ico = sum(map(weight, data)), icon(script)
    none = t("нет", "none")
    print(f"\n  {t('Программа', 'Program'):<14} {script}")
    print(f"  {t('Вид', 'Type'):<14} " + (t("окно, без консоли", "window, no console") if info.gui and not info.console else t("консольная", "console")))
    print(f"  {t('Пакеты', 'Packages'):<14} " + (", ".join(reqs) or none))
    print(f"  {t('Файлы внутрь', 'Files inside'):<14} " + (", ".join(p.name for p in data) or none))
    print(f"  {t('Значок', 'Icon'):<14} " + (ico.name if ico else none))
    if info.secret:
        print("\n  ! " + t("Не войдут в exe, похожи на секреты: ", "Left out, they look like secrets: ") + ", ".join(p.name for p in info.secret))
    if size > MAX_DATA:
        print("\n  ! " + t(f"Файлов слишком много ({size >> 20} МБ), они не войдут.", f"Too much data ({size >> 20} MB), it is left out."))
        data = []
    if info.multi and not info.freeze and not info.guard:
        print("\n  ! " + t("Есть multiprocessing, но нет if __name__ == \"__main__\": exe может плодить свои копии.",
                           "multiprocessing without if __name__ == \"__main__\": the exe may spawn copies of itself."))
    if unsure:
        print("\n  ! " + t("Не стоят на компьютере, имя пакета не проверено: ", "Not installed here, package name not verified: ") + ", ".join(unsure))
        print("    " + t("С чужим похожим именем можно поставить вредный пакет. Лучше сначала установи их сам через pip.",
                         "A look-alike name can install a harmful package. Better install them yourself with pip first."))
    out = script.parent / (script.stem + ("_exe" if host.WIN else "_bin"))
    if out.exists():
        print("\n  ! " + t("Папка уже есть, exe в ней заменится: ", "The folder exists, the exe in it will be replaced: ") + out.name)
    print("\n  Enter  " + t("собрать", "build") + ("     1  " + t("собрать и доустановить непроверенные", "build and install the unverified ones") if unsure else "")
          + "     Esc  " + t("назад", "back"))
    c = key("\r", "\x1b", *("1" if unsure else ""))
    if c == "\x1b":
        return "back"
    print()
    exe = build(script, info, reqs + (unsure if c == "1" else []), data, out)
    if exe:
        print("\n  " + t("Готово: ", "Done: ") + f"{exe}   {exe.stat().st_size / 2 ** 20:.1f} " + t("МБ", "MB"))
        host.reveal(exe)
