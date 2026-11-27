"""Где запущена программа: система, дистрибутив, рабочий стол, папки. Плюс клавиатура и мелочи, которые везде устроены по-разному."""
import contextlib, os, pathlib, platform, shutil, subprocess, sys

WIN, MAC, LINUX = os.name == "nt", sys.platform == "darwin", sys.platform.startswith("linux")
HOME = pathlib.Path.home()


def _data():
    if WIN:
        return pathlib.Path(os.environ.get("LOCALAPPDATA") or HOME / "AppData" / "Local", "security-tool")
    if MAC:
        return HOME / "Library" / "Application Support" / "security-tool"
    return pathlib.Path(os.environ.get("XDG_DATA_HOME") or HOME / ".local" / "share", "security-tool")


DATA = _data()      # свои файлы программы: кэш, журнал ошибок, прошлый процент


def _release():
    """/etc/os-release: чем называет себя дистрибутив."""
    out = {}
    for file in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            lines = pathlib.Path(file).read_text("utf-8", "replace").splitlines()
        except OSError:
            continue
        for line in lines:
            k, eq, v = line.partition("=")
            if eq:
                out[k.strip()] = v.strip().strip("\"'")
        break
    return out


RELEASE = _release() if LINUX else {}
DISTRO = RELEASE.get("ID", "").lower()
FAMILY = {DISTRO, *RELEASE.get("ID_LIKE", "").lower().split()}
NAME = "Windows" if WIN else "macOS" if MAC else RELEASE.get("NAME", "").split("/")[0].strip() or "Linux"
SYSTEMD = LINUX and os.path.isdir("/run/systemd/system")
WSL = LINUX and "microsoft" in platform.release().lower()
CONTAINER = LINUX and (os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"))
FIXED = LINUX and (os.path.exists("/run/ostree-booted") or DISTRO == "nixos")     # система, где часть /etc не правится руками
DESKTOP = os.environ.get("XDG_CURRENT_DESKTOP", "") if LINUX else ""
SSH = not WIN and bool(os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"))
PACKAGES = next((n for n in ("apt", "dnf", "pacman", "zypper", "apk", "xbps-install", "emerge", "nix-env", "rpm-ostree") if shutil.which(n)), "") if LINUX else ""


def version():
    if MAC:
        return f"macOS {platform.mac_ver()[0]}"
    if LINUX:
        return RELEASE.get("PRETTY_NAME") or NAME
    return platform.platform()


def about():
    """Что программа поняла о системе: [(русская подпись, английская, значение)]"""
    out = [("Система", "System", version()), ("Ядро", "Kernel", f"{platform.system()} {platform.release()}"), ("Архитектура", "Architecture", platform.machine())]
    if LINUX:
        out += [("Рабочий стол", "Desktop", DESKTOP or "-"), ("Сеанс", "Session", os.environ.get("XDG_SESSION_TYPE") or "-"),
                ("Запуск служб", "Init", "systemd" if SYSTEMD else "-"), ("Пакеты", "Packages", PACKAGES or "-")]
        where = [n for n, yes in (("WSL", WSL), ("container", CONTAINER), ("SSH", SSH), ("immutable", FIXED)) if yes]
        if where:
            out.append(("Среда", "Environment", ", ".join(where)))
    return out


def run(*args, timeout=15, **more):
    """Вывод команды или пустая строка, если её нет или она не удалась."""
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
                           env=os.environ | {"LC_ALL": "C"}, **more)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout.decode("utf-8", "replace").strip() if p.returncode == 0 else ""


# ---------- клавиатура: kbhit() и getwch() как в msvcrt, стрелки приходят парой "\xe0" и буква ----------

if WIN:
    from msvcrt import getwch, kbhit

    def raw(on):
        pass
else:
    import codecs, collections, select, termios, tty

    FD = 0
    _queue, _saved = collections.deque(), None
    _utf8 = codecs.getincrementaldecoder("utf-8")("ignore")
    KEYS = {"[A": "H", "OA": "H", "[B": "P", "OB": "P", "[H": "G", "OH": "G", "[1~": "G", "[F": "O", "OF": "O", "[4~": "O",
            "[C": "M", "OC": "M", "[D": "K", "OD": "K"}

    def raw(on):
        """Клавиши по одной и без эха, пока on."""
        global _saved
        if on and _saved is None:
            with contextlib.suppress(termios.error):
                _saved = termios.tcgetattr(FD)
                tty.setcbreak(FD)
        elif not on and _saved is not None:
            with contextlib.suppress(termios.error):
                termios.tcsetattr(FD, termios.TCSADRAIN, _saved)
            _saved = None

    @contextlib.contextmanager
    def _single():
        was = _saved is not None
        raw(True)
        try:
            yield
        finally:
            if not was:
                raw(False)

    def _ready(wait):
        return bool(select.select([FD], [], [], wait)[0])

    def _char():
        while True:
            byte = os.read(FD, 1)
            if not byte:
                raise SystemExit      # терминал закрыли
            c = _utf8.decode(byte)
            if c:
                return c

    def kbhit():
        if _queue:
            return True
        with _single():
            return _ready(0)

    def getwch():
        if _queue:
            return _queue.popleft()
        with _single():
            while True:
                c = _char()
                if c != "\x1b" or not _ready(0.03):
                    return {"\n": "\r", "\x7f": "\x08"}.get(c, c)
                seq = _char()
                while _ready(0.01) and len(seq) < 12 and not (len(seq) > 1 and (seq[-1].isalpha() or seq[-1] == "~")):
                    seq += _char()
                if seq in KEYS:
                    _queue.append(KEYS[seq])
                    return "\xe0"
                # прочие служебные клавиши не нужны


def title(text):
    if WIN:
        import ctypes
        ctypes.windll.kernel32.SetConsoleTitleW(text)
    else:
        sys.stdout.write(f"\x1b]2;{text}\x07")
        sys.stdout.flush()


def timer(on):
    """Точный таймер Windows на время анимации. На других системах он и так точный."""
    if WIN:
        import ctypes
        (ctypes.windll.winmm.timeBeginPeriod if on else ctypes.windll.winmm.timeEndPeriod)(1)


def alert(text, caption):
    if WIN:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, caption, 0x10)
    else:
        print(f"\n  {caption}: {text}\n", file=sys.stderr)


def reveal(path):
    """Показывает файл в проводнике, Finder или файловом менеджере."""
    args = ["explorer", "/select,", str(path)] if WIN else ["open", "-R", str(path)] if MAC else ["xdg-open", str(pathlib.Path(path).parent)]
    with contextlib.suppress(OSError):
        subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
