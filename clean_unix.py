"""Очистка в Linux и macOS: мусор, корзина, следы. Сначала показывает размеры, удаляет только после Enter.

По ссылкам и на другие диски не ходит. Запущенные браузеры пропускает. Всё от имени пользователя, без прав администратора.
"""
import os, pathlib, shutil, subprocess, time
import host
from admin import HERE, key
from lang import t

DAYS = 3
KEEP = set()        # папки, которые не трогать, свои можно дописать в keep.txt рядом с программой
try:
    KEEP |= set((HERE / "keep.txt").read_text("utf-8").lower().split())
except OSError:
    pass
HOME = host.HOME
CACHE = HOME / "Library/Caches" if host.MAC else pathlib.Path(os.environ.get("XDG_CACHE_HOME") or HOME / ".cache")
SHARE = pathlib.Path(os.environ.get("XDG_DATA_HOME") or HOME / ".local/share")
TRASH = HOME / ".Trash" if host.MAC else SHARE / "Trash"
CONFIG = HOME / "Library/Application Support" if host.MAC else HOME / ".config"
# имя: (процесс, папка кэша, папка профиля)
BROWSERS = ({"Chrome": ("google chrome", CACHE / "Google/Chrome", CONFIG / "Google/Chrome"), "Edge": ("microsoft edge", CACHE / "Microsoft Edge", CONFIG / "Microsoft Edge"),
             "Brave": ("brave browser", CACHE / "BraveSoftware/Brave-Browser", CONFIG / "BraveSoftware/Brave-Browser"),
             "Firefox": ("firefox", CACHE / "Firefox/Profiles", CONFIG / "Firefox")} if host.MAC else
            {"Chrome": ("chrome", CACHE / "google-chrome", CONFIG / "google-chrome"), "Chromium": ("chromium", CACHE / "chromium", CONFIG / "chromium"),
             "Edge": ("msedge", CACHE / "microsoft-edge", CONFIG / "microsoft-edge"), "Brave": ("brave", CACHE / "BraveSoftware/Brave-Browser", CONFIG / "BraveSoftware/Brave-Browser"),
             "Yandex": ("yandex_browser", CACHE / "yandex-browser", CONFIG / "yandex-browser"),
             "Firefox": ("firefox", CACHE / "mozilla/firefox", HOME / ".mozilla/firefox")})


def running():
    """Имена запущенных программ."""
    return {pathlib.PurePosixPath(line.strip()).name.lower() for line in host.run("ps", "-A", "-o", "comm=").splitlines() if line.strip()}


def walk(root, days, keep=(), dev=None):
    """(файлы старше days, папки снизу вверх). Сам root в список не входит."""
    files, dirs, cut = [], [], time.time() - days * 86400
    try:
        dev = os.lstat(root).st_dev if dev is None else dev
        if pathlib.Path(root).is_symlink():
            return files, dirs
        entries = list(os.scandir(root))
    except OSError:
        return files, dirs
    for e in entries:
        try:
            st = e.stat(follow_symlinks=False)
            if e.name.lower() in keep or st.st_dev != dev:
                continue
            if e.is_dir(follow_symlinks=False):
                f, d = walk(e.path, days, keep, dev)
                files += f
                dirs += d
                if st.st_mtime < cut:
                    dirs.append(e.path)
            elif st.st_mtime < cut:
                files.append((e.path, st.st_size))      # у ссылки удаляется сама ссылка
        except OSError:
            pass
    return files, dirs


def delete(files, dirs):
    """Возвращает (удалено байт, пропущено файлов)."""
    freed = skipped = 0
    for path, size in files:
        try:
            os.unlink(path)
            freed += size
        except OSError:
            skipped += 1
    for d in dirs:
        try:
            os.rmdir(d)
        except OSError:
            pass
    return freed, skipped


def targets():
    """(название, папки или None, дней)"""
    alive = running()
    out = [(t("Миниатюры", "Thumbnails"), [CACHE / "thumbnails"], 0)] if host.LINUX else [(t("Журналы программ", "Program logs"), [HOME / "Library/Logs"], DAYS)]
    out += [(t("Кэш pip и npm", "pip and npm cache"), [CACHE / "pip", HOME / ".npm/_cacache"], DAYS)]
    if host.MAC:
        out += [(t("Отчёты о сбоях", "Crash reports"), [HOME / "Library/Application Support/CrashReporter"], DAYS)]
    for name, (exe, cache, _) in BROWSERS.items():
        if cache.is_dir():
            busy = any(p == exe or p.startswith(exe) for p in alive)
            out.append((t("Кэш ", "Cache: ") + name, None if busy else [cache], 0))
    return out


def human(n):
    for unit in (t("Б", "B"), t("КБ", "KB"), t("МБ", "MB")):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.2f} " + t("ГБ", "GB")


def junk():
    found, total = [], 0
    for name, dirs, days in targets():
        if dirs is None:
            print(f"  {name:<24} " + t("программа запущена, пропуск", "the program is running, skipped"))
            continue
        files, folders = [], []
        for d in dirs:
            f, g = walk(d, days, KEEP)
            files += f
            folders += g
        size = sum(s for _, s in files)
        total += size
        found.append((name, files, folders))
        print(f"  {name:<24} {human(size):>10}   {len(files)} " + t("файлов", "files"), flush=True)
    print(f"\n  {t('Можно освободить', 'Can be freed'):<24} {human(total):>10}")
    print("  " + t("Пароли, история, cookie, документы и загрузки не трогаются. Удаление без возврата.",
                   "Passwords, history, cookies, documents and downloads are untouched. Deletion is final."))
    print("\n  Enter  " + t("очистить", "clean") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    freed = skipped = 0
    for name, files, folders in found:
        a, b = delete(files, folders)
        freed += a
        skipped += b
    print(f"\n  {t('Освобождено', 'Freed')}: {human(freed)}" + (t(f", занятых файлов пропущено: {skipped}", f", busy files skipped: {skipped}") if skipped else ""))


def recycle_bin():
    parts = [TRASH] if host.MAC else [TRASH / "files", TRASH / "info"]
    files, dirs = [], []
    for p in parts:
        f, d = walk(p, 0)
        files += f
        dirs += d
    if not files and not dirs:
        print("  " + t("Корзина пуста или система не даёт её прочитать.", "The bin is empty or the system does not let it be read."))
        return
    print("  " + t(f"В корзине файлов: {len(files)}, {human(sum(s for _, s in files))}. Удалится без возврата.",
                   f"Files in the bin: {len(files)}, {human(sum(s for _, s in files))}. Deletion is final."))
    print("\n  Enter  " + t("очистить", "empty") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    freed, skipped = delete(files, dirs)
    print(f"\n  {t('Освобождено', 'Freed')}: {human(freed)}" + (t(f", пропущено: {skipped}", f", skipped: {skipped}") if skipped else ""))


def shell_history():
    return [p for n in (".bash_history", ".zsh_history", ".python_history", ".lesshst", ".sqlite_history", ".node_repl_history", ".wget-hsts", ".zhistory")
            if (p := HOME / n).is_file() and not p.is_symlink()] + [p for p in (SHARE / "fish/fish_history",) if p.is_file() and not p.is_symlink()]


def recents():
    if host.MAC:
        lists = HOME / "Library/Application Support/com.apple.sharedfilelist"
        return [*lists.glob("*RecentDocuments*.sfl*"), *lists.glob("*RecentApplications*.sfl*"), *lists.glob("*RecentHosts*.sfl*"),
                *lists.glob("com.apple.LSSharedFileList.ApplicationRecentDocuments/*.sfl*")]
    out = [SHARE / "recently-used.xbel", SHARE / "user-places.xbel.bak", *(SHARE / "RecentDocuments").glob("*.desktop")]
    return [p for p in out if p.is_file() and not p.is_symlink()]


def traces():
    print("  " + t("Удалится без возврата:", "Will be deleted for good:"))
    for line in (t("списки недавних файлов", "recent file lists"), t("история терминала и консольных программ", "history of the terminal and console programs"),
                 t("кэш DNS и текущий буфер обмена", "the DNS cache and the current clipboard")):
        print("   · " + line)
    print("\n  " + t("Браузеры, пароли и документы не трогаются. Открытые терминалы при закрытии запишут свою историю заново.",
                     "Browsers, passwords and documents are untouched. Open terminals write their history again when closed."))
    print("\n  Enter  " + t("стереть", "erase") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    n = 0
    for p in recents() + shell_history():
        try:
            p.unlink()
            n += 1
        except OSError:
            pass
    print("\n  " + t("Файлов со следами удалено: ", "Trace files deleted: ") + str(n))
    for cmd in ((["dscacheutil", "-flushcache"],) if host.MAC else (["resolvectl", "flush-caches"],)):
        host.run(*cmd)
    clip = ["pbcopy"] if host.MAC else ["wl-copy", "--clear"] if os.environ.get("WAYLAND_DISPLAY") else ["xclip", "-selection", "clipboard"]
    if shutil.which(clip[0]):
        try:
            subprocess.run(clip, input=b"", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass


def section():
    return [(t("Мусор", "Junk"), t("кэш браузеров и программ, миниатюры, журналы", "browser and program caches, thumbnails, logs"), junk),
            (t("Корзина", "Recycle bin"), t("очистить корзину", "empty the bin"), recycle_bin),
            (t("Следы", "Traces"), t("стереть историю действий", "erase the history of actions"), traces)]
