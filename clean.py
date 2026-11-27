"""Очистка: мусор, корзина, следы. Сначала показывает размеры, удаляет только после Enter.

По ссылкам и точкам соединения не ходит. Занятые файлы и запущенные браузеры пропускает.
"""
import ctypes, os, pathlib, stat, subprocess, time, uuid, winreg
from ctypes import wintypes
import admin
from admin import key
from lang import t

DAYS = 3                           # временные файлы моложе не трогаются
KEEP = set()                       # папки в Temp, где лежит незаконченная работа, свои можно дописать в keep.txt рядом с программой
try:
    KEEP |= set(admin.HERE.joinpath("keep.txt").read_text("utf-8").lower().split())
except OSError:
    pass
LOCAL = pathlib.Path(os.environ["LOCALAPPDATA"])
ROAMING = pathlib.Path(os.environ["APPDATA"])
TEMP = LOCAL / "Temp"              # не из %TEMP%: переменная может указывать куда угодно
BROWSERS = {"Chrome": ("chrome.exe", LOCAL / r"Google\Chrome\User Data"), "Edge": ("msedge.exe", LOCAL / r"Microsoft\Edge\User Data"),
            "Brave": ("brave.exe", LOCAL / r"BraveSoftware\Brave-Browser\User Data"),
            "Yandex": ("browser.exe", LOCAL / r"Yandex\YandexBrowser\User Data"),
            "Firefox": ("firefox.exe", LOCAL / r"Mozilla\Firefox\Profiles"), "Discord": ("discord.exe", ROAMING / "discord")}
CACHES = ("Cache", "Code Cache", "GPUCache", "cache2")


def is_link(entry):
    return bool(entry.stat(follow_symlinks=False).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def walk(root, days, keep=()):
    """(файлы старше days, папки снизу вверх). Сам root в список не входит."""
    files, dirs, cut = [], [], time.time() - days * 86400
    try:
        entries = list(os.scandir(root))
    except OSError:
        return files, dirs
    for e in entries:
        try:
            if e.name.lower() in keep or is_link(e):
                continue
            if e.is_dir(follow_symlinks=False):
                f, d = walk(e.path, days)
                files += f
                dirs += d
                if e.stat(follow_symlinks=False).st_mtime < cut:
                    dirs.append(e.path)
            elif e.stat(follow_symlinks=False).st_mtime < cut:
                files.append((e.path, e.stat(follow_symlinks=False).st_size))
        except OSError:
            pass
    return files, dirs


def delete(files, dirs):
    """Возвращает (удалено байт, пропущено файлов)."""
    freed = skipped = 0
    for path, size in files:
        try:
            try:
                os.unlink(path)
            except PermissionError:
                os.chmod(path, stat.S_IWRITE)
                os.unlink(path)
            freed += size
        except OSError:
            skipped += 1
    for d in dirs:
        try:
            os.rmdir(d)      # удалит только пустую
        except OSError:
            pass
    return freed, skipped


def running():
    out = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True, text=True, errors="replace").stdout
    return {line.split('","')[0].strip('"').lower() for line in out.splitlines()}


def cache_dirs(root):
    if not root.is_dir():
        return []
    return [d for base in [root, *(p for p in root.iterdir() if p.is_dir())] for n in CACHES if (d := base / n).is_dir()]


def targets():
    """(название, [папки], дней, исключения)"""
    out = [(t("Временные файлы", "Temporary files"), [TEMP], DAYS, KEEP),
           (t("Кэш интернета Windows", "Windows internet cache"), [LOCAL / r"Microsoft\Windows\INetCache"], DAYS, ()),
           (t("Отчёты о сбоях", "Crash reports"), [LOCAL / r"Microsoft\Windows\WER\ReportArchive", LOCAL / r"Microsoft\Windows\WER\ReportQueue",
                                                   LOCAL / "CrashDumps"], DAYS, ())]
    alive = running()
    for name, (exe, root) in BROWSERS.items():
        dirs = cache_dirs(root)
        if dirs:
            busy = exe in alive
            out.append((t("Кэш ", "Cache: ") + name, None if busy else dirs, 0, ()))
    return out


def human(n):
    for unit in (t("Б", "B"), t("КБ", "KB"), t("МБ", "MB")):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.2f} " + t("ГБ", "GB")


def build_system(sid, run):
    steps = [f'Sweep "$env:SystemRoot\\Temp" {DAYS}',
             'SweepUpdates',
             'Delete-DeliveryOptimizationCache -Force',
             'DropDump',
             f'Sweep "$env:SystemRoot\\Minidump" {DAYS} "*.dmp"',
             f'Sweep "$env:SystemRoot\\LiveKernelReports" {DAYS} "*.dmp"',
             f'Sweep "$env:ProgramData\\Microsoft\\Windows\\WER\\ReportArchive" {DAYS}',
             f'Sweep "$env:ProgramData\\Microsoft\\Windows\\WER\\ReportQueue" {DAYS}',
             f'Sweep "$env:SystemRoot\\Logs\\CBS" {DAYS} "CbsPersist_*"']
    title = admin.q(t("Системные папки", "System folders"))
    body = [f"$title={title}; $done=0; $total={len(steps)}"] + [f"Op {admin.q(s.split()[0])} {{ {s} }}" for s in steps]
    return admin.header(sid, run) + "\n".join(body) + "\nSay 'R' $freed\nSay 'D' ''\n"


def junk():
    found, total = [], 0
    for name, dirs, days, keep in targets():
        if dirs is None:
            print(f"  {name:<24} " + t("программа запущена, пропуск", "the program is running, skipped"))
            continue
        files, folders = [], []
        for d in dirs:
            f, g = walk(d, days, keep)
            files += f
            folders += g
        size = sum(s for _, s in files)
        total += size
        found.append((name, files, folders))
        print(f"  {name:<24} {human(size):>10}   {len(files)} " + t("файлов", "files"), flush=True)
    print(f"\n  {t('Можно освободить', 'Can be freed'):<24} {human(total):>10}")
    print("  " + t("Плюс системные папки: Windows\\Temp, загрузки обновлений, дампы, старые журналы (запросит права).",
                   "Plus system folders: Windows\\Temp, update downloads, dumps, old logs (asks for admin rights)."))
    print("  " + t("Пароли, история, cookie, документы, загрузки и кэш шейдеров не трогаются. Удаление без возврата.",
                   "Passwords, history, cookies, documents, downloads and shader cache are untouched. Deletion is final."))
    print("\n  Enter  " + t("очистить", "clean") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    print()
    freed = skipped = 0
    for name, files, folders in found:
        a, b = delete(files, folders)
        freed += a
        skipped += b
        print(f"  {name:<24} {human(a):>10}", flush=True)
    run = uuid.uuid4().hex
    _, errors, results = admin.run_elevated(build_system(admin.current_sid(), run), run)
    for e in errors:
        print("  ! " + e)
    freed += sum(int(r) for r in results if r.isdigit())
    print(f"\n  {t('Освобождено', 'Freed')}: {human(freed)}" + (t(f", занятых файлов пропущено: {skipped}", f", busy files skipped: {skipped}") if skipped else ""))


class BinInfo(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("bytes", ctypes.c_int64), ("items", ctypes.c_int64)]


def recycle_bin():
    info = BinInfo(ctypes.sizeof(BinInfo))
    ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
    if not info.items:
        print("  " + t("Корзина пуста.", "The recycle bin is empty."))
        return
    print("  " + t(f"В корзине: {info.items}, {human(info.bytes)}. Удалится без возврата.", f"In the bin: {info.items}, {human(info.bytes)}. Deletion is final."))
    print("\n  Enter  " + t("очистить", "empty") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    code = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
    print("\n  " + (t("Готово.", "Done.") if code == 0 else t("Windows вернула ошибку ", "Windows returned error ") + hex(code & 0xFFFFFFFF)))


EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
MRU = [EXPLORER + "\\" + s for s in ("RunMRU", "TypedPaths", "RecentDocs", "WordWheelQuery", r"ComDlg32\OpenSavePidlMRU",
                                     r"ComDlg32\LastVisitedPidlMRU", "UserAssist")]
QUICK_ACCESS = {"f01b4d95cf55d32a.automaticdestinations-ms", "5f7b5f1e01b83767.automaticdestinations-ms"}


def wipe_key(path):
    """Удаляет содержимое ключа HKCU, сам ключ остаётся. Возвращает число значений."""
    n, subs = 0, []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_ALL_ACCESS) as k:
            subs = [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
            for v in [winreg.EnumValue(k, i)[0] for i in range(winreg.QueryInfoKey(k)[1])]:
                if "UserAssist" in path and v == "Version":
                    continue
                winreg.DeleteValue(k, v)
                n += 1
    except OSError:
        return n
    for s in subs:
        n += wipe_key(path + "\\" + s)
        if "UserAssist" not in path:   # подключи UserAssist Проводник ждёт на месте
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path + "\\" + s)
            except OSError:
                pass
    return n


def recent_files(recent):
    auto = (recent / "AutomaticDestinations").glob("*.automaticDestinations-ms")
    return [*recent.glob("*.lnk"), *(p for p in auto if p.name.lower() not in QUICK_ACCESS)]


def traces():
    print("  " + t("Удалится без возврата:", "Will be deleted for good:"))
    for line in (t("недавние файлы и списки переходов (закреплённое в списках переходов тоже, быстрый доступ останется)",
                   "recent files and jump lists (pinned jump list items too, Quick Access stays)"),
                 t("история окна «Выполнить», адресной строки и поиска Проводника, окон открытия файлов",
                   "history of the Run window, Explorer address bar and search, file dialogs"),
                 t("счётчики запуска программ, кэш DNS, текущий буфер обмена", "program launch counters, DNS cache, current clipboard")):
        print("   · " + line)
    print("\n  " + t("Браузеры, пароли и документы не трогаются.", "Browsers, passwords and documents are untouched."))
    print("\n  Enter  " + t("стереть", "erase") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    n = 0
    for p in recent_files(ROAMING / r"Microsoft\Windows\Recent"):
        try:
            p.unlink()
            n += 1
        except OSError:
            pass
    print("\n  " + t("Недавние файлы: ", "Recent files: ") + str(n))
    print("  " + t("История Проводника: ", "Explorer history: ") + str(sum(map(wipe_key, MRU))))
    subprocess.run(["ipconfig", "/flushdns"], stdout=subprocess.DEVNULL)
    user = ctypes.WinDLL("user32")
    user.OpenClipboard.argtypes = [wintypes.HWND]
    if user.OpenClipboard(None):
        user.EmptyClipboard()
        user.CloseClipboard()
    print("  " + t("Кэш DNS и буфер обмена очищены.", "DNS cache and clipboard cleared."))


def section():
    return [(t("Мусор", "Junk"), t("временные файлы, кэш браузеров, загрузки обновлений, дампы", "temp files, browser caches, update downloads, dumps"), junk),
            (t("Корзина", "Recycle bin"), t("очистить корзину на всех дисках", "empty the bin on every drive"), recycle_bin),
            (t("Следы", "Traces"), t("стереть историю действий в Windows", "erase the history of actions in Windows"), traces)]
