"""Права администратора в Linux и macOS: пароль спрашивается один раз в обычном экране, движок идёт через stdin.

Файлов с правами администратора на диске не появляется: и движок, и задание читаются один раз и передаются в трубу.
"""
import getpass, json, os, pathlib, shutil, subprocess, sys
import host, lang
from lang import t

HERE = pathlib.Path(__file__).resolve().parent
DATA = pathlib.Path("/Library/Application Support/security-tool" if host.MAC else "/var/lib/security-tool")
BOOT = "import sys;n=int(sys.argv[1]);s=sys.stdin.buffer.read(n);exec(compile(s,'engine','exec'),{'__name__':'engine','JOB':sys.stdin.buffer.read()})"
_how = None     # чем поднимаются права: список слов перед командой


def prepare():
    """Спрашивает пароль. True, если права есть."""
    global _how
    if os.geteuid() == 0:
        _how = []
    elif shutil.which("sudo"):
        print("\n  " + t("Нужен пароль администратора.", "The administrator password is needed."), flush=True)
        # -v только обновляет отметку sudo, сама программа правами не пользуется
        _how = ["sudo", "-n", "--"] if subprocess.run(["sudo", "-v", "-p", "  " + t("Пароль: ", "Password: ")]).returncode == 0 else None
    elif shutil.which("pkexec") and not host.SSH:
        _how = ["pkexec"]       # окно с паролем покажет рабочий стол
    elif shutil.which("doas"):
        _how = ["doas", "-n", "--"] if subprocess.run(["doas", "true"]).returncode == 0 else None
    else:
        _how = None
    return _how is not None


def python():
    """Системный python3 лежит там, куда обычный пользователь писать не может."""
    for p in ("/usr/bin/python3", "/run/current-system/sw/bin/python3"):
        if not host.MAC and os.path.exists(p):      # на macOS это заглушка, которая предлагает поставить Xcode
            return p
    return sys.executable


def run(job, on):
    """Возвращает (выполнено, ошибки, подсказки)."""
    if _how is None:
        return False, [t("прав администратора нет, ничего не изменено", "no admin rights, nothing was changed")], []
    uid = int(os.environ.get("SUDO_UID") or os.getuid())
    gid = int(os.environ.get("SUDO_GID") or os.getgid())
    user = os.environ.get("SUDO_USER") or getpass.getuser()
    home = os.path.expanduser("~" + user) if os.environ.get("SUDO_USER") else str(host.HOME)
    job = {"undo": [], "groups": [], "trackers": [], "lang": lang.LANG, "uid": uid, "gid": gid, "user": user, "home": home, "ssh": host.SSH} | job
    engine = (HERE / "engine_unix.py").read_bytes()
    errors, results, finished, other = [], [], False, []
    proc = subprocess.Popen([*_how, python(), "-I", "-c", BOOT, str(len(engine))], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, start_new_session=False)
    try:
        proc.stdin.write(engine + json.dumps(job).encode("utf-8"))
        proc.stdin.close()
    except OSError:
        pass        # отказ виден по коду возврата
    for raw in proc.stdout:
        kind, tab, text = raw.decode("utf-8", "replace").rstrip("\n").partition("\t")
        if kind == "P" and tab:
            name, n, total = text.rsplit("|", 2)
            on(name, int(n), int(total))
        elif kind == "E" and tab:
            errors.append(text)
        elif kind == "R" and tab:
            results.append(text)
        elif kind == "D" and tab:
            finished = True
        elif kind.strip():
            other.append(kind.strip())
    code = proc.wait()
    if not finished:
        errors.append(t("движок остановился раньше времени: ", "the engine stopped early: ") + (other[-1] if other else str(code)))
    return finished, errors, results
