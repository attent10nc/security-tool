"""Запуск скрипта с правами администратора Windows: один запрос UAC. Для Linux и macOS то же делает admin_unix.py."""
import base64, hashlib, os, pathlib, re, subprocess, tempfile, time
import host, lang
from lang import t

HERE = pathlib.Path(__file__).resolve().parent
DATA = pathlib.Path(os.environ.get("ProgramData", r"C:\ProgramData"), "security-tool")


def q(s):
    return "'" + str(s).replace("'", "''") + "'"


def ps_list(items):
    return "@(" + ",".join(map(q, items)) + ")"


def header(sid, run, **lists):
    if not re.fullmatch(r"S-1-[\d-]+", sid) or not re.fullmatch(r"[0-9a-f]{32}", run):
        raise ValueError("bad sid or run")
    out = f"$SID='{sid}'; $RUN='{run}'; $EN=${str(lang.LANG == 'en').lower()}\n"
    out += "".join(f"${name}={ps_list(v) if isinstance(v, list) else q(v)}\n" for name, v in lists.items())
    return out + (HERE / "engine.ps1").read_text("utf-8")


def current_sid():
    out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, errors="replace").stdout
    return out.strip().split(",")[-1].strip('"')


def bar(part, whole, width=28):
    full = round(width * part / max(whole, 1))
    return "█" * full + "░" * (width - full)


def run_elevated(script, run, on=None):
    """Скрипт читается один раз и сверяется с хэшем: подменить файл на лету нельзя. Возвращает (выполнен, ошибки, итоги).

    on(название, сделано, всего) получает ход работы, без него всё печатается в консоль."""
    data = ("\ufeff" + script).encode("utf-8")
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="security-tool_")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    stub = (f"$b=[IO.File]::ReadAllBytes({q(path)});"
            "$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','');"
            f"if($h -ne '{hashlib.sha256(data).hexdigest().upper()}'){{exit 9}};"
            "Invoke-Expression ([Text.Encoding]::UTF8.GetString($b).TrimStart([char]0xFEFF))")
    enc = lambda s: base64.b64encode(s.encode("utf-16-le")).decode()
    launcher = ("try{$p=Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList "
                f"'-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{enc(stub)}';exit $p.ExitCode}}catch{{exit 77}}")
    if not on:
        print("\n  " + t("Жду подтверждения Windows", "Waiting for Windows confirmation"), flush=True)
    log, pos, buf, errors, results, finished = DATA / f"run_{run}.log", 0, b"", [], [], False
    proc = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc(launcher)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    last = None
    try:
        while True:
            alive = proc.poll() is None
            if log.exists():
                with open(log, "rb") as f:
                    f.seek(pos)
                    chunk = f.read()
                pos += len(chunk)
                *lines, buf = (buf + chunk).split(b"\n")
                for line in lines:
                    kind, _, text = line.decode("utf-8", "replace").partition("\t")
                    if kind == "E":
                        errors.append(text)
                    elif kind == "R":
                        results.append(text)
                    elif kind == "D":
                        finished = True
                    elif kind == "P":
                        name, n, total = text.split("|")
                        if on:
                            on(name, int(n), int(total))
                            continue
                        if last not in (None, name):
                            print()
                        last = name
                        print(f"\r  {name:<20} {bar(int(n), int(total))} {n}/{total}  ", end="", flush=True)
            if not alive:
                break
            time.sleep(0.15)
        if not on:
            print()
    finally:
        proc.wait()   # Ctrl+C не бросает правки на середине
        os.remove(path)
    if proc.returncode == 77:
        return False, [t("запрос прав отклонён, ничего не изменено", "elevation declined, nothing changed")], []
    if not finished:
        errors.append(t("скрипт остановился раньше времени, код ", "the script stopped early, code ") + str(proc.returncode))
    return finished, errors, results


def key(*allowed):
    while host.kbhit():
        host.getwch()
    while True:
        c = host.getwch()
        if c in ("\x00", "\xe0"):
            host.getwch()
        elif c == "\x03":
            raise KeyboardInterrupt
        elif c in allowed:
            return c
