# Движок правок для Linux и macOS. Его запускает admin_unix.py с правами администратора, задание приходит в JOB.
# Только стандартная библиотека и Python 3.6+: на старых системах работает системный python3.
# Перед каждой правкой прежнее значение пишется в журнал, откат возвращает его.
import json, os, re, shutil, socket, ssl, subprocess, sys, tempfile, time

job = json.loads(JOB.decode("utf-8"))   # noqa: F821 (имя даёт запускающий код)
MAC = sys.platform == "darwin"
EN = job["lang"] == "en"
UID, GID, USER, USER_HOME = job["uid"], job["gid"], job["user"], job["home"]
DIR = "/Library/Application Support/security-tool" if MAC else "/var/lib/security-tool"
UNDO = DIR + "/undo.jsonl"
os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin"
os.umask(0o022)


class Trouble(Exception):
    pass


def msg(ru, en):
    return en if EN else ru


def say(kind, text):
    print(kind + "\t" + " ".join(str(text).split()), flush=True)


def sh(*args, **more):
    """(код, вывод). user=True: от имени пользователя, с его сеансом."""
    env, setup = dict(os.environ, LC_ALL="C"), None
    if more.get("user"):
        env.update(HOME=USER_HOME, USER=USER, LOGNAME=USER, XDG_RUNTIME_DIR="/run/user/%d" % UID,
                   DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/%d/bus" % UID)
        if os.getuid() == 0 and UID != 0:
            def setup():
                os.initgroups(USER, GID)
                os.setgid(GID)
                os.setuid(UID)
    try:
        p = subprocess.run(args, input=more.get("data", b""), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                           preexec_fn=setup, timeout=more.get("timeout", 60), cwd="/")
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)
    return p.returncode, p.stdout.decode("utf-8", "replace").strip()


def need(*args, **more):
    code, out = sh(*args, **more)
    if code:
        raise Trouble(out.splitlines()[-1] if out else "%s: %d" % (args[0], code))
    return out


# ---------- журнал ----------

def open_journal():
    if os.path.islink(DIR):
        raise Trouble("link: " + DIR)
    os.makedirs(DIR, mode=0o755, exist_ok=True)
    st = os.lstat(DIR)
    if st.st_uid != 0:
        raise Trouble(msg("папка журнала принадлежит не администратору: ", "the journal folder is not owned by root: ") + DIR)
    os.chmod(DIR, 0o755)
    items = []
    if os.path.exists(UNDO):
        with open(UNDO, encoding="utf-8") as f:
            items = [json.loads(line) for line in f if line.strip()]
    return items


undo = open_journal()
seen = {e["key"] for e in undo}
group, later = "", []       # later: что перезапустить, когда файлы раздела записаны


def save(key, **entry):
    entry.update(key=key, group=group)
    seen.add(key)
    undo.append(entry)
    with open(UNDO, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


def after(name):
    if name and name not in later:
        later.append(name)


def flush():
    """Перезапуски, без которых файлы не подействуют."""
    for name in later:
        if name == "nm" and shutil.which("nmcli"):
            sh("nmcli", "general", "reload", "conf")
        elif name == "resolved":
            sh("systemctl", "restart", "systemd-resolved")
        elif name == "journald":
            sh("systemctl", "restart", "systemd-journald")
        elif name == "dns" and MAC:
            sh("dscacheutil", "-flushcache")
            sh("killall", "-HUP", "mDNSResponder")
        elif name == "dns":
            sh("resolvectl", "flush-caches")
    del later[:]


# ---------- файлы ----------

def read(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode("latin-1")       # байты чужих строк сохраняются как есть
    except (FileNotFoundError, NotADirectoryError):
        return None


def write(path, text, mode=None):
    """Запись целиком через временный файл рядом: обрыв питания не оставит половину."""
    if os.path.islink(path):
        raise Trouble(msg("файл собирает сама система, не тронут: ", "the system generates this file, left as is: ") + path)
    st = os.stat(path) if os.path.exists(path) else None
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".security-tool")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("latin-1"))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, st.st_mode & 0o7777 if st else mode or 0o644)
        if st:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    if shutil.which("restorecon"):
        sh("restorecon", path)


def make_dirs(path):
    """Создаёт папки, возвращает самую верхнюю из новых."""
    made, d = "", path
    while not os.path.isdir(d):
        made, d = d, os.path.dirname(d)
    os.makedirs(path, exist_ok=True)
    return made


def drop_dirs(path, made):
    """Убирает пустые папки, которые сделала программа."""
    while made and len(path) >= len(made):
        try:
            os.rmdir(path)
        except OSError:
            return
        path = os.path.dirname(path)


def put_file(path, text, then=""):
    text = text.encode("utf-8").decode("latin-1")
    old = read(path)
    if old == text:
        return
    made = make_dirs(os.path.dirname(path))
    if "file|" + path not in seen:
        save("file|" + path, kind="file", path=path, old=old, made=made, then=then)
    write(path, text)
    after(then)


def put_browser(path, values, then=""):
    """Файл политик браузера. Шифрованный DNS включается, только если его серверы отвечают."""
    values = dict(values)
    if values.get("DnsOverHttpsMode") == "?":
        live = [url for ip, host, url in DOH if tls_ok(ip, 443, host)]
        values.pop("DnsOverHttpsMode")
        if live:
            values.update(DnsOverHttpsMode="secure", DnsOverHttpsTemplates=" ".join(live))
    put_file(path, json.dumps(values, indent=1, sort_keys=True) + "\n", then)


def leaves(obj, at=()):
    for k, v in obj.items():
        if isinstance(v, dict) and v:
            for leaf in leaves(v, at + (k,)):
                yield leaf
        else:
            yield at + (k,), v


def put_json(path, obj):
    """Дописывает значения в общий JSON, чужие ключи остаются."""
    text = read(path)
    data = json.loads(text.encode("latin-1").decode("utf-8-sig")) if text and text.strip() else {}
    made = make_dirs(os.path.dirname(path))
    for keys, value in leaves(obj):
        node = data
        for k in keys[:-1]:
            node = node.setdefault(k, {})
            if not isinstance(node, dict):
                raise Trouble(path + ": " + "/".join(keys))
        key = "leaf|%s|%s" % (path, "/".join(keys))
        if key not in seen:
            save(key, kind="leaf", path=path, keys=keys, had=keys[-1] in node, old=node.get(keys[-1]), made=made, fresh=text is None)
        node[keys[-1]] = value
    write(path, json.dumps(data, indent=1, ensure_ascii=True) + "\n")


def put_kv(path, key, value):
    """Строка КЛЮЧ=значение в готовом файле настроек. Нет файла, значит нет и программы."""
    text = read(path)
    if text is None:
        return
    found = re.search(r"(?m)^[ \t]*%s[ \t]*=.*$" % re.escape(key), text)
    line = "%s=%s" % (key, value)
    if found and found.group() == line:
        return
    if "kv|%s|%s" % (path, key) not in seen:
        save("kv|%s|%s" % (path, key), kind="kv", path=path, name=key, old=found.group() if found else None)
    write(path, text[:found.start()] + line + text[found.end():] if found else text.rstrip("\n") + "\n" + line + "\n")


def put_home(rel, text):
    """Файл в домашней папке. Пишется от имени пользователя, чтобы чужая ссылка не увела запись."""
    path = os.path.join(USER_HOME, rel)
    code, old = sh("cat", "--", path, user=True)
    had = code == 0
    if had and old == text.strip():
        return
    if "home|" + rel not in seen:
        save("home|" + rel, kind="home", rel=rel, had=had, old=old if had else None)
    write_home(rel, text)


def write_home(rel, text):
    need("/bin/sh", "-c", 'mkdir -p "$(dirname "$1")" && cat > "$1"', "sh", os.path.join(USER_HOME, rel), user=True, data=text.encode("utf-8"))


HOSTS = "/etc/hosts"


def clean_hosts():
    return re.sub(r"(?s)\n?# security-tool begin\n.*?# security-tool end\n", "", read(HOSTS) or "")


def put_hosts():
    text = clean_hosts()
    if "hosts" not in seen:
        save("hosts", kind="hosts")
    write(HOSTS, text + "\n# security-tool begin\n" + "".join("0.0.0.0 %s\n" % d for d in job["trackers"]) + "# security-tool end\n")
    after("dns")


# ---------- службы, ядро, рабочий стол ----------

def put_service(unit, who="root"):
    ctl = ["systemctl"] + (["--user"] if who == "user" else [])
    as_user = who == "user"
    if not shutil.which("systemctl"):
        return
    enabled = sh(*(ctl + ["is-enabled", unit]), user=as_user)[1].splitlines()
    enabled = enabled[-1].strip() if enabled else ""
    if enabled not in ("enabled", "enabled-runtime", "static", "indirect", "disabled", "generated", "alias"):
        return      # нет такой службы или уже закрыта
    active = sh(*(ctl + ["is-active", unit]), user=as_user)[0] == 0
    if enabled == "disabled" and not active:
        return
    how = "disable" if enabled in ("enabled", "enabled-runtime") else "mask"
    if "svc|%s|%s" % (who, unit) not in seen:
        save("svc|%s|%s" % (who, unit), kind="svc", unit=unit, who=who, how=how, active=active)
    need(*(ctl + [how, "--now", unit]), user=as_user)


def put_launchd(label):
    """Служба macOS."""
    if re.search(r'"%s"\s*=>\s*(true|disabled)' % re.escape(label), sh("launchctl", "print-disabled", "system")[1]):
        return
    if sh("launchctl", "print", "system/" + label)[0]:
        return      # такой службы нет
    if "launchd|" + label not in seen:
        save("launchd|" + label, kind="launchd", label=label)
    need("launchctl", "disable", "system/" + label)
    sh("launchctl", "bootout", "system/" + label)


def put_sysctl(key, value):
    path = "/proc/sys/" + key.replace(".", "/")
    old = read(path)
    if old is None or old.strip() == str(value):
        return
    if "sysctl|" + key not in seen:
        save("sysctl|" + key, kind="sysctl", path=path, old=old.strip())
    with open(path, "w") as f:
        f.write(str(value))


def put_gsetting(schema, key, value):
    code, old = sh("gsettings", "get", schema, key, user=True)
    if code or old == value:
        return
    if "gset|%s|%s" % (schema, key) not in seen:
        save("gset|%s|%s" % (schema, key), kind="gset", schema=schema, name=key, old=old)
    need("gsettings", "set", schema, key, value, user=True)


def kde(verb):
    return next((n for n in (verb + "6", verb + "5") if shutil.which(n)), None)


def put_kde(file, section, key, value):
    get, put = kde("kreadconfig"), kde("kwriteconfig")
    if not get or not put:
        return
    old = sh(get, "--file", file, "--group", section, "--key", key, "--default", "__none__", user=True)[1]
    if old == value:
        return
    if "kde|%s|%s|%s" % (file, section, key) not in seen:
        save("kde|%s|%s|%s" % (file, section, key), kind="kde", file=file, section=section, name=key, old=old)
    need(put, "--file", file, "--group", section, "--key", key, value, user=True)


TYPES = {"boolean": "-bool", "integer": "-int", "float": "-float", "string": "-string"}


def defaults(who, *args):
    return sh(*(["defaults"] + (["-currentHost"] if who == "host" else []) + list(args)), user=who != "root")


def put_default(who, domain, key, kind, value):
    """Настройка macOS. who: root, user или host (только этот компьютер)."""
    code, out = defaults(who, "read-type", domain, key)
    old_kind = out.split()[-1] if code == 0 and out else ""
    if old_kind and old_kind not in TYPES:
        raise Trouble("%s %s: %s" % (domain, key, old_kind))
    old = defaults(who, "read", domain, key)[1] if old_kind else None
    if old is not None and old == {"true": "1", "false": "0"}.get(value, value):
        return
    name = "def|%s|%s|%s" % (who, domain, key)
    if name not in seen:
        save(name, kind="def", who=who, domain=domain, name=key, type=old_kind, old=old)
    code, out = defaults(who, "write", domain, key, "-" + kind, value)
    if code:
        raise Trouble(out.splitlines()[-1] if out else domain)


# ---------- сеть ----------

DOH = [("9.9.9.9", "dns.quad9.net", "https://dns.quad9.net/dns-query"), ("1.1.1.1", "cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
       ("94.140.14.14", "dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query")]


def context():
    for ca in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem"):
        if os.path.exists(ca):
            return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


def tls_ok(ip, port, host):
    try:
        with socket.create_connection((ip, port), timeout=4) as raw:
            raw.settimeout(5)
            with context().wrap_socket(raw, server_hostname=host):
                return True
    except (OSError, ValueError):
        return False


def dns_works():
    for _ in range(4):
        for name in ("example.com", "ya.ru"):
            try:
                socket.gethostbyname(name)
                return True
            except OSError:
                pass
        time.sleep(0.7)
    return False


def cmd_dns():
    """DNS по TLS через systemd-resolved. Не ответил, значит сразу возвращается прежний."""
    if sh("systemctl", "is-active", "systemd-resolved")[0] or "127.0.0.5" not in (read("/etc/resolv.conf") or ""):
        raise Trouble(msg("DNS ведёт не systemd-resolved, зашифрован только DNS браузеров", "DNS is not run by systemd-resolved, only browser DNS is encrypted"))
    live = [(ip, host) for ip, host, _ in DOH if tls_ok(ip, 853, host)]
    if not live:
        raise Trouble(msg("серверы шифрованного DNS не отвечают, DNS не тронут", "encrypted DNS servers do not answer, DNS left as is"))
    if not dns_works():
        raise Trouble(msg("DNS не работал ещё до правки, не тронут", "DNS was broken before the change, left as is"))
    path = "/etc/systemd/resolved.conf.d/90-security-tool-dns.conf"
    put_file(path, "[Resolve]\nDNS=%s\nFallbackDNS=\nDomains=~.\nDNSOverTLS=yes\n" % " ".join("%s#%s" % x for x in live))
    sh("systemctl", "restart", "systemd-resolved")
    if not dns_works():
        undo_where(lambda e: e["key"] == "file|" + path)
        sh("systemctl", "restart", "systemd-resolved")
        raise Trouble(msg("шифрованный DNS не отвечает, прежний возвращён", "encrypted DNS does not answer, the old one is back"))


def cmd_ipv6off():
    """macOS: IPv6 по каждой сетевой службе."""
    for name in need("networksetup", "-listallnetworkservices").splitlines()[1:]:
        if name.startswith("*") or "IPv6: Automatic" not in sh("networksetup", "-getinfo", name)[1]:
            continue
        if "v6|" + name not in seen:
            save("v6|" + name, kind="v6", name=name)
        need("networksetup", "-setv6off", name)


def cmd_hostname():
    if MAC:
        for part in ("ComputerName", "LocalHostName", "HostName"):
            code, old = sh("scutil", "--get", part)
            old = old if code == 0 else ""
            if old == "Mac":
                continue
            if "name|" + part not in seen:
                save("name|" + part, kind="name", part=part, old=old)
            need("scutil", "--set", part, "Mac")
        return
    put_file("/etc/hostname", "pc\n")       # подействует после перезагрузки: смена на лету ломает вход в X11
    text = read(HOSTS) or ""
    if "# security-tool host" not in text:
        if "hostline" not in seen:
            save("hostline", kind="hostline")
        write(HOSTS, text.rstrip("\n") + "\n127.0.1.1 pc # security-tool host\n")


def cmd_firewall():
    """Включает готовый брандмауэр. На компьютере, куда заходят по SSH, не трогает: можно отрезать себя."""
    if MAC:
        tool = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        for flag, read_flag in (("--setglobalstate", "--getglobalstate"), ("--setstealthmode", "--getstealthmode")):
            out = sh(tool, read_flag)[1].lower()
            if "enabled" in out or "state = 1" in out or " on" in out:
                continue
            if "alf|" + flag not in seen:
                save("alf|" + flag, kind="alf", flag=flag)
            need(tool, flag, "on")
        return
    if job["ssh"] or sh("systemctl", "is-active", "ssh")[0] == 0 or sh("systemctl", "is-active", "sshd")[0] == 0:
        raise Trouble(msg("включён вход по SSH, брандмауэр не тронут", "SSH access is on, the firewall is left as is"))
    if shutil.which("firewall-cmd") and sh("firewall-cmd", "--state")[0] == 0:
        zone = need("firewall-cmd", "--get-default-zone")
        if zone not in ("public", "block", "drop"):
            if "zone" not in seen:
                save("zone", kind="zone", old=zone)
            need("firewall-cmd", "--set-default-zone=public")
    elif shutil.which("ufw"):
        if "inactive" in need("ufw", "status"):
            if "ufw" not in seen:
                save("ufw", kind="ufw")
            need("ufw", "--force", "enable")
    else:
        raise Trouble(msg("нет ufw и firewalld, поставь один из них", "no ufw or firewalld, install one of them"))


def cmd_profile(name, text):
    """Профиль macOS: пишется в «Загрузки» и открывается, ставит его человек в Системных настройках."""
    rel = "Downloads/security-tool-%s.mobileconfig" % name
    live = next((url for ip, host, url in DOH if tls_ok(ip, 443, host)), "")
    put_home(rel, text.replace("@DOH@", live or DOH[0][2]))
    sh("open", os.path.join(USER_HOME, rel), user=True)
    if "profile|" + name not in seen:
        save("profile|" + name, kind="profile", name=name)
    say("R", msg("Открой «Системные настройки», раздел «Профили», и установи security tool: ", "Open System Settings, Profiles, and install security tool: ") + name)


OPS = {"file": put_file, "browser": put_browser, "json": put_json, "kv": put_kv, "home": put_home, "hosts": put_hosts, "svc": put_service,
       "launchd": put_launchd, "sysctl": put_sysctl, "gset": put_gsetting, "kde": put_kde, "def": put_default, "dns": cmd_dns,
       "ipv6off": cmd_ipv6off, "hostname": cmd_hostname, "firewall": cmd_firewall, "profile": cmd_profile}


# ---------- откат ----------

def undo_one(e):
    kind = e["kind"]
    if kind == "file":
        if e["old"] is None:
            if os.path.exists(e["path"]):
                os.unlink(e["path"])
            drop_dirs(os.path.dirname(e["path"]), e["made"])
        else:
            write(e["path"], e["old"])
        after(e["then"])
        if "resolved.conf.d" in e["path"]:
            after("resolved")
    elif kind == "leaf":
        text = read(e["path"])
        data = json.loads(text.encode("latin-1").decode("utf-8-sig")) if text else {}
        chain = [data]
        for k in e["keys"][:-1]:
            chain.append(chain[-1].setdefault(k, {}))
        if e["had"]:
            chain[-1][e["keys"][-1]] = e["old"]
        else:
            chain[-1].pop(e["keys"][-1], None)
            for parent, k in reversed(list(zip(chain, e["keys"][:-1]))):
                if not parent[k]:
                    del parent[k]
        if data or not e["fresh"]:
            make_dirs(os.path.dirname(e["path"]))
            write(e["path"], json.dumps(data, indent=1, ensure_ascii=True) + "\n")
        elif os.path.exists(e["path"]):
            os.unlink(e["path"])
            drop_dirs(os.path.dirname(e["path"]), e["made"])
    elif kind == "kv":
        text = read(e["path"])
        if text is not None:
            found = re.search(r"(?m)^[ \t]*%s[ \t]*=.*$\n?" % re.escape(e["name"]), text)
            if found:
                write(e["path"], text[:found.start()] + (e["old"] + "\n" if e["old"] is not None else "") + text[found.end():])
    elif kind == "home":
        if e["had"]:
            write_home(e["rel"], e["old"] + "\n")
        else:
            sh("rm", "-f", "--", os.path.join(USER_HOME, e["rel"]), user=True)
    elif kind == "hosts":
        write(HOSTS, clean_hosts())
        after("dns")
    elif kind == "hostline":
        write(HOSTS, re.sub(r"(?m)^127\.0\.1\.1 pc # security-tool host\n?", "", read(HOSTS) or ""))
    elif kind == "svc":
        ctl, user = ["systemctl"] + (["--user"] if e["who"] == "user" else []), e["who"] == "user"
        need(*(ctl + ["unmask" if e["how"] == "mask" else "enable", e["unit"]]), user=user)
        if e["active"]:
            sh(*(ctl + ["start", e["unit"]]), user=user)
    elif kind == "launchd":
        need("launchctl", "enable", "system/" + e["label"])
    elif kind == "sysctl":
        try:
            with open(e["path"], "w") as f:
                f.write(e["old"])
        except OSError:     # часть настроек ядро возвращает только после перезагрузки, файл уже убран
            pass
    elif kind == "gset":
        need("gsettings", "set", e["schema"], e["name"], e["old"], user=True)
    elif kind == "kde":
        put = kde("kwriteconfig")
        if put:
            need(*([put, "--file", e["file"], "--group", e["section"], "--key", e["name"]] + (["--delete"] if e["old"] == "__none__" else [e["old"]])), user=True)
    elif kind == "def":
        if e["type"]:
            value = {"1": "true", "0": "false"}.get(e["old"], e["old"]) if e["type"] == "boolean" else e["old"]
            code, out = defaults(e["who"], "write", e["domain"], e["name"], TYPES[e["type"]], value)
            if code:
                raise Trouble(out)
        else:
            defaults(e["who"], "delete", e["domain"], e["name"])
    elif kind == "v6":
        need("networksetup", "-setv6automatic", e["name"])
    elif kind == "name":
        need("scutil", "--set", e["part"], e["old"])
    elif kind == "alf":
        need("/usr/libexec/ApplicationFirewall/socketfilterfw", e["flag"], "off")
    elif kind == "zone":
        need("firewall-cmd", "--set-default-zone=" + e["old"])
    elif kind == "ufw":
        need("ufw", "--force", "disable")
    elif kind == "profile":
        ident = "app.security-tool." + e["name"]
        if ident in sh("profiles", "list", user=True)[1]:
            if sh("profiles", "remove", "-identifier", ident, user=True)[0] and sh("profiles", "remove", "-identifier", ident)[0]:
                raise Trouble(msg("удали профиль security tool в Системных настройках: ", "remove the security tool profile in System Settings: ") + e["name"])


def undo_where(want, show=False):
    items = [e for e in undo if want(e)][::-1]
    for n, e in enumerate(items, 1):
        try:
            undo_one(e)
            undo.remove(e)
            seen.discard(e["key"])
        except Exception as x:
            say("E", "%s: %s" % (e["key"], x))
        if show:
            say("P", "%s|%d|%d" % (msg("Возврат", "Restoring"), n, len(items)))
    if undo:
        tmp = UNDO + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in undo)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, UNDO)
    elif os.path.exists(UNDO):
        os.unlink(UNDO)


if job["undo"]:
    undo_where(lambda e: e["group"] in job["undo"], True)
    flush()
for block in job["groups"]:
    group = block["id"]
    for n, op in enumerate(block["ops"], 1):
        try:
            OPS[op[0]](*op[1:])
        except Exception as x:
            say("E", "%s: %s" % (" ".join(str(a) for a in op[:3])[:90], x))
        say("P", "%s|%d|%d" % (block["title"], n, len(block["ops"])))
    flush()
say("D", "")
