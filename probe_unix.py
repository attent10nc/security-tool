"""Что проверка узнаёт о Linux и macOS. Ничего не меняет и прав администратора не просит."""
import functools, json, os, pathlib, re, shutil, socket, ssl
import clean_unix as clean
import host
from lang import t

NET = pathlib.Path("/sys/class/net")
HOME = host.HOME
REMOTE = {"anydesk", "teamviewerd", "teamviewer", "rustdesk", "x11vnc", "x0vncserver", "vino-server", "krfb", "xrdp", "nxserver.bin", "nxnode.bin",
          "gnome-remote-desktop-daemon", "wayvnc", "parsecd", "screenconnect", "todesk", "sunloginclient", "chrome-remote-desktop-host",
          "ardagent", "screensharingd", "remoting_me2me_host", "splashtop"}
CA_FILES = ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem")
CA_DIRS = ("/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors", "/etc/ca-certificates/trust-source/anchors", "/usr/share/pki/trust/anchors",
           "/etc/pki/trust/anchors")


def text(path):
    try:
        return pathlib.Path(path).read_text("utf-8", "replace").strip()
    except OSError:
        return ""


def parsed(*args):
    try:
        return json.loads(host.run(*args))
    except ValueError:
        return []


def active(*units):
    return any(host.run("systemctl", "is-active", u) == "active" for u in units)


def resolver():
    """Кто на самом деле отвечает на DNS: это имя возвращает адрес спросившего сервера."""
    try:
        return [socket.gethostbyname("whoami.akamai.net")]
    except OSError:
        return []


# ---------- Linux ----------

def is_tunnel(dev):
    return bool(dev) and ((NET / dev / "tun_flags").exists() or text(NET / dev / "type") == "65534" or "DEVTYPE=wireguard" in text(NET / dev / "uevent")
                          or dev.startswith(("wg", "tun", "tap", "ppp", "ipsec", "nordlynx", "proton", "mullvad", "amn")))


def linux_dns(dev, phys):
    """(серверы, зашифрованные из них, серверы настоящей карты)"""
    links = {}
    for line in host.run("resolvectl", "dns").splitlines():
        m = re.match(r"(?:Link \d+ \((\S+)\)|(Global)):\s*(.*)", line)
        if m:
            links[m[1] or ""] = [w.split("#")[0].split("%")[0] for w in m[3].split()]
    plain = re.findall(r"(?m)^nameserver\s+(\S+)", text("/etc/resolv.conf"))
    if not links:
        local = {"dnscrypt-proxy", "stubby", "adguardhome", "cloudflared"} & clean.running()
        return plain, (plain if local and any(p.startswith("127.") for p in plain) else []), []
    dns = list(dict.fromkeys(links.get("", []) + links.get(dev, []))) or plain
    secure = "+DNSOverTLS" in host.run("resolvectl", "status")
    return dns, (dns if secure else []), list(dict.fromkeys(d for p in phys for d in links.get(p, [])))


def collect_linux():
    route = (parsed("ip", "-j", "-4", "route", "get", "1.1.1.1") or [{}])[0]
    dev = route.get("dev", "")
    phys = [p.name for p in NET.iterdir() if (p / "device").exists() and text(p / "operstate") == "up"] if NET.is_dir() else []
    if not phys and dev and not is_tunnel(dev):
        phys = [dev]        # виртуальная машина или контейнер
    addrs = {a.get("ifname"): a.get("addr_info", []) for a in parsed("ip", "-j", "addr")}
    v4 = [a for p in phys for a in addrs.get(p, []) if a.get("family") == "inet"]
    v6 = [a["local"] for p in phys for a in addrs.get(p, []) if a.get("family") == "inet6" and a.get("local", "")[:1] in "23"]
    main = parsed("ip", "-j", "-4", "route", "show", "table", "main")
    gateway = next((r.get("gateway", "") for r in main if r.get("dst") == "default" and r.get("dev") in phys), "")
    near = [n for n in parsed("ip", "-j", "-4", "neigh") if n.get("dev") in phys and n.get("lladdr") and "FAILED" not in n.get("state", [])]
    mac = next((n["lladdr"] for n in near if n.get("dst") == gateway), "")
    wifi = ""
    if any((NET / p / "wireless").exists() or (NET / p / "phy80211").exists() for p in phys):
        line = next((x for x in host.run("nmcli", "-t", "-f", "ACTIVE,SECURITY", "dev", "wifi", "list", "--rescan", "no").splitlines() if x.startswith("yes:")), "")
        found = re.search(r"WPA3|WPA2|WPA|WEP|OWE", line)
        wifi = found.group() if found else "-" if line else ""
    roots = [p.name for d in CA_DIRS if os.path.isdir(d) for p in pathlib.Path(d).rglob("*") if p.suffix.lower() in (".crt", ".pem", ".cer", ".der")]
    dns, secure, physdns = linux_dns(dev, phys)
    wall = "ENABLED=yes" in text("/etc/ufw/ufw.conf") or active("firewalld", "nftables", "ufw") if host.SYSTEMD else "ENABLED=yes" in text("/etc/ufw/ufw.conf")
    return {"alias": dev, "desc": dev, "hw": not is_tunnel(dev), "media": "802.11" if wifi else "", "dns": dns, "doh": secure, "resolver": resolver(),
            "firewall": 0 if wall else 1, "profiles": [], "gateway": gateway, "wifi": wifi, "roots": roots,
            "twins": [n["dst"] for n in near if mac and n["lladdr"] == mac and n.get("dst") != gateway],
            "physip": [a["local"] for a in v4], "nets": [f"{a['local']}/{a.get('prefixlen', 32)}" for a in v4], "phys6": v6, "physdns": physdns,
            "routes": [r["dst"] for r in main if r.get("dev") in phys and r.get("gateway") and "/" in r.get("dst", "") and not r["dst"].endswith("/32")],
            "mtu": int(text(NET / dev / "mtu") or 0) if dev else 0}


# ---------- macOS ----------

def collect_mac():
    route = host.run("route", "-n", "get", "1.1.1.1")
    dev = (re.search(r"interface: (\S+)", route) or [None, ""])[1]
    phys = [d for d in re.findall(r"(?m)^Device: (en\d+)", host.run("networksetup", "-listallhardwareports")) if host.run("ipconfig", "getifaddr", d)]
    info = {d: host.run("ifconfig", d) for d in {*phys, dev} if d}
    nets, ips, v6 = [], [], []
    for p in phys:
        for ip, hexmask in re.findall(r"inet (\d+\.\d+\.\d+\.\d+) netmask 0x([0-9a-f]{8})", info[p]):
            ips.append(ip)
            nets.append(f"{ip}/{bin(int(hexmask, 16)).count('1')}")
        v6 += re.findall(r"inet6 ([23][0-9a-f:]+)", info[p])
    rows = [r.split() for r in host.run("netstat", "-rn", "-f", "inet").splitlines()]
    gateway = next((r[1] for r in rows if len(r) > 3 and r[0] == "default" and r[3] in phys), "")
    near = re.findall(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+) on (\S+)", host.run("arp", "-an"))
    mac = next((m for ip, m, _ in near if ip == gateway), "")
    dns_text = host.run("scutil", "--dns")
    dns = list(dict.fromkeys(re.findall(r"nameserver\[\d+\] : (\S+)", dns_text.split("DNS configuration (for scoped")[0])))
    scoped = [b for b in dns_text.split("resolver #") if any(f"({p})" in b for p in phys)]
    air = host.run("system_profiler", "SPAirPortDataType", timeout=25)
    current = air.split("Current Network Information:")[1][:900] if "Current Network Information:" in air else ""
    kind = re.search(r"Security: .*?(WPA3|WPA2|WPA|WEP|OWE|None)", current)
    labels = set(re.findall(r'"labl"<blob>="([^"]+)"', host.run("security", "find-certificate", "-a", "/Library/Keychains/System.keychain")
                            + host.run("security", "find-certificate", "-a", str(HOME / "Library/Keychains/login.keychain-db"))))
    spy = re.compile(r"Russian Trusted|Kaspersky|ESET|Avast|AdGuard|Fiddler|mitmproxy|Charles Proxy|PortSwigger|Proxyman|HTTP Toolkit|Bitdefender|Dr\.?Web", re.I)
    odd = []
    for r in rows:
        if len(r) > 3 and r[3] in phys and "G" in r[2] and r[0] != "default" and "/" in r[0]:
            base, _, bits = r[0].partition("/")
            odd.append(".".join((base.split(".") + ["0"] * 4)[:4]) + "/" + bits)
    wall = host.run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
    tunnel = dev.startswith(("utun", "ipsec", "ppp", "tun", "tap"))
    return {"alias": dev, "desc": dev, "hw": not tunnel, "media": "802.11" if current else "", "dns": dns, "doh": ["dns"] if "app.security-tool.internet" in host.run("profiles", "list") else [],
            "resolver": resolver(), "firewall": 0 if "enabled" in wall.lower() or "State = 1" in wall else 1, "profiles": [], "gateway": gateway,
            "wifi": {"None": "-"}.get(kind[1], kind[1]) if kind else "", "roots": sorted(x for x in labels if spy.search(x)),
            "twins": [ip for ip, m, d in near if mac and m == mac and ip != gateway and d in phys], "physip": ips, "nets": nets, "phys6": v6,
            "physdns": list(dict.fromkeys(x for b in scoped for x in re.findall(r"nameserver\[\d+\] : (\S+)", b))), "routes": odd,
            "mtu": int((re.search(r"mtu (\d+)", info.get(dev, "")) or [0, 0])[1])}


def collect():
    return collect_mac() if host.MAC else collect_linux()


# ---------- сеть ----------

def web(url):
    """Ответ сайта. curl есть в macOS и почти в любом Linux, иначе свой Python."""
    if shutil.which("curl"):
        return host.run("curl", "-fsS", "-m", "9", "--proto", "=https", "-A", "Mozilla/5.0", url, timeout=12)
    import urllib.request
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=9, context=context()) as r:
        return r.read(200000).decode("utf-8", "replace").strip()


def context():
    ca = next((p for p in CA_FILES if os.path.exists(p)), None)
    return ssl.create_default_context(cafile=ca)


def tls():
    """Кто выдал сертификат сайту. BAD: подпись не сходится с корнями системы."""
    try:
        with socket.create_connection(("www.cloudflare.com", 443), timeout=8) as raw, context().wrap_socket(raw, server_hostname="www.cloudflare.com") as s:
            parts = dict(x[0] for x in s.getpeercert().get("issuer", ()))
            return f"CN={parts.get('commonName', '')}, O={parts.get('organizationName', '')}"
    except ssl.SSLCertVerificationError:
        return "BAD" if any(map(os.path.exists, CA_FILES)) else ""


# ---------- компьютер ----------

def language():
    if host.MAC:
        m = re.search(r'"?([a-z]{2,3}(?:-[A-Za-z]+)*)"?', host.run("defaults", "read", "-g", "AppleLanguages"))
        return m[1] if m else ""
    tag = (os.environ.get("LC_ALL") or os.environ.get("LANG") or "").split(".")[0].replace("_", "-")
    return "" if tag in ("C", "POSIX") else tag


def region():
    value = host.run("defaults", "read", "-g", "AppleLocale") if host.MAC else (os.environ.get("LC_ALL") or os.environ.get("LANG") or "").split(".")[0]
    m = re.search(r"_([A-Z]{2})", value)
    return m[1] if m else ""


@functools.lru_cache(1)
def screen_size():
    if host.MAC:
        m = re.search(r"Resolution: (\d+) x (\d+)", host.run("system_profiler", "SPDisplaysDataType", timeout=25))
        return (int(m[1]), int(m[2])) if m else (0, 0)
    for p in sorted(pathlib.Path("/sys/class/drm").glob("card*-*")):
        if text(p / "status") == "connected":
            m = re.match(r"(\d+)x(\d+)", text(p / "modes"))
            if m:
                return int(m[1]), int(m[2])
    return 0, 0


def own_fonts():
    dirs = [HOME / "Library/Fonts"] if host.MAC else [HOME / ".local/share/fonts", HOME / ".fonts"]
    return sum(1 for d in dirs if d.is_dir() for p in d.rglob("*") if p.suffix.lower() in (".ttf", ".otf", ".ttc", ".dfont"))


def accounts():
    """Учётные записи облака, в которые вошли на компьютере."""
    if host.MAC:
        return re.findall(r'AccountID = "?([^";\s]+)', host.run("defaults", "read", "MobileMeAccounts", "Accounts"))
    return re.findall(r"(?m)^PresentationIdentity=(\S+)", text(HOME / ".config/goa-1.0/accounts.conf"))


def networks():
    if host.MAC:
        return max(len(host.run("networksetup", "-listpreferredwirelessnetworks", "en0").splitlines()) - 1, 0)
    return sum(":802-11-wireless" in x for x in host.run("nmcli", "-t", "-f", "NAME,TYPE", "con").splitlines())


def random_mac():
    """Случайный ли адрес у Wi-Fi. None, если Wi-Fi нет."""
    if host.MAC:
        m = re.search(r"ether ([0-9a-f]{2})", host.run("ifconfig", "en0"))
        return bool(int(m[1], 16) & 2) if m else None
    for p in NET.iterdir() if NET.is_dir() else ():
        if (p / "wireless").exists() or (p / "phy80211").exists():
            return bool(int(text(p / "address")[:2] or "0", 16) & 2)
    return None


def encrypted_disk():
    if host.MAC:
        state = host.run("fdesetup", "status")
        return None if not state else "On" in state
    tree = parsed("lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT")

    def find(nodes, crypt):
        for n in nodes or []:
            here = crypt or n.get("type") == "crypt"
            if n.get("mountpoint") == "/":
                return here
            deep = find(n.get("children"), here)
            if deep is not None:
                return deep
        return None
    return find(tree.get("blockdevices"), False) if isinstance(tree, dict) else None


def encrypted_swap():
    rows = text("/proc/swaps").splitlines()[1:]
    return all(re.search(r"zram|dm-|mapper", r) for r in rows) if rows else True


def secure_boot():
    try:
        return pathlib.Path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").read_bytes()[-1] == 1
    except (OSError, IndexError):
        return None


def automatic_login():
    if host.MAC:
        return bool(host.run("defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"))
    joined = "\n".join(text(p) for p in ("/etc/gdm3/custom.conf", "/etc/gdm/custom.conf", "/etc/sddm.conf", "/etc/lightdm/lightdm.conf",
                                         *map(str, pathlib.Path("/etc/sddm.conf.d").glob("*.conf"))))
    return bool(re.search(r"(?im)^\s*(AutomaticLoginEnable\s*=\s*true|autologin-user\s*=\s*\S+|User\s*=\s*\S+)", joined))


def ssh_server():
    if host.MAC:
        m = re.search(r'"com\.openssh\.sshd"\s*=>\s*(\w+)', host.run("launchctl", "print-disabled", "system"))
        return bool(m) and m[1] in ("enabled", "false")     # без записи вход по SSH выключен, так поставляется macOS
    return active("ssh", "sshd", "ssh.socket", "sshd.socket") if host.SYSTEMD else None


def using_camera():
    """Программы, которые держат камеру (видны только свои)."""
    out = set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if any(os.readlink(fd.path).startswith("/dev/video") for fd in os.scandir(f"/proc/{pid}/fd")):
                out.add(text(f"/proc/{pid}/comm"))
        except OSError:
            pass
    return sorted(out - {"wireplumber", "pipewire"})


def policy_value(browser, name):
    """Значение политики браузера."""
    import tweaks_unix
    if host.MAC:
        domain = tweaks_unix.MAC_APPS[browser][1]
        got = host.run("defaults", "read", f"/Library/Managed Preferences/{domain}", name)
        return {"1": 1, "0": 0}.get(got, got or None)
    for folder in tweaks_unix.ETC[browser][0]:
        for p in sorted(pathlib.Path(folder).glob("*.json")):
            try:
                value = json.loads(text(p) or "{}").get(name)
            except ValueError:
                continue
            if value is not None:
                return int(value) if isinstance(value, bool) else value
    return None


def browsers():
    import tweaks_unix
    known = tweaks_unix.MAC_APPS if host.MAC else tweaks_unix.ETC
    return {n: n for n, (_, _, root) in clean.BROWSERS.items() if n in known and root.is_dir()}


def yes_no(value, detail=""):
    return (None, "") if value is None else (float(value), detail)


def checks(s):
    """Проверки системы и следов. s: модуль scan, из него берутся общие помощники."""
    SYS, TRACE, g, name = s.SYS, s.TRACE, s.tweaks.GROUPS, host.NAME
    share = clean.SHARE
    out = [
        (SYS, 20, ("Телеметрия отключена", "Telemetry is off"), ("твик «Телеметрия»", "tweak: Telemetry"), lambda f: s.ratio("telemetry")),
        (SYS, 10, ("Сильное шифрование", "Strong encryption"), ("твик «Шифрование»", "tweak: Encryption"), lambda f: s.ratio("crypto")),
        (SYS, 10, ("Диск зашифрован", "Disk is encrypted"), ("включи FileVault", "turn on FileVault") if host.MAC else ("нужен LUKS, ставится вместе с системой", "needs LUKS, set up with the system"),
         lambda f: yes_no(encrypted_disk())),
        (SYS, 8, ("Брандмауэр включён", "Firewall is on"), ("твик «Локальная сеть»", "tweak: Local network"), lambda f: yes_no(f.sys.get("firewall") == 0 if f.sys else None)),
        (SYS, 8, ("Нет программ удалённого доступа", "No remote access programs"), ("закрой или удали их", "close or remove them"), s.c_remote),
        (SYS, 6, ("Вход по SSH закрыт", "SSH access is closed"), ("выключи службу ssh", "turn off the ssh service"), lambda f: yes_no(None if ssh_server() is None else not ssh_server())),
        (SYS, 4, ("Нет входа без пароля", "No automatic sign-in"), ("отключи автовход", "turn off automatic sign-in"), lambda f: yes_no(not automatic_login())),
        (SYS, 4, ("Без облачной учётной записи", "No cloud account"), ("выйди из неё в настройках", "sign out in the settings"), s.c_account),
    ]
    if host.MAC:
        out += [
            (SYS, 6, ("Реклама и её ID отключены", "Ads and ad ID are off"), ("твик «Реклама»", "tweak: Ads"), lambda f: s.ratio("ads")),
            (SYS, 6, ("Siri и подсказки отключены", "Siri and suggestions are off"), ("твик «ИИ и поиск»", "tweak: AI and search"), lambda f: s.ratio("ai")),
            (SYS, 6, ("Защита системы (SIP) включена", "System Integrity Protection is on"), ("csrutil enable", "csrutil enable"),
             lambda f: yes_no("enabled" in host.run("csrutil", "status") if shutil.which("csrutil") else None)),
            (SYS, 4, ("Gatekeeper включён", "Gatekeeper is on"), ("включи его в настройках", "turn it on in the settings"),
             lambda f: yes_no("enabled" in host.run("spctl", "--status") if shutil.which("spctl") else None))]
    else:
        out += [
            (SYS, 6, ("Место и экран блокировки закрыты", "Location and lock screen closed"), ("твик «Доступ приложений»", "tweak: App access"), lambda f: s.ratio("access")),
            (SYS, 4, ("Программы не видят чужие клавиши", "Programs cannot see other keystrokes"), ("выбери сеанс Wayland", "choose a Wayland session"),
             lambda f: yes_no({"wayland": True, "x11": False}.get(os.environ.get("XDG_SESSION_TYPE", "")), os.environ.get("XDG_SESSION_TYPE", ""))),
            (SYS, 5, ("AppArmor или SELinux работает", "AppArmor or SELinux works"), ("включи в загрузчике", "enable it in the boot loader"),
             lambda f: yes_no(text("/sys/module/apparmor/parameters/enabled") == "Y" or text("/sys/fs/selinux/enforce") == "1")),
            (SYS, 4, ("Файл подкачки зашифрован", "Swap is encrypted"), ("перейди на zram или LUKS", "move to zram or LUKS"), lambda f: yes_no(encrypted_swap())),
            (SYS, 3, ("Безопасная загрузка включена", "Secure Boot is on"), ("включи Secure Boot в BIOS", "enable Secure Boot in the BIOS"), lambda f: yes_no(secure_boot())),
            (SYS, 4, ("Домашняя папка закрыта", "Home folder is closed"), ("chmod 700 ~", "chmod 700 ~"), lambda f: yes_no(not HOME.stat().st_mode & 0o077)),
            (SYS, 5, ("Камера свободна", "The camera is idle"), ("закрой эту программу", "close that program"), lambda f: yes_no(not using_camera(), ", ".join(using_camera())))]
    if random_mac() is not None:
        out.append((s.NET, 3, ("Случайный MAC в Wi-Fi", "Random Wi-Fi MAC"), ("твик «Интернет»", "tweak: Internet") if host.LINUX else ("включи «Частный адрес Wi-Fi»", "turn on Private Wi-Fi Address"),
                    lambda f: yes_no(random_mac())))
    out += [
        (TRACE, 10, (f"{name} не пишет следы"[:38], "The system records no traces"), ("твик «Следы на диске»", "tweak: Disk traces"), lambda f: s.ratio("traces")),
        (TRACE, 5, ("Нет списков недавних файлов", "No recent files lists"), s.CLEAN, s.counted(lambda: sum(p.stat().st_size for p in clean.recents()) // 1024, 60)),
        (TRACE, 5, ("Нет истории терминала", "No terminal history"), s.CLEAN, s.counted(lambda: sum(p.stat().st_size for p in clean.shell_history()) // 1024, 30)),
        (TRACE, 3, ("Корзина пуста", "The bin is empty"), ("«Очистка», «Корзина»", "Cleanup, Recycle bin"),
         s.counted(lambda: sum(1 for p in (clean.TRASH if host.MAC else clean.TRASH / "files").glob("*") if not p.name.startswith(".")), 20)),
        (TRACE, 4, ("Нет истории сетей Wi-Fi", "No Wi-Fi network history"), ("забудь старые сети", "forget old networks"), s.counted(lambda: max(networks() - 1, 0), 10)),
        (TRACE, 4, ("Нет редких шрифтов", "No rare fonts"), ("по ним сайт узнаёт компьютер", "sites recognize you by them"), s.counted(own_fonts, 20)),
        (TRACE, 2, ("Часы идут точно", "The clock is exact"), ("включи синхронизацию времени", "turn on time sync"), s.c_clock),
        (TRACE, 2, ("Обычный размер экрана", "Common screen size"), ("редкий размер выдаёт", "a rare size stands out"), s.c_screen),
    ]
    if host.LINUX:
        out += [
            (TRACE, 3, ("Нет кэша миниатюр, МБ", "No thumbnail cache, MB"), ("«Очистка», «Мусор»", "Cleanup, Junk"),
             s.counted(lambda: sum(p.stat().st_size for p in (clean.CACHE / "thumbnails").rglob("*.png")) // 2 ** 20, 100)),
            (TRACE, 3, ("Нет дампов программ", "No program dumps"), ("твик «Следы на диске»", "tweak: Disk traces"),
             s.counted(lambda: sum(1 for d in ("/var/lib/systemd/coredump", "/var/crash") if os.path.isdir(d) and os.access(d, os.R_OK) for _ in os.scandir(d)), 8)),
            (TRACE, 3, ("Нет индекса файлов, МБ", "No file index, MB"), ("твик «Следы на диске»", "tweak: Disk traces"),
             s.counted(lambda: sum(p.stat().st_size for d in (clean.CACHE / "tracker3", clean.CACHE / "localsearch3", share / "baloo") if d.is_dir() for p in d.rglob("*") if p.is_file()) // 2 ** 20, 60))]
    else:
        out.append((TRACE, 4, ("Нет журнала загрузок, КБ", "No download log, KB"), ("след хранит macOS", "macOS keeps this trace"),
                    s.counted(lambda: sum(p.stat().st_size for p in (HOME / "Library/Preferences").glob("com.apple.LaunchServices.QuarantineEventsV2")) // 1024, 300)))
    return [c for c in out if not ("ratio" in c[4].__code__.co_names and not any(f"«{v[0][0]}»" in c[3][0] for v in g.values()))]
