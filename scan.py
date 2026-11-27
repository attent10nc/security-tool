"""Проверка системы: анонимность в сети, приватность системы и следы в процентах. Ничего не меняет.

Проверки идут в фоне, экран рисует глаз и ленту последних действий, Tab в конце показывает досье.
Наружу уходят обычные запросы: ipwho.is, api6.ipify.org, api.ipapi.is и Яндекс (какой IP видно и кто им владеет),
cloudflare.com (сертификат), STUN Google и Cloudflare (IP по UDP), имена для проверки DNS.
"""
import sys
import base64, ctypes, datetime, functools, getpass, ipaddress, json, os, pathlib, re, socket, struct, subprocess, threading, time
import zoneinfo
import numpy as np
from PIL import Image, ImageDraw
import fx, host, net, play, tweaks
from lang import t
if host.WIN:
    import winreg
    import clean
else:
    import clean_unix as clean
    import probe_unix as probe

TUNNEL_WORDS = ("wintun", "wireguard", "tap-windows", "openvpn", "amnezia", " tun", "tunnel", "mantaray", "clash", "sing-box",
                "nekoray", "hiddify", "outline", "xray", "v2ray", "mullvad", "proton", "nordlynx", "expressvpn", "surfshark",
                "windscribe", "warp", "vpn")
# Программы, которые умеют управлять компьютером снаружи.
REMOTE = {"anydesk.exe", "teamviewer.exe", "teamviewer_service.exe", "rustdesk.exe", "aa_v3.exe", "rutserv.exe", "rserver3.exe", "winvnc.exe",
          "tvnserver.exe", "vncserver.exe", "logmein.exe", "supremo.exe", "ultraviewer_desktop.exe", "ultraviewer_service.exe",
          "parsecd.exe", "sunloginclient.exe", "todesk.exe", "screenconnect.clientservice.exe", "getscreen.exe", "remoting_host.exe"}
TRACKER_SAMPLE = ("www.google-analytics.com", "mc.yandex.ru", "connect.facebook.net", "analytics.tiktok.com", "static.hotjar.com")
# Порты, где VPN-клиенты держат локальный прокси и своё управление.
PROXY_PORTS = (1080, 1081, 1443, 2080, 2081, 3067, 7890, 7891, 7897, 8080, 10808, 10809, 12334, 20170)
API_PORTS = (9090, 9091, 9097, 19090)
CGNAT = ipaddress.ip_network("100.64.0.0/10")
STUN = (("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478))
SCREENS = {(1920, 1080), (1366, 768), (1536, 864), (2560, 1440), (1440, 900), (1600, 900), (1280, 720), (1280, 1024), (3840, 2160), (1680, 1050)}
LAST = host.DATA / "last.json"
LOCAL, ROAMING = (pathlib.Path(os.environ.get(n) or host.HOME) for n in ("LOCALAPPDATA", "APPDATA"))      # нужны только в Windows
CV = r"Software\Microsoft\Windows\CurrentVersion"
PUBLIC_CAS = ("let's encrypt", "google trust", "digicert", "cloudflare", "sectigo", "amazon", "globalsign", "isrg", "ssl.com")
COLLECT_PS = r"""
$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$r=Find-NetRoute -RemoteIPAddress '1.1.1.1' | Where-Object {$_.NextHop -ne $null} | Select-Object -First 1
$a=Get-NetAdapter -InterfaceIndex $r.InterfaceIndex
$g=[string]$a.InterfaceGuid; $base="HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$g\DohInterfaceSettings\Doh"
$txt=(Resolve-DnsName o-o.myaddr.l.google.com -Type TXT -DnsOnly -QuickTimeout | Where-Object Type -eq 'TXT' | Select-Object -First 1).Strings
$ak=(Resolve-DnsName whoami.akamai.net -Type A -DnsOnly -QuickTimeout | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
$d=Get-Service DiagTrack
$phys=@(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface }); $idx=@($phys | ForEach-Object ifIndex)
$gw=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Where-Object { $_.ifIndex -in $idx -and $_.NextHop -ne '0.0.0.0' } | ForEach-Object NextHop) | Select-Object -First 1
$near=@(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.ifIndex -in $idx -and [string]$_.State -in 'Reachable','Stale','Delay','Probe' -and $_.LinkLayerAddress -match '[1-9A-F]' })
$gm=($near | Where-Object IPAddress -eq $gw | Select-Object -First 1).LinkLayerAddress
$wifi=''; if($phys | Where-Object { $_.PhysicalMediaType -match '802\.11' }){ $wt=(netsh wlan show interfaces) -join ' '; $wifi=[regex]::Match($wt,'WPA3|WPA2|WPA|WEP|OWE').Value; if(-not $wifi -and $wt -match 'SSID'){ $wifi='-' } }
$spy='Russian Trusted|Kaspersky|ESET SSL|Avast|AVG |AdGuard|Fiddler|mitmproxy|Charles Proxy|PortSwigger|Proxyman|HTTP Toolkit|Superfish|DO_NOT_TRUST|eDellRoot|Bitdefender|Dr\.?Web'
$roots=@(Get-ChildItem Cert:\LocalMachine\Root,Cert:\CurrentUser\Root | Where-Object { $_.Subject -match $spy } | ForEach-Object { $_.GetNameInfo('SimpleName',$false) } | Select-Object -Unique)
$mtu=[int](Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).NlMtu
@{mtu=$mtu; routes=@(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.ifIndex -in $idx -and $_.NextHop -ne '0.0.0.0' -and $_.DestinationPrefix -notlike '*/32' -and $_.DestinationPrefix -ne '0.0.0.0/0' } | ForEach-Object DestinationPrefix);
  nets=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -in $idx } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" });
  phys6=@(Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.InterfaceIndex -in $idx -and $_.IPAddress -match '^[23]' } | ForEach-Object IPAddress);
  physdns=@($idx | ForEach-Object { (Get-DnsClientServerAddress -InterfaceIndex $_ -AddressFamily IPv4).ServerAddresses });
  physip=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -in $idx -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object IPAddress);
  twins=@($near | Where-Object { $gm -and $_.LinkLayerAddress -eq $gm -and $_.IPAddress -ne $gw } | ForEach-Object IPAddress); gateway=[string]$gw;
  wifi=$wifi; roots=$roots;
  alias=[string]$r.InterfaceAlias;desc=[string]$a.InterfaceDescription;hw=[bool]$a.HardwareInterface;media=[string]$a.PhysicalMediaType;guid=$g;
  dns=@((Get-DnsClientServerAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).ServerAddresses);
  doh=@(Get-ChildItem $base | ForEach-Object PSChildName); resolver=@(@($txt)+@($ak) | Where-Object { $_ });
  firewall=@(Get-NetFirewallProfile | Where-Object {[string]$_.Enabled -ne 'True'}).Count;
  profiles=@(Get-NetConnectionProfile | ForEach-Object {[string]$_.NetworkCategory});
  diag=[string]$d.Status;
  bitlocker=[int](New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection')} | ConvertTo-Json -Depth 4 -Compress
"""
TLS_PS = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Net.ServicePointManager]::SecurityProtocol='Tls12'
$q=[Net.WebRequest]::Create('https://www.cloudflare.com/cdn-cgi/trace');$q.Timeout=8000
try{ $q.GetResponse().Close(); $q.ServicePoint.Certificate.Issuer }catch{ if($_.Exception.Status -eq 'TrustFailure'){ 'BAD' } }
"""


def run_ps(script, timeout=45):
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], stdin=subprocess.DEVNULL,
                         capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW).stdout
    return out.decode("utf-8", "replace").strip()


def web(url):
    if not host.WIN:
        return probe.web(url)
    return run_ps("[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Net.ServicePointManager]::SecurityProtocol='Tls12';"
                  f"(Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 -Uri '{url}').Content", 25)


def stun_parse(data, tid):
    """Внешний IPv4 из ответа STUN или пустая строка."""
    if len(data) < 20 or data[8:20] != tid or data[:2] != b"\x01\x01":
        return ""
    i = 20
    while i + 4 <= len(data):
        kind, n = struct.unpack_from(">HH", data, i)
        v = data[i + 4:i + 4 + n]
        if kind == 0x20 and len(v) >= 8 and v[1] == 1:      # XOR-MAPPED-ADDRESS, IPv4
            return str(ipaddress.ip_address(struct.unpack(">I", v[4:8])[0] ^ 0x2112A442))
        i += 4 + (n + 3) // 4 * 4
    return ""


def stun(source=""):
    """Какой IP виден по UDP. source: с какой сетевой карты спросить."""
    for host, port in STUN:
        try:
            addr = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((source, 0))
                sock.settimeout(1.5)
                for _ in range(2):
                    tid = os.urandom(12)
                    sock.sendto(struct.pack(">HHI", 1, 0, 0x2112A442) + tid, addr)
                    try:
                        found = stun_parse(sock.recv(2048), tid)
                    except TimeoutError:
                        continue
                    if found:
                        return found
        except OSError:
            pass
    return ""


def dns_question(name, number):
    return (struct.pack(">HHHHHH", number, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
            + b"\0" + struct.pack(">HH", 1, 1))


def dns_answers(server, source=""):
    """Отвечает ли сервер на обычный DNS. source: с какой сетевой карты спросить."""
    number = int.from_bytes(os.urandom(2), "big")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.5)
        try:
            sock.bind((source, 0))
            sock.sendto(dns_question("example.com", number), (server, 53))
            return sock.recv(512)[:2] == number.to_bytes(2, "big")
        except OSError:
            return False


def intercepted():
    """Спрашивает адрес, где сервера нет и быть не может. Ответ значит, что DNS по дороге подменяют."""
    return dns_answers("192.0.2.53")


def open_socks(port):
    """Пускает ли локальный прокси без пароля: тогда любая программа узнает через него адрес VPN-сервера."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6) as sock:
            sock.sendall(b"\x05\x01\x00")
            return sock.recv(2) == b"\x05\x00"
    except OSError:
        return False


def open_api(port):
    """Отвечает ли управление Clash или sing-box без пароля."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6) as sock:
            sock.sendall(b"GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            data = sock.recv(2048)
        return data.startswith(b"HTTP/1.1 200") and b'"version"' in data
    except OSError:
        return False


def ntp_offset(data, sent, got):
    """На сколько секунд часы компьютера отстают от сервера."""
    second = lambda at: int.from_bytes(data[at:at + 4], "big") - 2208988800 + int.from_bytes(data[at + 4:at + 8], "big") / 2 ** 32
    return ((second(32) - sent) + (second(40) - got)) / 2


def clock():
    for host in ("time.cloudflare.com", "pool.ntp.org"):
        try:
            addr = socket.getaddrinfo(host, 123, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                sent = time.time()
                sock.sendto(b"\x23" + bytes(47), addr)
                data = sock.recv(256)
                if len(data) >= 48:
                    return ntp_offset(data, sent, time.time())
        except OSError:
            pass
    return None


def local_net(text):
    """Домашняя ли это сеть: обычные внутренние адреса, адреса провайдера за NAT, групповые рассылки."""
    n = ipaddress.ip_network(text, strict=False)
    return n.is_private or n.is_multicast or n.is_link_local or n.subnet_of(CGNAT)


def listing(hive, path):
    """(подключи, имена значений), у пустого или закрытого ключа пусто."""
    if not host.WIN:
        return [], []
    root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[hive]
    try:
        with winreg.OpenKey(root, path) as k:
            subs, values, _ = winreg.QueryInfoKey(k)
            return [winreg.EnumKey(k, i) for i in range(subs)], [winreg.EnumValue(k, i)[0] for i in range(values)]
    except OSError:
        return [], []


def mask(email):
    name, _, host = email.partition("@")
    return name[:1] + "***" + ("@" + host if host else "")


class Facts:
    """Данные для проверок. Каждое поле собирается один раз, при ошибке остаётся пустым."""

    @staticmethod
    def safe(f, empty):
        try:
            return f()
        except Exception:
            return empty

    @functools.cached_property
    def sys(self):
        return self.safe((lambda: json.loads(run_ps(COLLECT_PS, 90))) if host.WIN else probe.collect, {})

    def owner(self, ip=""):
        d = json.loads(web("https://ipwho.is/" + (str(ipaddress.ip_address(ip)) if ip else "")))
        if not d.get("success"):
            return {}
        c = d.get("connection") or {}
        return {"ip": d.get("ip"), "country": d.get("country"), "cc": d.get("country_code"), "org": c.get("org") or c.get("isp") or "", "asn": c.get("asn"),
                "tz": (d.get("timezone") or {}).get("id")}

    @functools.cached_property
    def ip(self):
        return self.safe(self.owner, {})

    @functools.cached_property
    def ip6(self):
        addr = self.safe(lambda: str(ipaddress.IPv6Address(web("https://api6.ipify.org/"))), "")
        return (self.safe(lambda: self.owner(addr), {}) or {"ip": addr}) if addr else {}

    @functools.cached_property
    def resolvers(self):
        """Владельцы серверов, которые на самом деле отвечают на DNS."""
        out = []
        for a in dict.fromkeys(self.sys.get("resolver") or []):
            try:
                addr = str(ipaddress.ip_address(a))
            except ValueError:
                continue
            found = self.safe(lambda: self.owner(addr), {})
            if found:
                out.append(found)
        return out[:4]

    @functools.cached_property
    def stun(self):
        return self.safe(stun, "")

    @functools.cached_property
    def real(self):
        """Кого видно, если обойти VPN через настоящую сетевую карту."""
        if not self.tunnel:
            return {}
        for a in self.sys.get("physip") or []:
            addr = self.safe(lambda: stun(a), "")
            if addr:
                return self.safe(lambda: self.owner(addr), {}) or {"ip": addr}
        return {}

    @functools.cached_property
    def ip_ru(self):
        def ask():
            return str(ipaddress.IPv4Address(re.search(r"\d+(\.\d+){3}", web("https://ipv4-internet.yandex.net/api/v0/ip")).group()))
        return self.safe(ask, "")

    @functools.cached_property
    def exits(self):
        """Какой IP видят другие сайты."""
        def ask(url):
            found = re.search(r"(?:^|ip=)(\d+(?:\.\d+){3})\s*$", web(url), re.M)
            return str(ipaddress.IPv4Address(found.group(1)))
        got = {"Cloudflare": self.safe(lambda: ask("https://www.cloudflare.com/cdn-cgi/trace"), ""), "ipify": self.safe(lambda: ask("https://api.ipify.org/"), "")}
        return {k: v for k, v in got.items() if v}

    @functools.cached_property
    def dns_beside(self):
        """DNS-серверы настоящей карты, которые отвечают мимо VPN."""
        if not self.tunnel:
            return []
        sources = self.sys.get("physip") or [""]
        return [d for d in dict.fromkeys(self.sys.get("physdns") or []) if d and any(dns_answers(d, a) for a in sources)]

    @functools.cached_property
    def open_proxy(self):
        ports = self.safe(net.listening, set())
        return [f"SOCKS {p}" for p in PROXY_PORTS if p in ports and open_socks(p)] + [f"API {p}" for p in API_PORTS if p in ports and open_api(p)]

    @functools.cached_property
    def clock(self):
        return self.safe(clock, None)

    @functools.cached_property
    def rep(self):
        """Что о моём IP знают базы VPN. Без VPN спрашивать незачем."""
        if not self.hidden:
            return {}
        return self.safe(lambda: json.loads(web("https://api.ipapi.is/?q=" + str(ipaddress.ip_address(self.ip["ip"])))), {})

    @functools.cached_property
    def ptr(self):
        if not self.ip or self.hidden:
            return ""
        return self.safe(lambda: socket.gethostbyaddr(self.ip["ip"])[0], "")

    @functools.cached_property
    def hijack(self):
        return self.safe(intercepted, None)

    @functools.cached_property
    def open_trackers(self):
        out = []
        for n in TRACKER_SAMPLE:
            try:
                if not socket.gethostbyname(n).startswith(("0.", "127.")):
                    out.append(n)
            except OSError:
                pass
        return out

    @functools.cached_property
    def processes(self):
        return self.safe(clean.running, set())

    @functools.cached_property
    def waiting(self):
        return self.safe(net.waiting, None)

    @functools.cached_property
    def tor(self):
        for port in (9150, 9050):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
                return True
            except OSError:
                pass
        return False

    @property
    def tunnel(self):
        text = f" {self.sys.get('desc', '')} {self.sys.get('alias', '')}".lower()
        return any(w in text for w in TUNNEL_WORDS) or (self.sys.get("hw") is False and "hyper-v" not in text)

    @property
    def hidden(self):
        return self.tunnel or self.tor

    @functools.cached_property
    def tls(self):
        return self.safe((lambda: run_ps(TLS_PS, 25)) if host.WIN else probe.tls, "")

    @functools.cached_property
    def browsers(self):
        """Политики установленных браузеров: {имя: путь политики}"""
        if not host.WIN:
            return self.safe(probe.browsers, {})
        return {n: tweaks.CHROMIUM[n] for n, (_, root) in clean.BROWSERS.items() if n in tweaks.CHROMIUM and root.is_dir()}


def policy(f, name, good):
    """Доля браузеров, где политика равна одному из good."""
    if not f.browsers:
        return None, ""
    value = (lambda n, p: tweaks.read_value("HKLM", p.split("\\", 1)[1], name)) if host.WIN else (lambda n, p: probe.policy_value(n, name))
    ok = [n for n, p in f.browsers.items() if value(n, p) in good]
    bad = [n for n in f.browsers if n not in ok]
    return len(ok) / len(f.browsers), ", ".join(bad) if bad else t("все браузеры", "all browsers")


def ratio(group):
    if group not in tweaks.GROUPS:
        return None, ""
    on, total = tweaks.state(tweaks.GROUPS[group][4])
    return on / max(total, 1), f"{on}/{total}"


def c_ip(f):
    if not f.sys:
        return None, ""
    return (1 if f.hidden else 0), " ".join(x for x in (f.ip.get("ip"), f.ip.get("country"), f.ip.get("org")) if x)


def same(a, b):
    return bool(a and b) and ((a.get("asn") and a.get("asn") == b.get("asn")) or (a.get("org") and a.get("org") == b.get("org")))


def c_dns(f):
    if not f.sys:
        return None, ""
    doh = bool(set(f.sys.get("dns") or []) & set(f.sys.get("doh") or []))
    return (1 if doh else 0.8 if f.tunnel else 0), ("DoH" if doh else ", ".join(f.sys.get("dns") or []))


def c_resolver(f):
    if not f.resolvers or not f.ip:
        return None, ""
    names = ", ".join(dict.fromkeys(r.get("org", "") for r in f.resolvers))
    if f.tunnel:
        leak = any(same(r, f.real) for r in f.resolvers)
        return (0 if leak else 1 if all(same(r, f.ip) for r in f.resolvers) else 0.6), names
    return float(not any(same(r, f.ip) for r in f.resolvers)), names


def c_stun(f):
    if not f.ip:
        return None, ""
    if not f.stun:
        return 1, t("UDP наружу закрыт", "UDP to the outside is closed")
    if f.stun == f.ip.get("ip"):
        return float(f.hidden), f.stun
    if not f.tunnel or f.stun == f.real.get("ip"):
        return 0, f.stun
    return (0.7 if f.real else 0.4), f.stun      # другой адрес, но не доказано, что настоящий


def c_kill(f):
    if not f.tunnel or not f.ip:
        return None, ""
    out = f.real.get("ip")
    return (0, out) if out and out != f.ip.get("ip") else (1, "")


def c_split(f):
    seen = {t("Яндекс", "Yandex"): f.ip_ru} | f.exits
    if not f.hidden or not f.ip.get("ip") or not any(seen.values()):
        return None, ""
    other = [f"{who}: {ip}" for who, ip in seen.items() if ip and ip != f.ip["ip"]]
    return float(not other), ", ".join(other)


def c_routes(f):
    """TunnelVision: роутер раздаёт маршруты точнее, чем у VPN, и трафик идёт мимо него."""
    if not f.tunnel:
        return None, ""
    odd = [r for r in f.sys.get("routes") or [] if not local_net(r)]
    return float(not odd), ", ".join(odd[:3])


def c_homenet(f):
    """TunnelCrack: «домашняя» сеть с чужими адресами, VPN их не защищает."""
    if not f.tunnel:
        return None, ""
    odd = [n for n in f.sys.get("nets") or [] if not local_net(n)]
    return float(not odd), ", ".join(odd[:2])


def c_dns_beside(f):
    if not f.tunnel:
        return None, ""
    strict = tweaks.read_value("HKLM", r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DisableSmartNameResolution") == 1
    return (1 if not f.dns_beside else 0.7 if strict else 0), ", ".join(f.dns_beside[:3])


def c_v6_beside(f):
    if not f.tunnel:
        return None, ""
    own = f.sys.get("phys6") or []
    return (0.2 if own else 1), ", ".join(own[:1])


def c_mtu(f):
    mtu = f.sys.get("mtu")
    return (None, "") if not f.tunnel or not mtu else (1 if 1500 <= mtu else 0.4, str(mtu))


def c_open_proxy(f):
    return float(not f.open_proxy), ", ".join(f.open_proxy)


def device_number():
    return tweaks.read_value("HKCU", r"Software\Microsoft\IdentityCRL\ExtendedProperties", "LID") or ""


def c_gdid(f):
    number = str(device_number())
    return float(not number), number[:4] + "***" if number else ""


def c_clock(f):
    if f.clock is None:
        return None, ""
    off = abs(f.clock)
    return (1 if off < 0.5 else 0.6 if off < 2 else 0), f"{f.clock:+.2f} " + t("с", "s")


def c_rep(f):
    if not f.hidden or not f.rep:
        return None, ""
    bad = [n for n in ("vpn", "proxy", "tor", "datacenter", "abuser") if f.rep.get("is_" + n)]
    return (0.2 if "abuser" in bad else 0.5 if bad else 1), ", ".join(bad)


def c_ptr(f):
    return (None, "") if not f.ip or f.hidden else (float(not f.ptr), f.ptr)


def c_hijack(f):
    if not f.ip or f.hijack is None:
        return None, ""
    return float(not f.hijack or f.tunnel), t("отвечает VPN", "the VPN answers") if f.hijack and f.tunnel else ""


def region():
    return probe.region() if not host.WIN else tweaks.read_value("HKCU", r"Control Panel\International\Geo", "Name") or ""


def c_geo(f):
    here = region()
    if not f.hidden or not f.ip.get("cc") or not here:
        return None, ""
    return float(here == f.ip["cc"]), f"{host.NAME} {here}, IP {f.ip['cc']}"


def language():
    if not host.WIN:
        return probe.language()
    got = tweaks.read_value("HKCU", r"Control Panel\International\User Profile", "Languages")
    return got[0] if got else ""


def c_lang(f):
    if not f.hidden or not f.ip.get("cc") or not language():
        return None, ""
    tag = language()
    return (1 if tag.lower().endswith("-" + f.ip["cc"].lower()) else 0.7 if tag.lower().startswith("en") else 0), tag


def c_roots(f):
    if not f.sys:
        return None, ""
    found = f.sys.get("roots") or []
    return float(not found), ", ".join(found)


def c_arp(f):
    if not f.sys.get("gateway"):
        return None, ""
    twins = f.sys.get("twins") or []
    return (0.3 if twins else 1), ", ".join(twins[:3])     # у роутера бывает несколько адресов, поэтому не ноль


def c_wifi(f):
    kind = f.sys.get("wifi")
    return (None, "") if not kind else ({"WPA3": 1, "WPA2": 0.8, "OWE": 0.6, "WPA": 0.3}.get(kind, 0), "" if kind == "-" else kind)


def c_open(f):
    if not f.ip:
        return None, ""
    return 1 - len(f.open_trackers) / len(TRACKER_SAMPLE), ", ".join(f.open_trackers[:3])


def c_waiting(f):
    if f.waiting is None:
        return None, ""
    n = len(f.waiting)
    return fewer(n - 3, 22), t(f"портов: {n}", f"ports: {n}")


def c_remote(f):
    if not f.processes:
        return None, ""
    found = sorted((REMOTE if host.WIN else probe.REMOTE) & f.processes)
    return float(not found), ", ".join(found)


def c_capture(f):
    """Кто прямо сейчас держит микрофон или камеру: у них нет времени окончания."""
    base, found = CV + r"\CapabilityAccessManager\ConsentStore", []
    for cap in ("microphone", "webcam"):
        for path in (f"{base}\\{cap}", f"{base}\\{cap}\\NonPackaged"):
            for name in listing("HKCU", path)[0]:
                key = path + "\\" + name
                if tweaks.read_value("HKCU", key, "LastUsedTimeStop") == 0 and tweaks.read_value("HKCU", key, "LastUsedTimeStart"):
                    found.append(name.split("#")[-1].split("_")[0])
    return float(not found), ", ".join(dict.fromkeys(found))


def accounts():
    if not host.WIN:
        return probe.accounts()
    return listing("HKCU", r"Software\Microsoft\IdentityCRL\UserExtendedProperties")[0]


def c_account(f):
    return float(not accounts()), ", ".join(map(mask, accounts()))


def fewer(n, top):
    """1, если нет ничего, 0, если набралось top."""
    return min(max(1 - n / top, 0.0), 1.0)


def counted(count, top):
    """Проверка «чем меньше, тем лучше»."""
    def check(f):
        n = count()
        return fewer(n, top), str(n)
    return check


def files(root, pattern):
    return lambda: sum(1 for _ in root.glob(pattern))


def megabytes(root, pattern):
    return lambda: sum(p.stat().st_size for p in root.glob(pattern)) // 2**20


def launches():
    base = CV + r"\Explorer\UserAssist"
    return sum(len(listing("HKCU", f"{base}\\{g}\\Count")[1]) for g in listing("HKCU", base)[0])


def typed():
    return sum(len(listing("HKCU", CV + "\\Explorer\\" + n)[1]) for n in ("RunMRU", "TypedPaths", "WordWheelQuery"))


def networks():
    if not host.WIN:
        return probe.networks()
    return len(listing("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles")[0])


def drives():
    return len(listing("HKLM", r"SYSTEM\CurrentControlSet\Enum\USBSTOR")[0])


def own_fonts():
    """Шрифты, которых нет в самой системе: по ним сайт узнаёт компьютер."""
    if not host.WIN:
        return probe.own_fonts()
    path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts"
    return len(listing("HKCU", path)[1]) + sum("\\" in str(tweaks.read_value("HKLM", path, n)) for n in listing("HKLM", path)[1])


def screen_size():
    if not host.WIN:
        return probe.screen_size()
    return ctypes.windll.user32.GetSystemMetrics(0), ctypes.windll.user32.GetSystemMetrics(1)


def c_screen(f):
    size = screen_size()
    return (None, "") if not size[0] else (1 if size in SCREENS else 0.3, "{}x{}".format(*size))


def c_ip6(f):
    if not f.ip:
        return None, ""
    if not f.ip6:
        return 1, t("IPv6 наружу не виден", "no IPv6 visible outside")
    return (1 if f.hidden and same(f.ip6, f.ip) else 0 if f.hidden else 0.4), f.ip6.get("ip", "")


def c_tz(f):
    if not f.hidden or not f.ip.get("tz"):
        return None, ""
    now = datetime.datetime.now().astimezone()
    try:
        there = now.astimezone(zoneinfo.ZoneInfo(f.ip["tz"]))
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return None, ""
    return float(now.utcoffset() == there.utcoffset()), f.ip["tz"]


def c_tls(f):
    if not f.tls:
        return None, ""
    org = re.search(r'O="?([^,"]+)', f.tls)
    return float(any(c in f.tls.lower() for c in PUBLIC_CAS)), org.group(1) if org else f.tls[:40]


def c_mac(f):
    if "802.11" not in (f.sys.get("media") or ""):
        return None, ""
    v = tweaks.read_value("HKLM", r"SOFTWARE\Microsoft\WlanSvc\Interfaces" + "\\" + f.sys.get("guid", ""), "RandomMacState")
    return float(bool(v) and v[0] == 1), ""


def c_public(f):
    p = f.sys.get("profiles")
    return (None, "") if not p else (p.count("Public") / len(p), ", ".join(p))


def c_name(f):
    host, user = socket.gethostname(), getpass.getuser()
    return float(len(user) < 3 or user.lower() not in host.lower()), host


def reg_is(hive, path, name, good):
    return lambda f: (float(tweaks.read_value(hive, path, name) in good), "")


NET, SYS, TRACE = "net", "sys", "trace"
CLEAN = ("«Очистка», «Следы»", "Cleanup, Traces")
# раздел, вес, название, что сделать, проверка(факты) -> (0..1 или None, подробность)
CHECKS = [
    (NET, 30, ("Настоящий IP скрыт", "Real IP is hidden"), ("включи VPN или Tor", "turn on a VPN or Tor"), c_ip),
    (NET, 12, ("DNS зашифрован", "DNS is encrypted"), ("твик «Интернет»", "tweak: Internet"), c_dns),
    (NET, 8, ("Провайдер не отвечает на DNS", "Provider does not answer DNS"), ("твик «Интернет»", "tweak: Internet"), c_resolver),
    (NET, 10, ("Нет утечки через IPv6", "No IPv6 leak"), ("включи защиту IPv6 в VPN", "enable IPv6 protection in the VPN"), c_ip6),
    (NET, 8, ("UDP и WebRTC не выдают IP", "UDP and WebRTC keep the IP hidden"), ("пусти UDP через VPN", "route UDP through the VPN"), c_stun),
    (NET, 10, ("Программы не обойдут VPN", "Apps cannot bypass the VPN"), ("включи Kill Switch в VPN", "turn on the VPN kill switch"), c_kill),
    (NET, 6, ("Все сайты видят один IP", "All sites see one IP"), ("выключи раздельный туннель", "turn off split tunneling"), c_split),
    (NET, 6, ("DNS не идёт мимо VPN", "DNS does not bypass the VPN"), ("твик «Интернет», DNS внутри VPN", "tweak: Internet, DNS inside the VPN"), c_dns_beside),
    (NET, 5, ("Нет маршрутов мимо VPN", "No routes around the VPN"), ("чужая сеть: раздай интернет с телефона", "hostile network: use a phone hotspot"), c_routes),
    (NET, 3, ("Домашняя сеть настоящая", "The home network is genuine"), ("чужая сеть: раздай интернет с телефона", "hostile network: use a phone hotspot"), c_homenet),
    (NET, 4, ("IPv6 не стоит рядом с VPN", "No IPv6 next to the VPN"), ("твик «Утечки VPN»", "tweak: VPN leaks"), c_v6_beside),
    (NET, 6, ("Локальный прокси закрыт паролем", "Local proxy needs a password"), ("включи TUN или пароль в клиенте", "use TUN or a password in the client"), c_open_proxy),
    (NET, 2, ("Размер пакета не выдаёт VPN", "Packet size hides the VPN"), ("помогает мост или Tor", "a bridge or Tor helps"), c_mtu),
    (NET, 5, ("IP не числится за VPN", "IP is not listed as a VPN"), ("смени сервер VPN", "switch the VPN server"), c_rep),
    (NET, 2, ("Имя IP не выдаёт абонента", "IP name does not expose you"), ("включи VPN или Tor", "turn on a VPN or Tor"), c_ptr),
    (NET, 6, ("Никто не перехватывает DNS", "Nobody intercepts DNS"), ("твик «Интернет» или VPN", "tweak: Internet, or a VPN"), c_hijack),
    (NET, 4, ("Регион системы совпадает с IP", "System region matches the IP"), ("поставь регион страны VPN", "set the region of the VPN country"), c_geo),
    (NET, 3, ("Язык не выдаёт страну", "Language hides the country"), ("добавь English первым", "put English first"), c_lang),
    (NET, 5, ("Часовой пояс совпадает с IP", "Time zone matches the IP"), ("поставь пояс страны VPN", "set the time zone of the VPN country"), c_tz),
    (NET, 8, ("HTTPS никто не вскрывает", "Nobody opens your HTTPS"), ("проверь антивирус и корневые сертификаты", "check the antivirus and root certificates"), c_tls),
    (NET, 8, ("Нет чужих корневых сертификатов", "No interception certificates"), ("проверь их в certmgr.msc", "check them in certmgr.msc"), c_roots),
    (NET, 4, ("Роутер никто не подменяет", "Nobody spoofs the router"), ("проверь, кто в сети", "check who is on the network"), c_arp),
    (NET, 4, ("Wi-Fi зашифрован", "Wi-Fi is encrypted"), ("включи WPA3 в роутере", "enable WPA3 on the router"), c_wifi),
    (NET, 7, ("Браузеры шифруют DNS", "Browsers encrypt DNS"), ("твик «Интернет»", "tweak: Internet"), lambda f: policy(f, "DnsOverHttpsMode", ("secure",))),
    (NET, 7, ("WebRTC не выдаёт IP", "WebRTC does not reveal the IP"), ("твик «Интернет»", "tweak: Internet"),
     lambda f: policy(f, "WebRtcIPHandling", ("default_public_interface_only", "disable_non_proxied_udp"))),
    (NET, 5, ("Чужие cookie закрыты", "Third-party cookies blocked"), ("твик «Интернет»", "tweak: Internet"), lambda f: policy(f, "BlockThirdPartyCookies", (1,))),
    (NET, 5, ("Браузеры без лишних датчиков", "Browsers without extra sensors"), ("твик «Браузеры»", "tweak: Browsers"), lambda f: ratio("browser")),
    (NET, 6, ("Утечки мимо VPN закрыты", "VPN leaks are closed"), ("твик «Утечки VPN»", "tweak: VPN leaks"), lambda f: ratio("leaks")),
    (NET, 5, ("Трекеры на деле не открываются", "Trackers really do not open"), ("твик «Трекеры»", "tweak: Trackers"), c_open),
    (NET, 4, ("Порты не ждут чужих", "Ports do not wait for strangers"), ("твик «Локальная сеть»", "tweak: Local network"), c_waiting),
    (NET, 7, ("Трекеры закрыты", "Trackers blocked"), ("твик «Трекеры»", "tweak: Trackers"), lambda f: ratio("trackers")),
    (NET, 7, ("Не видно в локальной сети", "Hidden on the local network"), ("твик «Локальная сеть»", "tweak: Local network"), lambda f: ratio("lan")),
    (NET, 3, ("Случайный MAC в Wi-Fi", "Random Wi-Fi MAC"), ("твик «Интернет»", "tweak: Internet"), c_mac),
    (NET, 3, ("Сеть в режиме «Общедоступная»", "Network profile is Public"), ("твик «Утечки VPN»", "tweak: VPN leaks"), c_public),
    (NET, 2, ("Имя компьютера без имени человека", "Computer name hides your name"), ("твик «Маска устройства»", "tweak: Device mask"), c_name),
    (SYS, 20, ("Телеметрия отключена", "Telemetry is off"), ("твик «Телеметрия»", "tweak: Telemetry"), lambda f: ratio("telemetry")),
    (SYS, 8, ("Служба слежения остановлена", "Tracking service is stopped"), ("твик «Телеметрия»", "tweak: Telemetry"),
     lambda f: (float(f.sys.get("diag") != "Running"), "DiagTrack") if f.sys else (None, "")),
    (SYS, 10, ("Только сильное шифрование", "Strong encryption only"), ("твик «Шифрование»", "tweak: Encryption"), lambda f: ratio("crypto")),
    (SYS, 8, ("Облако Microsoft отключено", "Microsoft cloud is off"), ("твик «Облако Microsoft»", "tweak: Microsoft cloud"), lambda f: ratio("cloud")),
    (SYS, 5, ("Вход без аккаунта Microsoft", "No Microsoft account"), ("перейди на локальный вход", "switch to a local account"), c_account),
    (SYS, 6, ("Нет номера Microsoft (GDID)", "No Microsoft device ID (GDID)"), ("твик «Номер Microsoft»", "tweak: Microsoft device ID"), c_gdid),
    (SYS, 8, ("Нет программ удалённого доступа", "No remote access programs"), ("закрой или удали их", "close or remove them"), c_remote),
    (SYS, 6, ("Микрофон и камера свободны", "Microphone and camera are idle"), ("закрой эту программу", "close that program"), c_capture),
    (SYS, 12, ("Реклама и её ID отключены", "Ads and ad ID are off"), ("твик «Реклама»", "tweak: Ads"), lambda f: ratio("ads")),
    (SYS, 12, ("ИИ, Recall и Bing отключены", "AI, Recall and Bing are off"), ("твик «ИИ и поиск»", "tweak: AI and search"), lambda f: ratio("ai")),
    (SYS, 12, ("Приложения без личных данных", "Apps get no personal data"), ("твик «Доступ приложений»", "tweak: App access"), lambda f: ratio("access")),
    (SYS, 8, ("Брандмауэр включён", "Firewall is on"), ("включи брандмауэр Windows", "turn on the Windows firewall"),
     lambda f: (float(f.sys.get("firewall") == 0), "") if f.sys else (None, "")),
    (SYS, 6, ("Диск зашифрован", "Disk is encrypted"), ("включи BitLocker", "turn on BitLocker"),
     lambda f: (float(f.sys.get("bitlocker") in (1, 3, 5)), "C:") if f.sys.get("bitlocker") else (None, "")),
    (SYS, 5, ("Удалённый рабочий стол закрыт", "Remote desktop is closed"), ("отключи его в параметрах", "turn it off in Settings"),
     reg_is("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", (1, None))),
    (SYS, 4, ("Контроль учётных записей включён", "UAC is on"), ("верни UAC", "turn UAC back on"),
     reg_is("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", (1, None))),
    (SYS, 4, ("Нет входа без пароля", "No automatic sign-in"), ("отключи автовход", "turn off automatic sign-in"),
     reg_is("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon", ("0", 0, None))),
    (SYS, 3, ("Безопасная загрузка включена", "Secure Boot is on"), ("включи Secure Boot в BIOS", "enable Secure Boot in the BIOS"),
     lambda f: (None, "") if (v := tweaks.read_value("HKLM", r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")) is None
     else (float(v), "")),
    (TRACE, 10, ("Windows не пишет следы", "Windows records no traces"), ("твик «Следы на диске»", "tweak: Disk traces"), lambda f: ratio("traces")),
    (TRACE, 5, ("Нет списка недавних файлов", "No recent files list"), CLEAN, counted(files(ROAMING / r"Microsoft\Windows\Recent", "*.lnk"), 60)),
    (TRACE, 5, ("Нет истории запусков программ", "No program launch history"), CLEAN, counted(launches, 150)),
    (TRACE, 4, ("Нет истории поиска и команд", "No search and command history"), CLEAN, counted(typed, 25)),
    (TRACE, 4, ("Нет истории PowerShell", "No PowerShell history"), ("удали ConsoleHost_history.txt", "delete ConsoleHost_history.txt"),
     counted(files(ROAMING / r"Microsoft\Windows\PowerShell\PSReadLine", "*_history.txt"), 1)),
    (TRACE, 4, ("Нет журнала действий, МБ", "No activity log, MB"), ("твик «ИИ и поиск»", "tweak: AI and search"),
     counted(megabytes(LOCAL / "ConnectedDevicesPlatform", "*/ActivitiesCache.db"), 6)),
    (TRACE, 3, ("Нет кэша миниатюр, МБ", "No thumbnail cache, MB"), ("твик «Следы на диске»", "tweak: Disk traces"),
     counted(megabytes(LOCAL / r"Microsoft\Windows\Explorer", "thumbcache_*.db"), 200)),
    (TRACE, 3, ("Нет памяти об открытых папках", "No memory of opened folders"), ("след хранит Проводник", "Explorer keeps this trace"),
     counted(lambda: len(listing("HKCU", r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags")[0]), 200)),
    (TRACE, 3, ("Нет истории флешек", "No USB drive history"), ("след хранит Windows", "Windows keeps this trace"), counted(drives, 12)),
    (TRACE, 4, ("Нет истории сетей", "No network history"), ("забудь старые сети", "forget old networks"), counted(lambda: max(networks() - 1, 0), 10)),
    (TRACE, 3, ("Нет дампов программ", "No program dumps"), ("«Очистка», «Мусор»", "Cleanup, Junk"), counted(files(LOCAL / "CrashDumps", "*.dmp"), 8)),
    (TRACE, 4, ("Нет редких шрифтов", "No rare fonts"), ("по ним сайт узнаёт компьютер", "sites recognize you by them"), counted(own_fonts, 20)),
    (TRACE, 2, ("Часы идут точно", "The clock is exact"), ("включи синхронизацию времени", "turn on time sync"), c_clock),
    (TRACE, 2, ("Обычный размер экрана", "Common screen size"), ("редкий размер выдаёт", "a rare size stands out"), c_screen),
]
if not host.WIN:     # сетевые проверки общие, остальное у каждой системы своё
    CHECKS = [c for c in CHECKS if c[0] == NET and c[4] not in (c_mac, c_public)] + probe.checks(sys.modules[__name__])
# Что собрать до проверок: (текст ленты, поле Facts). Первые два нужны остальным.
STAGES = [
    (("настройки сети, служб и брандмауэра", "network, service and firewall settings"), "sys"),
    (("внешний IP и его владелец", "external IP and its owner"), "ip"),
    (("адрес IPv6", "IPv6 address"), "ip6"), (("кто на самом деле отвечает на DNS", "who really answers DNS"), "resolvers"),
    (("сертификат HTTPS", "HTTPS certificate"), "tls"), (("порты Tor", "Tor ports"), "tor"),
    (("какой IP виден по UDP", "which IP is visible over UDP"), "stun"), (("попытка обойти VPN через сетевую карту", "trying to bypass the VPN through the network card"), "real"),
    (("какой IP видит Яндекс", "which IP Yandex sees"), "ip_ru"), (("базы VPN и прокси", "VPN and proxy databases"), "rep"),
    (("имя IP у провайдера", "IP name at the provider"), "ptr"), (("ловушка для перехвата DNS", "DNS interception trap"), "hijack"),
    (("пробую открыть трекеры", "trying to open trackers"), "open_trackers"), (("запущенные программы", "running programs"), "processes"),
    (("открытые порты", "open ports"), "waiting"), (("что видят другие сайты", "what other sites see"), "exits"),
    (("DNS мимо VPN", "DNS around the VPN"), "dns_beside"), (("пробую локальный прокси без пароля", "trying the local proxy without a password"), "open_proxy"),
    (("точность часов", "clock accuracy"), "clock"),
]


def repairs(out):
    """Разделы твиков, которые исправят найденное. Опасные ставятся только вручную."""
    ids = []
    for (_, _, score, _, _), (_, _, _, todo, _) in zip(out, CHECKS):
        if score is not None and score < 0.99:
            ids += [i for i, g in tweaks.GROUPS.items() if f"«{g[0][0]}»" in todo[0] and i not in tweaks.MANUAL and i not in ids]
    return [i for i in tweaks.GROUPS if i in ids]


def dossier(f):
    """Что о компьютере видно снаружи: [(подпись, значение, видно)]. Видно None: узнать не удалось."""
    def seen(check):
        score = check(f)[0]
        return None if score is None else score < 0.5
    naked = not f.hidden if f.ip else None
    real = f.real.get("ip") if f.tunnel else f.ip.get("ip")
    leak = bool(f.tunnel and real and real != f.ip.get("ip"))
    now = datetime.datetime.now().astimezone()
    geo = region()
    rows = [
        (("Настоящий IP", "Real IP"), real or "000.000.000.000", naked or leak if naked is not None else None),
        (("Страна", "Country"), f.ip.get("country"), naked), (("Провайдер", "Provider"), (f.real if leak else f.ip).get("org"), naked or leak),
        (("IPv6", "IPv6"), f.ip6.get("ip"), seen(c_ip6)), (("IP по UDP", "IP over UDP"), f.stun, seen(c_stun)),
        (("IP для Яндекса", "IP for Yandex"), f.ip_ru, naked or seen(c_split)),
        (("Кто знает твои сайты", "Who knows your sites"), ", ".join(dict.fromkeys(r.get("org", "") for r in f.resolvers)), seen(c_resolver)),
        (("Часовой пояс", "Time zone"), f"UTC{now:%z}", naked or seen(c_tz)),
        (("Язык и регион", "Language and region"), " ".join(x for x in (language(), geo) if x), naked or seen(c_geo)),
        (("Имя компьютера", "Computer name"), socket.gethostname(), seen(c_name)),
        (("Аккаунт Microsoft", "Microsoft account") if host.WIN else ("Облачный аккаунт", "Cloud account"), ", ".join(map(mask, accounts())) or "********", seen(c_account)),
        (("Экран и шрифты", "Screen and fonts"), "{}x{} +{}".format(*screen_size(), own_fonts()), own_fonts() > 10 or seen(c_screen)),
        (("Перехват HTTPS", "HTTPS interception"), ", ".join(f.sys.get("roots") or []) or "********", seen(c_roots)),
        (("Номер Microsoft", "Microsoft device ID"), str(device_number())[:6] + "***", seen(c_gdid)),
        (("Локальный прокси", "Local proxy"), ", ".join(f.open_proxy) or "********", seen(c_open_proxy)),
        (("Удалённый доступ", "Remote access"), ", ".join(sorted((REMOTE if host.WIN else probe.REMOTE) & f.processes)) or "********", seen(c_remote)),
        (("Флешки и сети", "USB drives and networks"), f"{drives()} / {networks()}", drives() + networks() > 8),
    ]
    if not host.WIN:
        rows = [r for r in rows if r[0][0] != "Номер Microsoft"]
    return [(t(*label), value or "", visible if value else None) for label, value, visible in rows]


def percent(results, section=None):
    """results: [(раздел, вес, счёт)]. Неизвестное не считается."""
    known = [(w, s) for g, w, s in results if s is not None and section in (None, g)]
    return round(100 * sum(w * s for w, s in known) / sum(w for w, _ in known)) if known else 0


def verdict(p):
    return (t("ПРИЗРАК", "GHOST") if p >= 90 else t("СКРЫТ ХОРОШО", "WELL HIDDEN") if p >= 70
            else t("СКРЫТ ЧАСТИЧНО", "PARTLY HIDDEN") if p >= 40 else t("ТЕБЯ ВИДНО", "YOU ARE VISIBLE"))


class Worker(threading.Thread):
    """Проходит по CHECKS и пишет ленту: (время, знак, текст)."""

    def __init__(self, facts=None):
        super().__init__(daemon=True)
        self.facts, self.feed, self.out, self.stop, self.done = facts or Facts(), [], [], False, False
        self.dossier, self.before = [], None     # before: общий процент прошлой проверки

    def say(self, mark, text):
        self.feed.append((time.perf_counter(), mark, text))

    def run(self):
        threads = {}
        for n, (text, field) in enumerate(STAGES):
            if self.stop:
                return
            self.say("·", t(*text))
            if n < 2:
                getattr(self.facts, field)
            elif not threads:       # остальное не зависит друг от друга и собирается разом
                threads = {name: threading.Thread(target=getattr, args=(self.facts, name), daemon=True) for _, name in STAGES[2:]}
                for th in threads.values():
                    th.start()
            if field in threads:
                threads[field].join()
        for section, weight, title, _, check in CHECKS:
            if self.stop:
                return
            try:
                score, detail = check(self.facts)
            except Exception:
                score, detail = None, ""
            self.out.append((section, weight, score, title, detail))
            mark = "?" if score is None else "√" if score >= 0.99 else "×" if score < 0.5 else "~"
            self.say(mark, t(*title) + (f"   {detail}" if detail else ""))
            time.sleep(0.11)
        try:
            self.dossier = dossier(self.facts)
        except Exception:
            pass
        self.done = True

    def progress(self):
        return min((len(self.feed) + 0.0) / (len(CHECKS) + len(STAGES)), 1.0)


class Eye:
    """Глаз с венами. Всё, что не меняется, считается один раз."""

    def __init__(self, cols, rows, top, dark):
        self.W, self.H, self.TOP = cols, rows * 2, top
        self.cx, self.cy = cols / 2, self.H * 0.30
        self.a = min(cols * 0.20, self.H * 0.40)      # половина ширины глаза
        self.R = self.a * 0.44                         # радужка
        Y, X = np.mgrid[0:self.H, 0:cols].astype(np.float32)
        self.x, self.y = X - self.cx, Y - self.cy
        self.r, self.th = np.hypot(self.x, self.y), np.arctan2(self.y, self.x)
        u = np.clip(1 - (self.x / self.a) ** 2, 0, None)
        self.upper, self.lower = self.a * 0.56 * u ** 0.85, self.a * 0.47 * u ** 0.95
        rng = np.random.default_rng(7)
        self.fib = rng.random(720).astype(np.float32)
        self.fib = (self.fib + np.roll(self.fib, 1) + np.roll(self.fib, 2)) / 3
        self.veins = self._veins(rng)
        self.font = {}

    def _veins(self, rng):
        """Карта вен: номер шага, на котором вена доросла до точки (1..1000), 0 = пусто."""
        im = Image.new("I", (self.W, self.H), 0)
        dr = ImageDraw.Draw(im)
        for k in range(34):
            ang = k / 34 * 2 * np.pi + rng.uniform(-.08, .08)
            px, py = np.cos(ang) * self.a * 1.02, np.sin(ang) * self.a * 0.58
            stack = [(px, py, np.arctan2(py * 1.5, px), 0.0, rng.uniform(0.55, 1.0))]
            while stack:
                x, y, d, s, reach = stack.pop()
                while s < reach:
                    nx, ny = x + np.cos(d) * 3, y + np.sin(d) * 3
                    dr.line([x + self.cx, y + self.cy, nx + self.cx, ny + self.cy], fill=int(1 + s * 998))
                    x, y, d, s = nx, ny, d + rng.normal(0, 0.22), s + 3 / (self.a * 1.15)
                    if rng.random() < 0.06 and len(stack) < 4:
                        stack.append((x, y, d + rng.choice([-1, 1]) * rng.uniform(.4, .9), s, reach * rng.uniform(.6, 1)))
        veins = np.array(im, np.float32)
        veins[int(self.H * 0.59):] = 0     # ниже начинается текст
        return veins

    def number(self, text, px):
        if (text, px) not in self.font:
            f = play.system_font(px * 4, "consolab.ttf", "courbd.ttf", "arialbd.ttf", "DejaVuSansMono-Bold.ttf", "LiberationMono-Bold.ttf", *play.MONO)
            box = f.getbbox(text)
            im = Image.new("L", (box[2] - box[0] + 8, box[3] - box[1] + 8), 0)
            ImageDraw.Draw(im).text((4 - box[0], 4 - box[1]), text, font=f, fill=255)
            im = im.resize((max(im.width // 4, 1), max(im.height // 4, 1)), Image.BOX)
            self.font[text, px] = np.asarray(im, np.float32) / 255
        return self.font[text, px]

    def render(self, now, opened, grown, value, scanning, look=(0.0, 0.0)):
        lv = np.zeros((self.H, self.W), np.float32)
        v = self.veins
        edge = grown * 1000
        alive = (v > 0) & (v <= edge)
        pulse = 0.8 + 0.2 * np.sin(now * 2.6 - v / 90)
        lv[alive] = (6.2 * (1 - v[alive] / 1150) * pulse[alive]).clip(1, None)
        tip = alive & (v > edge - 26) & scanning
        lv[tip] = self.TOP - 2
        up, low = self.upper * opened, self.lower * opened
        inside = (np.abs(self.x) < self.a) & (self.y > -up) & (self.y < low)
        ball = np.clip(2.6 - 2.2 * (np.abs(self.x) / self.a) ** 2, 0.3, None)
        x, y = self.x - look[0] * self.R, self.y - look[1] * self.R
        r, th = np.hypot(x, y) / self.R, np.arctan2(y, x)
        rot = now * 0.10
        idx = ((th + rot) / (2 * np.pi) * 720).astype(int) % 720
        idx2 = ((th * 1.0 - rot * 1.7) / (2 * np.pi) * 720 + r * 40).astype(int) % 720
        fibre = 0.62 * self.fib[idx] + 0.38 * self.fib[idx2]
        pupil = 0.70 + 0.02 * np.sin(now * 3.1)
        iris = 2.6 + 9.0 * (fibre - 0.18) * (1 - 0.35 * np.abs(r - 0.83) / 0.16)
        iris = np.where(r > 0.93, 1.2, iris)
        iris = np.where((r > pupil) & (r < pupil + 0.05), 9.0, iris)
        iris = np.where(r < pupil, 0.0, iris)
        art = np.where(r < 1, iris.clip(0, self.TOP), ball)
        shade = np.clip((self.y + up) / (self.a * 0.16), 0.15, 1)      # тень от века
        lv = np.where(inside, art * shade, lv)
        rim = (np.abs(self.x) < self.a) & ((np.abs(self.y + up) < 1.0) | (np.abs(self.y - low) < 0.8))
        lv = np.where(rim, np.maximum(lv, 7.5 * (1 - 0.5 * np.abs(self.x) / self.a)), lv)
        if scanning and opened > 0.9:
            beam = -self.a + (now * 0.62 % 1) * 2 * self.a
            d = np.where(inside, np.abs(self.x - beam), 99)
            lv = np.where(d < 7, np.maximum(lv, lv + (7 - d) * 0.55), lv)
        if value is not None and opened > 0.5:
            glyph = self.number(f"{value}%", max(int(self.R * 0.62), 8))
            h, w = glyph.shape
            y0, x0 = int(self.cy + look[1] * self.R - h / 2), int(self.cx + look[0] * self.R - w / 2)
            if y0 >= 0 and x0 >= 0 and y0 + h <= self.H and x0 + w <= self.W:
                part = lv[y0:y0 + h, x0:x0 + w]
                part[:] = np.where(glyph > 0.35, np.maximum(part, self.TOP * glyph), part)
        return np.clip(np.round(lv), 0, self.TOP).astype(np.uint8)


class View:
    def __init__(self, scr):
        import menu
        self.m, self.scr = menu, scr
        self.size = None
        self.layout()

    def layout(self):
        if (self.scr.cols, self.scr.rows) != self.size:
            self.size = self.cols, self.rows = self.scr.cols, self.scr.rows
            self.eye = Eye(self.cols, self.rows, self.m.TOP, self.m.DARK)
            self.rain = fx.Rain(self.cols, self.rows)

    def line(self, cells, y, text, fg):
        self.m.put(cells, (self.cols - len(text)) // 2, y, text, fg)

    def scanning(self, worker, now, shown):
        m = self.m
        opened = float(m.smooth(now, 0.2, 1.1)) * (0.06 if now % 4.7 < 0.11 and now > 2 else 1)
        look = (0.28 * np.sin(now * 1.3) * np.sin(now * 0.47), 0.10 * np.sin(now * 0.9))
        cells = m.to_screen(self.eye.render(now, opened, shown, int(shown * 100), True, look))
        y = int(self.rows * 0.64)
        w = min(self.cols - 20, 90)
        x = (self.cols - w) // 2
        self.rain.paint(cells, now, 3.2, (y - 1, self.rows, x - 3, x + w + 3))
        fx.bar(m, cells, x, y, w, shown, m.TOP - 1)
        feed, t0 = worker.feed[:], time.perf_counter()
        room = max(min(self.rows - y - 6, 12), 3)
        for i, (born, mark, text) in enumerate(reversed(feed[-room:])):
            yy = y + 2 + (room - 1 - i)
            typed = fx.decode(text, (t0 - born) * 5, now) if i == 0 else text
            fg = m.WHITE if i == 0 else m.TEXT if i < 3 else m.DIM if i < 7 else m.DARK
            m.put(cells, x, yy, mark, m.WHITE if mark in "×?" else fg)
            m.put(cells, x + 3, yy, typed[:w - 4], fg)
        self.line(cells, self.rows - 2, "Esc  " + t("отмена", "cancel"), m.DARK)
        return cells

    def result(self, worker, now, offset):
        m = self.m
        res = [(g, wt, s) for g, wt, s, _, _ in worker.out]
        total = percent(res)
        k = float(m.smooth(now, 0.0, 1.8))
        # Чем лучше ты скрыт, тем сильнее закрыт глаз и гуще шифр вокруг.
        lid = 1 - 0.42 * k * float(m.smooth(total, 45, 95))
        cells = m.to_screen(self.eye.render(now + 50, lid if now % 5.3 > 0.11 else 0.06, 0.35 + 0.65 * (1 - total / 100), int(total * k), False))
        y = int(self.rows * 0.60)
        w = min((self.cols - 24) // 3, 50)
        full = 3 * w + 8
        left = (self.cols - full) // 2
        self.rain.paint(cells, now, 3.4 * k * total / 100, (y - 1, self.rows, left - 3, left + full + 3))
        self.line(cells, y, fx.decode(" ".join(verdict(total)), now * 0.9, now), m.WHITE)
        if worker.before is not None and worker.before != total:
            self.line(cells, y + 1, t(f"прошлый раз {worker.before}%, сейчас {total}%", f"last time {worker.before}%, now {total}%"), m.DIM)
        for i, (label, val) in enumerate(((t("АНОНИМНОСТЬ В СЕТИ", "ONLINE ANONYMITY"), percent(res, NET)),
                                          (t(f"ПРИВАТНОСТЬ {host.NAME.upper()}", f"{host.NAME.upper()} PRIVACY")[:w - 5], percent(res, SYS)),
                                          (t("МАЛО СЛЕДОВ", "FEW TRACES"), percent(res, TRACE)))):
            x = left + i * (w + 4)
            m.put(cells, x, y + 2, label, m.TEXT)
            m.put(cells, x + w - 4, y + 2, f"{int(val * k):>3}%", m.WHITE)
            fx.bar(m, cells, x, y + 3, w, val * k / 100, m.TOP - 1)
        rows = sorted(zip(worker.out, CHECKS), key=lambda z: -(z[0][1] * (1 - z[0][2]) if z[0][2] is not None else -1))
        room = max(self.rows - y - 8, 1)
        offset = max(min(offset, len(rows) - room), 0)
        x = left
        for i, ((_, _, s, title, detail), (_, _, _, todo, _)) in enumerate(rows[offset:offset + room]):
            if now < 1.0 + i * 0.05:
                break
            mark = "?" if s is None else "√" if s >= 0.99 else "×" if s < 0.5 else "~"
            fg = m.DIM if s is None or s >= 0.99 else m.WHITE if s < 0.5 else m.TEXT
            m.put(cells, x, y + 5 + i, f"{mark}  {t(*title)}", fg)
            hint = t("не узнать", "unknown") if s is None else "" if s >= 0.99 else t(*todo)
            m.put(cells, x + 42, y + 5 + i, detail[:max(full - 44 - len(hint), 0)], m.DIM)
            m.put(cells, x + full - len(hint), y + 5 + i, hint, m.TEXT if s is not None else m.DARK)
        keys = ("↑ ↓  " + t("список", "list") + "     " if len(rows) > room else "") + "Tab  " + t("досье", "dossier") \
            + ("     F  " + t("исправить", "fix") if repairs(worker.out) else "") + "     Enter  " + t("в меню", "menu")
        self.line(cells, self.rows - 2, keys, m.DARK)
        return cells, offset

    def paper(self, worker, now):
        """Досье: что видно, написано, что скрыто, закрашено."""
        m = self.m
        cells = m.to_screen(np.zeros((self.rows * 2, self.cols), np.uint8))
        w = min(self.cols - 12, 96)
        x = (self.cols - w) // 2
        step = 2 if self.rows > len(worker.dossier) * 2 + 14 else 1
        y = max((self.rows - len(worker.dossier) * step - 10) // 2, 1)
        self.rain.paint(cells, now, 3.0, (y - 1, self.rows, x - 4, x + w + 4))
        self.line(cells, y, fx.decode(" ".join(t("ДОСЬЕ", "DOSSIER")), now * 1.5, now), m.WHITE)
        for k in range(w):
            m.put(cells, x + k, y + 2, "─", 2 + int(7 * max(0, 1 - abs(k - (now * 46) % (w + 30)) / 16)))
        for i, (label, value, visible) in enumerate(worker.dossier):
            k, yy = (now - 0.4 - i * 0.12) * 1.8, y + 4 + i * step
            if k <= 0:
                break
            value = value[:w - 30]
            m.put(cells, x, yy, label, m.DIM)
            if visible is None:
                m.put(cells, x + 28, yy, t("нет данных", "no data"), m.DARK)
            elif visible:
                m.put(cells, x + 28, yy, fx.decode(value, k, now), m.WHITE)
            else:
                n = round(min(k, 1) * len(value))
                m.put(cells, x + 28, yy, "█" * n, 3)
                m.put(cells, x + 28 + n, yy, value[n:], m.TEXT)
        seen = sum(v is True for *_, v in worker.dossier)
        known = sum(v is not None for *_, v in worker.dossier)
        head = (t("ОБЪЕКТ УСТАНОВЛЕН", "SUBJECT IDENTIFIED") if seen * 2 > known else t("ОБЪЕКТ ЧАСТИЧНО СКРЫТ", "SUBJECT PARTLY HIDDEN") if seen > 2
                else t("ОБЪЕКТ НЕ УСТАНОВЛЕН", "SUBJECT UNKNOWN"))
        late = now - 0.8 - len(worker.dossier) * 0.12
        if late > 0:
            end = y + 5 + len(worker.dossier) * step
            self.line(cells, end, fx.decode(" ".join(head), late * 1.2, now), m.WHITE)
            self.line(cells, end + 2, t(f"видно {seen} из {known}", f"visible: {seen} of {known}"), m.TEXT)
        self.line(cells, self.rows - 2, "Tab  " + t("проверка", "scan") + "     Enter  " + t("в меню", "menu"), m.DARK)
        return cells


def run(scr):
    """Полный экран проверки: сканирование, потом результат. scr: menu.Screen в режиме рисунка."""
    import menu
    view, worker = View(scr), Worker()
    try:
        worker.before = int(json.loads(LAST.read_text("utf-8"))["total"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    worker.start()
    start = nxt = time.perf_counter()
    shown, ended, offset, paper = 0.0, None, 0, None    # paper: когда открыли досье
    while True:
        view.layout()
        now = time.perf_counter() - start
        shown += (worker.progress() - shown) * 0.06
        if worker.done and shown > 0.985 and ended is None:
            ended = now
            try:
                LAST.parent.mkdir(parents=True, exist_ok=True)
                LAST.write_text(json.dumps({"total": percent([(g, w, s) for g, w, s, _, _ in worker.out])}), "utf-8")
            except OSError:
                pass
        if ended is None:
            cells = view.scanning(worker, now, shown)
        elif paper is not None:
            cells = view.paper(worker, now - paper)
        else:
            cells, offset = view.result(worker, now - ended, offset)
        scr.show(cells, "")
        nxt = max(nxt + 1 / 30, time.perf_counter() - 1 / 30)
        time.sleep(max(nxt - time.perf_counter(), 0))
        while host.kbhit():
            c = host.getwch()
            if c in ("\x00", "\xe0"):
                offset = max(offset + {"H": -1, "P": 1}.get(host.getwch(), 0), 0)
            elif c.lower() in ("f", "а") and ended is not None and (ids := repairs(worker.out)):
                menu.enter(scr, t("Исправить", "Fix"), lambda: tweaks.confirm(ids))
                return
            elif c == "\t" and ended is not None:
                paper = now if paper is None else None
            elif c in ("\x1b", "\x03") or (c == "\r" and ended is not None):
                worker.stop = True
                return


run.art = True   # рисует сама, без перехода в текстовый экран
