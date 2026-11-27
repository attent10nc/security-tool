"""Соединения в Linux (через /proc) и macOS (через lsof). Чужие процессы без прав администратора видны без имени."""
import functools, ipaddress, os, pathlib, re, time
import host
from lang import t

LISTEN, ESTABLISHED = 10, 1     # номера состояний в /proc/net/tcp
_owners, _owners_at = {}, -9.0


def address(text):
    """Адрес и порт из записи вида 0100007F:1F90: слова в порядке байтов процессора."""
    raw, port = text.split(":")
    data = bytes.fromhex(raw)
    data = b"".join(data[i:i + 4][::-1] for i in range(0, len(data), 4))
    return ipaddress.ip_address(data), int(port, 16)


def parse(text):
    """[(состояние, метка сокета, свой адрес, свой порт, чужой адрес, чужой порт)] из /proc/net/tcp."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) > 9:
            out.append((int(f[3], 16), f[9], *address(f[1]), *address(f[2])))
    return out


def sockets():
    out = []
    for name in ("tcp", "tcp6"):
        try:
            out += parse(pathlib.Path("/proc/net", name).read_text())
        except (OSError, ValueError):
            pass
    return out


def owners():
    """{метка сокета: pid}, не чаще раза в секунду."""
    global _owners, _owners_at
    if time.monotonic() - _owners_at < 1:
        return _owners
    found = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            for fd in os.scandir(f"/proc/{pid}/fd"):
                try:
                    link = os.readlink(fd.path)
                except OSError:
                    continue
                if link.startswith("socket:["):
                    found[link[8:-1]] = int(pid)
        except OSError:
            pass        # чужой процесс
    _owners, _owners_at = found, time.monotonic()
    return found


def lsof(state):
    """macOS: [(pid, программа, свой конец, чужой конец)]"""
    out, pid, name = [], 0, ""
    for line in host.run("lsof", "-nP", "-iTCP", "-sTCP:" + state, "-FpcnT").splitlines():
        if line[0] == "p":
            pid = int(line[1:])
        elif line[0] == "c":
            name = line[1:]
            _names[pid] = name
        elif line[0] == "n":
            mine, _, other = line[1:].partition("->")
            out.append((pid, name, mine, other))
    return out


_names = {}


def split(end):
    m = re.fullmatch(r"\[?([^\]]*?)\]?:(\d+|\*)", end)
    return (m[1], m[2]) if m else ("", "0")


def established():
    """[(pid, адрес, порт)]"""
    if host.MAC:
        out = []
        for pid, _, _, other in lsof("ESTABLISHED"):
            addr, port = split(other)
            try:
                out.append((pid, str(ipaddress.ip_address(addr)), int(port)))
            except ValueError:
                pass
        return out
    own = owners()
    return [(own.get(tag, 0), str(addr), port) for state, tag, _, _, addr, port in sockets() if state == ESTABLISHED]


def waiting():
    """[(программа, порт)], которые ждут подключений не только с этого компьютера."""
    if host.MAC:
        found = {(name, int(split(mine)[1])) for _, name, mine, _ in lsof("LISTEN") if split(mine)[0] not in ("127.0.0.1", "::1") and split(mine)[1].isdigit()}
        return sorted(found)
    own = owners()
    return sorted({(process(own.get(tag, 0)), port) for state, tag, mine, port, _, _ in sockets()
                   if state == LISTEN and not (getattr(mine, "ipv4_mapped", None) or mine).is_loopback})


def listening():
    """Порты, на которых хоть кто-то ждёт подключений, включая только этот компьютер."""
    if host.MAC:
        return {int(split(mine)[1]) for _, _, mine, _ in lsof("LISTEN") if split(mine)[1].isdigit()}
    return {port for state, _, _, port, _, _ in sockets() if state == LISTEN}


@functools.lru_cache(4096)
def process(pid):
    if host.MAC:
        return _names.get(pid) or t("система", "system")
    try:
        return pathlib.Path(f"/proc/{pid}/comm").read_text().strip() or t("система", "system")
    except OSError:
        return t("система", "system")
