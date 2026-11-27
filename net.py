"""Кто в сети: какие программы прямо сейчас соединены с интернетом. Только смотрит."""
import ipaddress, queue, socket, threading, time
import numpy as np
import host
from lang import t
if host.WIN:
    from net_win import entries, established, listening, parse, process, table, waiting
else:
    from net_unix import established, listening, process, waiting

def outside(addr):
    ip = ipaddress.ip_address(addr)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast)


def connections():
    return sorted({c for c in established() if outside(c[1])})


class Names(threading.Thread):
    """Обратный DNS в фоне: экран не ждёт медленных ответов."""

    def __init__(self):
        super().__init__(daemon=True)
        self.q, self.names = queue.Queue(), {}

    def get(self, addr):
        if addr not in self.names:
            self.names[addr] = ""
            self.q.put(addr)
        return self.names[addr]

    def run(self):
        while (addr := self.q.get()) is not None:
            try:
                self.names[addr] = socket.gethostbyaddr(addr)[0]
            except OSError:
                self.names[addr] = "-"


def frame(m, cols, rows, seen, names, now, offset):
    """seen: {(pid, адрес, порт): [появилось, пропало или None]}"""
    cells = m.to_screen(np.zeros((rows * 2, cols), np.uint8))
    live = [c for c, (_, gone) in seen.items() if gone is None]
    title = " ".join(t("КТО В СЕТИ", "WHO IS ONLINE"))
    m.put(cells, (cols - len(title)) // 2, 2, title, m.WHITE)
    info = t(f"программ: {len({process(c[0]) for c in live})}     соединений: {len(live)}", f"programs: {len({process(c[0]) for c in live})}     connections: {len(live)}")
    m.put(cells, (cols - len(info)) // 2, 4, info, m.DIM)
    width = min(cols - 8, 130)
    x = (cols - width) // 2
    for k in range(width):   # бегущая волна вместо разделителя
        m.put(cells, x + k, 6, "─", 2 + int(7 * max(0, 1 - abs(k - (now * 46) % (width + 30)) / 16)))
    order = sorted(seen.items(), key=lambda z: (process(z[0][0]).lower(), z[0]))
    room = max(rows - 11, 1)
    offset = max(min(offset, len(order) - room), 0)
    last = None
    for i, (c, (born, gone)) in enumerate(order[offset:offset + room]):
        pid, addr, port = c
        name = process(pid)
        fresh = now - born < 2.5 and born > 1.0
        fg = m.DARK if gone is not None else m.WHITE if fresh else m.TEXT
        y = 8 + i
        if name != last:
            m.put(cells, x, y, name[:30], fg if gone is not None else m.WHITE)
        last = name
        m.put(cells, x + 32, y, str(pid), m.DARK if gone is not None else m.DIM)
        m.put(cells, x + 40, y, ("+" if fresh else "×" if gone is not None else " ") + f" {addr}:{port}"[:44], fg)
        host = names.get(addr)
        m.put(cells, x + 88, y, host[:max(width - 88, 0)], m.DARK if gone is not None else m.DIM)
    keys = ("↑ ↓  " + t("список", "list") + "     " if len(order) > room else "") + "Esc  " + t("в меню", "menu")
    m.put(cells, (cols - len(keys)) // 2, rows - 2, keys, m.DARK)
    return cells, offset


def run(scr):
    import menu
    names, seen, offset = Names(), {}, 0
    names.start()
    start, polled = time.perf_counter(), -9.0
    process.cache_clear()
    while True:
        now = time.perf_counter() - start
        if now - polled > 1:
            polled, live = now, set(connections())
            for c in live:
                if c not in seen or seen[c][1] is not None:
                    seen[c] = [now, None]
            for c in list(seen):
                if c not in live and seen[c][1] is None:
                    seen[c][1] = now
                elif seen[c][1] is not None and now - seen[c][1] > 4:
                    del seen[c]
        cells, offset = frame(menu, scr.cols, scr.rows, seen, names, now, offset)
        scr.show(cells, "")
        time.sleep(1 / 30)
        while host.kbhit():
            c = host.getwch()
            if c in ("\x00", "\xe0"):
                offset = max(offset + {"H": -1, "P": 1}.get(host.getwch(), 0), 0)
            elif c in ("\x1b", "\x03", "\r"):
                names.q.put(None)
                return


run.art = True   # рисует сама, без перехода в текстовый экран
