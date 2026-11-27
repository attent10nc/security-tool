"""Твики Linux и macOS: таблицы, состояние, откат. Выполняет их engine_unix.py.

Программа сама смотрит, какая это система, какой рабочий стол и какие браузеры стоят, и берёт только подходящее.
Политики браузеров и отключение метрики программ берутся из таблиц Windows, чтобы не держать их дважды.
"""
import functools, json, os, pathlib, plistlib, re, shutil
import admin_unix, host
import tweaks_win as win
from lang import t

# Политики с числом, остальные 0 и 1 у Chromium означают «нет» и «да».
NUMBER = re.compile(r"(Settings?|Options|Level|DiagnosticData|TrackingPrevention)$")
ETC = {"Chrome": (["/etc/opt/chrome/policies/managed"], ("google-chrome", "google-chrome-stable")),
       "Chromium": (["/etc/chromium/policies/managed", "/etc/chromium-browser/policies/managed"], ("chromium", "chromium-browser")),
       "Edge": (["/etc/opt/edge/policies/managed"], ("microsoft-edge", "microsoft-edge-stable")),
       "Brave": (["/etc/brave/policies/managed"], ("brave", "brave-browser", "brave-browser-stable")),
       "Yandex": (["/etc/opt/yandex/browser/policies/managed"], ("yandex-browser", "yandex-browser-stable"))}
MAC_APPS = {"Chrome": ("Google Chrome.app", "com.google.Chrome"), "Edge": ("Microsoft Edge.app", "com.microsoft.Edge"),
            "Brave": ("Brave Browser.app", "com.brave.Browser"), "Yandex": ("Yandex.app", "ru.yandex.desktop.yandex-browser")}


def as_policy(name, value):
    return bool(value) if isinstance(value, int) and value in (0, 1) and not NUMBER.search(name) else value


def chromium(browser, group):
    """Политики браузера из таблиц Windows. У Chromium те же, что у Chrome."""
    path = win.CHROMIUM["Chrome" if browser == "Chromium" else browser]
    return {op[3]: as_policy(op[3], op[5]) for op in win.GROUPS[group][4] if op[0] == "reg" and f"{op[1]}\\{op[2]}" == path}


def firefox(group):
    """Политики Firefox: подключи реестра становятся вложенными словарями."""
    out = {}
    for op in win.GROUPS[group][4]:
        if op[0] != "reg" or not f"{op[1]}\\{op[2]}".startswith(win.FIREFOX):
            continue
        node = out
        for part in f"{op[1]}\\{op[2]}"[len(win.FIREFOX):].strip("\\").split("\\"):
            node = node.setdefault(part, {}) if part else node
        value = op[5]
        node[op[3]] = json.loads(value) if op[3] == "Preferences" else bool(value) if isinstance(value, int) else value
    return out


def variables():
    """Переменные среды, которые отключают метрику программ."""
    return {op[3]: op[5] for g in ("telemetry", "cloud") for op in win.GROUPS[g][4] if op[0] == "reg" and op[2].endswith("Session Manager\\Environment")} | {
        "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_INSECURE_REDIRECT": "1"}


def has(*names):
    return any(shutil.which(n) or os.path.exists("/snap/bin/" + n) for n in names)


def linux_browsers(group, **more):
    ops = [("browser", f"{folder}/security-tool-{group}.json", chromium(b, group) | more)
           for b, (folders, names) in ETC.items() if has(*names) for folder in folders]
    if has("firefox", "firefox-esr") and firefox(group):
        ops.append(("json", "/etc/firefox/policies/policies.json", {"policies": firefox(group)}))
    return ops


def names(i):
    """Название и подсказка раздела те же, что в Windows: на них ссылается проверка."""
    return win.GROUPS[i][0], win.GROUPS[i][1]


def svc(*units, who="root"):
    return [("svc", u, who) for u in units]


def gset(schema, **values):
    return [("gset", schema, k.replace("_", "-"), v) for k, v in values.items()]


def kernel(group, **values):
    """Настройки ядра: сразу и файлом, чтобы пережили перезагрузку."""
    pairs = {k.replace("__", "."): v for k, v in values.items()}
    text = "".join(f"{k} = {v}\n" for k, v in pairs.items())
    return [("sysctl", k, v) for k, v in pairs.items()] + [("file", f"/etc/sysctl.d/99-security-tool-{group}.conf", text)]


SSH = """# security-tool
Host *
    HashKnownHosts yes
    ForwardAgent no
    ForwardX11 no
    KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1
    Ciphers -3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc
    MACs -hmac-md5*,hmac-sha1*,umac-64*
"""


def linux():
    g, nm = {}, "/etc/NetworkManager/conf.d/"
    resolved = "/etc/systemd/resolved.conf.d/"
    has_nm, has_resolved = os.path.isdir("/etc/NetworkManager"), host.SYSTEMD and has("resolvectl")
    g["telemetry"] = (
        *names("telemetry"),
        [("Отчёты и опросы дистрибутива: Ubuntu Report, Whoopsie, Apport, Popularity Contest, ABRT", "Distribution reports: Ubuntu Report, Whoopsie, Apport, Popularity Contest, ABRT"),
         ("Отправка статистики GNOME и KDE, новости при входе в терминал", "GNOME and KDE usage statistics, news on terminal login"),
         ("Метрика браузеров, VS Code и ещё 25 программ для разработки", "Metrics of browsers, VS Code and 25 more developer programs")],
        [("Отчёты о сбоях перестанут уходить разработчикам дистрибутива", "Crash reports stop going to the distribution developers")],
        svc("whoopsie.service", "whoopsie.path", "apport.service", "apport-autoreport.path", "apport-autoreport.timer", "ubuntu-report.path", "motd-news.timer",
            "abrtd.service", "abrt-journal-core.service", "abrt-oops.service", "rpm-ostree-countme.timer", "dnf-automatic-notifyonly.timer")
        + svc("ubuntu-report.path", "ubuntu-report.service", who="user")
        + [("kv", "/etc/default/apport", "enabled", "0"), ("kv", "/etc/default/motd-news", "ENABLED", "0"), ("kv", "/etc/popularity-contest.conf", "PARTICIPATE", '"no"')]
        + gset("org.gnome.desktop.privacy", report_technical_problems="false", send_software_usage_stats="false")
        + [("kde", "PlasmaUserFeedback", "Global", "FeedbackLevel", "0"),
           ("home", ".config/environment.d/90-security-tool.conf", "".join(f"{k}={v}\n" for k, v in variables().items())),
           ("json", "/etc/vscode/policy.json", {"TelemetryLevel": "off"})]
        + linux_browsers("telemetry"))
    g["internet"] = (
        *names("internet"),
        [("DNS по TLS через systemd-resolved: ставятся только отвечающие серверы, при сбое DNS сразу возвращается",
          "DNS over TLS through systemd-resolved: only servers that answer are used, a failed DNS is restored at once"),
         ("Случайный MAC в Wi-Fi, временные адреса IPv6, имя компьютера не берётся из сети", "Random Wi-Fi MAC, temporary IPv6 addresses, the computer name is not taken from the network"),
         ("Браузеры: без чужих cookie, предзагрузки и отправки введённого, HTTPS по умолчанию, WebRTC без локального IP",
          "Browsers: no third-party cookies, preloading or sending what you type, HTTPS first, WebRTC without the local IP")],
        [("В браузерах появится «управляется организацией»", "Browsers will say \"managed by your organization\""),
         ("Браузеры из Flatpak политики из /etc не видят", "Flatpak browsers do not see policies from /etc"),
         ("IP от сайтов скрывает только VPN или Tor, этот пункт его не меняет", "Only a VPN or Tor hides your IP from sites, this item does not change it")],
        ([("dns",)] if has_resolved else [])
        + ([("file", nm + "90-security-tool-mac.conf", "[device]\nwifi.scan-rand-mac-address=yes\n\n[connection]\nwifi.cloned-mac-address=random\n"
             "ipv6.ip6-privacy=2\nipv6.addr-gen-mode=stable-privacy\n\n[main]\nhostname-mode=none\n", "nm")] if has_nm else [])
        + kernel("internet", net__ipv6__conf__all__use_tempaddr="2", net__ipv6__conf__default__use_tempaddr="2")
        + linux_browsers("internet", DnsOverHttpsMode="?"))
    g["trackers"] = (*names("trackers"), win.GROUPS["trackers"][2], win.GROUPS["trackers"][3], [("hosts",)])
    g["browser"] = (*names("browser"), win.GROUPS["browser"][2], win.GROUPS["browser"][3], linux_browsers("browser"))
    g["crypto"] = (
        names("crypto")[0], ("сильные шифры SSH и закрытое ядро", "strong SSH ciphers and a closed kernel"),
        [("SSH: без старых обменов ключами, CBC и SHA-1, адреса серверов хранятся хэшем", "SSH: no old key exchanges, CBC or SHA-1, server addresses are stored hashed"),
         ("Ядро не показывает адреса и журнал, чужие процессы не читают память друг друга", "The kernel hides addresses and its log, processes cannot read each other's memory"),
         ("Дампы ядра и подмена ядра на ходу закрыты", "Kernel image replacement at run time is closed")],
        [("Старые серверы SSH перестанут открываться", "Old SSH servers stop opening"),
         ("Отладчик и perf требуют sudo, файл подкачки не шифруется: для этого нужен LUKS", "Debuggers and perf need sudo, swap is not encrypted: that takes LUKS")],
        ([("file", "/etc/ssh/ssh_config.d/90-security-tool.conf", SSH)] if os.path.isdir("/etc/ssh/ssh_config.d") else [])
        + kernel("crypto", kernel__kptr_restrict="2", kernel__dmesg_restrict="1", kernel__yama__ptrace_scope="1", kernel__unprivileged_bpf_disabled="1",
                 net__core__bpf_jit_harden="2", kernel__kexec_load_disabled="1", kernel__perf_event_paranoid="3", kernel__sysrq="4",
                 fs__protected_symlinks="1", fs__protected_hardlinks="1", fs__protected_fifos="2", fs__protected_regular="2",
                 vm__unprivileged_userfaultfd="0", dev__tty__ldisc_autoload="0"))
    g["leaks"] = (
        *names("leaks"),
        [("IPv6 выключен целиком: многие VPN пропускают его мимо себя", "IPv6 is fully off: many VPNs let it pass around them"),
         ("Чужие маршруты, перенаправления и метки времени TCP не принимаются", "Foreign routes, redirects and TCP timestamps are refused"),
         ("Нет проверки связи с сервером дистрибутива при каждом подключении", "No connectivity check with the distribution server on every connect")],
        [("Сайты и сети только с IPv6 не откроются, у Docker пропадёт IPv6", "IPv6-only sites and networks do not open, Docker loses IPv6"),
         ("Сети с входом через страницу (гостиница, метро) сами её не откроют", "Networks with a sign-in page (hotel, metro) will not open it by themselves")],
        kernel("leaks", net__ipv6__conf__all__disable_ipv6="1", net__ipv6__conf__default__disable_ipv6="1", net__ipv4__tcp_timestamps="0",
               net__ipv4__conf__all__accept_redirects="0", net__ipv4__conf__default__accept_redirects="0", net__ipv4__conf__all__secure_redirects="0",
               net__ipv4__conf__all__send_redirects="0", net__ipv4__conf__all__accept_source_route="0", net__ipv4__conf__all__rp_filter="2",
               net__ipv4__conf__all__arp_ignore="1", net__ipv4__conf__all__arp_announce="2", net__ipv4__icmp_echo_ignore_broadcasts="1",
               net__ipv4__tcp_syncookies="1")
        + ([("file", nm + "90-security-tool-check.conf", "[connectivity]\nenabled=false\n", "nm")] if has_nm else []))
    g["lan"] = (
        names("lan")[0], names("lan")[1],
        [("Avahi, WS-Discovery, NetBIOS, LLMNR и mDNS не объявляют компьютер, раздача медиа и поиск принтеров выключены",
          "Avahi, WS-Discovery, NetBIOS, LLMNR and mDNS stop announcing the computer, media sharing and printer discovery are off"),
         ("Брандмауэр ufw или firewalld включён, если по SSH сюда не заходят", "The ufw or firewalld firewall is on, unless SSH access is enabled")],
        [("Сетевые принтеры, Chromecast и AirPlay могут пропасть из поиска", "Network printers, Chromecast and AirPlay may vanish from search")],
        svc("avahi-daemon.socket", "avahi-daemon.service", "cups-browsed.service", "wsdd.service", "wsdd2.service", "nmbd.service", "rpcbind.socket", "rpcbind.service")
        + svc("rygel.service", "gnome-remote-desktop.service", "gnome-user-share-webdav.service", who="user")
        + ([("file", resolved + "90-security-tool-lan.conf", "[Resolve]\nLLMNR=no\nMulticastDNS=no\n", "resolved")] if has_resolved else [])
        + [("firewall",)])
    g["access"] = (
        names("access")[0], ("геолокация, экран блокировки, съёмные диски", "location, lock screen, removable drives"),
        [("Служба определения места выключена для всех программ", "The location service is off for all programs"),
         ("На экране блокировки нет уведомлений, диски не запускают программы сами", "No notifications on the lock screen, drives do not start programs by themselves")],
        [("Погода, карты и ночной режим не узнают место", "Weather, maps and night light do not know your place")],
        svc("geoclue.service")
        + gset("org.gnome.system.location", enabled="false")
        + gset("org.gnome.desktop.notifications", show_in_lock_screen="false")
        + gset("org.gnome.desktop.media-handling", autorun_never="true")
        + gset("org.gnome.desktop.screensaver", lock_enabled="true")
        + gset("org.cinnamon.desktop.media-handling", autorun_never="true"))
    g["traces"] = (
        names("traces")[0], ("система не записывает, что ты делал", "the system stops recording what you did"),
        [("Недавние файлы, счётчик программ, индекс файлов и журнал действий больше не копятся", "Recent files, app counters, the file index and the activity log stop growing"),
         ("Дампы упавших программ не пишутся, журнал системы хранится неделю, корзина чистится сама", "Crash dumps are not written, the system log is kept for a week, the bin empties itself")],
        [("Поиск по содержимому файлов в GNOME и KDE перестанет работать", "Search inside files stops working in GNOME and KDE"),
         ("Файлы старше недели удалятся из корзины и временных папок без возврата", "Files older than a week are deleted from the bin and temp folders for good")],
        gset("org.gnome.desktop.privacy", remember_recent_files="false", remember_app_usage="false", remove_old_trash_files="true", remove_old_temp_files="true",
             old_files_age="uint32 7")
        + gset("org.cinnamon.desktop.privacy", remember_recent_files="false")
        + svc("tracker-miner-fs-3.service", "tracker-extract-3.service", "localsearch-3.service", "plasma-baloorunner.service", who="user")
        + [("kde", "baloofilerc", "Basic Settings", "Indexing-Enabled", "false"),
           ("kde", "kactivitymanagerd-pluginsrc", "Plugin-org.kde.ActivityManager.Resources.Scoring", "what-to-remember", "2"),
           ("kde", "kdeglobals", "RecentDocuments", "UseRecent", "false")]
        + ([("file", "/etc/systemd/coredump.conf.d/90-security-tool.conf", "[Coredump]\nStorage=none\nProcessSizeMax=0\n"),
            ("file", "/etc/systemd/journald.conf.d/90-security-tool.conf", "[Journal]\nMaxRetentionSec=7day\n", "journald")] if host.SYSTEMD else [])
        + kernel("traces", fs__suid_dumpable="0"))
    g["device"] = (
        names("device")[0], ("безликое имя и новый адрес сетевой карты", "a faceless name and a new network card address"),
        [("Имя компьютера станет «pc»", "The computer will be called \"pc\""),
         ("MAC проводной карты случайный при каждом подключении", "The wired card gets a random MAC on every connect")],
        [("Если провайдер привязал интернет к MAC, он пропадёт до возврата: «Вернуть всё» и перезагрузка",
          "If the provider ties the internet to your MAC, it is gone until you restore and restart"),
         ("Программы с привязкой к имени компьютера его не узнают. Поэтому в «Всё сразу» не входит",
          "Programs tied to the computer name will not recognize it. That is why it is not part of Everything")],
        [("hostname",)] + ([("file", nm + "90-security-tool-wired.conf", "[connection]\nethernet.cloned-mac-address=random\n", "nm")] if has_nm else []))
    return g


def profile(name, title, payloads):
    """Профиль настроек macOS: единственный честный путь для политик браузеров и шифрованного DNS."""
    ident = "app.security-tool." + name
    uid = lambda n: f"A77E0000-0000-4000-8000-{n:012X}"
    start = sum(map(ord, name)) * 256
    body = [{"PayloadIdentifier": f"{ident}.{n}", "PayloadUUID": uid(start + n), "PayloadVersion": 1, "PayloadEnabled": True} | p for n, p in enumerate(payloads, 1)]
    return plistlib.dumps({"PayloadType": "Configuration", "PayloadIdentifier": ident, "PayloadUUID": uid(start), "PayloadVersion": 1, "PayloadScope": "System",
                           "PayloadDisplayName": title, "PayloadRemovalDisallowed": False, "PayloadContent": body}).decode("utf-8")


def mac_browsers(group):
    out = [{"PayloadType": domain} | chromium(b, group) for b, (app, domain) in MAC_APPS.items()
           if any(os.path.isdir(os.path.join(d, app)) for d in ("/Applications", os.path.expanduser("~/Applications")))]
    if os.path.isdir("/Applications/Firefox.app") and firefox(group):
        out.append({"PayloadType": "org.mozilla.firefox", "EnterprisePoliciesEnabled": True} | firefox(group))
    return out


def default(domain, who="user", **values):
    """Настройка defaults: тип берётся из значения."""
    kinds = {bool: "bool", int: "int", str: "string"}
    return [("def", who, domain, k.replace("__", " "), kinds[type(v)], str(v).lower() if isinstance(v, bool) else str(v)) for k, v in values.items()]


def macos():
    g = {}
    agent = plistlib.dumps({"Label": "app.security-tool.env", "RunAtLoad": True, "ProgramArguments": [
        "/bin/sh", "-c", "; ".join(f"launchctl setenv {k} {v}" for k, v in variables().items())]}).decode("utf-8")
    dns = {"PayloadType": "com.apple.dnsSettings.managed", "PayloadDisplayName": "security-tool DNS",
           "DNSSettings": {"DNSProtocol": "HTTPS", "ServerURL": "@DOH@"}}
    diag = "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist"
    g["telemetry"] = (
        *names("telemetry"),
        [("Отправка диагностики Apple и разработчикам, отчёты о сбоях, записи Siri для улучшения", "Diagnostics for Apple and developers, crash reports, Siri recordings"),
         ("Office, Homebrew, браузеры и ещё 25 программ для разработки", "Office, Homebrew, browsers and 25 more developer programs")],
        [("Окно «программа неожиданно завершилась» больше не появляется", "The \"quit unexpectedly\" window no longer appears"),
         ("Профиль для браузеров надо подтвердить в Системных настройках", "The browser profile has to be confirmed in System Settings")],
        default(diag, "root", AutoSubmit=False, ThirdPartyDataSubmit=False)
        + default("com.apple.CrashReporter", DialogType="none")
        + default("com.apple.assistant.support", **{"Siri__Data__Sharing__Opt-In__Status": 2})
        + default("com.microsoft.office", DiagnosticDataTypePreference="ZeroDiagnosticData", SendAllTelemetryEnabled=False)
        + [("home", "Library/LaunchAgents/app.security-tool.env.plist", agent)]
        + ([("profile", "telemetry", profile("telemetry", "security-tool: метрика браузеров", mac_browsers("telemetry")))] if mac_browsers("telemetry") else []))
    g["internet"] = (
        *names("internet"),
        [("Профиль: шифрованный DNS для всей системы", "Profile: encrypted DNS for the whole system"),
         ("Профиль: браузеры без чужих cookie, предзагрузки и отправки введённого, HTTPS по умолчанию", "Profile: browsers without third-party cookies, preloading or sending what you type, HTTPS first")],
        [("macOS просит подтвердить профиль в Системных настройках, без этого он не действует", "macOS asks to confirm the profile in System Settings, it does nothing before that"),
         ("IP от сайтов скрывает только VPN или Tor, этот пункт его не меняет", "Only a VPN or Tor hides your IP from sites, this item does not change it")],
        [("profile", "internet", profile("internet", "security-tool: интернет", [dns, *mac_browsers("internet")]))])
    g["trackers"] = (*names("trackers"), win.GROUPS["trackers"][2], win.GROUPS["trackers"][3], [("hosts",)])
    if mac_browsers("browser"):
        g["browser"] = (*names("browser"), win.GROUPS["browser"][2], win.GROUPS["browser"][3] + [
            ("macOS просит подтвердить профиль в Системных настройках", "macOS asks to confirm the profile in System Settings")],
            [("profile", "browser", profile("browser", "security-tool: браузеры", mac_browsers("browser")))])
    g["ads"] = (
        names("ads")[0], ("рекламный идентификатор Apple", "the Apple advertising identifier"),
        [("Персональная реклама и рекламный идентификатор выключены", "Personalized ads and the advertising identifier are off")], [],
        default("com.apple.AdLib", allowApplePersonalizedAdvertising=False, allowIdentifierForAdvertising=False, forceLimitAdTracking=True))
    g["ai"] = (
        names("ai")[0], ("Siri, подсказки Spotlight и Safari", "Siri, Spotlight and Safari suggestions"),
        [("Siri и её подсказки, поиск по выделенному, отправка запросов Safari в поисковик", "Siri and its suggestions, Look Up, sending Safari input to the search engine")],
        [("«Привет, Siri» и подсказки поиска перестанут работать", "Hey Siri and search suggestions stop working"),
         ("Safari пускает к своим настройкам только терминал с полным доступом к диску", "Safari lets only a terminal with full disk access change its settings")],
        default("com.apple.assistant.support", **{"Assistant__Enabled": False})
        + default("com.apple.Siri", VoiceTriggerUserEnabled=False, SiriPrefStashedStatusMenuVisible=False)
        + default("com.apple.lookup.shared", LookupSuggestionsDisabled=True)
        + default("com.apple.Safari", UniversalSearchEnabled=False, SuppressSearchSuggestions=True, SendDoNotTrackHTTPHeader=True,
                  WebsiteSpecificSearchEnabled=False))
    g["crypto"] = (
        names("crypto")[0], ("сильные шифры SSH и блокировка экрана", "strong SSH ciphers and screen lock"),
        [("SSH: без старых обменов ключами, CBC и SHA-1, адреса серверов хранятся хэшем", "SSH: no old key exchanges, CBC or SHA-1, server addresses are stored hashed"),
         ("Пароль спрашивается сразу после заставки", "The password is asked right after the screen saver")],
        [("Старые серверы SSH перестанут открываться", "Old SSH servers stop opening"),
         ("FileVault сам не включается: сначала сохрани ключ восстановления", "FileVault is not turned on for you: save the recovery key first")],
        ([("file", "/etc/ssh/ssh_config.d/90-security-tool.conf", SSH)] if os.path.isdir("/etc/ssh/ssh_config.d") else [])
        + default("com.apple.screensaver", askForPassword=1, askForPasswordDelay=0))
    g["leaks"] = (
        *names("leaks"),
        [("IPv6 выключен для всех сетевых служб: многие VPN пропускают его мимо себя", "IPv6 is off for all network services: many VPNs let it pass around them"),
         ("Нет проверки связи с Apple при каждом подключении к Wi-Fi", "No Apple connection check on every Wi-Fi connect")],
        [("Сайты и сети только с IPv6 не откроются, AirDrop может работать хуже", "IPv6-only sites and networks do not open, AirDrop may work worse"),
         ("Сети с входом через страницу (гостиница, метро) сами её не откроют", "Networks with a sign-in page (hotel, metro) will not open it by themselves")],
        [("ipv6off",)] + default("/Library/Preferences/SystemConfiguration/com.apple.captive.control", "root", Active=False))
    g["lan"] = (
        names("lan")[0], names("lan")[1],
        [("Компьютер не объявляет себя в сети, AirDrop не виден чужим, NetBIOS выключен", "The computer stops announcing itself, AirDrop is hidden from strangers, NetBIOS is off"),
         ("Брандмауэр и скрытый режим включены", "The firewall and stealth mode are on")],
        [("Общие папки и принтеры этого компьютера пропадут из поиска у соседей", "Folders and printers shared by this computer vanish from neighbours' search")],
        default("/Library/Preferences/com.apple.mDNSResponder.plist", "root", NoMulticastAdvertisements=True)
        + default("com.apple.sharingd", DiscoverableMode="Off")
        + [("launchd", "com.apple.netbiosd"), ("firewall",)])
    g["traces"] = (
        names("traces")[0], ("macOS не записывает, что ты делал", "macOS stops recording what you did"),
        [("Недавние программы в Dock, файлы .DS_Store на чужих дисках, Handoff и общий буфер обмена", "Recent apps in the Dock, .DS_Store files on other drives, Handoff and the shared clipboard")],
        [("Handoff и общий буфер обмена с iPhone перестанут работать", "Handoff and the clipboard shared with an iPhone stop working")],
        default("com.apple.desktopservices", DSDontWriteNetworkStores=True, DSDontWriteUSBStores=True)
        + [("def", "user", "com.apple.dock", "show-recents", "bool", "false")]
        + default("com.apple.coreservices.useractivityd", "host", ActivityAdvertisingAllowed=False, ActivityReceivingAllowed=False))
    g["device"] = (
        names("device")[0], ("безликое имя компьютера", "a faceless computer name"),
        [("Имя компьютера станет «Mac» везде: в сети, Bluetooth и терминале", "The computer will be called Mac everywhere: network, Bluetooth and terminal")],
        [("Случайный MAC для Wi-Fi macOS включает сама: «Частный адрес Wi-Fi» в настройках сети", "macOS randomizes the Wi-Fi MAC itself: Private Wi-Fi Address in the network settings")],
        [("hostname",)])
    return g


GROUPS = macos() if host.MAC else linux() if host.LINUX else {}
MANUAL = {"device"}     # не входят в «Всё сразу»


# ---------- состояние ----------

def text_of(path):
    try:
        return pathlib.Path(path).read_text("utf-8", "replace")
    except OSError:
        return None


def is_on(op):
    """Стоит ли настройка. None: без прав администратора не видно."""
    kind, *a = op
    if kind == "file":
        return text_of(a[0]) == a[1]
    if kind == "browser":
        try:
            have = json.loads(text_of(a[0]) or "{}")
        except ValueError:
            return False
        return all(have.get(k) == v for k, v in a[1].items() if v != "?")
    if kind == "json":
        try:
            have = json.loads(text_of(a[0]) or "{}")
        except ValueError:
            return False
        return contains(have, a[1])
    if kind == "kv":
        text = text_of(a[0])
        return text is None or bool(re.search(rf"(?m)^[ \t]*{re.escape(a[1])}[ \t]*=[ \t]*{re.escape(a[2])}[ \t]*$", text))
    if kind == "home":
        text = text_of(host.HOME / a[0])
        return text is not None and text.strip() == a[1].strip()
    if kind == "hosts":
        return "# security-tool begin" in (text_of("/etc/hosts") or "")
    if kind == "sysctl":
        text = text_of("/proc/sys/" + a[0].replace(".", "/"))
        return None if text is None else text.strip() == a[1]
    if kind == "svc":
        return unit(a[0], a[1])
    if kind == "gset":
        now = host.run("gsettings", "get", a[0], a[1])
        return None if not now else now == a[2]
    if kind == "def":
        if a[0] == "root" and not os.access(a[1] if a[1].endswith(".plist") else a[1] + ".plist", os.R_OK):
            return None
        now = host.run(*(["defaults"] + (["-currentHost"] if a[0] == "host" else []) + ["read", a[1], a[2]]))
        return now == {"true": "1", "false": "0"}.get(a[4], a[4])
    if kind == "profile":
        return "app.security-tool." + a[0] in profiles()
    return None


def contains(have, want):
    return all((contains(have.get(k), v) if isinstance(v, dict) else have.get(k) == v) for k, v in want.items()) if isinstance(have, dict) else False


def unit(name, who):
    """Закрыта ли служба. None: такой нет."""
    if not shutil.which("systemctl"):
        return None
    import subprocess
    try:
        p = subprocess.run(["systemctl", *(["--user"] if who == "user" else []), "is-enabled", name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8)
    except (OSError, subprocess.SubprocessError):
        return None
    state = p.stdout.decode().strip()
    return None if state in ("", "not-found") else state in ("masked", "masked-runtime", "disabled")


@functools.lru_cache(1)
def profiles():
    return host.run("profiles", "list")


def saved():
    """Сколько старых значений сохранено по разделам."""
    count = {}
    try:
        for line in (admin_unix.DATA / "undo.jsonl").read_text("utf-8").splitlines():
            if line:
                g = json.loads(line).get("group")
                count[g] = count.get(g, 0) + 1
    except (OSError, ValueError):
        pass
    return count


# ---------- запуск ----------

prepare = admin_unix.prepare


def build_apply(ids, *_):
    return {"groups": [{"id": i, "title": t(*GROUPS[i][0]), "ops": GROUPS[i][4]} for i in ids], "trackers": win.TRACKERS}


def build_undo(ids, *_):
    if set(ids) - set(GROUPS):
        raise ValueError("unknown group")
    return {"undo": list(ids)}


def run(ids, undo, on):
    profiles.cache_clear()
    return admin_unix.run((build_undo if undo else build_apply)(ids), on)
