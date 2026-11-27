"""Гид: короткие советы, которые программа не может выполнить за человека."""
from lang import t

# (название, подсказка, строки), тексты парами (ru, en)
PAGES = [
    (("С чего начать", "Where to start"), ("план на десять минут", "a ten minute plan"), [
        ("Открой «Проверка» и посмотри досье: так тебя видят сайты и программы.", "Open Scan and look at the dossier: this is how sites and programs see you."),
        ("Включи VPN с Kill Switch. Без него ни один твик не скроет твой IP.", "Turn on a VPN with a kill switch. Without it no tweak hides your IP."),
        ("В «Проверке» нажми F: применится всё, что исправляет найденное.", "Press F in Scan: everything that fixes the findings gets applied."),
        ("Перезагрузи компьютер, снова запусти «Проверка» уже под VPN.", "Restart and run Scan again, now under the VPN."),
        ("Заведи отдельный браузер для анонимных дел и не входи в нём в свои аккаунты.", "Use a separate browser for anonymous work and never sign in to your accounts there.")]),
    (("VPN", "VPN"), ("выбор, настройка, утечки", "choice, setup, leaks"), [
        ("VPN прячет IP от сайтов, но сам видит всё. Выбирай тот, что не ведёт журналы и прошёл независимую проверку.",
         "A VPN hides your IP from sites but sees everything itself. Pick one with no logs and an independent audit."),
        ("Включи: Kill Switch, DNS внутри туннеля, защиту IPv6, запуск вместе с системой.", "Turn on: kill switch, DNS inside the tunnel, IPv6 protection, start with the system."),
        ("Kill Switch часто не успевает при загрузке системы: открывай важное только после того, как VPN подключился.",
         "Kill switches often miss the moment the system starts: open important things only after the VPN is connected."),
        ("Режим TUN лучше системного прокси: прокси слушают только программы, которые согласились.", "TUN mode beats a system proxy: only willing programs obey a proxy."),
        ("Локальный SOCKS без пароля (10808, 7890 и похожие) выдаёт адрес твоего сервера любой программе на компьютере.",
         "A local SOCKS port without a password (10808, 7890 and alike) tells any program on the PC your server address."),
        ("Раздельный туннель удобен, но сайты «мимо VPN» видят настоящий IP и могут сопоставить его с VPN.",
         "Split tunneling is handy, but sites outside the VPN see the real IP and can match it to the VPN one."),
        ("В чужой сети Wi-Fi роутер может увести трафик мимо VPN (TunnelVision). Надёжнее раздать интернет с телефона.",
         "On someone else's Wi-Fi the router can pull traffic out of the VPN (TunnelVision). A phone hotspot is safer.")]),
    (("Tor", "Tor"), ("когда VPN мало", "when a VPN is not enough"), [
        ("Tor Browser с torproject.org: сайт не видит IP, узлы не видят всего пути.", "Tor Browser from torproject.org: the site does not see your IP, relays do not see the whole path."),
        ("Не меняй размер окна, не ставь расширения, уровень защиты «Самый безопасный».", "Do not resize the window, add no extensions, set the security level to Safest."),
        ("Не входи в обычные аккаунты и не открывай скачанные файлы в сети: документ может сам постучаться наружу.",
         "Do not sign in to your usual accounts or open downloaded files online: a document can call home."),
        ("Если Tor закрыт, включи мосты: Webtunnel, Snowflake или obfs4.", "If Tor is blocked, use bridges: Webtunnel, Snowflake or obfs4."),
        ("Через Tor идёт только сам Tor Browser, остальная система выходит в сеть напрямую.", "Only Tor Browser goes through Tor, the rest of the system goes out directly."),
        ("Для серьёзного риска нужна отдельная система: Tails с флешки или Whonix.", "Serious risk needs a separate system: Tails from a USB stick or Whonix.")]),
    (("Браузер", "Browser"), ("отпечаток и слежка", "fingerprint and tracking"), [
        ("Отпечаток складывается из шрифтов, экрана, языка, видеокарты и пояса. Редкое сочетание узнают и без cookie.",
         "A fingerprint is fonts, screen, language, graphics card and time zone. A rare mix is recognized without cookies."),
        ("Лучшая маскировка: быть как все. Tor Browser или Mullvad Browser без своих настроек.", "The best mask is looking like everyone: Tor Browser or Mullvad Browser with default settings."),
        ("На каждый день: Firefox или Brave и один блокировщик uBlock Origin. Много расширений делают тебя заметнее.",
         "For every day: Firefox or Brave with uBlock Origin alone. Many extensions make you stand out."),
        ("Разные роли в разных профилях: личное, работа, анонимное.", "Different roles in different profiles: personal, work, anonymous."),
        ("Проверить себя: coveryourtracks.eff.org, browserleaks.com, dnsleaktest.com, amiunique.org.", "Check yourself: coveryourtracks.eff.org, browserleaks.com, dnsleaktest.com, amiunique.org.")]),
    (("Привычки", "Habits"), ("чем люди выдают себя сами", "how people give themselves away"), [
        ("Один ник, почта, телефон или аватар в двух местах связывают эти места навсегда.", "One nickname, email, phone or avatar in two places links them forever."),
        ("Время выхода в сеть и манера письма узнаются. Не пиши сразу в двух ролях.", "Online hours and writing style are recognizable. Do not post in two roles at once."),
        ("Фото перед отправкой прогоняй через «Фото без следов»: в снимке бывает точное место.", "Run photos through Clean photo before sending: a picture may hold the exact place."),
        ("Номер телефона равен паспорту. Где можно, регистрируйся без него.", "A phone number equals a passport. Sign up without one where you can."),
        ("Пароли: менеджер (KeePassXC, Bitwarden), у каждого сайта свой, вход с кодом из приложения, а не из SMS.",
         "Passwords: a manager (KeePassXC, Bitwarden), a unique one per site, codes from an app instead of SMS.")]),
    (("Шифрование", "Encryption"), ("файлы, диск, переписка", "files, disk, messages"), [
        ("Диск: BitLocker (Windows Pro), FileVault (macOS), LUKS (Linux) или VeraCrypt. Ключ восстановления храни на бумаге, не в облаке.", "Disk: BitLocker (Windows Pro), FileVault (macOS), LUKS (Linux) or VeraCrypt. Keep the recovery key on paper, not in the cloud."),
        ("Файлы для облака: сначала Cryptomator или архив 7z с паролем AES-256.", "Files for the cloud: Cryptomator or a 7z archive with an AES-256 password first."),
        ("Переписка: Signal или Session. В Telegram шифруются от сервера только секретные чаты.", "Messages: Signal or Session. In Telegram only secret chats are hidden from the server."),
        ("Почта: Proton или Tuta, для разовых регистраций псевдонимы addy.io или SimpleLogin.", "Mail: Proton or Tuta, aliases from addy.io or SimpleLogin for one-time sign-ups.")]),
    (("Чего не может программа", "What this program cannot do"), ("честные пределы", "honest limits"), [
        ("Она не скрывает IP: это делают VPN и Tor.", "It does not hide your IP: a VPN or Tor does."),
        ("Она не стирает то, что сайты, провайдер и Microsoft уже записали.", "It does not erase what sites, the provider and Microsoft have already recorded."),
        ("Серийные номера железа видны любой программе с правами администратора.", "Hardware serial numbers are visible to any program with admin rights."),
        ("100% в «Проверке» значит «известных утечек не найдено», а не «тебя невозможно найти».", "100% in Scan means no known leaks were found, not that you cannot be found.")]),
]


def show(page):
    for n, line in enumerate(page[2], 1):
        print(f"  {n}. {t(*line)}\n")


def section():
    return [(t(*p[0]), t(*p[1]), (lambda p=p: show(p))) for p in PAGES]
