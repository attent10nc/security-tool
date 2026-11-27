"""Функции программы. Строка списка = пункт меню: (название, подсказка, действие).

Действие: функция Python без аргументов, команда списком, например ["python", "my.py"] либо ["my.exe"],
или подменю: список таких же строк. Функция с пометкой art рисует сама и получает экран.
Функция печатает обычным print() и спрашивает через input(). После неё меню само предложит вернуться,
а если функция вернула "back", вернётся сразу. Тексты: t("по-русски", "in English").
"""
import os, shutil, time
import guide, host, net, pack, photo, scan, tweaks
if host.WIN:
    import clean
else:
    import clean_unix as clean
from lang import t


def system_info():
    disk = shutil.disk_usage("C:\\" if host.WIN else "/")
    for name, value in (*((t(ru, en), v) for ru, en, v in host.about()), (t("Потоков", "Threads"), os.cpu_count()),
                        (t("Диск", "Disk"), t(f"{disk.free / 2**30:.0f} ГБ свободно из {disk.total / 2**30:.0f} ГБ",
                                                     f"{disk.free / 2**30:.0f} GB free of {disk.total / 2**30:.0f} GB")),
                        (t("Время", "Time"), time.strftime("%d.%m.%Y %H:%M:%S"))):
        print(f"  {name:<15} {value}")


def replay_intro():
    import menu
    menu.replay_intro()


def build():
    """Список пунктов на выбранном языке."""
    return [
        (t("Проверка", "Scan"), t("что о тебе видно: сеть, Windows, следы и досье", "what can be seen: network, Windows, traces and a dossier"), scan.run),
        (t("Твики", "Tweaks"), t("метрика, утечки VPN, шифрование, браузеры, следы, маска", "metrics, VPN leaks, encryption, browsers, traces, mask"),
         tweaks.section()),
        (t("Очистка", "Cleanup"), t("временные файлы и безопасный мусор, корзина, следы", "temp files and safe junk, recycle bin, traces"),
         clean.section()),
        (t("Кто в сети", "Who is online"), t("какие программы прямо сейчас соединены с интернетом", "which programs talk to the internet right now"), net.run),
        (t("Фото без следов", "Clean photo"), t("убрать из снимка место, дату и модель камеры", "remove place, date and camera from a picture"), photo.run),
        (t("Гид", "Guide"), t("как стать анонимным: VPN, Tor, браузер, привычки", "how to become anonymous: VPN, Tor, browser, habits"), guide.section()),
        (t("py в exe", "py to exe") if host.WIN else t("py в программу", "py to binary"), t("собрать программу на Python в один файл", "build a Python program into a single file"), pack.run),
        (t("Система", "System"), t("сведения о компьютере", "about this computer"), system_info),
        (t("Командная строка", "Command line"), t("в этом же окне, выход: exit", "in this window, type exit to leave"), ["cmd.exe", "/k"] if host.WIN else [os.environ.get("SHELL") or "/bin/sh"]),
        (t("Заставка", "Intro"), t("показать ещё раз", "play it again"), replay_intro),
    ]
