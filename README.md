<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.svg">
  <img src="assets/header-light.svg" alt="security tool: privacy and anonymity in one terminal" width="100%">
</picture>

<p align="center">
  <a href="https://github.com/attent10nc/security-tool/archive/refs/heads/main.zip"><b>Download</b></a>
  &nbsp;·&nbsp; <a href="#run">Run</a>
  &nbsp;·&nbsp; <a href="#русский">Русский</a>
</p>

<p align="center">Windows · Linux · macOS · Python 3.12 · MIT</p>

<br>

<p align="center">
  <img src="docs/eye.gif" alt="Leak scan" width="100%">
</p>

A console tool for privacy and anonymity: it checks what can be seen about you on the network and in the system, closes leaks and wipes traces. One window, animated right in the terminal.

## Features

| | |
|---|---|
| **Scan** | 66 checks: real IP behind a VPN, DNS and IPv6 leaks, STUN/WebRTC, kill switch, split tunnel, DNS interception, ARP, root certificates, telemetry, system traces. Score in percent, <kbd>Tab</kbd> opens a dossier. Changes nothing. |
| **Tweaks** | Telemetry, trackers, VPN leaks, encryption, browsers, cloud, traces, Windows AI features. One admin prompt, every old value is saved, everything can be undone from the menu. |
| **Cleanup** | Temp files, safe junk, recycle bin, traces. Shows sizes first, deletes only after <kbd>Enter</kbd>. |
| **Who is online** | Which programs are connected to the internet right now, and to whom. |
| **Clean photo** | A copy of a picture without location, date and camera model. The original stays untouched. |
| **Guide** | VPN, Tor, browser, messengers, habits: what the tool cannot do for you. |
| **py to exe** | Builds a Python program into a single file, finds dependencies, data files and the icon by itself. |

## Run

**Windows:** download the archive, unpack it and run `security-tool.bat`.

**Linux / macOS:**

```sh
chmod +x security-tool.sh
./security-tool.sh
```

On macOS you can double-click `security-tool.command` (the first time: right-click, *Open*).

Without Python 3.10+ with `numpy` and `Pillow` on the machine, the first start downloads its own Python 3.12 (about 35 to 50 MB) into the user folder. Every file is checked against SHA-256, the system is not changed.

Controls: arrows or <kbd>W</kbd>/<kbd>S</kbd>, <kbd>Enter</kbd> to select, <kbd>Esc</kbd> to go back. The language is chosen after the intro.

## Safety

- **Scan**, **Who is online** and **Guide** only read.
- **Tweaks** write every old value to an undo log before changing it (`%ProgramData%\security-tool\undo.jsonl`, `/var/lib/security-tool` on Linux, `/Library/Application Support/security-tool` on macOS). Only an administrator can write there.
- Never touched: Defender, SmartScreen, Windows Update, microphone and camera.
- **Cleanup** does not follow links or junctions, skips locked files and running browsers. Folders to keep can be listed in `keep.txt` next to the program.
- The only outgoing requests are IP and DNS checks (ipwho.is, ipify, ipapi.is, Google and Cloudflare STUN). No telemetry.

Tweaks change system settings. Create a restore point before *Everything*.

## Intro in your own program

```bat
intro.bat my.exe args
```

or as the first line in Python:

```python
import play; play.intro()
```

## Structure

| Files | What is inside |
|---|---|
| `security-tool.bat`, `.sh`, `.command` | launchers |
| `menu.py`, `functions.py` | menu and its items |
| `scan.py`, `probe_unix.py` | scan |
| `tweaks*.py`, `engine.ps1`, `engine_unix.py`, `admin*.py` | tweaks and undo |
| `clean*.py`, `net*.py`, `photo.py`, `guide.py`, `pack.py` | other features |
| `play.py`, `fx.py`, `screen_*.py`, `grid.py` | console animation |
| `setup.ps1`, `setup.sh`, `find_python.bat` | own Python on first start |
| `test_all.py` | tests that do not change the system |

Tests: `python -X utf8 test_all.py`

<br>

---

## Русский

Консольная программа для приватности и анонимности: проверяет, что о тебе видно в сети и в системе, закрывает утечки, чистит следы. Всё в одном окне, с анимацией прямо в терминале.

### Что умеет

| | |
|---|---|
| **Проверка** | 66 проверок: настоящий IP за VPN, утечки DNS и IPv6, STUN/WebRTC, kill switch, split tunnel, подмена DNS, ARP, корневые сертификаты, телеметрия, следы в системе. Итог в процентах, по <kbd>Tab</kbd> открывается досье. Ничего не меняет. |
| **Твики** | Телеметрия, трекеры, утечки VPN, шифрование, браузеры, облако, следы, ИИ-функции Windows. Один запрос прав администратора, каждое старое значение сохраняется, всё откатывается из меню. |
| **Очистка** | Временные файлы, безопасный мусор, корзина, следы. Сначала показывает размеры, удаляет только после <kbd>Enter</kbd>. |
| **Кто в сети** | Какие программы прямо сейчас соединены с интернетом и с кем. |
| **Фото без следов** | Копия снимка без геометки, даты и модели камеры. Исходник не трогается. |
| **Гид** | VPN, Tor, браузер, мессенджеры, привычки: то, что программа не сделает за тебя. |
| **py в exe** | Собирает программу на Python в один файл: сама находит зависимости, файлы данных и значок. |

### Запуск

**Windows:** [скачай архив](https://github.com/attent10nc/security-tool/archive/refs/heads/main.zip), распакуй и запусти `security-tool.bat`.

**Linux / macOS:** `chmod +x security-tool.sh && ./security-tool.sh`. На macOS можно дважды щёлкнуть `security-tool.command` (первый раз: правый щелчок, «Открыть»).

Если на компьютере нет Python 3.10+ с `numpy` и `Pillow`, при первом запуске скачивается свой Python 3.12 (около 35–50 МБ) в папку пользователя. Каждый файл проверяется по SHA-256, система не меняется.

Управление: стрелки или <kbd>W</kbd>/<kbd>S</kbd>, <kbd>Enter</kbd> выбрать, <kbd>Esc</kbd> назад. Язык выбирается после заставки.

### Безопасность

- **Проверка, «Кто в сети», «Гид»** только читают.
- **Твики** перед каждой правкой записывают старое значение в журнал отката (`%ProgramData%\security-tool\undo.jsonl`, на Linux `/var/lib/security-tool`, на macOS `/Library/Application Support/security-tool`). Записать туда может только администратор.
- Не трогаются: Defender, SmartScreen, обновления Windows, микрофон и камера.
- **Очистка** не ходит по ссылкам и точкам соединения, пропускает занятые файлы и открытые браузеры. Папки, которые нельзя трогать, можно перечислить в `keep.txt` рядом с программой.
- Наружу уходят только запросы для проверки IP и DNS (ipwho.is, ipify, ipapi.is, STUN Google и Cloudflare). Никакой телеметрии.

Твики меняют настройки системы. Перед «Всё сразу» лучше сделать точку восстановления.

## License

[MIT](LICENSE). The title font is under the [SIL Open Font License](title-OFL.txt).
