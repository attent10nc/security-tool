<p align="center">
  <img src="docs/eye.gif" alt="security tool" width="100%">
</p>

<h1 align="center">security tool</h1>

<p align="center">
  Консольная программа для приватности и анонимности: проверяет, что о тебе видно в сети и в системе,
  закрывает утечки, чистит следы. Всё в одном окне, с анимацией прямо в терминале.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON-3.12-f4f4f4?style=for-the-badge&labelColor=0a0a0a&logo=python&logoColor=white" alt="python">
  <img src="https://img.shields.io/badge/WINDOWS-10%20%2F%2011-f4f4f4?style=for-the-badge&labelColor=0a0a0a&logo=windows11&logoColor=white" alt="windows">
  <img src="https://img.shields.io/badge/LINUX-f4f4f4?style=for-the-badge&labelColor=0a0a0a&logo=linux&logoColor=white" alt="linux">
  <img src="https://img.shields.io/badge/MACOS-f4f4f4?style=for-the-badge&labelColor=0a0a0a&logo=apple&logoColor=white" alt="macos">
  <img src="https://img.shields.io/badge/LICENSE-MIT-f4f4f4?style=for-the-badge&labelColor=0a0a0a" alt="license">
</p>

---

## Что умеет

| | |
|---|---|
| **Проверка** | 66 проверок: настоящий IP за VPN, утечки DNS и IPv6, STUN/WebRTC, kill switch, split tunnel, подмена DNS, ARP, корневые сертификаты, телеметрия, следы в системе. Итог в процентах, по Tab открывается досье. Ничего не меняет. |
| **Твики** | Телеметрия, трекеры, утечки VPN, шифрование, браузеры, облако, следы, ИИ-функции Windows. Один запрос прав администратора, каждое старое значение сохраняется, всё откатывается из меню. |
| **Очистка** | Временные файлы, безопасный мусор, корзина, следы. Сначала показывает размеры, удаляет только после Enter. |
| **Кто в сети** | Какие программы прямо сейчас соединены с интернетом и с кем. |
| **Фото без следов** | Копия снимка без геометки, даты и модели камеры. Исходник не трогается. |
| **Гид** | VPN, Tor, браузер, мессенджеры, привычки: то, что программа не сделает за тебя. |
| **py в exe** | Собирает программу на Python в один файл: сама находит зависимости, файлы данных и значок. |

## Запуск

**Windows**: скачай архив, распакуй и запусти `security-tool.bat`.

**Linux / macOS**:

```sh
chmod +x security-tool.sh
./security-tool.sh
```

На macOS можно дважды щёлкнуть `security-tool.command` (первый раз: правый щелчок, «Открыть»).

Если на компьютере нет Python 3.10+ с `numpy` и `Pillow`, при первом запуске скачивается свой Python 3.12
(около 35–50 МБ) в папку пользователя. Каждый файл проверяется по SHA-256, система не меняется.

Управление: стрелки или `W`/`S`, `Enter` выбрать, `Esc` назад, язык выбирается после заставки.

## Безопасность

- **Проверка, «Кто в сети», «Гид»** только читают.
- **Твики** перед каждой правкой записывают старое значение в журнал отката
  (`%ProgramData%\security-tool\undo.jsonl`, на Linux `/var/lib/security-tool`, на macOS `/Library/Application Support/security-tool`).
  Записать туда может только администратор.
- Не трогаются: Defender, SmartScreen, обновления Windows, микрофон и камера.
- **Очистка** не ходит по ссылкам и точкам соединения, пропускает занятые файлы и открытые браузеры.
  Папки, которые нельзя трогать, можно перечислить в `keep.txt` рядом с программой.
- Наружу уходят только обычные запросы для проверки IP и DNS (ipwho.is, ipify, ipapi.is, STUN Google и Cloudflare).
  Никакой телеметрии и отправки данных.

Твики меняют настройки системы. Перед «Всё сразу» лучше сделать точку восстановления.

## Заставка в своей программе

```bat
intro.bat my.exe args
```

или первой строкой в Python:

```python
import play; play.intro()
```

## Структура

| Файлы | Что внутри |
|---|---|
| `security-tool.bat`, `.sh`, `.command` | запуск |
| `menu.py`, `functions.py` | меню и список пунктов |
| `scan.py`, `probe_unix.py` | проверка |
| `tweaks*.py`, `engine.ps1`, `engine_unix.py`, `admin*.py` | твики и откат |
| `clean*.py`, `net*.py`, `photo.py`, `guide.py`, `pack.py` | остальные функции |
| `play.py`, `fx.py`, `screen_*.py`, `grid.py` | анимация в консоли |
| `setup.ps1`, `setup.sh`, `find_python.bat` | свой Python при первом запуске |
| `test_all.py` | тесты без изменений в системе |

Тесты: `python -X utf8 test_all.py`

## Лицензия

[MIT](LICENSE). Шрифт заголовка распространяется по [SIL Open Font License](title-OFL.txt).

<p align="center"><sub>made by <a href="https://github.com/attent10nc">attent10nc</a></sub></p>
