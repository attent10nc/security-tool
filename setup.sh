# Находит Python для security-tool. Подключается из security-tool.sh, результат в переменной PY.
# Если подходящего нет, скачивает свой в домашнюю папку: без sudo, каждый файл сверяется с SHA-256.

case "${LC_ALL:-${LANG:-}}" in ru*|uk*|be*|kk*) ru=1 ;; *) ru= ;; esac
[ "$(uname -s)" = Darwin ] && case "$(defaults read -g AppleLocale 2>/dev/null)" in ru*|uk*|be*|kk*) ru=1 ;; esac
say() { if [ -n "$ru" ]; then printf '  %s\n' "$1"; else printf '  %s\n' "$2"; fi; }
fail() { printf '\n'; say "$1" "$2"; printf '\n'; exit 1; }

case "$(uname -s)" in
  Darwin) data="$HOME/Library/Application Support/security-tool" ;;
  Linux) data="${XDG_DATA_HOME:-$HOME/.local/share}/security-tool" ;;
  *) fail "Эта система не поддерживается: $(uname -s)" "This system is not supported: $(uname -s)" ;;
esac
root="$data/runtime-1"

good() { "$1" -s -c 'import sys,numpy,PIL.Image; sys.exit(sys.version_info[:2] < (3,10))' >/dev/null 2>&1; }

# В macOS /usr/bin/python3 без инструментов Xcode вместо запуска предлагает их поставить
have_python() { [ "$(uname -s)" != Darwin ] || [ "$(command -v python3)" != /usr/bin/python3 ] || xcode-select -p >/dev/null 2>&1; }

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else openssl dgst -sha256 "$1" | sed 's/.* //'; fi
}

download() {
  if command -v curl >/dev/null 2>&1; then curl -fL --proto '=https' --retry 3 -# -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q --https-only -O "$2" "$1"
  else fail "Нужен curl или wget." "curl or wget is needed."; fi
}

fetch_python() {
  case "$(uname -m)" in x86_64|amd64) cpu=x86_64 ;; aarch64|arm64) cpu=aarch64 ;;
    *) fail "Для процессора $(uname -m) поставь python3 с numpy и Pillow из своего дистрибутива." "For $(uname -m) install python3 with numpy and Pillow from your distribution." ;; esac
  # Терминал под Rosetta называет процессор Apple старым именем
  if [ "$(uname -s)" = Darwin ]; then
    [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] && cpu=aarch64
    kind="$cpu-apple-darwin"
  elif ls /lib/ld-musl-* >/dev/null 2>&1; then kind="$cpu-unknown-linux-musl"
  else kind="$cpu-unknown-linux-gnu"; fi
  sum=
  case "$kind" in
    aarch64-apple-darwin) sum=9d6d9d0d85feda3f9cb4eb3e048f0fed21ed280feda087927eaa4fbc7124826f ;;
    aarch64-unknown-linux-gnu) sum=518e24b37e356775d82d5609cd9d48e27e211381a39ae416381ba696bf76c25c ;;
    aarch64-unknown-linux-musl) sum=58c596296e8d5a60474e04ff2d9ae601d706860cde2e5a92f065c57d2ce90b2b ;;
    x86_64-apple-darwin) sum=6d7ef4efa1adf65f312e6e865040ce03ef8a4bd7e1b45415193295c9ffc0dbdd ;;
    x86_64-unknown-linux-gnu) sum=7e1adaea26c959d13aa1120be1ae62a1ea1bb52adcb382679fffe9217e22adff ;;
    x86_64-unknown-linux-musl) sum=da7afb8381ddd5c4356c9c09cd54fe2f79f868c181f04df94264e7965f472db7 ;;
  esac
  printf '\n'
  say "security tool: первый запуск, загружаю нужное (около 50 МБ)" "security tool: first start, downloading what is needed (about 50 MB)"
  printf '\n'
  mkdir -p "$data" || fail "Нельзя писать в $data" "Cannot write to $data"
  part=$(mktemp -d "$data/setup.XXXXXX") || fail "Нельзя писать в $data" "Cannot write to $data"
  trap 'rm -rf "$part"' EXIT
  trap 'exit 1' INT TERM
  download "https://github.com/astral-sh/python-build-standalone/releases/download/20261124/cpython-3.12.16%2B20261124-$kind-install_only_stripped.tar.gz" "$part/python.tar.gz" \
    || fail "Не скачалось. Проверь интернет (нужны github.com и pypi.org)." "Download failed. Check the internet (github.com and pypi.org are needed)."
  [ "$(sha256 "$part/python.tar.gz")" = "$sum" ] || fail "Файл скачался с ошибкой, запусти ещё раз." "The downloaded file is damaged, start again."
  mkdir "$part/tree" && tar -xzf "$part/python.tar.gz" -C "$part/tree" || fail "Архив не распаковался." "The archive did not unpack."
  "$part/tree/python/bin/python3" -s -m pip install --require-hashes --only-binary :all: --no-cache-dir --disable-pip-version-check -q -r "$here/requirements.txt" \
    || fail "Не поставились numpy и Pillow. Поставь их из своего дистрибутива вместе с python3." "numpy and Pillow did not install. Install them with python3 from your distribution."
  good "$part/tree/python/bin/python3" || fail "Python скачан, но не запускается." "Python was downloaded but does not start."
  touch "$part/tree/ready"
  rm -rf "$root"                      # недоделанная прошлая попытка
  mv "$part/tree" "$root" || fail "Нельзя писать в $data" "Cannot write to $data"
  rm -rf "$part"
  trap - EXIT INT TERM
}

if [ -f "$root/ready" ]; then
  PY="$root/python/bin/python3"
elif have_python && good python3; then
  PY=python3
elif [ -e /etc/NIXOS ]; then
  # Чужие программы в NixOS не запускаются, нужное берётся из её же пакетов
  [ -z "${SECTOOL_NIX:-}" ] || fail "nix-shell не дал python3 с numpy и Pillow." "nix-shell gave no python3 with numpy and Pillow."
  SECTOOL_NIX=1; export SECTOOL_NIX
  exec nix-shell -p 'python3.withPackages (p: [ p.numpy p.pillow ])' --run "'$here/security-tool.sh' --here"
else
  fetch_python
  PY="$root/python/bin/python3"
fi
