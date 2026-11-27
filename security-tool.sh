#!/bin/sh
# security tool для Linux и macOS. Открывает своё окно с мелким шрифтом, чтобы картинка была чёткой.
# ./security-tool.sh --here: в этом же терминале, без нового окна.
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1
me="$here/security-tool.sh"
file=menu.py
window=1
while [ $# -gt 0 ]; do
  case "$1" in
    --here) window= ; shift ;;
    --play) file=play.py; shift ;;
    *) break ;;
  esac
done
[ "$file" = play.py ] && again="--play" || again=

if [ -n "$window" ] && [ "$(uname -s)" = Linux ] && [ -z "${SSH_CONNECTION:-}" ] && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  has() { command -v "$1" >/dev/null 2>&1; }
  # У каждого терминала свои слова для «развернуть» и «мельче»
  has kitty && kitty -o font_size=8 --start-as=maximized "$me" --here $again && exit 0
  has foot && [ -n "${WAYLAND_DISPLAY:-}" ] && foot --font=monospace:size=7 --maximized "$me" --here $again && exit 0
  has alacritty && alacritty -o font.size=7 -o 'window.startup_mode="Maximized"' -e "$me" --here $again && exit 0
  has ghostty && ghostty --font-size=8 --maximize=true -e "$me" --here $again && exit 0
  has wezterm && wezterm --config font_size=8 start -- "$me" --here $again && exit 0
  has konsole && konsole --fullscreen -p Font=Monospace,7 -e "$me" --here $again && exit 0
  has gnome-terminal && gnome-terminal --maximize --zoom=0.6 -- "$me" --here $again && exit 0
  has ptyxis && ptyxis --maximize -- "$me" --here $again && exit 0
  has xfce4-terminal && xfce4-terminal --maximize --zoom=-4 -x "$me" --here $again && exit 0
  has mate-terminal && mate-terminal --maximize --zoom=0.6 -x "$me" --here $again && exit 0
  has xterm && xterm -maximized -bg black -fg white -fa Monospace -fs 7 -e "$me" --here $again && exit 0
  has x-terminal-emulator && x-terminal-emulator -e "$me" --here $again && exit 0
fi

. "$here/setup.sh"

small=
if [ "${TERM_PROGRAM:-}" = Apple_Terminal ]; then
  small=$(osascript -e 'tell application "Terminal" to get font size of front window' 2>/dev/null)
  osascript -e 'tell application "Terminal" to set font size of front window to 8' -e 'tell application "Terminal" to set zoomed of front window to true' >/dev/null 2>&1
fi
cd "$here" || exit 1
"$PY" -s "$here/$file" "$@"
code=$?
[ -n "$small" ] && osascript -e "tell application \"Terminal\" to set font size of front window to $small" >/dev/null 2>&1
if [ $code -ne 0 ] && [ -t 0 ]; then
  say "Программа остановилась, код $code. Enter закрывает окно." "The program stopped, code $code. Press Enter to close."
  read -r _
fi
exit $code
