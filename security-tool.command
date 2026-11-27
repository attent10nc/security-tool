#!/bin/sh
# Двойной щелчок в Finder. Первый раз: правый щелчок, «Открыть».
exec "$(dirname -- "$0")/security-tool.sh" --here
