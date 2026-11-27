"""Язык программы. Тексты хранятся парами (русский, английский), t() выбирает нужный."""
LANG = "ru"


def set_lang(code):
    global LANG
    LANG = code


def t(ru, en):
    return en if LANG == "en" else ru
