"""Твики конфиденциальности: экраны раздела. Сами настройки лежат в tweaks_win.py и tweaks_unix.py, программа берёт свои."""
import host, fx
from admin import bar, key
from lang import t
if host.WIN:
    import tweaks_win as back
else:
    import tweaks_unix as back
from tweaks_win import CHROMIUM, TRACKERS, read_value

GROUPS, MANUAL, is_on, saved, build_apply, build_undo = back.GROUPS, back.MANUAL, back.is_on, back.saved, back.build_apply, back.build_undo


def state(ops):
    flags = [f for f in map(is_on, ops) if f is not None]
    return sum(flags), len(flags)


# ---------- экраны ----------

def change(ids, undo):
    import menu
    if not back.prepare():
        print("  " + t("Прав администратора нет, ничего не изменено.", "No admin rights, nothing was changed."))
        return
    title = (t("Возврат", "Restoring") if undo else t(*GROUPS[ids[0]][0]) if len(ids) == 1 else t("Всё сразу", "Everything"))
    menu.SCREEN.to_art()
    fx.work(menu.SCREEN, title, lambda on: back.run(ids, undo, on), undo, 1 if undo else len(ids))
    return "back"


def open_group(i):
    _, _, what, risk, ops = GROUPS[i]
    print("  " + t("Что изменится:", "What changes:"))
    for line in what:
        print("   · " + t(*line))
    print("\n  " + t("Учти:", "Keep in mind:"))
    for line in risk:
        print("   · " + t(*line))
    on, total = state(ops)
    old = saved().get(i, 0)
    if total:
        print("\n  " + t(f"Сейчас стоит: {on} из {total}", f"Set now: {on} of {total}"))
    print("\n  Enter  " + t("применить", "apply") + ("     0  " + t("вернуть как было", "restore") if old else "")
          + "     Esc  " + t("назад", "back"))
    c = key("\r", "\x1b", *("0" if old else ""))
    if c == "\x1b":
        return "back"
    return change([i], c == "0")


def everything():
    return confirm([i for i in GROUPS if i not in MANUAL])


def confirm(ids):
    """Показывает, что применится и чем это грозит, потом применяет."""
    print("  " + t("Применится:", "Will be applied:"))
    for name, hint, _, risk, _ in (GROUPS[i] for i in ids):
        print(f"\n   · {t(*name)}: {t(*hint)}")
        for line in risk:
            print("       " + t(*line))
    print("\n  Enter  " + t("применить всё", "apply all") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    return change(ids, False)


def show_state():
    old = saved()
    for i, (name, _, _, _, ops) in GROUPS.items():
        on, total = state(ops)
        print(f"  {t(*name):<20} {bar(on, total)} {f'{on}/{total}' if total else '?'}" + ("     " + t("можно вернуть", "can be restored") if old.get(i) else ""))
    print("\n  " + t("Часть настроек без прав администратора не видна и в счёт не входит.",
                     "Some settings are not visible without admin rights and are not counted."))


def restore():
    old = saved()
    if not old:
        print("  " + t("Возвращать нечего: программа ничего не меняла.", "Nothing to restore: the program has changed nothing."))
        return
    print("  " + t("Вернутся прежние значения:", "Old values to restore:"))
    for i, n in old.items():
        if i in GROUPS:
            print(f"   · {t(*GROUPS[i][0])}: {n}")
    print("\n  Enter  " + t("вернуть", "restore") + "     Esc  " + t("назад", "back"))
    if key("\r", "\x1b") == "\x1b":
        return "back"
    return change(list(GROUPS), True)


def section():
    return ([(t(*v[0]), t(*v[1]), (lambda i=i: open_group(i))) for i, v in GROUPS.items()]
            + [(t("Всё сразу", "Everything"), t("применить все пункты одним запросом", "apply all items with one prompt"), everything),
               (t("Состояние", "Status"), t("что уже включено", "what is already set"), show_state),
               (t("Вернуть всё", "Restore all"), t("откатить изменения программы", "undo the changes of this program"), restore)])
