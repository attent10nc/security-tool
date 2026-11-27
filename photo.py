"""Фото без следов: копия снимка без места съёмки, даты, модели камеры и подписей. Исходник не меняется."""
import pathlib
from PIL import Image, ImageOps
from lang import t

FORMATS = {".jpg": "JPEG", ".jpeg": "JPEG", ".png": "PNG", ".webp": "WEBP", ".bmp": "BMP"}


def clean(path):
    """Путь к копии. Картинка перерисовывается по точкам, поэтому скрытые данные не переживают."""
    path = pathlib.Path(path)
    kind = FORMATS[path.suffix.lower()]
    with Image.open(path) as im:
        if getattr(im, "n_frames", 1) > 1 and kind != "JPEG":
            raise ValueError(t("анимация не поддерживается", "animations are not supported"))
        im = ImageOps.exif_transpose(im)        # поворот хранится в тех же данных, применяем его к самой картинке
        if kind == "JPEG":
            im = im.convert("RGB")
        elif im.mode == "P":
            im = im.convert("RGBA")
        bare = Image.frombytes(im.mode, im.size, im.tobytes())
    n, out = 1, path.with_name(path.stem + "_clean" + path.suffix)
    while out.exists():
        n += 1
        out = path.with_name(f"{path.stem}_clean{n}{path.suffix}")
    bare.save(out, kind, **({"quality": 95, "subsampling": 0} if kind == "JPEG" else {"lossless": True} if kind == "WEBP" else {}))
    return out


def run():
    print("  " + t("Перетащи снимок в это окно или вставь путь к файлу или папке. Пустая строка: назад.",
                   "Drop a picture here or paste a path to a file or folder. Empty line: back."))
    text = input("\n  > ").strip().strip('"')
    if not text:
        return "back"
    root = pathlib.Path(text)
    files = sorted(p for p in root.iterdir() if p.suffix.lower() in FORMATS and "_clean" not in p.stem) if root.is_dir() else [root]
    if not files:
        print("  " + t("Снимков нет.", "No pictures here."))
    for p in files:
        try:
            print("   · " + clean(p).name)
        except KeyError:
            print("   ! " + p.name + ": " + t("такой вид файла не поддерживается", "this file type is not supported"))
        except (OSError, ValueError) as e:
            print("   ! " + p.name + ": " + str(e))
    print("\n  " + t("Имя файла тоже может выдать дату, переименуй копию перед отправкой.", "The file name may reveal the date too, rename the copy before sending."))
