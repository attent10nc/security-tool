"""Клетки экрана: общее для всех систем."""
import numpy as np

CELL = np.dtype([("ch", "<u2"), ("attr", "<u2")])      # знак и цвета палитры: текст в младших четырёх битах, фон в следующих
HALF = "▀"              # полублок: верх клетки = цвет символа, низ = цвет фона
MIN_COLS, MIN_ROWS = 100, 30


def fit_cells(cells, rows, cols):
    """Кадр чужого размера по центру экрана: лишнее обрезается, недостающее чёрное."""
    out = np.zeros((rows, cols), CELL)
    out["ch"] = 32
    h, v = min(rows, cells.shape[0]), min(cols, cells.shape[1])
    y, x = (rows - h) // 2, (cols - v) // 2
    sy, sx = (cells.shape[0] - h) // 2, (cells.shape[1] - v) // 2
    out[y:y + h, x:x + v] = cells[sy:sy + h, sx:sx + v]
    return out
