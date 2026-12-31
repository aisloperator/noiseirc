#!/usr/bin/env python3
"""Regenerates web/icons/*.png and icon.svg using only the Python standard library.

The icon is a white speech bubble on a teal background.  In the bubble is a line that starts as
jagged noise and turns into a clean wave: noise and signal.  Everything is inside the central safe
zone (a circle with radius 0.4), so it also works as a maskable icon.
"""
import math
import os
import struct
import zlib

BG = (0x1F, 0x6F, 0x8B)
FG = (0xFF, 0xFF, 0xFF)

# Shapes in a 0..1 coordinate space.
BUBBLE = (0.16, 0.22, 0.84, 0.69, 0.12)  # x0, y0, x1, y1, corner radius
TAIL = ((0.27, 0.65), (0.45, 0.67), (0.26, 0.81))
MIDDLE = 0.455  # height of the line's middle
LINE_WIDTH = 0.038
NOISE_X = (0.235, 0.50)
NOISE = (0.0, 0.055, -0.095, 0.155, -0.125, 0.085, -0.15, 0.0)  # heights, evenly spaced
SIGNAL_X = (0.50, 0.765)
SIGNAL_HEIGHT = 0.105


def line_points():
    x0, x1 = NOISE_X
    points = [(x0 + (x1 - x0) * i / (len(NOISE) - 1), MIDDLE - y) for i, y in enumerate(NOISE)]
    x0, x1 = SIGNAL_X
    n = 32
    points += [(x0 + (x1 - x0) * i / n, MIDDLE - SIGNAL_HEIGHT * math.sin(2 * math.pi * i / n)) for i in range(1, n + 1)]
    return points


LINE = line_points()


def in_round_rect(x, y, r):
    x0, y0, x1, y1, rad = r
    if not (x0 <= x <= x1 and y0 <= y <= y1):
        return False
    cx = min(max(x, x0 + rad), x1 - rad)
    cy = min(max(y, y0 + rad), y1 - rad)
    return (x - cx) ** 2 + (y - cy) ** 2 <= rad * rad


def in_triangle(x, y, t):
    (ax, ay), (bx, by), (cx, cy) = t
    d1 = (x - bx) * (ay - by) - (ax - bx) * (y - by)
    d2 = (x - cx) * (by - cy) - (bx - cx) * (y - cy)
    d3 = (x - ax) * (cy - ay) - (cx - ax) * (y - ay)
    neg = d1 < 0 or d2 < 0 or d3 < 0
    pos = d1 > 0 or d2 > 0 or d3 > 0
    return not (neg and pos)


def on_line(x, y):
    r = LINE_WIDTH / 2
    for (ax, ay), (bx, by) in zip(LINE, LINE[1:]):
        if not ax - r <= x <= bx + r:  # the points go from left to right
            continue
        dx, dy = bx - ax, by - ay
        t = min(max(((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy), 0), 1)
        if (x - ax - t * dx) ** 2 + (y - ay - t * dy) ** 2 <= r * r:
            return True
    return False


def coverage(x, y):
    """1.0 for foreground (white), 0.0 for background."""
    if in_round_rect(x, y, BUBBLE) or in_triangle(x, y, TAIL):
        return 0.0 if on_line(x, y) else 1.0
    return 0.0


def render(size, ss=4):
    rows = []
    for py in range(size):
        row = bytearray([0])  # PNG filter type: none
        for px in range(size):
            total = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    total += coverage((px + (sx + 0.5) / ss) / size, (py + (sy + 0.5) / ss) / size)
            a = total / (ss * ss)
            row += bytes(round(BG[i] + (FG[i] - BG[i]) * a) for i in range(3))
        rows.append(bytes(row))
    return b"".join(rows)


def png(size):
    def chunk(kind, data):
        c = kind + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)  # 8-bit RGB
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(render(size), 9)) + chunk(b"IEND", b""))


def svg():
    s = 512
    x0, y0, x1, y1, r = (v * s for v in BUBBLE)
    tail = " ".join(f"{x * s:.0f},{y * s:.0f}" for x, y in TAIL)
    line = " ".join(f"{x * s:.1f},{y * s:.1f}" for x, y in LINE)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {s} {s}">'
            f'<rect width="{s}" height="{s}" fill="#1f6f8b"/>'
            f'<rect x="{x0:.0f}" y="{y0:.0f}" width="{x1 - x0:.0f}" height="{y1 - y0:.0f}" rx="{r:.0f}" fill="#fff"/>'
            f'<polygon points="{tail}" fill="#fff"/>'
            f'<polyline points="{line}" fill="none" stroke="#1f6f8b" stroke-width="{LINE_WIDTH * s:.1f}" stroke-linecap="round" stroke-linejoin="round"/></svg>\n')


def main():
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web", "icons")
    os.makedirs(out, exist_ok=True)
    for name, size in [("icon-192.png", 192), ("icon-512.png", 512), ("apple-touch-icon.png", 180)]:
        with open(os.path.join(out, name), "wb") as f:
            f.write(png(size))
    with open(os.path.join(out, "icon.svg"), "w") as f:
        f.write(svg())


if __name__ == "__main__":
    main()
