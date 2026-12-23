#!/usr/bin/env python3
"""Regenerates web/icons/*.png and icon.svg using only the Python standard library.

The icon is a white speech bubble with three dots on a teal background, kept inside the
central safe zone so it also works as a maskable icon.
"""
import os
import struct
import zlib

BG = (0x1F, 0x6F, 0x8B)
FG = (0xFF, 0xFF, 0xFF)

# Shapes in a 0..1 coordinate space.
BUBBLE = (0.22, 0.26, 0.78, 0.66, 0.10)  # x0, y0, x1, y1, corner radius
TAIL = ((0.32, 0.62), (0.46, 0.64), (0.28, 0.78))
DOTS = [(0.36, 0.46), (0.50, 0.46), (0.64, 0.46)]
DOT_R = 0.045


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


def coverage(x, y):
    """1.0 for foreground (white), 0.0 for background."""
    for dx, dy in DOTS:
        if (x - dx) ** 2 + (y - dy) ** 2 <= DOT_R * DOT_R:
            return 0.0
    if in_round_rect(x, y, BUBBLE) or in_triangle(x, y, TAIL):
        return 1.0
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
    dots = "".join(f'<circle cx="{x * s:.0f}" cy="{y * s:.0f}" r="{DOT_R * s:.0f}" fill="#1f6f8b"/>' for x, y in DOTS)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {s} {s}">'
            f'<rect width="{s}" height="{s}" fill="#1f6f8b"/>'
            f'<rect x="{x0:.0f}" y="{y0:.0f}" width="{x1 - x0:.0f}" height="{y1 - y0:.0f}" rx="{r:.0f}" fill="#fff"/>'
            f'<polygon points="{tail}" fill="#fff"/>{dots}</svg>\n')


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
