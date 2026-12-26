"""生成 PCL 多线程下载器扩展图标。用法: python tools/make_icons.py"""
from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "icons"
OUT.mkdir(exist_ok=True)


def lerp(a, b, t):
    return round(a + (b - a) * t)


def make_icon(size: int) -> Image.Image:
    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))

    # 圆角方形底色（蓝色渐变）
    grad = Image.new("RGBA", (s, s))
    px = grad.load()
    for y in range(s):
        for x in range(s):
            t = (x + y) / (2 * (s - 1))
            r = lerp(22, 64, t)
            g = lerp(104, 165, t)
            b = lerp(227, 255, t)
            px[x, y] = (r, g, b, 255)
    mask = Image.new("L", (s, s), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, s - 1, s - 1), radius=int(s * 0.24), fill=255
    )
    img.paste(grad, (0, 0), mask)

    draw = ImageDraw.Draw(img)
    white = (255, 255, 255, 255)
    soft = (255, 255, 255, 165)

    # 三条并行下载条（代表多线程分段）
    bar_w = int(s * 0.11)
    gap = int(s * 0.075)
    total_w = bar_w * 3 + gap * 2
    x0 = (s - total_w) // 2
    top = int(s * 0.20)
    heights = [int(s * 0.20), int(s * 0.30), int(s * 0.14)]
    for i, h in enumerate(heights):
        x = x0 + i * (bar_w + gap)
        draw.rounded_rectangle(
            (x, top, x + bar_w, top + h), radius=bar_w // 2, fill=soft
        )

    # 向下箭头
    shaft_w = int(s * 0.115)
    shaft_top = int(s * 0.40)
    shaft_bottom = int(s * 0.68)
    cx = s // 2
    draw.rounded_rectangle(
        (cx - shaft_w // 2, shaft_top, cx + shaft_w // 2, shaft_bottom),
        radius=shaft_w // 2,
        fill=white,
    )
    head_w = int(s * 0.34)
    head_top = int(s * 0.56)
    head_tip = int(s * 0.82)
    draw.polygon(
        [(cx - head_w // 2, head_top), (cx + head_w // 2, head_top), (cx, head_tip)],
        fill=white,
    )
    draw.rounded_rectangle(
        (cx - int(s * 0.27), head_top - int(s * 0.055), cx + int(s * 0.27), head_top + int(s * 0.03)),
        radius=int(s * 0.05),
        fill=white,
    )

    return img.resize((size, size), Image.LANCZOS)


for size in (16, 32, 48, 128):
    make_icon(size).save(OUT / f"icon{size}.png")
print("icons written to", OUT)
