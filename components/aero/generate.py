#!/usr/bin/env python3
"""XP25 Aero: generate the visual style's source tree (ini files and bitmaps) for packthem.

Every image is drawn here from code: gradients, glass highlights, rounded
outlines and glyphs. Nothing is copied from Luna or from Windows Vista. The
.ini files follow the XP theme schema (shell/themes/themedir/docs, tmschema.h).

  generate.py --output DIR [--preview PNG]

DIR/XP25Aero/themes.ini, DIR/XP25Aero/Aero/Aero.ini and DIR/XP25Aero/Aero/*.bmp
are what `packthem -d -o XP25Aero.msstyles DIR/XP25Aero` packs."""
import argparse
from pathlib import Path
import struct

from PIL import Image, ImageDraw

SS = 4                                   # supersampling for anti-aliased shapes


# ---------------------------------------------------------------- drawing

def lerp(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(len(a)))


def rgba(c, a=255):
    return c + (a,) if len(c) == 3 else c


def vgrad(w, h, stops):
    """Vertical gradient; stops are (position 0..1, colour RGB or RGBA)."""
    im = Image.new('RGBA', (w, h))
    px = im.load()
    stops = [(p, rgba(c)) for p, c in stops]
    for y in range(h):
        t = y / max(1, h - 1)
        for i in range(len(stops) - 1):
            p0, c0 = stops[i]
            p1, c1 = stops[i + 1]
            if p0 <= t <= p1:
                c = lerp(c0, c1, 0 if p1 == p0 else (t - p0) / (p1 - p0))
                break
        else:
            c = stops[-1][1]
        for x in range(w):
            px[x, y] = c
    return im


def hgrad(w, h, stops):
    return vgrad(h, w, stops).transpose(Image.Transpose.ROTATE_270).transpose(Image.Transpose.FLIP_LEFT_RIGHT)


def rounded_mask(w, h, r, corners=(1, 1, 1, 1), aa=True):
    """Alpha mask of a rounded rectangle; corners = (top-left, top-right, bottom-right, bottom-left)."""
    s = SS if aa else 1
    m = Image.new('L', (w * s, h * s), 0)
    d = ImageDraw.Draw(m)
    W, H, R = w * s, h * s, r * s
    if R:
        d.rounded_rectangle((0, 0, W - 1, H - 1), radius=R, fill=255)
    else:
        d.rectangle((0, 0, W - 1, H - 1), fill=255)
    # square the corners that are not rounded (this PIL has no per-corner option)
    for keep, box in zip(corners, ((0, 0, R, R), (W - 1 - R, 0, W - 1, R), (W - 1 - R, H - 1 - R, W - 1, H - 1),
                                   (0, H - 1 - R, R, H - 1))):
        if not keep and R:
            d.rectangle(box, fill=255)
    return m.resize((w, h), Image.Resampling.LANCZOS) if aa else m


def clip(im, mask):
    out = im.copy()
    a = out.getchannel('A')
    out.putalpha(Image.composite(a, Image.new('L', im.size, 0), mask))
    return out


def outline(w, h, r, color, width=1, corners=(1, 1, 1, 1), aa=True):
    """A rounded outline as its own layer."""
    outer = rounded_mask(w, h, r, corners, aa)
    inner = Image.new('L', (w, h), 0)
    if w > 2 * width and h > 2 * width:
        inner.paste(rounded_mask(w - 2 * width, h - 2 * width, max(0, r - width), corners, aa), (width, width))
    m = Image.composite(Image.new('L', (w, h), 0), outer, inner)
    layer = Image.new('RGBA', (w, h), rgba(color))
    a = Image.new('L', (w, h), 0)
    a.paste(m)
    alpha = rgba(color)[3]
    layer.putalpha(a.point(lambda v: v * alpha // 255))
    return layer


def over(base, top, at=(0, 0)):
    out = base.copy()
    out.alpha_composite(top, at)
    return out


def gloss(w, h, top_alpha=110, bottom_alpha=20, split=0.5):
    """White highlight over the upper part, the 'glass' sheen."""
    g = vgrad(w, max(1, int(h * split)), [(0, (255, 255, 255, top_alpha)), (1, (255, 255, 255, bottom_alpha))])
    layer = Image.new('RGBA', (w, h), (0, 0, 0, 0))
    layer.paste(g, (0, 0))
    return layer


def stack(images, vertical=True):
    w = max(i.size[0] for i in images) if vertical else sum(i.size[0] for i in images)
    h = sum(i.size[1] for i in images) if vertical else max(i.size[1] for i in images)
    out = Image.new('RGBA', (w, h), (0, 0, 0, 0))
    pos = 0
    for i in images:
        out.paste(i, (0, pos) if vertical else (pos, 0))
        pos += i.size[1] if vertical else i.size[0]
    return out


def binarize(im, threshold=128):
    """Hard alpha (no partial pixels): for images that also shape a window region."""
    a = im.getchannel('A').point(lambda v: 255 if v >= threshold else 0)
    out = im.copy()
    out.putalpha(a)
    return out


def save_bmp32(im, path):
    """32-bit BI_RGB bottom-up BGRA, straight alpha (packthem's loader premultiplies)."""
    im = im.convert('RGBA')
    w, h = im.size
    raw = bytearray()
    px = im.load()
    for y in range(h - 1, -1, -1):
        for x in range(w):
            r, g, b, a = px[x, y]
            raw += bytes((b, g, r, a))
    header = struct.pack('<IiiHHIIiiII', 40, w, h, 1, 32, 0, len(raw), 2835, 2835, 0, 0)
    Path(path).write_bytes(b'BM' + struct.pack('<IHHI', 14 + len(header) + len(raw), 0, 0, 14 + len(header)) + header + raw)


# ---------------------------------------------------------------- palette (opaque glass, "Aero" scheme)

GLASS_TOP = (126, 150, 182)
GLASS_MID = (72, 96, 130)
GLASS_LOW = (40, 58, 86)
GLASS_EDGE = (14, 20, 30)
GLASS_INACTIVE_TOP = (190, 202, 218)
GLASS_INACTIVE_LOW = (150, 166, 188)
FACE = (240, 240, 240)
HILITE = (51, 153, 255)
HOT_BORDER = (60, 127, 177)
TASKBAR_TOP = (70, 78, 92)
TASKBAR_LOW = (10, 12, 16)

CAPTION_H = 26                           # caption bitmap height (CaptionBarHeight 22 + top frame)
FRAME_W = 6                              # left/right/bottom sizing border


# ---------------------------------------------------------------- glyphs (drawn at true size)

def glyph(w, h, kind, color=(255, 255, 255), shadow=(0, 0, 0, 150)):
    s = SS
    big = Image.new('RGBA', (w * s, h * s), (0, 0, 0, 0))
    d = ImageDraw.Draw(big)
    cx, cy = w * s / 2, h * s / 2
    u = min(w, h) * s / 16

    def shape(dx, dy, fill):
        o = lambda x, y: (x + dx * s, y + dy * s)
        if kind == 'close':
            k, t = 4.2 * u, 1.9 * u
            for a, b in (((-k, -k), (k, k)), ((-k, k), (k, -k))):
                d.line([o(cx + a[0], cy + a[1]), o(cx + b[0], cy + b[1])], fill=fill, width=int(t))
        elif kind == 'max':
            k = 4.2 * u
            d.rectangle([o(cx - k, cy - k * 0.8), o(cx + k, cy + k * 0.8)], outline=fill, width=int(1.3 * u))
            d.rectangle([o(cx - k, cy - k * 0.8), o(cx + k, cy - k * 0.8 + 2.4 * u)], fill=fill)
        elif kind == 'restore':
            k = 3.3 * u
            for ox, oy in ((1.6 * u, -1.6 * u), (-1.2 * u, 1.2 * u)):
                d.rectangle([o(cx - k + ox, cy - k * 0.8 + oy), o(cx + k + ox, cy + k * 0.8 + oy)], outline=fill, width=int(1.2 * u))
                d.rectangle([o(cx - k + ox, cy - k * 0.8 + oy), o(cx + k + ox, cy - k * 0.8 + oy + 2 * u)], fill=fill)
        elif kind == 'min':
            k = 4.2 * u
            d.rectangle([o(cx - k, cy + 2 * u), o(cx + k * 0.3, cy + 4.2 * u)], fill=fill)
        elif kind == 'help':
            d.arc([o(cx - 3 * u, cy - 5 * u), o(cx + 3 * u, cy + 1 * u)], 180, 70, fill=fill, width=int(1.7 * u))
            d.line([o(cx + 1.2 * u, cy - 0.6 * u), o(cx, cy + 1.8 * u)], fill=fill, width=int(1.7 * u))
            d.ellipse([o(cx - 1.1 * u, cy + 3 * u), o(cx + 1.1 * u, cy + 5.2 * u)], fill=fill)
        elif kind in ('up', 'down', 'left', 'right'):
            k = 3.2 * u
            pts = {'up': [(0, -k * 0.7), (-k, k * 0.6), (k, k * 0.6)], 'down': [(0, k * 0.7), (-k, -k * 0.6), (k, -k * 0.6)],
                   'left': [(-k * 0.7, 0), (k * 0.6, -k), (k * 0.6, k)], 'right': [(k * 0.7, 0), (-k * 0.6, -k), (-k * 0.6, k)]}[kind]
            d.polygon([o(cx + x, cy + y) for x, y in pts], fill=fill)
        elif kind == 'check':
            d.line([o(cx - 4 * u, cy), o(cx - 1.2 * u, cy + 3 * u), o(cx + 4.5 * u, cy - 4 * u)], fill=fill, width=int(2.2 * u))
        elif kind == 'dot':
            d.ellipse([o(cx - 3 * u, cy - 3 * u), o(cx + 3 * u, cy + 3 * u)], fill=fill)
        elif kind == 'mixed':
            d.rectangle([o(cx - 3.5 * u, cy - 3.5 * u), o(cx + 3.5 * u, cy + 3.5 * u)], fill=fill)
        elif kind == 'grip':
            for i in (-2, 0, 2):
                d.line([o(cx - 3 * u, cy + i * u), o(cx + 3 * u, cy + i * u)], fill=fill, width=max(1, int(0.9 * u)))

    if shadow:
        shape(0, 1, rgba(shadow))
    shape(0, 0, rgba(color))
    return big.resize((w, h), Image.Resampling.LANCZOS)


# ---------------------------------------------------------------- parts

def caption_strip():
    """Window.Caption, ImageCount 2 (active, inactive), rounded top corners, 1-px dark rim."""
    w, h = 80, CAPTION_H
    out = []
    for top, low in ((GLASS_TOP, GLASS_LOW), (GLASS_INACTIVE_TOP, GLASS_INACTIVE_LOW)):
        bg = vgrad(w, h, [(0, top), (0.5, lerp(top, low, 0.55)), (0.51, lerp(top, low, 0.75)), (1, low)])
        bg = over(bg, gloss(w, h, 90, 25, 0.5))
        bg = over(bg, outline(w, h + 8, 7, (255, 255, 255, 70), 1, (1, 1, 0, 0)).crop((0, 0, w, h)), (0, 0))
        mask = rounded_mask(w, h + 8, 7, (1, 1, 0, 0)).crop((0, 0, w, h))
        bg = clip(bg, mask)
        bg = over(bg, outline(w, h + 8, 7, rgba(GLASS_EDGE), 1, (1, 1, 0, 0)).crop((0, 0, w, h)))
        out.append(binarize(bg))
    return stack(out)


def frame_side(horizontal=False):
    """FrameLeft/Right (vertical strip) or FrameBottom (horizontal), 2 states."""
    out = []
    for low, edge in ((GLASS_LOW, GLASS_EDGE), (GLASS_INACTIVE_LOW, (120, 130, 145))):
        if horizontal:
            im = vgrad(16, FRAME_W, [(0, lerp(low, (255, 255, 255), 0.15)), (1, low)])
            d = ImageDraw.Draw(im)
            d.line([(0, FRAME_W - 1), (15, FRAME_W - 1)], fill=rgba(edge))
            d.line([(0, 0), (15, 0)], fill=rgba(lerp(low, (0, 0, 0), 0.3)))
        else:
            im = hgrad(FRAME_W, 16, [(0, low), (1, lerp(low, (255, 255, 255), 0.12))])
            d = ImageDraw.Draw(im)
            d.line([(0, 0), (0, 15)], fill=rgba(edge))
            d.line([(FRAME_W - 1, 0), (FRAME_W - 1, 15)], fill=rgba(lerp(low, (0, 0, 0), 0.3)))
        out.append(im)
    return stack(out)


def frame_right():
    return stack([s.transpose(Image.Transpose.FLIP_LEFT_RIGHT) for s in
                  (frame_side().crop((0, 0, FRAME_W, 16)), frame_side().crop((0, 16, FRAME_W, 32)))])


def caption_button(kind):
    """8 states: normal, hot, pushed, disabled (active frame) then the same for an inactive frame."""
    w, h = 25, 20
    red = kind == 'close'
    if red:
        base = [((216, 140, 120), (196, 76, 54), (172, 36, 20)), ((240, 168, 150), (232, 96, 70), (210, 48, 26)),
                ((176, 104, 88), (150, 50, 34), (128, 24, 10)), ((196, 170, 166), (176, 150, 146), (160, 140, 136))]
    else:
        base = [((150, 172, 200), (94, 118, 152), (66, 88, 120)), ((172, 206, 240), (96, 156, 216), (60, 120, 190)),
                ((110, 140, 180), (52, 86, 136), (34, 62, 104)), ((150, 160, 172), (128, 138, 150), (118, 126, 138))]
    states = []
    for inactive in (False, True):
        for i, (top, mid, low) in enumerate(base):
            if inactive and i != 1:
                top, mid, low = (lerp(c, (200, 208, 220), 0.55) for c in (top, mid, low))
            bg = vgrad(w, h, [(0, top), (0.48, mid), (0.5, lerp(mid, low, 0.6)), (1, low)])
            bg = over(bg, gloss(w, h, 80 if i != 2 else 30, 10, 0.5))
            bg = clip(bg, rounded_mask(w, h, 3))
            bg = over(bg, outline(w, h, 3, (255, 255, 255, 110 if i != 3 else 60)))
            bg = over(bg, outline(w, h, 3, (10, 14, 22, 170)).crop((0, 0, w, h)) if False else bg)
            states.append(bg)
    return stack(states)


def caption_glyphs(kind):
    w, h = 25, 20
    ims = []
    for inactive in (False, True):
        for i in range(4):
            dim = i == 3 or (inactive and i != 1)
            ims.append(glyph(w, h, kind, (255, 255, 255) if not dim else (230, 232, 236), (0, 0, 0, 160 if not dim else 60)))
    return stack(ims)


def push_button():
    """button.pushbutton: normal, hot, pressed, disabled, defaulted; 9-grid stretch."""
    w, h = 21, 21
    looks = [((242, 242, 242), (235, 235, 235), (221, 221, 221), (207, 207, 207), (112, 112, 112)),
             ((234, 246, 253), (217, 240, 252), (190, 230, 253), (167, 217, 245), HOT_BORDER),
             ((229, 244, 252), (196, 229, 246), (152, 209, 239), (104, 179, 219), (44, 98, 139)),
             ((244, 244, 244), (244, 244, 244), (244, 244, 244), (244, 244, 244), (173, 178, 181)),
             ((242, 242, 242), (235, 235, 235), (221, 221, 221), (207, 207, 207), (51, 153, 255))]
    out = []
    for i, (a, b, c, e, border) in enumerate(looks):
        bg = vgrad(w, h, [(0, a), (0.45, b), (0.5, c), (1, e)])
        bg = clip(bg, rounded_mask(w, h, 3))
        bg = over(bg, outline(w - 2, h - 2, 2, (255, 255, 255, 170)), (1, 1))
        bg = over(bg, outline(w, h, 3, border))
        if i == 4:
            bg = over(bg, outline(w - 2, h - 2, 2, (120, 190, 255, 200)), (1, 1))
        out.append(bg)
    return stack(out)


def check_box():
    """12 states: unchecked, checked, mixed x (normal, hot, pressed, disabled)."""
    n = 13
    out = []
    for mark in (None, 'check', 'mixed'):
        for i, border in enumerate(((142, 143, 143), HOT_BORDER, (44, 98, 139), (188, 188, 188))):
            fill = [(244, 244, 244), (222, 241, 252), (194, 228, 246), (244, 244, 244)][i]
            im = Image.new('RGBA', (n, n), rgba(border))
            inner = vgrad(n - 2, n - 2, [(0, lerp(fill, (180, 180, 180), 0.25)), (1, (255, 255, 255))])
            im.paste(inner, (1, 1))
            if mark:
                col = (60, 60, 60) if i == 3 else (36, 80, 132)
                im = over(im, glyph(n, n, mark, col if mark == 'check' else (80, 150, 210) if i != 3 else (170, 170, 170), None))
            out.append(im)
    return stack(out)


def radio_button():
    """8 states: unchecked x 4, checked x 4."""
    n = 13
    out = []
    for checked in (False, True):
        for i, border in enumerate(((142, 143, 143), HOT_BORDER, (44, 98, 139), (188, 188, 188))):
            fill = [(244, 244, 244), (222, 241, 252), (194, 228, 246), (244, 244, 244)][i]
            body = vgrad(n, n, [(0, lerp(fill, (170, 170, 170), 0.3)), (1, (255, 255, 255))])
            im = clip(body, rounded_mask(n, n, n // 2))
            im = over(im, outline(n, n, n // 2, border))
            if checked:
                dot = vgrad(n, n, [(0, (120, 200, 250)), (1, (24, 92, 160) if i != 3 else (150, 150, 150))])
                im = over(im, clip(dot, rounded_mask(n, n, 0, aa=True).point(lambda v: 0)), (0, 0))
                im = over(im, glyph(n, n, 'dot', (40, 110, 180) if i != 3 else (160, 160, 160), None))
            out.append(im)
    return stack(out)


def scroll_arrows():
    """ScrollBar.ArrowBtn background, 16 states: up, down, left, right x (normal, hot, pressed, disabled)."""
    n = 17
    out = []
    for _ in range(4):
        for i in range(4):
            out.append(scroll_face(n, n, i))
    return stack(out)


def scroll_arrow_glyphs():
    n = 17
    out = []
    for kind in ('up', 'down', 'left', 'right'):
        for i in range(4):
            out.append(glyph(n, n, kind, [(77, 97, 133), (32, 80, 140), (20, 60, 110), (180, 180, 180)][i], None))
    return stack(out)


def scroll_face(w, h, i, horizontal=False):
    looks = [((243, 243, 243), (232, 232, 232), (214, 214, 214), (166, 166, 166)),
             ((233, 246, 253), (213, 238, 252), (180, 224, 250), HOT_BORDER),
             ((205, 232, 248), (172, 216, 244), (130, 192, 232), (44, 98, 139)),
             ((244, 244, 244), (244, 244, 244), (244, 244, 244), (214, 214, 214))]
    a, b, c, border = looks[i]
    bg = (hgrad if not horizontal else vgrad)(w, h, [(0, a), (0.5, b), (0.51, c), (1, c)]) if False else \
        vgrad(w, h, [(0, a), (0.5, b), (0.51, c), (1, c)])
    bg = clip(bg, rounded_mask(w, h, 3))
    return over(bg, outline(w, h, 3, border))


def scroll_thumb():
    return stack([scroll_face(17, 17, i) for i in range(4)])


def scroll_track():
    out = []
    for i in range(4):
        c = [(240, 240, 240), (228, 236, 244), (200, 216, 232), (244, 244, 244)][i]
        im = Image.new('RGBA', (17, 17), rgba(c))
        d = ImageDraw.Draw(im)
        d.line([(0, 0), (16, 0)], fill=rgba(lerp(c, (0, 0, 0), 0.06)))
        out.append(im)
    return stack(out)


def taskbar_background(vertical=False):
    w, h = (30, 30)
    im = vgrad(w, h, [(0, TASKBAR_TOP), (0.48, (34, 38, 46)), (0.5, (16, 18, 24)), (1, TASKBAR_LOW)])
    im = over(im, gloss(w, h, 50, 5, 0.5))
    d = ImageDraw.Draw(im)
    d.line([(0, 0), (w - 1, 0)], fill=(150, 160, 175, 255))
    d.line([(0, 1), (w - 1, 1)], fill=(20, 24, 30, 255))
    if vertical:
        im = im.rotate(90, expand=True)
    return im


def taskband_button():
    """TaskBand::Toolbar.Button: normal, hot, pressed (the active window), disabled, checked, hot-checked."""
    w, h = 24, 24
    looks = [((255, 255, 255, 34), (255, 255, 255, 8), (255, 255, 255, 70)),
             ((180, 210, 255, 80), (120, 160, 220, 40), (210, 230, 255, 160)),
             ((90, 140, 210, 150), (40, 80, 150, 140), (150, 190, 240, 200)),
             ((255, 255, 255, 10), (255, 255, 255, 4), (255, 255, 255, 30)),
             ((90, 140, 210, 150), (40, 80, 150, 140), (150, 190, 240, 200)),
             ((120, 170, 235, 170), (60, 110, 180, 160), (190, 220, 255, 220))]
    out = []
    for top, low, border in looks:
        bg = vgrad(w, h, [(0, top), (0.5, low), (1, top)])
        bg = clip(bg, rounded_mask(w, h, 3))
        bg = over(bg, outline(w, h, 3, border))
        bg = over(bg, outline(w - 2, h - 2, 2, (0, 0, 0, 90)), (1, 1))
        out.append(bg)
    return stack(out)


def start_button():
    """Start::Button: a glossy blue orb-ended pill, 3 states (normal, hot, pressed)."""
    w, h = 64, 30
    out = []
    for top, mid, low in (((96, 156, 226), (34, 96, 182), (14, 52, 120)), ((132, 196, 255), (52, 132, 226), (20, 80, 170)),
                          ((60, 110, 180), (20, 64, 140), (8, 34, 90))):
        bg = vgrad(w, h, [(0, top), (0.48, mid), (0.5, lerp(mid, low, 0.5)), (1, low)])
        bg = over(bg, gloss(w, h, 120, 20, 0.48))
        bg = clip(bg, rounded_mask(w, h, h // 2))
        bg = over(bg, outline(w, h, h // 2, (10, 26, 60)))
        bg = over(bg, outline(w - 2, h - 2, h // 2 - 1, (200, 230, 255, 120)), (1, 1))
        out.append(bg)
    return stack(out)


def tray_background():
    im = vgrad(20, 30, [(0, (40, 46, 56)), (0.5, (24, 28, 36)), (1, (8, 10, 14))])
    d = ImageDraw.Draw(im)
    d.line([(0, 0), (0, 29)], fill=(110, 120, 135, 255))
    d.line([(0, 0), (19, 0)], fill=(150, 160, 175, 255))
    return im


def progress_bar():
    im = vgrad(12, 12, [(0, (230, 230, 230)), (1, (250, 250, 250))])
    im = clip(im, rounded_mask(12, 12, 2))
    return over(im, outline(12, 12, 2, (188, 188, 188)))


def progress_chunk():
    im = vgrad(8, 10, [(0, (160, 230, 160)), (0.5, (60, 200, 60)), (0.51, (30, 170, 40)), (1, (60, 200, 70))])
    return over(im, gloss(8, 10, 80, 10, 0.5))


def edit_border():
    """Edit / ComboBox border (BorderFill is enough on XP; the image gives Vista's blue hover tone)."""
    out = []
    for border in ((171, 173, 179), HOT_BORDER, (171, 173, 179), (175, 175, 175)):
        im = Image.new('RGBA', (9, 9), (255, 255, 255, 255))
        d = ImageDraw.Draw(im)
        d.rectangle([0, 0, 8, 8], outline=rgba(border))
        out.append(im)
    return stack(out)


def tab_item():
    w, h = 30, 22
    out = []
    for top, low, border in (((240, 240, 240), (226, 226, 226), (137, 140, 149)), ((233, 246, 253), (190, 230, 253), HOT_BORDER),
                             ((255, 255, 255), (255, 255, 255), (137, 140, 149)), ((244, 244, 244), (244, 244, 244), (200, 200, 200)),
                             ((240, 240, 240), (226, 226, 226), (137, 140, 149))):
        bg = vgrad(w, h, [(0, top), (1, low)])
        bg = clip(bg, rounded_mask(w, h + 4, 2, (1, 1, 0, 0)).crop((0, 0, w, h)))
        bg = over(bg, outline(w, h + 4, 2, border, 1, (1, 1, 0, 0)).crop((0, 0, w, h)))
        out.append(bg)
    return stack(out)


def tab_pane():
    im = Image.new('RGBA', (12, 12), (255, 255, 255, 255))
    ImageDraw.Draw(im).rectangle([0, 0, 11, 11], outline=(137, 140, 149, 255))
    return im


def toolbar_button():
    """Toolbar.Button: normal (empty), hot, pressed, disabled, checked, hot-checked."""
    w, h = 22, 22
    out = []
    for i in range(6):
        if i in (0, 3):
            out.append(Image.new('RGBA', (w, h), (0, 0, 0, 0)))
            continue
        top, low, border = {1: ((250, 253, 255), (216, 236, 250), (112, 192, 231)), 2: ((214, 236, 250), (180, 218, 242), (44, 98, 139)),
                            4: ((228, 240, 250), (204, 228, 246), (112, 168, 214)), 5: ((214, 236, 250), (170, 212, 240), (60, 127, 177))}[i]
        bg = clip(vgrad(w, h, [(0, top), (1, low)]), rounded_mask(w, h, 3))
        out.append(over(bg, outline(w, h, 3, border)))
    return stack(out)


def rebar_background():
    return vgrad(16, 26, [(0, (250, 252, 255)), (0.5, (233, 238, 245)), (1, (214, 222, 233))])


def tooltip():
    im = vgrad(16, 16, [(0, (255, 255, 255)), (1, (228, 229, 240))])
    im = clip(im, rounded_mask(16, 16, 2))
    return over(im, outline(16, 16, 2, (118, 118, 118)))


# ---------------------------------------------------------------- ini

def start_user_pane():
    """Start menu banner: dark glass with a soft highlight."""
    w, h = 40, 56
    im = vgrad(w, h, [(0, (58, 82, 116)), (0.5, (30, 46, 70)), (1, (16, 24, 38))])
    im = over(im, gloss(w, h, 70, 5, 0.45))
    d = ImageDraw.Draw(im)
    d.line([(0, h - 1), (w - 1, h - 1)], fill=(120, 150, 190, 255))
    return im


def start_places():
    """Right pane: dark glass column."""
    w, h = 40, 60
    im = hgrad(w, h, [(0, (34, 50, 74)), (1, (20, 30, 48))])
    d = ImageDraw.Draw(im)
    d.line([(0, 0), (0, h - 1)], fill=(110, 140, 180, 255))
    return im


def start_prog_list():
    im = Image.new('RGBA', (16, 16), (255, 255, 255, 255))
    ImageDraw.Draw(im).line([(15, 0), (15, 15)], fill=(196, 206, 220, 255))
    return im


def start_logoff():
    w, h = 40, 40
    im = vgrad(w, h, [(0, (40, 56, 80)), (1, (12, 18, 28))])
    return over(im, gloss(w, h, 40, 0, 0.5))


def start_logoff_buttons():
    """Log Off / Turn Off button backgrounds: normal (empty), hot, pressed."""
    w, h = 22, 22
    out = [Image.new('RGBA', (w, h), (0, 0, 0, 0))]
    for top, low in (((140, 190, 250), (40, 100, 190)), ((80, 130, 210), (20, 60, 140))):
        bg = clip(vgrad(w, h, [(0, top), (1, low)]), rounded_mask(w, h, 4))
        bg = over(bg, gloss(w, h, 110, 10, 0.5))
        out.append(over(bg, outline(w, h, 4, (200, 225, 255, 180))))
    return stack(out)


def start_more_arrow():
    """'All Programs' arrow: a small glossy blue disc with a white chevron (normal, hot)."""
    n = 18
    out = []
    for top, low in (((110, 180, 250), (30, 90, 190)), ((150, 210, 255), (50, 120, 220))):
        disc = clip(vgrad(n, n, [(0, top), (1, low)]), rounded_mask(n, n, n // 2))
        disc = over(disc, outline(n, n, n // 2, (20, 60, 130)))
        disc = over(disc, glyph(n, n, 'right', (255, 255, 255), None))
        out.append(disc)
    return out


def start_toolbar_button():
    """Places-list items: normal (empty), hot (glass highlight), pressed."""
    w, h = 24, 24
    out = [Image.new('RGBA', (w, h), (0, 0, 0, 0))]
    for alpha in (70, 110):
        bg = clip(vgrad(w, h, [(0, (160, 200, 255, alpha)), (1, (80, 130, 210, alpha))]), rounded_mask(w, h, 3))
        out.append(over(bg, outline(w, h, 3, (190, 220, 255, 160))))
    return stack(out)


def logoff_icons(hot=False):
    """StartPanel.LogoffButtons: three 24x24 icons side by side (Eject, Log Off, Turn Off;
    explorer/desktop2/logoff.cpp), alpha preserved."""
    n = 24
    out = Image.new('RGBA', (3 * n, n), (0, 0, 0, 0))
    looks = (((150, 190, 240), (40, 90, 170)), ((120, 180, 250), (30, 80, 170)), ((250, 140, 110), (190, 40, 20)))
    for i, (top, low) in enumerate(looks):
        if hot:
            top, low = lerp(top, (255, 255, 255), 0.3), lerp(low, (255, 255, 255), 0.15)
        body = vgrad(n - 2, n - 2, [(0, top), (0.5, lerp(top, low, 0.5)), (1, low)])
        r = (n - 2) // 2 if i == 2 else 5
        body = clip(body, rounded_mask(n - 2, n - 2, r))
        body = over(body, gloss(n - 2, n - 2, 120, 10, 0.48))
        body = over(body, outline(n - 2, n - 2, r, (20, 30, 50, 200)))
        s = SS
        big = Image.new('RGBA', ((n - 2) * s, (n - 2) * s), (0, 0, 0, 0))
        d = ImageDraw.Draw(big)
        c = (n - 2) * s / 2
        u = (n - 2) * s / 22
        white = (255, 255, 255, 255)
        if i == 0:                                   # eject: triangle over a bar
            d.polygon([(c, c - 6 * u), (c - 6 * u, c + 1 * u), (c + 6 * u, c + 1 * u)], fill=white)
            d.rectangle([(c - 6 * u, c + 3 * u), (c + 6 * u, c + 5.5 * u)], fill=white)
        elif i == 1:                                 # log off: a padlock
            d.rounded_rectangle([(c - 5.5 * u, c - 0.5 * u), (c + 5.5 * u, c + 7 * u)], radius=1.5 * u, fill=white)
            d.arc([(c - 4 * u, c - 8 * u), (c + 4 * u, c + 2 * u)], 180, 360, fill=white, width=int(2 * u))
            d.line([(c - 4 * u + u, c - 3 * u), (c - 4 * u + u, c)], fill=white, width=int(2 * u))
            d.line([(c + 4 * u - u, c - 3 * u), (c + 4 * u - u, c)], fill=white, width=int(2 * u))
        else:                                        # turn off: the power symbol
            d.arc([(c - 6 * u, c - 6 * u), (c + 6 * u, c + 6 * u)], 300, 240, fill=white, width=int(2.2 * u))
            d.line([(c, c - 8 * u), (c, c - 0.5 * u)], fill=white, width=int(2.2 * u))
        body = over(body, big.resize((n - 2, n - 2), Image.Resampling.LANCZOS))
        out.alpha_composite(body, (i * n + 1, 1))
    return out


def combo_button():
    """ComboBox.DropDownButton background, 4 states."""
    return stack([scroll_face(17, 20, i) for i in range(4)])


def arrow_glyphs(kind, n_states, w=17, h=17, colors=((77, 97, 133), (32, 80, 140), (20, 60, 110), (180, 180, 180))):
    return stack([glyph(w, h, kind, colors[min(i, len(colors) - 1)], None) for i in range(n_states)])


def header_item():
    """Header.HeaderItem: normal, hot, pressed; white with a soft gradient and a right divider."""
    w, h = 20, 24
    out = []
    for top, low in (((255, 255, 255), (241, 242, 244)), ((236, 247, 253), (213, 238, 252)), ((206, 233, 249), (180, 220, 244))):
        im = vgrad(w, h, [(0, top), (1, low)])
        d = ImageDraw.Draw(im)
        d.line([(w - 1, 3), (w - 1, h - 4)], fill=(213, 213, 213, 255))
        d.line([(0, h - 1), (w - 1, h - 1)], fill=(213, 213, 213, 255))
        out.append(im)
    return stack(out)


def tree_glyph():
    """TreeView.Glyph: closed (hollow right-pointing triangle), opened (filled, pointing down-right)."""
    n = 16
    out = []
    for opened in (False, True):
        s = SS
        big = Image.new('RGBA', (n * s, n * s), (0, 0, 0, 0))
        d = ImageDraw.Draw(big)
        c = n * s / 2
        u = s
        if opened:
            d.polygon([(c + 3.5 * u, c - 3.5 * u), (c + 3.5 * u, c + 3 * u), (c - 3 * u, c + 3 * u)], fill=(38, 38, 38, 255))
        else:
            d.polygon([(c - 2 * u, c - 4.5 * u), (c + 3 * u, c), (c - 2 * u, c + 4.5 * u)], outline=(140, 140, 140, 255),
                      fill=(255, 255, 255, 255))
        out.append(big.resize((n, n), Image.Resampling.LANCZOS))
    return stack(out)


def trackbar_thumb(direction):
    """Trackbar thumbs: normal, hot, pressed, focused, disabled; a glossy blue capsule (pointing down when 'down')."""
    w, h = 11, 19
    out = []
    for i in range(5):
        top, low = [((214, 236, 250), (120, 180, 230)), ((234, 246, 253), (150, 205, 245)), ((180, 215, 240), (80, 140, 200)),
                    ((214, 236, 250), (120, 180, 230)), ((240, 240, 240), (210, 210, 210))][i]
        body = vgrad(w, h, [(0, top), (1, low)])
        if direction == 'down':
            m = Image.new('L', (w, h), 0)
            ImageDraw.Draw(m).polygon([(0, 0), (w - 1, 0), (w - 1, h - 6), (w // 2, h - 1), (0, h - 6)], fill=255)
            body = clip(body, m)
            ol = Image.new('RGBA', (w, h), (0, 0, 0, 0))
            ImageDraw.Draw(ol).line([(0, 0), (w - 1, 0), (w - 1, h - 6), (w // 2, h - 1), (0, h - 6), (0, 0)],
                                    fill=(60, 110, 160, 255) if i != 4 else (160, 160, 160, 255))
            body = over(body, ol)
        else:
            body = clip(body, rounded_mask(w, h, 3))
            body = over(body, outline(w, h, 3, (60, 110, 160) if i != 4 else (160, 160, 160)))
        out.append(body)
    return stack(out)


def status_background():
    return vgrad(16, 22, [(0, (241, 243, 247)), (1, (224, 228, 235))])


def separator(horizontal=True, color=(210, 216, 226)):
    if horizontal:
        im = Image.new('RGBA', (16, 3), (0, 0, 0, 0))
        ImageDraw.Draw(im).line([(0, 1), (15, 1)], fill=rgba(color))
    else:
        im = Image.new('RGBA', (3, 16), (0, 0, 0, 0))
        ImageDraw.Draw(im).line([(1, 0), (1, 15)], fill=rgba(color))
    return im


THEMES_INI = r""";--------------------------------------------------------------------------
; XP25 Aero visual style. Generated by components/aero/generate.py; images are
; drawn by that script. Inspired by the look of Windows Vista; no artwork is
; taken from Windows.
;--------------------------------------------------------------------------

[documentation]
DisplayName = XP25 Aero
ToolTip = XP25 Aero visual style
Author = XP25
Company = XP25
Copyright = XP25 (generated artwork)
URL = https://github.com/QuoolAI/winxp_2026
Version = 0.1
Description = A Vista-inspired visual style for XP25
ThemeName = XP25Aero

[ColorScheme.Aero]
DisplayName = Aero (dark glass)
ToolTip = Dark glass window frames and taskbar

[Size.NormalSize]
DisplayName = Normal
ToolTip = Normal size

[Subst.Aero]

[Subst.NormalSize]
SBWidth = 17
SBHeight = 17
CaptionBarHeight = 26
SMCaptionBarHeight = 20
SMCaptionBarWidth = 20
CaptionFont = Tahoma, 9, bold
SmallCaptionFont = Tahoma, 8, bold
MenuFont = Tahoma, 8
StatusFont = Tahoma, 8
MsgBoxFont = Tahoma, 8
IconTitleFont = Tahoma, 8
StartButtonFont = Tahoma, 10, bold

[File.NormalAero]
FileName = Aero\Aero.ini
ColorSchemes = Aero
Sizes = NormalSize
"""


def class_ini():
    S = 'Aero\\'
    return f""";------------------------------------------
; XP25 Aero class data (scheme "Aero", normal size)
;------------------------------------------

[globals]
EdgeLightColor = 227 227 227
EdgeHighLightColor = 255 255 255
EdgeShadowColor = 160 160 160
EdgeDkShadowColor = 105 105 105
EdgeFillColor = 240 240 240

[SysMetrics]
ScrollbarWidth = ##SBWidth
ScrollbarHeight = ##SBHeight
Window = 255 255 255
WindowText = 0 0 0
MenuBar = 240 240 240
Menu = 255 255 255
MenuText = 0 0 0
Background = 20 52 92
Btnface = {' '.join(map(str, FACE))}
BtnText = 0 0 0
Highlight = {' '.join(map(str, HILITE))}
HighlightText = 255 255 255
MenuHilight = {' '.join(map(str, HILITE))}
ActiveCaption = 64 88 122
CaptionText = 255 255 255
InactiveCaption = 170 184 204
InactiveCaptionText = 60 66 76
GradientActiveCaption = 120 146 180
GradientInactiveCaption = 200 210 224
ActiveBorder = 64 88 122
InactiveBorder = 170 184 204
BtnShadow = 160 160 160
GrayText = 109 109 109
BtnHighlight = 255 255 255
DkShadow3d = 105 105 105
Light3d = 227 227 227
InfoText = 0 0 0
InfoBk = 255 255 225
HotTracking = 0 102 204
CaptionFont = ##CaptionFont
CaptionBarHeight = ##CaptionBarHeight
SmallCaptionFont = ##SmallCaptionFont
SMCaptionBarHeight = ##SMCaptionBarHeight
SMCaptionBarWidth = ##SMCaptionBarWidth
MenuFont = ##MenuFont
StatusFont = ##StatusFont
MsgBoxFont = ##MsgBoxFont
IconTitleFont = ##IconTitleFont
FlatMenus = true

;--------- Window -------------------------
; Without BgType = ImageFile, window parts default to BorderFill (white fill, dark border).
[Window]
BgType = ImageFile
TextShadowOffset = 1, 1
TextShadowColor = 8 14 24

[Window.Caption]
ImageFile = {S}FrameCaption.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 10, 10, 8, 4
ContentMargins = 1, 1, 1, 1
CaptionMargins = 6, 3, 0, 0
Transparent = true
AlphaThreshold = 128
TextColor = 255 255 255
FillColorHint = 64 88 122

[Window.Caption(active)]
TextShadowType = Single
TextShadowOffset = 1, 1
TextShadowColor = 8 14 24

[Window.Caption(inactive)]
TextColor = 50 56 66

[Window.SmallCaption]
ImageFile = {S}FrameCaption.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 10, 10, 8, 4
ContentMargins = 1, 1, 1, 1
Transparent = true
AlphaThreshold = 128
TextColor = 255 255 255

[Window.MinCaption]
ImageFile = {S}FrameCaption.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 10, 10, 8, 4
ContentMargins = 3, 3, 0, 3
CaptionMargins = 4, 3, 0, 0
TextColor = 255 255 255

[Window.MaxCaption]
ImageFile = {S}FrameCaptionMax.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 2, 2, 8, 4
ContentMargins = 1, 1, 1, 1
CaptionMargins = 4, 3, 4, 2
TextColor = 255 255 255

[Window.MaxCaption(active)]
TextShadowType = Single
TextShadowOffset = 1, 1
TextShadowColor = 8 14 24

[Window.FrameLeft]
ImageFile = {S}FrameLeft.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 2, 2, 0, 0

[Window.FrameRight]
ImageFile = {S}FrameRight.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 2, 2, 0, 0

[Window.FrameBottom]
ImageFile = {S}FrameBottom.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 2, 2

[Window.SmallFrameLeft]
ImageFile = {S}FrameLeft.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 2, 2, 0, 0

[Window.SmallFrameRight]
ImageFile = {S}FrameRight.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 2, 2, 0, 0

[Window.SmallFrameBottom]
ImageFile = {S}FrameBottom.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 2, 2

[Window.dialog]
BgType = BorderFill
FillColor = {' '.join(map(str, FACE))}
BorderColor = {' '.join(map(str, FACE))}

[Window.CloseButton]
BgType = ImageFile
ImageFile = {S}CloseButton.bmp
ImageCount = 8
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 2, 2, 2, 2
GlyphType = ImageGlyph
GlyphImageFile = {S}CloseGlyph.bmp
OffsetType = TopRight
Offset = -31, 4

[Window.MaxButton]
BgType = ImageFile
ImageFile = {S}CaptionButton.bmp
ImageCount = 8
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 2, 2, 2, 2
GlyphType = ImageGlyph
GlyphImageFile = {S}MaxGlyph.bmp
OffsetType = TopRight
Offset = -57, 4

[Window.RestoreButton]
BgType = ImageFile
ImageFile = {S}CaptionButton.bmp
ImageCount = 8
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 2, 2, 2, 2
GlyphType = ImageGlyph
GlyphImageFile = {S}RestoreGlyph.bmp
OffsetType = TopRight
Offset = -57, 4

[Window.MinButton]
BgType = ImageFile
ImageFile = {S}CaptionButton.bmp
ImageCount = 8
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 2, 2, 2, 2
GlyphType = ImageGlyph
GlyphImageFile = {S}MinGlyph.bmp
OffsetType = TopRight
Offset = -83, 4

[Window.HelpButton]
BgType = ImageFile
ImageFile = {S}CaptionButton.bmp
ImageCount = 8
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 2, 2, 2, 2
GlyphType = ImageGlyph
GlyphImageFile = {S}HelpGlyph.bmp
OffsetType = TopRight
Offset = -57, 4

[Window.SmallCloseButton]
BgType = ImageFile
ImageFile = {S}CloseButton.bmp
ImageCount = 8
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 2, 2, 2, 2
GlyphType = ImageGlyph
GlyphImageFile = {S}CloseGlyph.bmp
OffsetType = TopRight
Offset = -22, 2

;--------- Button -------------------------
[Button.PushButton]
BgType = ImageFile
ImageFile = {S}Button.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 3, 3, 3, 3
TextColor = 0 0 0
MinSize = 10, 5

[Button.PushButton(disabled)]
TextColor = 131 131 131

[Button.CheckBox]
BgType = ImageFile
ImageFile = {S}CheckBox.bmp
ImageCount = 12
ImageLayout = vertical
SizingType = TrueSize
TextColor = 0 0 0

[Button.CheckBox(uncheckeddisabled)]
TextColor = 131 131 131
[Button.CheckBox(checkeddisabled)]
TextColor = 131 131 131
[Button.CheckBox(mixeddisabled)]
TextColor = 131 131 131

[Button.RadioButton]
BgType = ImageFile
ImageFile = {S}RadioButton.bmp
ImageCount = 8
ImageLayout = vertical
SizingType = TrueSize
TextColor = 0 0 0

[Button.RadioButton(uncheckeddisabled)]
TextColor = 131 131 131
[Button.RadioButton(checkeddisabled)]
TextColor = 131 131 131

[Button.GroupBox]
BgType = BorderFill
BorderColor = 213 223 229
FillColor = {' '.join(map(str, FACE))}
FillType = Solid
BorderSize = 1
TextColor = 0 70 213

;--------- ScrollBar -------------------------
[ScrollBar.ArrowBtn]
BgType = ImageFile
ImageFile = {S}ScrollArrows.bmp
ImageCount = 16
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
GlyphType = ImageGlyph
GlyphImageFile = {S}ScrollArrowGlyphs.bmp

[ScrollBar.ThumbBtnHorz]
BgType = ImageFile
ImageFile = {S}ScrollThumb.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4

[ScrollBar.ThumbBtnVert]
BgType = ImageFile
ImageFile = {S}ScrollThumb.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4

[ScrollBar.GripperHorz]
BgType = ImageFile
ImageFile = {S}ScrollGrip.bmp
ImageCount = 1
SizingType = TrueSize

[ScrollBar.GripperVert]
BgType = ImageFile
ImageFile = {S}ScrollGrip.bmp
ImageCount = 1
SizingType = TrueSize

[ScrollBar.LowerTrackHorz]
BgType = ImageFile
ImageFile = {S}ScrollTrack.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 1, 1, 1, 1

[ScrollBar.UpperTrackHorz]
BgType = ImageFile
ImageFile = {S}ScrollTrack.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 1, 1, 1, 1

[ScrollBar.LowerTrackVert]
BgType = ImageFile
ImageFile = {S}ScrollTrack.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 1, 1, 1, 1

[ScrollBar.UpperTrackVert]
BgType = ImageFile
ImageFile = {S}ScrollTrack.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 1, 1, 1, 1

[ScrollBar.SizeBox]
BgType = BorderFill
BorderSize = 0
FillColor = 240 240 240

;--------- Edit / ComboBox -------------------------
[Edit]
BgType = BorderFill
BorderColor = 171 173 179
FillColor = 255 255 255
BorderSize = 1
TextColor = 0 0 0

[Edit.EditText(Disabled)]
FillColor = 244 244 244
TextColor = 109 109 109

[Edit.EditText(ReadOnly)]
FillColor = 244 244 244

[ComboBox]
BgType = BorderFill
BorderColor = 171 173 179
FillColor = 255 255 255
BorderSize = 1

[ComboBox.DropDownButton]
BgType = ImageFile
ImageFile = {S}ComboButton.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
GlyphType = ImageGlyph
GlyphImageFile = {S}ComboGlyph.bmp

[ListBox]
BgType = BorderFill
BorderColor = 171 173 179
FillColor = 255 255 255
BorderSize = 1

;--------- Progress -------------------------
[Progress.Bar]
BgType = ImageFile
ImageFile = {S}ProgressBar.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 3, 3, 3, 3
ContentMargins = 2, 2, 2, 2

[Progress.Chunk]
BgType = ImageFile
ImageFile = {S}ProgressChunk.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 0, 0, 3, 3
ProgressChunkSize = 8
ProgressSpaceSize = 2

[Progress.BarVert]
BgType = ImageFile
ImageFile = {S}ProgressBar.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 3, 3, 3, 3
ContentMargins = 2, 2, 2, 2

[Progress.ChunkVert]
BgType = BorderFill
BorderSize = 0
FillColor = 48 186 56
ProgressChunkSize = 8
ProgressSpaceSize = 2

;--------- Tab -------------------------
[Tab.TabItem]
BgType = ImageFile
ImageFile = {S}TabItem.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 2
ContentMargins = 4, 4, 2, 2

[Tab.TabItemLeftEdge]
BgType = ImageFile
ImageFile = {S}TabItem.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 2
ContentMargins = 4, 4, 2, 2

[Tab.TopTabItem]
BgType = ImageFile
ImageFile = {S}TabItem.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 2
ContentMargins = 4, 4, 2, 2

[Tab.TopTabItemLeftEdge]
BgType = ImageFile
ImageFile = {S}TabItem.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 2
ContentMargins = 4, 4, 2, 2

[Tab.Pane]
BgType = ImageFile
ImageFile = {S}TabPane.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 2, 2, 2, 2

[Tab.Body]
BgType = BorderFill
BorderSize = 0
FillColor = 255 255 255

;--------- Toolbar / Rebar (Explorer, Control Panel) -------------------------
[Toolbar.Button]
BgType = ImageFile
ImageFile = {S}ToolbarButton.bmp
ImageCount = 6
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 3, 3, 3, 3

[Toolbar.DropDownButton]
BgType = ImageFile
ImageFile = {S}ToolbarButton.bmp
ImageCount = 6
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 3, 3, 3, 3

[Toolbar.SplitButton]
BgType = ImageFile
ImageFile = {S}ToolbarButton.bmp
ImageCount = 6
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 3, 3, 3, 3

[Toolbar.SplitButtonDropdown]
BgType = ImageFile
ImageFile = {S}ToolbarButton.bmp
ImageCount = 6
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
GlyphType = ImageGlyph
GlyphImageFile = {S}ToolbarDropGlyph.bmp

;--------- Header, tree view, spin, trackbar, status -------------------------
[Header]
BgType = ImageFile
ImageFile = {S}HeaderItem.bmp
ImageCount = 3
ImageLayout = vertical
SizingType = stretch
SizingMargins = 2, 3, 2, 2

[Header.HeaderItem]
BgType = ImageFile
ImageFile = {S}HeaderItem.bmp
ImageCount = 3
ImageLayout = vertical
SizingType = stretch
SizingMargins = 2, 3, 2, 2
ContentMargins = 4, 4, 2, 2
TextColor = 76 96 122

[TreeView.Glyph]
BgType = ImageFile
ImageFile = {S}TreeGlyph.bmp
ImageCount = 2
ImageLayout = vertical
SizingType = TrueSize

[Spin.Up]
BgType = ImageFile
ImageFile = {S}SpinButton.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 3, 3, 3, 3
GlyphType = ImageGlyph
GlyphImageFile = {S}SpinUpGlyph.bmp

[Spin.Down]
BgType = ImageFile
ImageFile = {S}SpinButton.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 3, 3, 3, 3
GlyphType = ImageGlyph
GlyphImageFile = {S}SpinDownGlyph.bmp

[Spin.UpHorz]
BgType = ImageFile
ImageFile = {S}SpinButton.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 3, 3, 3, 3
GlyphType = ImageGlyph
GlyphImageFile = {S}SpinRightGlyph.bmp

[Spin.DownHorz]
BgType = ImageFile
ImageFile = {S}SpinButton.bmp
ImageCount = 4
ImageLayout = vertical
SizingType = stretch
SizingMargins = 3, 3, 3, 3
GlyphType = ImageGlyph
GlyphImageFile = {S}SpinLeftGlyph.bmp

[TrackBar.Track]
BgType = BorderFill
BorderColor = 176 176 176
FillColor = 231 234 234
BorderSize = 1

[TrackBar.TrackVert]
BgType = BorderFill
BorderColor = 176 176 176
FillColor = 231 234 234
BorderSize = 1

[TrackBar.Thumb]
BgType = ImageFile
ImageFile = {S}TrackThumb.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = TrueSize

[TrackBar.ThumbBottom]
BgType = ImageFile
ImageFile = {S}TrackThumbDown.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = TrueSize

[TrackBar.ThumbVert]
BgType = ImageFile
ImageFile = {S}TrackThumb.bmp
ImageCount = 5
ImageLayout = vertical
SizingType = TrueSize

[TrackBar.Tics]
BgType = BorderFill
FillColor = 160 160 160
BorderSize = 0

[TrackBar.TicsVert]
BgType = BorderFill
FillColor = 160 160 160
BorderSize = 0

[Status]
BgType = ImageFile
ImageFile = {S}StatusBackground.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 0, 0, 2, 2
TextColor = 0 0 0

[Status.Gripper]
BgType = ImageFile
ImageFile = {S}ScrollGrip.bmp
ImageCount = 1
SizingType = TrueSize

[Rebar]
BgType = ImageFile
ImageFile = {S}RebarBackground.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 0, 0, 2, 2

;--------- Tooltip -------------------------
[Tooltip.Standard]
BgType = ImageFile
ImageFile = {S}Tooltip.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 3, 3, 3, 3
ContentMargins = 4, 4, 2, 2
TextColor = 76 76 76

;--------- Taskbar, Start button, task band, tray -------------------------
[TaskBar.BackgroundBottom]
BgType = ImageFile
ImageFile = {S}TaskbarBackground.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 0, 0, 3, 3
FillColorHint = 22 26 32

[TaskBar.BackgroundTop]
BgType = ImageFile
ImageFile = {S}TaskbarBackground.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 0, 0, 3, 3

[TaskBar.BackgroundLeft]
BgType = ImageFile
ImageFile = {S}TaskbarBackgroundVert.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 3, 3, 0, 0

[TaskBar.BackgroundRight]
BgType = ImageFile
ImageFile = {S}TaskbarBackgroundVert.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 3, 3, 0, 0

[TaskBar.SizingBarBottom]
BgType = BorderFill
BorderSize = 0
FillColor = 70 78 92
[TaskBar.SizingBarTop]
BgType = BorderFill
BorderSize = 0
FillColor = 70 78 92
[TaskBar.SizingBarLeft]
BgType = BorderFill
BorderSize = 0
FillColor = 70 78 92
[TaskBar.SizingBarRight]
BgType = BorderFill
BorderSize = 0
FillColor = 70 78 92

[Start::Button]
BgType = ImageFile
ImageFile = {S}StartButton.bmp
ImageCount = 3
ImageLayout = vertical
SizingType = stretch
SizingMargins = 15, 15, 14, 14
ContentMargins = 10, 18, 2, 3
Transparent = true
Font = ##StartButtonFont
TextColor = 255 255 255
TextShadowType = Single
TextShadowOffset = 1, 1
TextShadowColor = 6 20 52

[TaskBand::Toolbar.Button]
BgType = ImageFile
ImageFile = {S}TaskbandButton.bmp
ImageCount = 6
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 4, 4, 2, 2
TextColor = 255 255 255
TextShadowType = Single
TextShadowOffset = 1, 1
TextShadowColor = 0 0 0

[TaskBand::Toolbar.DropdownButton]
BgType = ImageFile
ImageFile = {S}TaskbandButton.bmp
ImageCount = 6
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 4, 4, 2, 2
TextColor = 255 255 255

[TaskBand.FlashButton]
BgType = BorderFill
BorderSize = 0
FillColor = 220 140 40

[TaskBar::Toolbar]
TextColor = 255 255 255

[TaskBar::Rebar]
BgType = BorderFill
BorderSize = 0
FillType = Solid
FillColor = 22 26 32

[TaskBar::Rebar.Band]
TextColor = 255 255 255

[TrayNotifyHoriz::TrayNotify.Background]
BgType = ImageFile
ImageFile = {S}TrayBackground.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 3, 0, 3, 3

[TrayNotifyVert::TrayNotify.Background]
BgType = ImageFile
ImageFile = {S}TrayBackground.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 3, 0, 3, 3

[TrayNotify::Clock]
TextColor = 255 255 255

;--------- Toolbar separators (Explorer, Control Panel) -------------------------
[Toolbar.Separator]
BgType = ImageFile
ImageFile = {S}SeparatorVert.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 0, 0, 2, 2

[Toolbar.SeparatorVert]
BgType = ImageFile
ImageFile = {S}SeparatorHorz.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 2, 2, 0, 0

;--------- Start menu -------------------------
[StartPanel]
BgType = BorderFill
BorderSize = 0
FillColor = 255 255 255
DefaultPaneSize = 0, 0, 380, 440

[StartPanel.UserPane]
BgType = ImageFile
ImageFile = {S}StartUserPane.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 4, 4, 4, 4
DefaultPaneSize = 0, 0, 380, 56
TextColor = 255 255 255
Font = Tahoma, 12, bold
TextShadowType = Single
TextShadowOffset = 1, 1
TextShadowColor = 0 0 0

[StartPanel.ProgList]
BgType = ImageFile
ImageFile = {S}StartProgList.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 2, 2, 2, 2
ContentMargins = 2, 3, 4, 4
DefaultPaneSize = 0, 0, 190, 306
TextColor = 0 0 0
HotTracking = 51 153 255
CaptionText = 109 109 109

[StartPanel.ProgListSeparator]
BgType = ImageFile
ImageFile = {S}SeparatorHorzLight.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 2, 2, 0, 0

[StartPanel.MorePrograms]
DefaultPaneSize = 0, 0, 190, 30
BgType = BorderFill
BorderSize = 0
FillColor = 255 255 255
TextColor = 0 0 0
HotTracking = 51 153 255
Font = Tahoma, 8, bold

[StartPanel.MoreProgramsArrow]
BgType = ImageFile
ImageFile = {S}StartMoreArrow.bmp
ImageCount = 1
SizingType = TrueSize

[StartPanel.MoreProgramsArrow(hot)]
BgType = ImageFile
ImageFile = {S}StartMoreArrowHot.bmp
ImageCount = 1
SizingType = TrueSize

[StartPanel.PlacesList]
BgType = ImageFile
ImageFile = {S}StartPlaces.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 2, 2, 2, 2
ContentMargins = 3, 3, 4, 4
DefaultPaneSize = 0, 0, 190, 336
TextColor = 255 255 255
HotTracking = 255 255 255

[StartPanel.PlacesListSeparator]
BgType = ImageFile
ImageFile = {S}SeparatorHorzDark.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 2, 2, 0, 0

[StartPanel.Logoff]
BgType = ImageFile
ImageFile = {S}StartLogoff.bmp
ImageCount = 1
SizingType = stretch
SizingMargins = 2, 2, 2, 2
ContentMargins = 4, 4, 4, 4
DefaultPaneSize = 0, 0, 380, 40
TextColor = 255 255 255
HotTracking = 255 255 255

; three 24x24 icons side by side: Eject, Log Off, Turn Off (explorer/desktop2/logoff.cpp)
[StartPanel.LogoffButtons]
BgType = ImageFile
ImageFile = {S}LogoffButtons.bmp
ImageCount = 1
SizingType = TrueSize

[StartPanel.LogoffButtons(hot)]
BgType = ImageFile
ImageFile = {S}LogoffButtonsHot.bmp
ImageCount = 1
SizingType = TrueSize

[StartMenu::Toolbar]
TextColor = 255 255 255

[StartMenu::Toolbar(Hot)]
TextColor = 255 255 255

[StartMenu::Toolbar.Button]
BgType = ImageFile
ImageFile = {S}StartToolbarButton.bmp
ImageCount = 3
ImageLayout = vertical
SizingType = stretch
SizingMargins = 4, 4, 4, 4
ContentMargins = 2, 2, 2, 2
"""


THEME_FILE = r"""; XP25 Aero desktop theme (generated by components/aero/generate.py)

[Theme]
DisplayName=XP25 Aero

; XP's Themes tab reads all five standard desktop icon values. In particular,
; an absent Recycle Bin "empty" value propagates ERROR_FILE_NOT_FOUND from
; CThemePage::_OnSetIcons, even when the style and wallpaper are present.
[CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\DefaultIcon]
DefaultValue=%WinDir%explorer.exe,0

[CLSID\{450D8FBA-AD25-11D0-98A8-0800361B1103}\DefaultIcon]
DefaultValue=%WinDir%SYSTEM32\mydocs.dll,0

[CLSID\{208D2C60-3AEA-1069-A2D7-08002B30309D}\DefaultIcon]
DefaultValue=%WinDir%SYSTEM32\shell32.dll,17

[CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\DefaultIcon]
full=%WinDir%SYSTEM32\shell32.dll,32
empty=%WinDir%SYSTEM32\shell32.dll,31

[Control Panel\Desktop]
Wallpaper=%WinDir%Web\Wallpaper\XP25 Aero.bmp
TileWallpaper=0
WallpaperStyle=2
Pattern=

[VisualStyles]
Path=%ResourceDir%\Themes\XP25Aero\XP25Aero.msstyles
ColorStyle=Aero
Size=NormalSize

[MasterThemeSelector]
MTSM=DABJDKT
ThemeColorBPP=8
"""


def wallpaper(w=1024, h=768):
    """Deep blue field with soft light ribbons, drawn here (24-bit)."""
    import math
    im = vgrad(w, h, [(0, (6, 28, 64)), (0.55, (14, 64, 120)), (1, (4, 22, 52))]).convert('RGB')
    px = im.load()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            glow = 0.0
            for k, (amp, freq, phase, width, tint) in enumerate(((90, 1.6, 0.3, 60, (80, 170, 255)), (70, 2.3, 1.7, 40, (120, 220, 255)),
                                                                   (50, 3.1, 2.9, 28, (40, 120, 220)))):
                cy = h * (0.42 + 0.08 * k) + amp * math.sin(freq * x / w * math.pi + phase)
                d = abs(y - cy) / width
                glow_k = math.exp(-d * d) * (0.55 - 0.12 * k)
                r, g, b = (min(255, int(c + t * glow_k)) for c, t in zip((r, g, b), tint))
                glow += glow_k
            px[x, y] = (r, g, b)
    return im


def generate_payload(out):
    """Files installed beside the style: the .theme for Display Properties' Themes tab and the wallpaper."""
    out.mkdir(parents=True, exist_ok=True)
    (out / 'XP25 Aero.theme').write_bytes(THEME_FILE.replace('\n', '\r\n').encode('ascii'))
    wallpaper().save(out / 'XP25 Aero.bmp')
    return out


def with_bgtype(ini):
    """Every section with an ImageFile gets BgType = ImageFile unless it names a BgType itself:
    a missing BgType falls back to the class's default (BorderFill for window parts)."""
    out, section = [], []

    def flush():
        keys = {line.split('=')[0].strip().lower() for line in section if '=' in line}
        if 'imagefile' in keys and 'bgtype' not in keys:
            section.insert(1, 'BgType = ImageFile')
        out.extend(section)

    for line in ini.splitlines():
        if line.startswith('['):
            flush()
            section = [line]
        else:
            section.append(line)
    flush()
    return '\n'.join(out) + '\n'


def generate(out):
    root = out / 'XP25Aero'
    art = root / 'Aero'
    art.mkdir(parents=True, exist_ok=True)
    images = {
        'FrameCaption': caption_strip(),
        'FrameCaptionMax': stack([binarize(i) for i in (caption_strip().crop((0, 0, 80, CAPTION_H)).point(lambda v: v),
                                                         caption_strip().crop((0, CAPTION_H, 80, 2 * CAPTION_H)))]),
        'FrameLeft': frame_side(),
        'FrameRight': frame_right(),
        'FrameBottom': frame_side(horizontal=True),
        'CloseButton': caption_button('close'),
        'CaptionButton': caption_button('other'),
        'CloseGlyph': caption_glyphs('close'),
        'MaxGlyph': caption_glyphs('max'),
        'RestoreGlyph': caption_glyphs('restore'),
        'MinGlyph': caption_glyphs('min'),
        'HelpGlyph': caption_glyphs('help'),
        'Button': push_button(),
        'CheckBox': check_box(),
        'RadioButton': radio_button(),
        'ScrollArrows': scroll_arrows(),
        'ScrollArrowGlyphs': scroll_arrow_glyphs(),
        'ScrollThumb': scroll_thumb(),
        'ScrollGrip': glyph(9, 9, 'grip', (120, 130, 145), None),
        'ScrollTrack': scroll_track(),
        'ProgressBar': progress_bar(),
        'ProgressChunk': progress_chunk(),
        'TabItem': tab_item(),
        'TabPane': tab_pane(),
        'ToolbarButton': toolbar_button(),
        'RebarBackground': rebar_background(),
        'Tooltip': tooltip(),
        'TaskbarBackground': taskbar_background(),
        'TaskbarBackgroundVert': taskbar_background(vertical=True),
        'StartButton': start_button(),
        'TaskbandButton': taskband_button(),
        'TrayBackground': tray_background(),
        'SeparatorVert': separator(horizontal=False, color=(190, 198, 210)),
        'SeparatorHorz': separator(horizontal=True, color=(190, 198, 210)),
        'SeparatorHorzLight': separator(horizontal=True, color=(214, 222, 234)),
        'SeparatorHorzDark': separator(horizontal=True, color=(84, 108, 140)),
        'StartUserPane': start_user_pane(),
        'StartProgList': start_prog_list(),
        'StartPlaces': start_places(),
        'StartLogoff': start_logoff(),
        'LogoffButtons': logoff_icons(),
        'LogoffButtonsHot': logoff_icons(hot=True),
        'ComboButton': combo_button(),
        'ComboGlyph': arrow_glyphs('down', 4, 17, 20),
        'ToolbarDropGlyph': arrow_glyphs('down', 6, 12, 22, ((60, 60, 60),)),
        'HeaderItem': header_item(),
        'TreeGlyph': tree_glyph(),
        'SpinButton': stack([scroll_face(15, 11, i) for i in range(4)]),
        'SpinUpGlyph': arrow_glyphs('up', 4, 15, 11),
        'SpinDownGlyph': arrow_glyphs('down', 4, 15, 11),
        'SpinRightGlyph': arrow_glyphs('right', 4, 15, 11),
        'SpinLeftGlyph': arrow_glyphs('left', 4, 15, 11),
        'TrackThumb': trackbar_thumb('plain'),
        'TrackThumbDown': trackbar_thumb('down'),
        'StatusBackground': status_background(),
        'StartMoreArrow': start_more_arrow()[0],
        'StartMoreArrowHot': start_more_arrow()[1],
        'StartToolbarButton': start_toolbar_button(),
    }
    for name, im in images.items():
        save_bmp32(im, art / (name + '.bmp'))
    (root / 'themes.ini').write_bytes(THEMES_INI.replace('\n', '\r\n').encode('ascii'))
    ini = with_bgtype(class_ini())
    referenced = {line.split('\\')[1].strip() for line in ini.splitlines() if 'ImageFile' in line and '\\' in line}
    missing = sorted(r for r in referenced if not (art / r).exists())
    if missing:
        raise SystemExit('ini references missing images: %s' % missing)
    (art / 'Aero.ini').write_bytes(ini.replace('\n', '\r\n').encode('ascii'))
    return root, images


def preview(images, path):
    """A host-side mock-up: one active window, one inactive, buttons and a taskbar (not a renderer)."""
    W, H = 640, 420
    im = vgrad(W, H, [(0, (30, 90, 150)), (1, (8, 30, 60))])

    def nine(src, w, h, m):
        l, r, t, b = m
        sw, sh = src.size
        out = Image.new('RGBA', (w, h))
        cols = [(0, l, 0, l), (l, sw - r, l, w - r), (sw - r, sw, w - r, w)]
        rows = [(0, t, 0, t), (t, sh - b, t, h - b), (sh - b, sh, h - b, h)]
        for sx0, sx1, dx0, dx1 in cols:
            for sy0, sy1, dy0, dy1 in rows:
                if sx1 > sx0 and sy1 > sy0 and dx1 > dx0 and dy1 > dy0:
                    out.paste(src.crop((sx0, sy0, sx1, sy1)).resize((dx1 - dx0, dy1 - dy0)), (dx0, dy0))
        return out

    def frame(i, x, y, w, h, title):
        cap = images['FrameCaption'].crop((0, i * CAPTION_H, 80, (i + 1) * CAPTION_H))
        win = Image.new('RGBA', (w, h), (0, 0, 0, 0))
        win.alpha_composite(nine(cap, w, CAPTION_H, (10, 10, 8, 4)))
        side = images['FrameLeft'].crop((0, i * 16, FRAME_W, (i + 1) * 16)).resize((FRAME_W, h - CAPTION_H))
        win.paste(side, (0, CAPTION_H))
        win.paste(images['FrameRight'].crop((0, i * 16, FRAME_W, (i + 1) * 16)).resize((FRAME_W, h - CAPTION_H)), (w - FRAME_W, CAPTION_H))
        win.paste(images['FrameBottom'].crop((0, i * FRAME_W, 16, (i + 1) * FRAME_W)).resize((w, FRAME_W)), (0, h - FRAME_W))
        ImageDraw.Draw(win).rectangle([FRAME_W, CAPTION_H, w - FRAME_W - 1, h - FRAME_W - 1], fill=FACE + (255,))
        for n, (bg, gl) in enumerate((('CloseButton', 'CloseGlyph'), ('CaptionButton', 'MaxGlyph'), ('CaptionButton', 'MinGlyph'))):
            b = images[bg].crop((0, (i * 4) * 20, 25, (i * 4 + 1) * 20))
            b.alpha_composite(images[gl].crop((0, (i * 4) * 20, 25, (i * 4 + 1) * 20)))
            win.alpha_composite(b, (w - 31 - n * 26, 4))
        d = ImageDraw.Draw(win)
        d.text((9, 7), title, fill=(255, 255, 255) if i == 0 else (50, 56, 66))
        for k in range(5):
            btn = nine(images['Button'].crop((0, k * 21, 21, (k + 1) * 21)), 75, 23, (4, 4, 4, 4))
            win.alpha_composite(btn, (16 + k * 82, h - 45))
        win.alpha_composite(images['CheckBox'].crop((0, 13 * 4, 13, 13 * 5)), (20, 40))
        win.alpha_composite(images['RadioButton'].crop((0, 13 * 4, 13, 13 * 5)), (20, 60))
        im.alpha_composite(win, (x, y))

    frame(1, 40, 30, 420, 220, 'Inactive window')
    frame(0, 150, 110, 460, 240, 'XP25 Aero - active window')
    tb = images['TaskbarBackground'].resize((W, 30))
    im.alpha_composite(tb, (0, H - 30))
    im.alpha_composite(nine(images['StartButton'].crop((0, 0, 64, 30)), 92, 30, (15, 15, 14, 14)), (0, H - 30))
    ImageDraw.Draw(im).text((38, H - 22), 'start', fill=(255, 255, 255))
    for k in range(3):
        im.alpha_composite(nine(images['TaskbandButton'].crop((0, (k if k < 2 else 2) * 24, 24, ((k if k < 2 else 2) + 1) * 24)),
                                150, 24, (4, 4, 4, 4)), (100 + k * 156, H - 27))
    im.alpha_composite(images['TrayBackground'].resize((90, 30)), (W - 90, H - 30))
    im.convert('RGB').save(path)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--preview', type=Path)
    a = p.parse_args()
    root, images = generate(a.output)
    if a.preview:
        preview(images, a.preview)
    print(root)


if __name__ == '__main__':
    main()
