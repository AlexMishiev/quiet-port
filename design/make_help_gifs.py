"""Generate two small UI tours. Optional tooling: Pillow, not a runtime dependency."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FONTS = [
    (Path("C:/Windows/Fonts/segoeui.ttf"), Path("C:/Windows/Fonts/segoeuib.ttf")),
    (Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"), Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")),
]


def font(size, bold=False):
    for pair in FONTS:
        path = pair[bold]
        if path.exists():
            return ImageFont.truetype(str(path), size)
    return ImageFont.load_default(size=size)


def tour(name, labels, titles, captions):
    frames, durations = [], []
    for step in range(3):
        for tick, duration in enumerate((110, 100, 120, 150, 1080)):
            im = Image.new("RGB", (360, 128), "#ebf4ff")
            d = ImageDraw.Draw(im)
            d.rounded_rectangle((0, 0, 359, 127), radius=12, fill="#edf5ff", outline="#c3d8f3")
            d.text((16, 10), titles[step], font=font(13, True), fill="#183d70")
            for i, label in enumerate(labels):
                x = 15 + 113 * i
                active = i == step
                d.rounded_rectangle((x, 34, x+103, 81), radius=9, fill="#2163c9" if active else "#ffffff",
                                    outline="#3e82e0" if active else "#c5d9f1")
                d.text((x+9,39), f"0{i+1}", font=font(10,True), fill="#cae5ff" if active else "#486f9e")
                d.text((x+9,55), label, font=font(12,True), fill="#ffffff" if active else "#234872")
                if active:
                    d.rounded_rectangle((x+3, 85, x+17+tick*20, 88),radius=1,fill="#4488e7")
            d.text((16, 101), captions[step], font=font(11), fill="#315479")
            frames.append(im.quantize(colors=48))
            durations.append(duration)
    frames[0].save(ROOT/"static"/name, save_all=True, append_images=frames[1:],
                   duration=durations, loop=0, optimize=True, disposal=2)


tour("help-vpn.gif", ["Профиль", "Подключить", "Код 2FA"],
     ["01 · Добавь настройки", "02 · Выбери профиль", "03 · Подтверди вход"],
     ["Файл .ovpn или текст из буфера обмена.", "Одновременно активен только один VPN.", "Код нужен только по запросу OpenVPN."])
tour("help-ports.gif", ["Локальный", "Назначение", "Маршрут"],
     ["01 · Выбери порт", "02 · Укажи цель", "03 · Включи правило"],
     ["Свободный порт: 13380–13389.", "Например: Windows-ВМ и TCP-порт 3389.", "Напрямую или через выбранный VPN."])
