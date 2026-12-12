"""Build Full HD help animations from screenshots of the actual preview UI."""
from pathlib import Path

from PIL import Image


ROOT = Path(__file__).resolve().parents[2]
FRAMES = ROOT / ".runtime" / "docs-capture"
WEB = ROOT / "quiet_port" / "web"
SIZE = (1920, 1080)
for kind in ("vpn", "ports"):
    files = sorted((FRAMES / kind).glob("*.png"))
    if len(files) < 4:
        raise SystemExit(f"Not enough {kind} frames; run harness/ui/capture.cjs first")
    frames = []
    for i, file in enumerate(files):
        with Image.open(file) as source:
            if source.size != SIZE:
                raise SystemExit(f"{file.name}: expected {SIZE}, found {source.size}")
            if i == 0:
                source.save(WEB / f"help-{kind}.png", optimize=True)
            frames.append(source.convert("RGB").quantize(colors=192, method=Image.Quantize.FASTOCTREE))
    frames[0].save(
        WEB / f"help-{kind}.gif", save_all=True, append_images=frames[1:],
        duration=[2100] * (len(frames) - 1) + [3300], loop=0, optimize=True, disposal=1,
    )
    with Image.open(WEB / f"help-{kind}.gif") as gif:
        assert gif.size == SIZE and gif.n_frames == len(frames)
    print(f"help-{kind}: {len(frames)} frames, {SIZE[0]}x{SIZE[1]}")
