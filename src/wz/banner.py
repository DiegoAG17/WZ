from rich.console import Console
from rich.text import Text

from wz import __version__

ART = r"""
 ██╗    ██╗███████╗
 ██║    ██║╚══███╔╝
 ██║ █╗ ██║  ███╔╝
 ██║███╗██║ ███╔╝
 ╚███╔███╔╝███████╗
  ╚══╝╚══╝ ╚══════╝
"""

TAGLINE = "Wazuh lab environments on Incus — lightweight, fast, disposable."


def _gradient_lines(art: str, start: str, end: str) -> list[Text]:
    lines = art.splitlines()
    non_empty = [i for i, ln in enumerate(lines) if ln.strip()]
    if not non_empty:
        return [Text(ln) for ln in lines]
    span = max(len(non_empty) - 1, 1)
    sr, sg, sb = int(start[1:3], 16), int(start[3:5], 16), int(start[5:7], 16)
    er, eg, eb = int(end[1:3], 16), int(end[3:5], 16), int(end[5:7], 16)
    out = []
    for i, ln in enumerate(lines):
        if not ln.strip():
            out.append(Text(ln))
            continue
        pos = non_empty.index(i) / span
        r = int(sr + (er - sr) * pos)
        g = int(sg + (eg - sg) * pos)
        b = int(sb + (eb - sb) * pos)
        out.append(Text(ln, style=f"bold rgb({r},{g},{b})"))
    return out


def print_banner(console: Console | None = None) -> None:
    console = console or Console()
    for line in _gradient_lines(ART, "#3DDC97", "#1D63ED"):
        console.print(line)
    console.print(Text(f"  {TAGLINE}", style="dim"))
    console.print(Text(f"  v{__version__}\n", style="dim"))
