"""Generate sanitized demo visual assets (screenshots + GIF).

All values are FAKE placeholders so no real IP, ASN, resolver, TLS hash or
session id ever ends up in committed screenshots or the README GIF.

    python scripts/make_assets.py --version 0.1.1

Outputs:
  docs/screenshots/scan.png
  docs/screenshots/linkability.png
  docs/demo.gif
"""

from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image
from rich.console import Console
from rich.table import Table

import cairosvg

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"
SHOTS.mkdir(parents=True, exist_ok=True)

WIDTH = 100
PNG_WIDTH = 1500
VERSION = "0.0.0"  # overridden via --version

# ---------------------------------------------------------------------------
# Sanitized demo data (RFC 5737 TEST-NET-3 / private ASN / obvious DEMO hashes)
# ---------------------------------------------------------------------------
DEMO_RESULTS = [
    dict(name="ip_geo", severity="info", hash="DEMO0001…",
         summary="Exit 203.0.113.42 (AS64512, DE)"),
    dict(name="dns_leak", severity="info", hash="DEMO0002…",
         summary="2 resolver(s) configured: 10.0.0.53, 10.0.0.54 (private)  [DoH control OK]"),
    dict(name="ipv6_leak", severity="info", hash="DEMO0003…",
         summary="No routable IPv6 detected"),
    dict(name="http_headers", severity="medium", hash="DEMO0004…",
         summary="HTTP headers look like 'unknown'  issues: unrecognised User-Agent; missing Accept-Language"),
    dict(name="tls_fingerprint", severity="low", hash="DEMO0005…",
         summary="JA3=DEMO000000…  JA4=t13dDEMO…  (from 203.0.113.42)"),
]

# Short one-line summaries for the live progress lines (no wrapping at width 92)
DEMO_LOG = [
    "Exit 203.0.113.42 (AS64512, DE)",
    "2 resolver(s) configured: 10.0.0.53, 10.0.0.54 (private)…",
    "No routable IPv6 detected",
    "HTTP headers look like 'unknown' (2 issues)",
    "JA3=DEMO000000…  JA4=t13dDEMO…  (from 203.0.113.42)",
]

DEMO_SEV_COLOUR = {
    "info": "white", "low": "cyan", "medium": "yellow",
    "high": "red", "critical": "bold red",
}
SAMPLE_SESSION = "DEMO0002"
PRIOR_SESSION = "DEMO0001"


def _probe_table() -> Table:
    t = Table(title=f"Scan {SAMPLE_SESSION}", header_style="bold cyan")
    t.add_column("vector", style="dim")
    t.add_column("sev")
    t.add_column("hash")
    t.add_column("summary", overflow="fold")
    for r in DEMO_RESULTS:
        colour = DEMO_SEV_COLOUR.get(r["severity"], "white")
        t.add_row(
            r["name"],
            f"[{colour}]{r['severity']}[/{colour}]",
            r["hash"],
            r["summary"],
        )
    return t


def _link_table() -> Table:
    t = Table(title=f"Cross-session linkability — v{VERSION}", header_style="bold magenta")
    t.add_column("prior session")
    t.add_column("score", justify="right")
    t.add_column("shared vectors")
    t.add_row(PRIOR_SESSION, "[red]1.00[/red]",
              "dns_leak, http_headers, ip_geo, ipv6_leak, tls_fingerprint")
    return t


def _print_state(console: Console, stage: int) -> None:
    """Print the progressive scan state for a GIF frame (0..N)."""
    console.print(
        f"[bold cyan]tracezero[/] [dim]v{VERSION}[/] scanning profile=default  probes=5"
    )
    # One probe line per stage 1..5
    for i, r in enumerate(DEMO_RESULTS, start=1):
        if stage >= i:
            console.print(
                f"  ✓ {r['name']:<18} {r['severity']:<8} {DEMO_LOG[i - 1]}"
            )
    if stage >= 6:
        console.print(_probe_table())
    if stage >= 7:
        console.print(
            f"[green]saved[/] session {SAMPLE_SESSION} → ~/.local/share/tracezero/history.duckdb"
        )
    if stage >= 8:
        console.print(_link_table())


def _render_png(stage: int, png_path: Path, *, title: str = "tracezero") -> Path:
    console = Console(record=True, width=WIDTH, highlight=False)
    _print_state(console, stage)
    svg_path = png_path.with_suffix(".svg")
    console.save_svg(str(svg_path), title=title, clear=False)
    # cairosvg can't fetch the CDN Fira Code font; substitute an installed
    # monospace font that covers box-drawing, ✓ and → glyphs.
    svg_text = svg_path.read_text()
    svg_text = svg_text.replace(
        'font-family: Fira Code, monospace;',
        'font-family: "DejaVu Sans Mono", monospace;',
    )
    svg_path.write_text(svg_text)
    cairosvg.svg2png(
        url=str(svg_path),
        write_to=str(png_path),
        output_width=PNG_WIDTH,
    )
    return png_path


def make_screenshots() -> None:
    # Full scan output (header + probes + results table + save + linkability)
    _render_png(8, SHOTS / "scan.png", title=f"TraceZero v{VERSION} — sanitized demo scan")

    # Stand-alone linkability screenshot
    console = Console(record=True, width=WIDTH, highlight=False)
    console.print(_link_table())
    svg = SHOTS / "linkability.svg"
    console.save_svg(str(svg), title=f"TraceZero v{VERSION} — linkability", clear=False)
    svg.write_text(
        svg.read_text().replace(
            'font-family: Fira Code, monospace;',
            'font-family: "DejaVu Sans Mono", monospace;',
        )
    )
    cairosvg.svg2png(url=str(svg), write_to=str(SHOTS / "linkability.png"), output_width=PNG_WIDTH)

    # Remove intermediate SVGs from the repo (not needed as artifacts)
    for p in SHOTS.glob("*.svg"):
        p.unlink()


def make_gif() -> None:
    """Render each progressive stage, pad to a common canvas, and stitch to GIF."""
    frames_dir = ROOT / ".asset-frames"
    frames_dir.mkdir(exist_ok=True)

    durations = [500, 350, 350, 350, 350, 700, 1300, 500, 2600]
    stages = list(range(len(durations)))

    images: list[Image.Image] = []
    for stage in stages:
        png = frames_dir / f"frame{stage:02d}.png"
        _render_png(stage, png, title=f"TraceZero v{VERSION} demo")
        images.append(Image.open(png).convert("RGB"))

    # Pad all frames to the max dimensions using the frame's own corner colour
    max_w = max(im.width for im in images)
    max_h = max(im.height for im in images)
    bg = images[0].getpixel((2, 2))

    padded: list[Image.Image] = []
    for im in images:
        canvas = Image.new("RGB", (max_w, max_h), bg)
        canvas.paste(im, (0, 0))
        padded.append(canvas)

    gif_path = ROOT / "docs" / "demo.gif"
    padded[0].save(
        gif_path,
        save_all=True,
        append_images=padded[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=2,
    )
    print(f"wrote {gif_path} ({sum(durations)/1000:.1f}s, {max_w}x{max_h}, {len(padded)} frames)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True, help="version label rendered into the assets")
    VERSION = parser.parse_args().version
    make_screenshots()
    make_gif()
    print("wrote", SHOTS / "scan.png")
    print("wrote", SHOTS / "linkability.png")
