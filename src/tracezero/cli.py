"""Typer CLI entrypoint.

Subcommands:
  tracezero scan     Run the full probe suite, correlate, save session, print table.
  tracezero compare  Compare two saved sessions.
  tracezero list     Show recent sessions.
  tracezero report   Re-render a saved session to JSON/HTML.
  tracezero doctor   Report availability of optional deps and integrations.
  tracezero wipe     Delete all local history.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from tracezero import __version__
from tracezero.config import Profile, data_home
from tracezero.correlator import correlate_with_history, drift
from tracezero.engine import list_outbound_endpoints, run_scan
from tracezero.models import Session
from tracezero.probes import ALL_PROBES
from tracezero.reporters import html_report, json_report
from tracezero.store import Store

app = typer.Typer(
    name="tracezero",
    help="Continuous privacy-posture validator. Zero trace. Full proof.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _print_session_table(session: Session) -> None:
    t = Table(title=f"Scan {session.session_id[:8]}", header_style="bold cyan")
    t.add_column("vector", style="dim")
    t.add_column("sev")
    t.add_column("hash")
    t.add_column("summary", overflow="fold")
    for r in session.results:
        sev_colour = {
            "info": "white",
            "low": "cyan",
            "medium": "yellow",
            "high": "red",
            "critical": "bold red",
        }.get(r.severity, "white")
        t.add_row(
            r.name,
            f"[{sev_colour}]{r.severity}[/{sev_colour}]",
            (r.hash or "")[:10] + "…" if r.hash else "-",
            r.summary,
        )
    console.print(t)


@app.command()
def version() -> None:
    """Print TraceZero version and exit."""
    console.print(f"tracezero {__version__}")


@app.command()
def scan(
    profile_name: str = typer.Option("default", "--profile", "-p", help="Profile to load."),
    only: list[str] | None = typer.Option(
        None, "--probe", help="Run only specific probe(s). Repeatable."
    ),
    persist: bool = typer.Option(False, "--persist/--no-persist", help="Save to history DB."),
    rotate: bool = typer.Option(False, "--rotate", help="Rotate the Tor circuit before scanning."),
    rotate_each: bool = typer.Option(
        False, "--rotate-each", help="Rotate after every probe (debug). Runs sequentially."
    ),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write JSON report to path."),
    html_out: Path | None = typer.Option(
        None, "--html", help="Write a self-contained HTML audit report to path."
    ),
    pdf_out: Path | None = typer.Option(
        None, "--pdf", help="Write a PDF audit report (requires tracezero-cli[pdf])."
    ),
    compare_history: bool = typer.Option(
        True, "--compare/--no-compare", help="Correlate against saved sessions."
    ),
    list_endpoints: bool = typer.Option(
        False, "--list-endpoints", help="Only print the URLs this scan would contact, then exit."
    ),
) -> None:
    """Run every selected probe, correlate, and report."""
    try:
        profile = Profile.load(profile_name)
    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2) from e

    if list_endpoints:
        for url in list_outbound_endpoints(profile, only=only):
            console.print(url)
        raise typer.Exit(0)

    console.print(
        f"[bold cyan]tracezero[/] scanning profile=[bold]{profile_name}[/]  probes={len(only or profile.probes) or len(ALL_PROBES)}"
    )

    def cb(line: str) -> None:
        console.print(line)

    session = asyncio.run(
        run_scan(
            profile,
            only=only,
            rotate_before=rotate,
            rotate_after_each=rotate_each,
            verbose_cb=cb,
        )
    )

    _print_session_table(session)

    links = []
    drift_report = None
    with Store() as store:
        if persist:
            store.save_session(session)
            console.print(f"[green]saved[/] session {session.session_id[:8]} → {store.path}")
        if compare_history:
            history = store.list_sessions(profile=profile_name, limit=50)
            links = correlate_with_history(session, history)
            baseline = store.latest(profile=profile_name)
            if baseline and baseline.session_id != session.session_id:
                drift_report = drift(baseline, session)

    if links:
        tbl = Table(title="Cross-session linkability", header_style="bold magenta")
        tbl.add_column("prior session")
        tbl.add_column("score", justify="right")
        tbl.add_column("shared vectors")
        for pair in links[:10]:
            colour = "red" if pair.score >= 0.7 else ("yellow" if pair.score >= 0.4 else "cyan")
            tbl.add_row(
                pair.b[:8],
                f"[{colour}]{pair.score:.2f}[/{colour}]",
                ", ".join(pair.shared_vectors),
            )
        console.print(tbl)
    else:
        console.print("[green]no prior sessions look linkable to this one[/green] ✓")

    if drift_report and drift_report.changed_vectors:
        console.print(f"[yellow]drift vs baseline:[/] {', '.join(drift_report.changed_vectors)}")

    if out:
        json_report.write(session, out, links=links, drift_report=drift_report)
        console.print(f"[green]wrote[/] {out}")

    if html_out or pdf_out:
        h_path = html_out or (Path("report.html"))
        written_html, written_pdf = html_report.write(
            session, h_path, pdf_path=pdf_out, links=links, drift_report=drift_report
        )
        console.print(f"[green]wrote[/] {written_html}")
        if written_pdf:
            console.print(f"[green]wrote[/] {written_pdf}")
        elif pdf_out:
            console.print(
                "[yellow]PDF skipped[/yellow] — install the pdf extra: "
                '`pip install "tracezero-cli[pdf]"` (needs pango/cairo system libs).'
            )


@app.command()
def compare(
    a: str = typer.Argument(..., help="Session id (or prefix) of first scan."),
    b: str = typer.Argument(..., help="Session id (or prefix) of second scan."),
) -> None:
    """Print linkability score + shared vectors for two stored sessions."""
    with Store() as store:
        all_sessions = {s.session_id: s for s in store.list_sessions(limit=10_000)}

    def resolve(prefix: str) -> Session:
        matches = [sid for sid in all_sessions if sid.startswith(prefix)]
        if not matches:
            console.print(f"[red]no session matches prefix '{prefix}'[/red]")
            raise typer.Exit(2)
        if len(matches) > 1:
            console.print(
                f"[red]prefix '{prefix}' is ambiguous across {len(matches)} sessions[/red]"
            )
            raise typer.Exit(2)
        return all_sessions[matches[0]]

    sa, sb = resolve(a), resolve(b)
    pair = drift(sa, sb)
    console.print(
        f"linkability: [bold]{pair.linkability_to_baseline:.2f}[/]  "
        f"changed vectors: [yellow]{', '.join(pair.changed_vectors) or '—'}[/]"
    )


@app.command("list")
def list_cmd(
    profile_name: str | None = typer.Option(None, "--profile", "-p"),
    limit: int = typer.Option(20, "--limit", "-n"),
) -> None:
    """Show recent saved sessions."""
    with Store() as store:
        rows = store.list_sessions(profile=profile_name, limit=limit)
    if not rows:
        console.print("[dim]no saved sessions yet (run `tracezero scan --persist`)[/dim]")
        return
    t = Table(header_style="bold cyan")
    t.add_column("id")
    t.add_column("when")
    t.add_column("profile")
    t.add_column("exit ip")
    t.add_column("country")
    for s in rows:
        t.add_row(
            s.session_id[:8],
            s.started_at.strftime("%Y-%m-%d %H:%M:%S"),
            s.profile,
            s.exit_ip or "-",
            s.country or "-",
        )
    console.print(t)


@app.command()
def report(
    session_prefix: str = typer.Argument(..., help="Session id prefix."),
    out: Path = typer.Option(Path("report.json"), "--out", "-o"),
) -> None:
    """Re-render a stored session as a JSON report."""
    with Store() as store:
        for s in store.list_sessions(limit=10_000):
            if s.session_id.startswith(session_prefix):
                json_report.write(s, out)
                console.print(f"[green]wrote[/] {out}")
                return
    console.print(f"[red]no session matches prefix '{session_prefix}'[/red]")
    raise typer.Exit(2)


@app.command()
def doctor() -> None:
    """Print environment / integration status."""
    from tracezero.integrations import shadowshift as ss

    t = Table(title="TraceZero doctor", header_style="bold cyan")
    t.add_column("component")
    t.add_column("status")
    caps = ss.available()
    t.add_row("python", datetime.now().strftime("ok (%Y-%m-%d)"))
    t.add_row("ShadowShift CLI", "found" if caps["shadowshift_cli"] else "not found")
    t.add_row("stem (Tor control)", "found" if caps["stem"] else "not found")
    t.add_row("playwright (browser probes)", _has("playwright"))
    t.add_row("weasyprint (PDF reporter)", _has("weasyprint"))
    t.add_row("data home", str(data_home()))
    t.add_row("available profiles", ", ".join(Profile.list_available()))
    console.print(t)


def _has(mod: str) -> str:
    try:
        __import__(mod)
        return "found"
    except ImportError:
        return "not installed"


@app.command()
def wipe() -> None:
    """Delete all locally-stored sessions and fingerprints."""
    typer.confirm("This erases your entire TraceZero history. Continue?", abort=True)
    with Store() as store:
        store.wipe()
    console.print("[yellow]history wiped[/yellow]")


# Expose for `tracezero --json-version` used by tests / CI.
@app.command("json-version", hidden=True)
def _json_version() -> None:
    print(json.dumps({"version": __version__}))


if __name__ == "__main__":
    app()
