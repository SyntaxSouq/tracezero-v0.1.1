# Contributing to TraceZero

Thanks for your interest. TraceZero is an alpha-stage project — pull requests,
issue reports, and probe contributions are all welcome.

## Ground rules

- **Defensive scope only.** TraceZero audits *your own* client. Do not open PRs
  that add scanning of third-party infrastructure. Such changes will be rejected.
- **No telemetry.** Any PR that introduces outbound traffic not required by a
  probe will be rejected.
- **Reproducibility.** Any new probe must document its outbound endpoints in
  `probe.endpoints` and must have at least one integration test.

## Dev environment

```bash
git clone https://github.com/SyntaxSouq/tracezero-v0.1.1
cd tracezero-v0.1.1
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Optional extras:

```bash
pip install -e ".[browser]"    # Playwright probes
pip install -e ".[pdf]"        # PDF reporter
```

## Style

- Python 3.11+ syntax (`X | None`, pattern matching where it helps).
- Run `ruff format` and `ruff check --fix` before committing.
- Type hints on public functions. `mypy src` should stay clean.

## Adding a probe

Probes live in `src/tracezero/probes/`. A minimal new probe:

```python
# src/tracezero/probes/myprobe.py
from tracezero.probes.base import BaseProbe, ProbeResult

class MyProbe(BaseProbe):
    name = "myprobe"
    version = "1"
    endpoints = ("https://echo.example.org/",)

    async def run(self, ctx) -> ProbeResult:
        async with ctx.http.get("https://echo.example.org/") as r:
            data = await r.json()
        return ProbeResult(
            name=self.name,
            hash=data["value"],
            features=data,
        )
```

Register it in `src/tracezero/probes/__init__.py::ALL_PROBES`.

## Commit conventions

- Small, focused commits.
- Subject line: `<area>: <imperative summary>` (e.g. `probes/dns: cache resolvers`).
- Reference issues in the body (`Closes #123`).

## Reporting bugs

Use the [issue template](.github/ISSUE_TEMPLATE/bug_report.md). Include:

- `tracezero --version`, `python -VV`, OS
- The exact command you ran
- Whether it reproduces with `--profile default`

## Feature proposals

Open a Discussion first. Anything that changes the correlator's scoring model
needs a benchmark against a fixture dataset before merge.

## License

By contributing you agree your contributions are licensed under Apache-2.0,
the same license as TraceZero itself.
