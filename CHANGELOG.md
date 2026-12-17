# Changelog

All notable changes to TraceZero are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.1] — 2026-12-17

### Added
- **HTML + PDF reporters** (`tracezero scan --html report.html --pdf report.pdf`),
  backed by Jinja2 + WeasyPrint with a graceful HTML-only fallback.
- **Branding assets** — SVG logo, PNG logo, OG banner, sanitized demo
  screenshots and a looping demo GIF, regenerated via `scripts/make_assets.py`.
- **SOCKS proxy support** — `httpx[socks]` + `socksio` in base dependencies so
  the bundled `tor` profile (`socks5h://127.0.0.1:9050`) works out of the box.
- `CHANGELOG.md`.

### Changed
- **`dns_leak` probe rewritten (v2)**: instead of relying on a flaky third-party
  reflection endpoint, it now combines three independent signals — local
  resolver enumeration from `/etc/resolv.conf`, a DoH control query to
  `dns.google/resolve`, and an optional best-effort reflection probe. Each
  degrades gracefully. The probe now always produces a stable hash, so the
  correlator accounts for DNS configuration as a linkability vector.
- README: demo GIF hero, sanitized screenshot, v0.1.1 roadmap entry.
- Version bumped to `0.1.1`.

### Fixed
- DNS leak probe no longer fails with `301` redirects / `JSONDecodeError`
  when `api.ip.sb` returns non-JSON or redirects.
- `httpx` client honours redirects (`follow_redirects=True`) for probe
  endpoints.

## [0.1.0] — 2026-12-16

### Added
- Initial project scaffold: Typer CLI (`scan`, `compare`, `list`, `report`,
  `doctor`, `wipe`), DuckDB history store, weighted-overlap correlator,
  JSON reporter, ShadowShift integration stub, `default` and `tor` profiles.
- Five probes: `ip_geo`, `dns_leak`, `ipv6_leak`, `http_headers`,
  `tls_fingerprint`.
- 6 smoke tests, GitHub Actions CI (lint + test + build), SECURITY.md,
  CONTRIBUTING.md, docs/ARCHITECTURE.md.
