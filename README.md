<p align="center">
  <img src="docs/logo.png" alt="TraceZero" width="140" />
</p>

<h1 align="center">TraceZero</h1>

<p align="center">
  <strong>Rotate, then verify your assumptions.</strong><br/>
  Privacy-posture self-audit for your Tor/VPN stack.<br/>
  Detects leaks, TLS/browser fingerprint drift, and heuristic cross-session linkability.
</p>

<p align="center">
  <strong>Version v0.1.1</strong> (legacy release, archived) &nbsp;·&nbsp;
  <a href="https://github.com/SyntaxSouq/tracezero"><strong>Canonical repo: SyntaxSouq/tracezero →</strong></a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache%202.0-blue.svg"></a>
  <a href="https://pypi.org/project/tracezero-cli/"><img alt="PyPI" src="https://img.shields.io/pypi/v/tracezero-cli.svg"></a>
  <a href="https://github.com/SyntaxSouq/tracezero-v0.1.1/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/SyntaxSouq/tracezero-v0.1.1/ci.yml?branch=main"></a>
  <a href="https://pypi.org/project/tracezero-cli/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/tracezero-cli.svg"></a>
  <a href="#contributing"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg"></a>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="TraceZero v0.1.1 demo — scan, probe table, and cross-session linkability" width="820">
</p>

---

> [!IMPORTANT]
> **This repository has moved to [SyntaxSouq/tracezero](https://github.com/SyntaxSouq/tracezero).**
> v0.1.1 lives on there as the [`v0.1.1` tag and release](https://github.com/SyntaxSouq/tracezero/releases/tag/v0.1.1),
> alongside every newer release. This repository is archived and read-only;
> please open issues and pull requests on the canonical repository.
> `pipx install tracezero-cli==0.1.1` keeps working.

> **Version selector**
> - **v0.1.1** — this repository · legacy release (Linux/macOS; resilient DNS-leak probe, HTML/PDF reporters)
> - **v0.1.2** — adds Windows DNS resolver support + Windows CI; now consolidated as a tag in the canonical repo → https://github.com/SyntaxSouq/tracezero

You rotated your Tor exit. Great. But your **JA3 fingerprint didn't change**,
your **canvas hash is identical**, and your **Accept-Language still reads
`en-US,en;q=0.9`**. Those stable signals may let a passive observer on the
target server correlate all three sessions.

**TraceZero is the tool that tells you this.**

## TL;DR

```bash
pipx install tracezero-cli
tracezero scan --profile tor --rotate --persist
```

Output:

```
tracezero scanning profile=tor  probes=5
  ✓ ip_geo             info     Exit 185.220.101.42 (AS205100, DE)
  ✓ dns_leak           info     System resolver: 10.0.0.1 (ASN ?)
  ✓ ipv6_leak          info     No routable IPv6 detected
  ✓ http_headers       info     HTTP headers look like 'firefox'
  ✓ tls_fingerprint    low      JA3=e7d04edda…  JA4=t13d1517h1 (from 185.220.101.42)

Cross-session linkability
┏━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ prior session┃ score ┃ shared vectors                               ┃
┡━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 3a1c0f92     │ 0.87  │ tls_fingerprint, http_headers                │
│ 9b8e2c41     │ 0.82  │ tls_fingerprint                              │
│ c02d1f77     │ 0.68  │ http_headers, dns_leak                       │
└──────────────┴───────┴──────────────────────────────────────────────┘
drift vs baseline: tls_fingerprint unchanged across 3 rotations
```

You thought you were anonymous three times. You weren't. TraceZero just
showed you exactly **which vector** gave you away.

<p align="center">
  <img src="docs/screenshots/scan.png" alt="Sanitized TraceZero v0.1.1 scan output: probe table and 1.00 linkability score" width="820">
  <br><em>Demo uses placeholder values (203.0.113.42, AS64512, DEMO hashes) — no real IP or fingerprint is shown.</em>
</p>

## What it does

TraceZero runs a suite of **network-side probes** from your machine —
*through* your actual Tor / VPN / proxy — and measures:

| Vector | Question it answers |
|--------|---------------------|
| **IP / ASN / Geo** | Which exit infrastructure are you actually leaving through? |
| **DNS leaks** | Are your resolver queries escaping the tunnel? |
| **IPv6 side-channels** | Is a routable v6 address bypassing your v4-only tunnel? |
| **HTTP header fingerprint** | Do your headers scream *python-httpx* or *Firefox 128*? |
| **TLS (JA3 / JA4) fingerprint** | Does your ClientHello persist across IP rotations? |
| **Browser fingerprint** *(roadmap)* | Canvas, Audio, WebGL, font, WebRTC |

Then — and this is the differentiator — it **correlates every scan against your
history** and computes a linkability score. That score is what no other
privacy tool shows you.

## Why it exists

Existing tools each solve one slice:

| Tool | Web | CLI | Tor-aware | Continuous | Cross-session correlation | Self-hosted |
|------|:---:|:---:|:---------:|:----------:|:-------------------------:|:-----------:|
| CreepJS | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| BrowserLeaks | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| ipleak.net | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| AmIUnique | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| CoverYourTracks (EFF) | ✅ | ❌ | ❌ | ❌ | ❌ | ⚠️ discontinued |
| dnsleaktest CLIs | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ |
| **TraceZero** | ⚠️ planned | ✅ | ✅ | ✅ | **✅ unique** | ✅ |

The **unique cell** — cross-session correlation — is the whole point. Every
other privacy checker answers *"what do you look like right now?"*
TraceZero answers *"are your sessions linkable to each other, and which
vector gives you away?"*

## Install

Python 3.11+ required.

```bash
pipx install tracezero-cli          # recommended
# or: pip install --user tracezero-cli
# or: pip install "tracezero-cli[browser,pdf]"   # with Playwright + PDF reporter
```

Arch / Debian packages and a Homebrew tap are planned for v0.2.

## Usage

### Basic scan

```bash
tracezero scan                # uses profile=default, no persistence
tracezero scan --persist      # save to history for later correlation
tracezero scan --persist --html report.html --pdf report.pdf
```

### Tor + ShadowShift (the flagship workflow)

```bash
tracezero scan --profile tor --rotate --persist
```

- `--profile tor` routes every probe through `socks5h://127.0.0.1:9050`.
- `--rotate` calls `shadowshift rotate` (or falls back to `stem` NEWNYM)
  before scanning, so you know you're testing a fresh circuit.
- `--persist` records the session so the next scan can be compared to it.

Run it three times in a row with different exits. If the correlator flags
0.8+ linkability between sessions, **your IP rotation isn't actually making
you unlinkable** — TraceZero just proved it.

### Continuous monitoring (systemd timer)

```bash
tracezero scan --profile tor --persist
# then: systemctl --user enable --now tracezero-watch.timer
```

Alerts on:
- Any probe that transitions from `info` → `medium` or worse.
- A new session scoring ≥ `profile.thresholds.linkability_alert` against
  any prior session.

### Compare two saved sessions

```bash
tracezero compare 3a1c0f 9b8e2c
```

### See what you're about to hit before scanning

```bash
tracezero scan --list-endpoints
```

Prints every URL the scan will contact. Nothing happens until you run it
again without the flag.

## Configuration

Profiles are YAML files loaded from (in order of precedence):

1. `~/.config/tracezero/profiles/`
2. `<package>/tracezero/profiles/`  (bundled)

Two are shipped: **`default`** and **`tor`**. To add your own:

```bash
mkdir -p ~/.config/tracezero/profiles
cp $(python -c 'import tracezero.config as c; print(c.PKG_PROFILES_DIR)')/tor.yaml \
   ~/.config/tracezero/profiles/vpn-mullvad.yaml
$EDITOR ~/.config/tracezero/profiles/vpn-mullvad.yaml
```

Every profile declares:
- Which probes to run.
- Proxy / Tor controller.
- Per-probe options (`tls_endpoint`, `user_agent`, `expect_ipv6`, …).
- Thresholds (`linkability_alert`).

## Extending

Probes are plugins. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#adding-a-probe)
for the one-interface contract:

```python
from tracezero.probes.base import BaseProbe, ProbeContext
from tracezero.models import ProbeResult


class MyProbe(BaseProbe):
    name = "my_probe"
    endpoints = ("https://echo.example.org/",)

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        r = await ctx.http.get(self.endpoints[0])
        return self.make_result(summary="ok", features=r.json(), stable_key=r.json()["sig"])
```

Register in `src/tracezero/probes/__init__.py::ALL_PROBES` and add the name
to any profile. Done.

## Portfolio context

TraceZero is the **verification layer** of a small privacy stack this repo
maintains:

- **[ShadowShift](https://github.com/SyntaxSouq/ShadowShift)** — rotate (Tor IP rotator)
- **[web-traffic-lab-automation-bot](https://github.com/SyntaxSouq/web-traffic-lab-automation-bot)** — automate (Playwright traffic sim)
- **TraceZero** *(this repo)* — **verify** (posture validation + linkability)

Together: *"the privacy verification stack"*. Rotate. Automate. Verify.

## Privacy & ethics

- **Local-only by default.** Nothing is written to disk unless you pass
  `--persist`.
- **Zero telemetry.** No analytics, no update checks, no phone-home.
- **Defensive scope.** TraceZero audits *your own client*. It is not a
  reconnaissance tool against third parties, and PRs that turn it into one
  will be rejected.
- **Endpoint transparency.** `tracezero scan --list-endpoints` prints every
  URL before any request is sent, so you can firewall-list them.

Read [SECURITY.md](SECURITY.md) for the reporting policy and hardening
checklist.

## Roadmap

**v0.1.1** *(current, alpha)* — resilient DNS-leak probe (local resolvers +
DoH control), HTML + PDF reporters (`--html` / `--pdf`), branding assets,
SOCKS proxy support.

**v0.1.0** — initial scaffold: CLI, DuckDB store, correlator v1, ShadowShift
integration, 5 probes, JSON reporter.

**v0.1.x**
- Fuzzy similarity for canvas / audio jitter (MinHash LSH).
- Self-hosted reflection endpoints (JA3/STUN/IP echo) shipped as a Docker Compose.
- Additional profiles: Mullvad, I2P, Qubes, Kicksecure, Whonix.

**v0.2**
- Playwright probes: canvas, audio, WebGL, fonts, WebRTC.
- `tracezero watch` systemd timer + Discord / Slack webhook alerts.
- GitHub Action for CI posture checks.

**v0.3**
- Live React dashboard (`tracezero dashboard`).

**v0.4**
- Enterprise / team mode (shared history, SSO, compliance exports).
- Additional integrations: Qubes OS, Kicksecure, Whonix, I2P.
- Plugin marketplace for community probes.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Probe PRs, correlation-model feedback,
and profile contributions are especially welcome.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Star history

If TraceZero helped you catch a leak, a star is the fastest way to say so
and help the next operator find it too.

[![Star History Chart](https://api.star-history.com/svg?repos=SyntaxSouq/tracezero-v0.1.1&type=Date)](https://star-history.com/#SyntaxSouq/tracezero-v0.1.1&Date)
