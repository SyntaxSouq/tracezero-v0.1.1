# TraceZero — Architecture

A short design doc so contributors (and future-you) understand why the code is
shaped the way it is.

## Design principle

> The probes are commodity. **The correlator is the product.**

Anyone can hit an IP echo service or scrape a canvas fingerprint. What nobody
ships is *longitudinal* analysis — "your exit IP rotated but your JA3 didn't,
so the adversary still knows it's you." Every architectural choice below
protects the correlator's ability to do that job cheaply and correctly.

## Layers

```
┌──────────────────────────────────────────────────────────────┐
│                       CLI (typer)                            │
│   scan · compare · list · report · doctor · wipe             │
└──────────────┬───────────────────────────────┬───────────────┘
               │                               │
        ┌──────▼───────┐                ┌──────▼──────────┐
        │   Engine     │                │  Reporters      │
        │ asyncio.run  │                │  JSON / HTML /  │
        │ probes       │                │  PDF (optional) │
        └──────┬───────┘                └─────────────────┘
               │
        ┌──────▼──────────────────────────┐
        │  Probes (plugins)               │
        │  ip_geo · dns_leak · ipv6_leak  │
        │  http_headers · tls_fingerprint │
        │  (browser: canvas · audio · …)  │
        └──────┬──────────────────────────┘
               │
        ┌──────▼───────────┐        ┌────────────────────────┐
        │   Store (DuckDB) │◀──────▶│  Correlator            │
        │  sessions + fp   │        │  linkability · drift   │
        └──────────────────┘        └────────────────────────┘
```

## Data flow

1. `tracezero scan --profile tor` loads a `Profile` (YAML).
2. The engine spins up an `httpx.AsyncClient` with the profile's proxy and
   options, then runs every selected probe **concurrently** (`asyncio.gather`).
3. Each probe returns a `ProbeResult` with a **stable `hash`** — the value the
   correlator uses to detect linkability.
4. The session is persisted (if `--persist`) into DuckDB, both as a raw blob
   and as a normalised `fingerprints(session_id, vector, hash)` table.
5. The correlator compares the fresh session to prior sessions and prints
   every pair above the profile's `linkability_alert` threshold.
6. The JSON reporter writes the whole thing to disk; optional PDF reporter
   renders the same structure via Jinja + WeasyPrint.

## Probe contract

Every probe inherits from `BaseProbe` and must:

- Set `name`, `version`, `description`, and `endpoints`.
- Return a `ProbeResult` with a **`hash` field that is invariant across
  sessions if and only if the underlying identifier is invariant.** This is
  the single most important property in the whole codebase. Get it wrong and
  the correlator lies to the user.

  Examples:
  - `tls_fingerprint` → the JA3 string (perfect — it *is* the identifier).
  - `ip_geo` → ASN + country tuple (not the raw IP; IPs rotate but ASN+country
    often does not, so we still detect "same hosting provider").
  - `http_headers` → (UA family, header order, accept-language).
  - `dns_leak` → first two octets of the resolver IP + its ASN.

- Never raise. `safe_run()` catches everything, but the probe itself should
  still handle expected failure modes (timeouts, non-JSON responses) and
  return a `ProbeResult(ok=False, severity="medium")` instead.

## Adding a probe

1. Create `src/tracezero/probes/<name>.py` inheriting from `BaseProbe`.
2. Register an instance in `src/tracezero/probes/__init__.py::ALL_PROBES`.
3. Add a fixture-based test in `tests/test_probe_<name>.py`.
4. Optional: reference the new name in `profiles/*.yaml::probes`.

## Correlator

The v1 algorithm is deliberately simple — weighted overlap of stable hashes:

```
score(A, B) = Σ w[v] · 1[hash_A(v) == hash_B(v)]  /  Σ w[v]
```

Weights default to per-vector informativeness (see `DEFAULT_WEIGHTS`). Future
v2 improvements planned:

- **Fuzzy matching** for canvas / audio (small jitter across browser updates).
- **MinHash LSH** index so we can correlate >10k sessions in O(n) not O(n²).
- **Feature-level similarity** rather than binary hash-equality for headers.
- **Per-profile weight overrides** so enterprise users can down-weight vectors
  they control (e.g., randomised JA3 via `curl-impersonate`).

The output is a `LinkPair(a, b, score, shared_vectors, notes)` — always
human-readable *and* machine-parseable.

## Storage

DuckDB because:

- Zero-daemon (single file in `~/.local/share/tracezero/`).
- Columnar queries over `fingerprints(hash)` are 10–100× faster than SQLite
  for the "which prior sessions share this JA3?" pattern.
- Trivial to export as Parquet for offline analysis.

The raw `Session` JSON is also stored in the `sessions.raw` column so we never
lose fidelity, even if the schema evolves.

## Integrations

- **ShadowShift** — rotate the Tor circuit between scans / probes. Falls back
  to `stem` if the CLI isn't installed.
- **web-traffic-lab-automation-bot** (planned) — reuse its Playwright browser
  pool for canvas / audio / WebGL fingerprint probes.
- **Custom reflection endpoints** — every probe reads its endpoint from
  `profile.options` so self-hosters can point at their own infra.

## Privacy guarantees

TraceZero ships with three non-negotiable behaviours:

1. **No telemetry.** No phone-home. No analytics. No "update check" pings.
2. **No persistence unless asked.** `--persist` is opt-in; without it, nothing
   is written to disk.
3. **Endpoint transparency.** `--list-endpoints` prints every URL the scan
   will contact *before* any request is sent, so operators can pre-allow
   them in a firewall.

## Testing strategy

- **Unit**: correlator math, store round-trip, profile loading.
- **Integration**: mocked HTTP responses per probe.
- **Live**: manual `tracezero scan --profile default` against real echo
  services on release; never in CI (network flakes make CI red for wrong
  reasons).

## What this design explicitly does *not* do (yet)

- Not a **scanner of third-party infrastructure.** TraceZero audits *your own*
  outbound posture.
- Not a **browser hardening tool.** It tells you what leaks, not how to fix it.
  Fixing is the user's job (Tor Browser, ArkenFox, Mullvad Browser, etc.).
- Not a **GUI product.** CLI-first; the dashboard (planned for v0.2) is a thin
  layer over the same JSON output.
