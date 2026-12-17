# Security Policy

TraceZero is a defensive privacy tool. It stores highly sensitive data about its
operator (IP addresses, exit nodes, browser fingerprints, TLS fingerprints).
We treat both **vulnerabilities in TraceZero itself** and **silent data exposure**
as serious issues.

## Scope

Vulnerabilities in scope:

- Any code path that could leak data from `~/.tracezero/` or the DuckDB store.
- XSS or injection in generated HTML / PDF reports.
- Playwright sandbox escape in the browser probes.
- Malicious plugin / profile loading (once the plugin ABI is stable).
- Supply-chain compromise of declared dependencies.

Out of scope:

- Vulnerabilities in your OS, browser, or VPN/Tor stack itself (TraceZero only
  *detects* leaks, it does not protect you from them).
- Attacks that already have code execution on your machine.

## Reporting

Send reports to **security@tracezero.app** (or open a
[private security advisory](https://github.com/SyntaxSouq/tracezero-v0.1.1/security/advisories/new)
if you cannot reach email).

Please include:

- TraceZero version (`tracezero --version`)
- Python version and OS
- A minimal reproduction
- The affected probe / module path

We aim to acknowledge within **72 hours** and ship a fix within **14 days** for
high-severity issues.

## Data-handling commitments

TraceZero:

- **Never** sends your fingerprint data, IP, or scan history to a remote server
  by default.
- **Never** phones home telemetry.
- **Never** stores anything unless you pass `--persist`.
- Uses only **local-only** reflection endpoints when `--self-hosted` is set.
- Encrypts optional at-rest storage with a key derived from your system
  keyring.

Third-party network calls happen only when a probe *has to* hit a public
echo service (e.g. IP-echo, STUN). Every probe documents its outbound endpoints,
and `tracezero scan --list-endpoints` prints them before any traffic is sent.

## Hardening checklist for operators

If you run TraceZero on a machine you care about:

1. Set `TRACEZERO_HOME=/run/user/$UID/tracezero/` (tmpfs) so history is wiped on reboot.
2. Run `tracezero scan --self-hosted` pointed at your own reflection server.
3. Store the DuckDB file with `chmod 600` inside an encrypted volume.
4. Rotate profiles (`--profile`) between engagements to prevent your own
   correlator from linking your past and present sessions.
