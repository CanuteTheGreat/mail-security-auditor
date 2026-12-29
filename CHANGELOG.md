# Changelog

All notable changes. Versions are git tags; each tag has a Forgejo release with checksums.

## 2.1.0 - 2026-12-29

- Command-line standard of the Errant free tools (docs/CLI-STANDARD.md): `--help` is at most 80 columns, groups the options (Target, Checks, Output, Failing, Network), shows examples and one exit-code table; no abbreviations (`--fail` is now an error, not a guess for `--fail-on`); a typo in a flag or a choice says `did you mean ...?`; every error is `mail-security-auditor: error: <what> (<what to do>)` on stderr, an unexpected one exits 3 without a traceback; no arguments prints the help on stderr and exits 2.
- New `--timeout SECONDS` (default 4, as before): the time one DNS query may take; the MTA-STS and BIMI HTTPS fetches get twice that and each SMTP connection three times that (the same factors as before). 0, negative and non-numbers are usage errors.
- `--fail-on` is unchanged (`high|medium|low|never`, default `medium`, no older values). No resolver reachable still exits 3, now as one `error:` line that says what to do; a `--html` path that cannot be written is also one `error:` line (exit 3, as before).
- Download name is the command name: `mail-security-auditor.py`.

## 2.0.0 - 2026-11-23

- Shared CLI contract across the Errant Solutions tools ([docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)): exit 0 clean, 1 findings, 2 usage/input error, 3 unexpected runtime error (an uncaught exception used to be a traceback with exit 1). This tool only ever documented 0, 1 and 2, so there are no legacy codes; 3 is new (unexpected error, or no DNS resolver reachable).
- New `--quiet` / `-q`: no stdout, exit code only (errors stay on stderr).
- **Changed (breaking for `--json` consumers):** `--json` now prints one object `{"schema_version": 1, "tool", "version", "exit_code", "results": [...]}`; the previous top-level list is now the `results` value, unchanged. Major version bump for that reason.
- The JSON Schema of the `--json` output is in `schema/`; contract tests (exit codes, JSON against the schema, quiet, stderr) run on every push, and the push trigger now covers every branch.

## 1.2.1 - 2026-10-19

- HTML report: a clean domain's "None found" line is shown in green, no longer in red like a finding.

## 1.2.0 - 2026-10-16

- **SPF 10-DNS-lookup limit** (RFC 7208 4.6.4): every include/a/mx/ptr/exists/redirect is counted across the
  whole include tree; over 10 is HIGH (receivers return permerror), 9-10 is LOW. Also void lookups (> 2),
  includes/redirects without an SPF record, include loops, mx terms with > 10 hosts, ptr and macros. The
  JSON carries the lookup count and the include tree.
- **MTA-STS**: TXT record, the HTTPS policy (version, mode, max_age, certificate verified) and MX coverage.
- **TLS-RPT** and **BIMI** (enforcing DMARC, https SVG logo that loads, VMC note).
- DMARC: `sp=`, `adkim`/`aspf` values, and rua/ruf addresses in other domains must be authorized via
  `<domain>._report._dmarc.<other>` (RFC 7489 7.1).
- DKIM RSA key size (< 1024 HIGH, < 2048 LOW) and revoked keys.
- `--smtp`: STARTTLS, certificate validity and TLS version on each MX.
- **Exit code now gates on severity** (`--fail-on`, default `medium`) instead of "3 or more issues":
  `p=none` with no rua used to exit 0. Every finding has a severity in the JSON and text report.
- Installable as a package: `pipx install git+https://git.canutethegreat.com/CanuteTheGreat/mail-security-auditor.git`
  puts a `mail-security-auditor` command on PATH (pyproject.toml, MIT license metadata).
- `--version` flag.
- Exit codes follow the shared convention: 0 = clean, 1 = findings at/above the gate, 2 = error or bad usage.
- Every tag now publishes a Forgejo release with this changelog, the wheel, the sdist and SHA256SUMS.
- CI installs the package with pip in a clean venv and checks `--version`/`--help` on every push.

## 1.1.0 - 2026-10-16

- Fix SPF/MX parsing bugs, add --resolver, skip dead resolvers, add CI tests

## 1.0.0 - 2026-09-30

- First public release.
