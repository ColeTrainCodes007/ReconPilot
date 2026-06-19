# ReconPilot

> A modular Python CLI that automates the **reconnaissance** phase of an
> authorized penetration test: passive OSINT, active scanning, and clean
> reporting — built with an authorization-first design.

---

## ⚠️ Authorization & Ethics

**Only run ReconPilot against assets you own or have explicit written
permission to test. Unauthorized scanning may be illegal.**

ReconPilot enforces this as a first-class feature. Every **active** module
validates its target against `scope.yaml` and refuses to run against anything
not explicitly listed. Passive (OSINT) modules don't touch the target, but the
tool still logs which target was queried. This is reconnaissance only — there
is no exploitation, payload delivery, or post-recon tooling by design.

---

## Status

Built phase by phase against `reconpilot-build-plan.md`:

- [x] **Phase 0 — Scaffold**: package structure, config + scope enforcement,
      `Result` model, Typer CLI with disclaimer.
- [ ] Phase 1 — Passive recon (crt.sh, DNS, whois, optional Shodan)
- [ ] Phase 2 — Active recon (resolver, port scan, banner, HTTP tech)
- [ ] Phase 3 — Reporting (JSON + HTML)
- [ ] Phase 4 — Orchestration & polish

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Quickstart

```bash
# Define what YOU are authorized to test (this file is gitignored, never shared)
cp scope.yaml.example scope.yaml   # then edit in your authorized targets

python main.py --help                # usage + disclaimer
python main.py passive <your-target> # OSINT (Phase 1)
python main.py active  <your-target> # scope-enforced scan (Phase 2)
python main.py full    <your-target> # full pipeline + report (Phase 4)
```

## Scope enforcement (`scope.yaml`)

ReconPilot ships **no** targets. You copy `scope.yaml.example` to `scope.yaml`
and declare your own authorized scope. The real `scope.yaml` is gitignored so an
engagement's scope never leaks into the repo.

```yaml
authorized_targets:
  - example.com         # a domain (matches it and its subdomains)
  - "203.0.113.0/24"    # a CIDR network
engagement:
  name: "Your engagement name"
  authorized_by: "Who authorized this"
  date: "YYYY-MM-DD"
```

Targets may be domains (matched exactly or as parent of a subdomain), single
IPs, or networks in CIDR notation. An active run against anything outside this
list aborts with a clear message and a non-zero exit code.

## Architecture

_(Full module map + demo screenshot land in Phase 4.)_

## License

MIT — see [LICENSE](LICENSE).
