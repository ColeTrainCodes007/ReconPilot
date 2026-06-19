# ReconPilot

> A modular Python CLI that automates the **reconnaissance** phase of an
> authorized penetration test: passive OSINT, active scanning, and clean
> reporting — built with an authorization-first design.

![ReconPilot demo](docs/demo.png)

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

## Features

- **Passive OSINT** — Certificate Transparency subdomain enum (crt.sh), DNS
  records (A/AAAA/MX/TXT/NS), WHOIS, and optional Shodan enrichment.
- **Active recon** — forward/reverse DNS, async TCP connect port scanning,
  banner grabbing, and HTTP technology fingerprinting.
- **Authorization-first** — scope is validated before any active module runs;
  out-of-scope targets abort with a non-zero exit code.
- **Clean reports** — timestamped JSON and a self-contained, dark-theme HTML
  report built for screenshots.
- **Full pipeline** — `full` chains passive → active, feeding discovered
  subdomains into the active phase, then writes reports.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Requires Python 3.11+. Port scanning uses raw asyncio sockets — no nmap needed.

## Quickstart

```bash
# Declare what YOU are authorized to test (gitignored — never shared)
cp scope.yaml.example scope.yaml   # then edit in your authorized targets

python main.py --help                # usage + disclaimer
python main.py passive <your-target> # OSINT only
python main.py active  <your-target> # scope-enforced active scan
python main.py full    <your-target> # passive + active + report
```

### Usage examples

```bash
# Passive OSINT, write JSON + HTML reports
python main.py passive example.com --report

# Active scan of specific ports, quiet mode, JSON only
python main.py active 10.0.0.5 --ports 22,80,443 --quiet --format json

# Active scan of the top 50 most common ports
python main.py active example.com --top 50 --report

# Full pipeline: OSINT, scan target + discovered subdomains, write reports
python main.py full example.com --output-dir ./reports
```

Key flags: `--ports` / `--top`, `--timeout`, `--concurrency`, `--max-hosts`,
`--report` / `--no-report`, `--format json,html`, `--output-dir`,
`--quiet` / `--verbose`.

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

Every module exposes a single `run(target, config) -> list[Result]` interface,
so the orchestrator treats them uniformly and new modules drop in without
touching core.

```
reconpilot/
├── core/
│   ├── config.py        # load/validate scope.yaml + runtime settings
│   ├── scope.py         # authorization enforcement (domains + CIDR)
│   ├── orchestrator.py  # chains passive/active/full, manages concurrency
│   ├── results.py       # normalized Result data model
│   └── display.py       # rich-table terminal rendering
├── modules/
│   ├── passive/         # crtsh, dns_recon, whois, shodan
│   ├── active/          # resolver, portscan, banner, httptech
│   └── report/          # json_out, html_out + jinja2 template
├── tests/               # scope, results, parsers
├── scripts/make_demo.py # regenerates docs/demo.svg from a live run
├── scope.yaml.example   # copy to scope.yaml (gitignored)
└── main.py              # Typer CLI entry point
```

| Module | Phase | Role |
|--------|-------|------|
| `crtsh` | passive | CT-log subdomain enumeration |
| `dns_recon` | passive | A/AAAA/MX/TXT/NS records |
| `whois` | passive | registrar, dates, name servers |
| `shodan` | passive | optional enrichment (needs `SHODAN_API_KEY`) |
| `resolver` | active | forward + reverse DNS |
| `portscan` | active | async TCP connect scan |
| `banner` | active | service/banner fingerprinting |
| `httptech` | active | HTTP header/framework detection |
| `json_out` / `html_out` | report | JSON + HTML output |

## Testing

```bash
python -m pytest
```

Covers scope enforcement, result normalization, and the port/crt.sh parsers.

## License

MIT — see [LICENSE](LICENSE).
