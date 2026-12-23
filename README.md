# PyNetworkIntel

Discover what's on your network, map how it's connected, and triage vulnerabilities — a pure-Python wrapper around `nmap`, SSH config grabs, rule checks, and live NVD lookups.

<!-- badges:start -->
[![PyPI Version](https://img.shields.io/pypi/v/pynetworkintel?logo=pypi&logoColor=white)](https://pypi.org/project/pynetworkintel/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/pynetworkintel?label=downloads%2Fmonth&logo=pypi&logoColor=white)](https://pypistats.org/packages/pynetworkintel)
[![Python Versions](https://img.shields.io/pypi/pyversions/pynetworkintel?logo=python&logoColor=white)](https://pypi.org/project/pynetworkintel/)
[![License](https://img.shields.io/github/license/Mullassery/PyNetworkIntel)](https://github.com/Mullassery/PyNetworkIntel/blob/main/LICENSE)

[![CI](https://github.com/Mullassery/PyNetworkIntel/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Mullassery/PyNetworkIntel/actions/workflows/tests.yml)

[![GitHub Stars](https://img.shields.io/github/stars/Mullassery/PyNetworkIntel?style=social)](https://github.com/Mullassery/PyNetworkIntel/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/Mullassery/PyNetworkIntel?style=social)](https://github.com/Mullassery/PyNetworkIntel/forks)
[![Last Commit](https://img.shields.io/github/last-commit/Mullassery/PyNetworkIntel)](https://github.com/Mullassery/PyNetworkIntel/commits/main)
[![Open Issues](https://img.shields.io/github/issues/Mullassery/PyNetworkIntel)](https://github.com/Mullassery/PyNetworkIntel/issues)
<!-- badges:end -->

> **Before you scan anything:** this tool actively probes network hosts. Only
> scan networks and devices you own or have explicit written permission to test.
> Unauthorized scanning may be illegal in your jurisdiction. `scan`/`analyze`
> refuse to run without `--i-am-authorized`, `PYNETWORKINTEL_I_AM_AUTHORIZED=1`,
> or an interactive confirmation.

> **Not to be confused with [PyAPICheck](../PyAPICheck):** PyNetworkIntel maps devices, services, and vulnerabilities on a network; PyAPICheck focuses on API security and policy.

## Which project do I need?

Part of the Mullassery open-source family. These tools have similar names — here is the short version of who does what:

| If you need to… | Use |
| --- | --- |
| Build a repository's dependency graph and match it against vulnerability advisories (Python, Rust, Node, containers) | [PyDeepMesh](../PyDeepMesh) |
| Understand *why* a Python dependency exists, who added it, and whether it is actually used | [PyDependencyCheck](../PyDependencyCheck) |
| Statically analyze a **dbt** project (risky tests, test blast radius, cost) | [PyDBTGuard](../PyDBTGuard) |
| Statically analyze **Apache Beam / Dataflow** pipelines (cost, hot keys, reliability) | [PyBeamGuard](../PyBeamGuard) |
| Validate **Airflow** DAGs and dbt runs | [PyAirflowTester](../PyAirflowTester) |
| Simulate cascading-failure **blast radius** across infrastructure, data pipelines, and AI systems | [PyBlastRadius](../PyBlastRadius) |
| Check the **quality of the data itself** at runtime (schema, drift, anomalies) | [StatGuardian](../StatGuardian) |
| Discover **devices, services, and vulnerabilities on a network** | [PyNetworkIntel](../PyNetworkIntel) |
| Discover and score **API security** risk (real traffic, agent/MCP, Cedar policy) | [PyAPICheck](../PyAPICheck) |
| Trace and root-cause **AI agent** failures | [PyAgentHound](../PyAgentHound) |
| Diagnose **RAG retrieval** failures | [PyVectorHound](../PyVectorHound) |
| Orchestrate **local, dependency-aware tasks** (DAG scheduler + content-addressed cache) | [PyTaskWireCheck](../PyTaskWireCheck) |

[Browse all projects →](../Mullassery-profile)

## What it is

PyNetworkIntel is a CLI and library that runs `nmap -sV` against a target, parses
the results into devices and services, optionally grabs configuration files from
reachable devices over SSH, checks discovered services against rule-based checks
and the NVD CVE database, and derives a subnet/gateway topology graph from the
results. An optional `--summarize` step produces a plain-English findings summary
via the Anthropic API.

It is pure Python with no bundled Rust engine, no trained ML models, and no
cloud-hosted service. Beyond `nmap`, SSH, NVD, and (only if you opt in) Anthropic,
it makes no hidden network calls.

## NetBox export

Generate CSVs accepted by NetBox's device/prefix import UI (Apache-2.0 source
of truth), using the site/type/role slugs you already maintain:

```python
from pynetworkintel import NetBoxCsvExporter

exporter = NetBoxCsvExporter(site="lab", device_type="server", device_role="edge")
open("devices.csv", "w").write(exporter.devices_csv(scan_result))
open("prefixes.csv", "w").write(exporter.prefixes_csv(scan_result))
```

No NetBox token or embedded Django is required; this is an import artifact, not
an automatic write. Review it before importing.

## Verified findings with Nuclei (optional)

Nmap tells you which services are exposed; it does not prove whether a
template-detectable vulnerability is present. The optional Nuclei adapter
runs the standalone MIT-licensed [Nuclei](https://github.com/projectdiscovery/nuclei)
binary against HTTP(S) services discovered by your scan and maps JSONL output
into normal `SecurityFinding` records (severity, CVE, CVSS, matched URL and
template evidence).

```bash
pip install projectdiscovery-nuclei  # or install the Go binary directly
pynetworkintel analyze 192.168.1.0/24 --nuclei --i-am-authorized
```

```python
from pynetworkintel import NucleiScanner, Scanner

result = Scanner().scan("192.168.1.0/24", grab_configs=False)
findings = NucleiScanner().scan_scan_result(result)
```

Nuclei is an external process and is never vendored or forked. Install it
only on networks you are authorized to test.

## Features / Highlights

- **Device discovery** — `nmap -sV`-based host/port/service discovery
  (`pynetworkintel.discovery`).
- **Topology mapping** — a real nodes/edges graph, not a flat list: devices are
  grouped into inferred subnets with gateway-style edges derived from IP
  addressing (`pynetworkintel.topology`); export to GraphML or d3-json.
- **Vulnerability detection** — config-based rule checks (weak SSH settings,
  telnet exposure, etc.) plus live NVD CVE lookups by service/version
  (`pynetworkintel.analysis`).
- **Optional SSH config grabbing** — pulls `sshd_config`, firewall rules, and
  similar from devices you have credentials for, concurrently across hosts.
- **Change tracking** — detects new/removed devices across scans, backed by a
  local SQLite/SQLAlchemy history (`pynetworkintel.changes`, `pynetworkintel.db`).
- **Reports & alerts** — Markdown/JSON reports and chat-webhook/email/generic
  webhook alert channels (`pynetworkintel.reporting`, `pynetworkintel.alerts`).
- **Optional AI summary** — a plain-English findings summary via the Anthropic
  API, only when `--summarize` / `summarize=True` is used.
- **Python-API extensions** — cloud (AWS/Azure/GCP), Kubernetes, IoT/OT,
  statistical baselines (`pynetworkintel.baselines`), and DevOps/IaC static
  scanning. Regression-tested with mocked SDKs (94–100% coverage), but not
  wired into the CLI — see [Module status](#module-status).

## Who it's for / Use cases

- **A one-off network inventory** — `pynetworkintel scan <subnet>` for "what's
  actually on this network right now," with a real topology graph.
- **Recurring drift/change detection** — repeated scans against the same SQLite
  history to catch new/removed devices between runs.
- **Pairing discovery with vulnerability triage** — `analyze` cross-checks
  discovered services against config rules and live NVD CVEs in one pass.
- **Homelab, lab, and small-office operators** who want a structured,
  versioned, CVE-annotated, graphable asset inventory instead of scrollback text.

## What it is not

- **Not a replacement for `nmap`.** Its discovery step *is* an `nmap -sV`
  subprocess call. Raw nmap is lighter-weight if all you want is "what's
  listening where."
- **Not an enterprise platform.** Multitenancy, HA, auth, and a REST API
  (`enterprise`) and a conversational architecture advisor (`architect`) are
  **not shipped** — excluded from the package entirely.
- **SARIF and PAIF output** — `pynetworkintel analyze ... --output sarif`
  emits SARIF 2.1.0 for GitHub code scanning/SARIF viewers, one result per
  finding; `--output paif` emits PAIF 1.0 for the Data Pipeline Reliability &
  Quality family (see Usage).
- **CVE data is cached, not bundled.** NVD lookups are live REST calls written
  to a local cache (default `~/.pynetworkintel/cve_cache.json`, TTL via
  `PYNETWORKINTEL_CVE_CACHE_TTL`). Set `PYNETWORKINTEL_OFFLINE=1` to forbid
  network calls; uncached services are skipped rather than failing the scan.
  The optional summary is still a live Anthropic call.
- **Not benchmarked.** There is no committed benchmark script or results file,
  so no throughput/latency numbers are claimed here.
- **Not uniformly hardened.** Several core modules (CLI, dashboard,
  reporting) have thin test coverage (see [Module status](#module-status)).
  The extensions are well covered by mocked-SDK tests but have not been run
  against live cloud accounts, clusters or OT devices in CI.

## Project status

**Beta (v1.10.0).** The core discovery → analysis → topology → reporting path is
implemented and tested. The `cloud`, `kubernetes`, `iot`, `baselines`, and
`devops` extensions ship as Python APIs with mocked-SDK regression tests
(`pynetworkintel.ml` remains as a deprecated alias of `baselines`). `enterprise` and `architect` are excluded
from the distributed package. See [docs/internal/ROADMAP_HONEST.md](docs/internal/ROADMAP_HONEST.md) for the
current honest status and [CLAUDE.md](CLAUDE.md) for an accurate architecture
description.

## What is tested

**Well**: automated tests run the real code, including failures, against the real database or service it needs. **Partly**: only some paths are tested, or a local stand-in replaces the outside service. **No**: no automated test runs it. Try anything not marked **Well** with your own setup before you rely on it.

| Area | Tested | How | Not tested |
|---|---|---|---|
| Topology, rules, CVE matching, database | **Well** | Python tests | No known gap |
| Reports, SARIF, comparison of scans | **Well** | Python tests | No known gap |
| Finding devices with nmap | **Partly** | Saved nmap output | A real network |
| Cloud and Kubernetes | **Partly** | The real libraries, with stand-in replies | Real accounts and clusters |
| IoT, compliance, SIEM | **Partly** | Unit tests | Real devices and systems |
| Alerts, scheduler, SSH, model summary | **Partly** | A small part of the code | Sending real alerts, long runs |

Last checked: 2026-12-23.

## Installation

```bash
pip install pynetworkintel
```

The `nmap` binary must be installed separately and on `PATH` (the package wraps
it via `subprocess`). Without it, discovery returns no results, but the rest of
the API still works.

Optional extras for the lighter-tested cloud/Kubernetes asset-discovery modules:

```bash
pip install "pynetworkintel[cloud]"       # boto3, azure-mgmt-*, google-cloud-*
pip install "pynetworkintel[kubernetes]"  # kubernetes python client
```

## Quick start

```bash
pip install pynetworkintel
# nmap must also be installed and on PATH (brew install nmap / apt install nmap / etc.)

pynetworkintel scan 192.168.1.0/24
# -> prompts to confirm you're authorized to scan this target, then runs
```

```python
from pynetworkintel import Scanner

scanner = Scanner()  # no SSH by default
result = scanner.scan("192.168.1.0/24")

for device in result.devices:
    print(f"{device.ip} ({device.hostname or 'unknown'})")
    for service in device.services:
        print(f"  - {service.name} {service.version or ''} on port {service.port}")

print(result.topology().to_dict())  # subnet groupings + inferred gateway edges
```

## Usage

CLI:

```bash
# Scan a subnet (prompts for scan authorization the first time)
pynetworkintel scan 192.168.1.0/24

# Grab SSH config from reachable devices (explicit --ssh-user required)
pynetworkintel scan 192.168.1.0/24 --ssh-user admin --ssh-key ~/.ssh/id_rsa

# Non-interactive / CI use: skip the confirmation prompt explicitly
pynetworkintel scan 192.168.1.0/24 --i-am-authorized

# Full pipeline: scan + vulnerability analysis + AI summary
pynetworkintel analyze 192.168.1.0/24 --summarize

# JSON output (devices, findings, and the topology graph)
pynetworkintel scan 192.168.1.0/24 --output json

# Save results to a file
pynetworkintel analyze 192.168.1.0/24 --output-file results.json

# Findings as PAIF 1.0 for the pipeline family's merged report; name hosts
# the way other tools know them so their findings line up
pynetworkintel analyze 10.0.0.0/24 --i-am-authorized --output paif \
  --output-file network.paif.json --same-as 10.0.0.5=postgres.instance:warehouse
```

With `--output paif` every finding becomes a PAIF finding on `host:<ip>`
(`NETINTEL.CVE`, `NETINTEL.CONFIGURATION.<RULE>`, `NETINTEL.EXPOSURE.<NAME>`),
and services whose CVEs could not be looked up (NVD unreachable, or offline
without a cache entry) are reported as `NETINTEL.CVE.NOT_CHECKED` instead of
looking clean. Exit codes: 0 ok, 1 a finding at `--fail-on` (default `high`),
2 bad input. Status messages go to stderr, so `--output json|sarif|paif`
on stdout can be piped.

SSH passwords are **never** accepted as a CLI flag. Use `--ssh-key` or set
`PYNETWORKINTEL_SSH_PASSWORD` in the environment.

Python pipeline API:

```python
from pynetworkintel import Pipeline

pipeline = Pipeline(
    ssh_username="admin",       # optional; omit to skip SSH config grabbing
    ssh_key_path="~/.ssh/id_rsa",
)
result = pipeline.run("192.168.1.0/24", summarize=False)

print(result["summary"])   # counts: devices, findings by severity, subnets
print(result["topology"])  # {"nodes": [...], "edges": [...], "subnets": [...]}
for finding in result["findings"]:
    print(finding["severity"], finding["title"])
```

## Module status

Being direct about what is tested vs. real-but-lighter-tested vs. not shipped:

| Module | Status | Notes |
|---|---|---|
| `models`, `topology`, `topology_export`, `analysis/cve`, `analysis/rules`, `db`, `config` | **Core, well-tested** | 83–100% line coverage (`pytest --cov`); primary meaningful coverage lives here. |
| `discovery/scanner` | **Core, tested** | ~64% coverage; XML parsing, target validation, per-record error isolation covered. |
| `core`, `discovery/ssh_config`, `analysis/llm` | **Core, partially tested** | 34–48% coverage; security-relevant paths covered by `tests/test_security.py`. |
| `cli`, `dashboard`, `scheduler`, `alerts`, `changes`, `reporting` | **Core, thin coverage** | 10–52% coverage; `reporting.py` is ~10%. |
| `cloud`, `kubernetes`, `iot`, `baselines`, `devops` | Shipped, Python API only | 94–100% coverage with mocked SDKs; `tests/test_cloud_real_sdks.py` and `tests/test_kubernetes_real_models.py` check against the real SDK object models when the `cloud`/`kubernetes` extras are installed. Not exercised against live accounts, clusters or devices. Not used by the CLI. |
| `ml` | Deprecated alias | Re-exports `baselines` with a `DeprecationWarning`. The baselines are `statistics`-based (z-scores, profiles, rate estimates), not trained models — hence the rename. |
| `enterprise`, `architect` | **Not shipped** | Excluded from the package in `pyproject.toml`; enterprise-platform scope, unrelated to network discovery. |

## Security

- **Scan authorization is required** — `--i-am-authorized`,
  `PYNETWORKINTEL_I_AM_AUTHORIZED=1`, or interactive confirmation.
- **No default SSH user** — `--ssh-user` must be passed explicitly.
- **No `--ssh-password` flag** — use `--ssh-key` or the
  `PYNETWORKINTEL_SSH_PASSWORD` environment variable.
- **SSH passwords are never persisted to disk** — the config file
  (`~/.pynetworkintel/config.yaml`) is chmod'd `0600`.
- **SSH host key verification** uses `paramiko.WarningPolicy`.
- **Scan targets are validated** before reaching the `nmap` argv.

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Documentation

- [docs/DASHBOARD.md](docs/DASHBOARD.md) — the live terminal stats viewer
  (`--dashboard`).
- [CLAUDE.md](CLAUDE.md) — accurate architecture description for engineers
  working on the codebase.
- [docs/internal/ROADMAP_HONEST.md](docs/internal/ROADMAP_HONEST.md) — current honest status and technical
  debt with file:line specifics.
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md),
  [SECURITY.md](SECURITY.md).

`docs/ARCHITECTURE.md`, `docs/PRODUCT_VISION.md`, and `docs/ROADMAP.md` are
stale/placeholder documents from earlier planning, each carrying an in-file
banner saying so — refer to `CLAUDE.md` and `docs/internal/ROADMAP_HONEST.md` instead.

## Known issues and deferred work

**Blocked / failed:**
- Live scan validation; network hardening review.

**Rejected / deferred:**
- A native scanner.

Full shipped/blocked/rejected detail: [`docs/internal/QUEUE_STATUS.md`](docs/internal/QUEUE_STATUS.md).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Development
workflow:

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

CI (`.github/workflows/tests.yml`) runs `pytest tests/ -v` on Python 3.10/3.11/3.12
and fails the build on any test failure.

## Which family tools are here: `pynetworkintel family`

PyNetworkIntel is one of the 16 tools of the Data Pipeline Reliability & Quality family, which hand
findings to each other as PAIF 1.0 files ([who owns what](https://github.com/Mullassery/PyTaskWireCheck/blob/main/docs/family/ownership.md)).
`pynetworkintel family` shows, from what is on this machine:

- which of the other tools are installed (in this Python environment, or on `PATH`), their
  versions and what each one covers; a tool found on `PATH` that cannot run is reported as
  broken, with the reason;
- which pipeline phases none of the installed tools covers, and which tool would;
- each tool's newest report in the findings inbox (`PAIF_OUTPUT_DIR`, or `--inbox DIR`):
  when it ran, which command, and how many findings of each severity.

```bash
pynetworkintel family              # readable report
pynetworkintel family --json       # family-report/1 JSON
pynetworkintel family --no-probe   # do not run '<tool> --version' on the tools found
```

It exits 0, or 2 when `--inbox` names a directory that does not exist. Every PAIF report PyNetworkIntel writes carries the
same view, without running anything, under `provenance.family`; `PAIF_FAMILY=0` leaves it
out.

## License

This project is licensed under the [Apache License 2.0](LICENSE).
