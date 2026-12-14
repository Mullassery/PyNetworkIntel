# Changelog

All notable changes to this project are documented in this file, in the
style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Entries below `[Unreleased]` for versions prior to this file's creation
(2026-09) are reconstructed only from git tag dates and their tag commit
messages - they are not a full feature-by-feature history, since no
changelog was kept at the time. Nothing here is fabricated beyond what the
git history itself verifies.

## [Unreleased]

### Fixed
- Status and error messages are printed unwrapped and literally: a long path in an error
  (`--nuclei: '...' was not found`) no longer breaks across lines when output is not a
  terminal, and text in square brackets is no longer read as console markup.

## [1.10.0] - 2026-12-14

### Added
- `pynetworkintel family [--json] [--inbox DIR] [--no-probe]`: which tools of the Data Pipeline
  Reliability & Quality family are installed (versions, what each covers, and any found on
  `PATH` that cannot run), which pipeline phases none of them covers, and each tool's newest
  report in the findings inbox. Every PAIF report carries the same view under
  `provenance.family` (`PAIF_FAMILY=0` leaves it out).
- The wheel ships `pynetworkintel/_family.json` (setuptools package data).
- `scan` and `analyze --output paif` on `host:<ip>` (`NETINTEL.CVE`, `NETINTEL.CONFIGURATION.*`,
  `NETINTEL.EXPOSURE.*`), `--same-as HOST=ID`, `--fail-on`. Services whose CVEs were not looked
  up are `NETINTEL.CVE.NOT_CHECKED`, never a clean result. Part of the Data Pipeline Reliability & Quality family: findings are written as PAIF 1.0, the family's shared format, and with `PAIF_OUTPUT_DIR` set a copy goes to the family's inbox, where PyTaskWireCheck merges them.
- `kubernetes.RBACAnalyzer.find_overprivileged_service_accounts()` is implemented (it was
  a stub returning `[]`): service accounts bound to high/critical Roles or ClusterRoles,
  with a `min_risk_level` threshold.
- All `kubernetes/` classes take `config_path`, `context` and `api_client`, and fall back
  to in-cluster service-account config when no kubeconfig is available.
- `iot` extra (`paho-mqtt`): `discover_mqtt_brokers` reports `anonymous_access`,
  `connack_code` and `broker_version` per broker.
- `iot.ProtocolAnalyzer` knows DNP3 and EtherNet/IP; analyzers accept `IoTDevice`
  objects from discovery as well as dicts.
- `cloud.AWSDiscovery` keys are optional (profile, session token, injected `session`, or
  boto3's default chain), regions default to those enabled on the account, and
  `cloud.AzureDiscovery` / `GCPDiscovery` accept ready credentials and fall back to
  `DefaultAzureCredential` / Application Default Credentials.
- `cloud.CloudCorrelationEngine.add_resource(cloud, resource)` accepts discovery
  dataclasses and links resources sharing a VPC, network or resource group, so
  `detect_resource_clusters` returns clusters.

### Fixed
- A release with no PyPI publishing method configured (no `PYPI_API_TOKEN` secret, no trusted
  publisher) now fails, saying what is missing. Before, it passed green with nothing on PyPI.
- `pynetworkintel scan` crashed with `TypeError` on every target. Nuclei verification now runs
  after the scan; a missing nuclei binary exits 2 before scanning.
- A scan that could not run (nmap missing, failed, timed out, bad target) reported an empty
  network and exited 0, and the scheduler marked every device gone. It now raises `ScanError`:
  the CLI exits 2 with the cause and the scheduler raises its scan-failure alert.
- A failed NVD request was cached as "no CVEs"; it is now an error, not cached, and reported.
- Firewall rules never matched real `iptables-save` / `iptables -L` output, and the database rule
  checked the source port. Both formats match now.
- `analyze --output sarif` was rejected and `scan --output sarif` printed text; both write SARIF.
  Progress goes to stderr, so piped `--output json` is valid JSON.
- `cloud.AWSDiscovery` built a session from the supplied keys but made every call through
  boto3's default session, so it scanned whatever account the environment pointed at.
  `describe_*` calls now paginate (only the first page was read), resources are not
  duplicated on repeat discovery, and legacy S3 location `EU` maps to `eu-west-1`.
- `cloud.GCPDiscovery` imported `google.cloud.sql_v1`, which no supported package
  provides, so with the `cloud` extra installed it still reported "not installed" and
  found nothing. Cloud SQL is now read from the Cloud SQL Admin REST API (paginated).
  Compute, firewall and network fields used the wrong proto names (`network_ip`,
  `i_p_protocol`, `ipv4_range`) and raised for every object, and aggregated instance
  listings stopped after one page. `credentials_path` no longer sets
  `GOOGLE_APPLICATION_CREDENTIALS` for the whole process.
- `cloud.AzureDiscovery` reported every resource as `"active"` (now the provisioning or
  server state) and parsed lowercase `resourcegroups` IDs as `"unknown"`.
- `cloud.CloudCorrelationEngine` merged unrelated hosts across clouds that shared a
  private IP, merged different same-named resources within one cloud, listed cluster IPs
  twice, and raised `KeyError` for clouds other than AWS/Azure/GCP.
- `cloud.CloudCredentialManager` wrote secrets with the process umask before tightening
  them to 0600, left the directory world-readable, and treated a corrupt credentials file
  as empty, so the next store erased every other profile. Writes are now atomic and 0600
  from creation, the directory is 0700, and corrupt files raise `CredentialStoreError`.
- `kubernetes.RBACAnalyzer`, `NetworkPolicyAnalyzer` and `ContainerSecurityAnalyzer` never
  loaded a kubeconfig, so against a real cluster they returned `[]` unless a
  `KubernetesDiscovery` had already loaded the global config in the same process.
- `kubernetes.NetworkPolicyAnalyzer` read `rule.from_`/`ip_block.except_`; the client's
  fields are `_from`/`_except`, so every policy with ingress rules raised and the analyzer
  returned `[]`. Permissiveness now follows Kubernetes semantics: default-deny policies
  (a policy type with no rules) were reported as "allows all", while empty-peer rules and
  `0.0.0.0/0` ipBlocks, which really do allow everything, were not. Unset `policyTypes`
  default as the API does; selectors with only `matchExpressions` no longer count as
  "all pods"; skipped `kube-*` namespaces no longer inflate coverage.
- `kubernetes.ContainerSecurityAnalyzer`: pod-level `runAsUser`/`runAsNonRoot` were
  ignored, init containers were skipped, "writable root filesystem" was scored as
  running as root, `registry:5000/app` counted as tagged, and the summary listed pods five
  times and reported pods-with-issues as pods analyzed.
- `kubernetes.RBACAnalyzer`: missing `apiGroups` scored as a wildcard; critical roles were
  left out of `high_risk_roles`; `system:authenticated` and `cluster-admin` bindings are
  now high risk; recommendation order is deterministic.
- `kubernetes.KubernetesDiscovery`: `load_balancer_ip` held `loadBalancerSourceRanges`;
  it is now `load_balancer_ingress` (status IPs/hostnames) plus
  `load_balancer_source_ranges`. Deployments list every container image, and repeated
  discovery no longer duplicates resources.
- `iot.IoTVulnerabilityAnalyzer` risk could never exceed 15 on a scale whose levels start
  at 30, so every device was "low" (unauthenticated Modbus included). Risk is now the
  worst finding's CVSS x 10 plus 5 per further finding, with CVSS-aligned bands. MQTT and
  HTTP checks read the keys discovery actually sets, anonymous MQTT brokers are critical,
  vendor default-credential matching normalises "D-Link"/"TP Link", and the firmware age
  check is labelled `basis: heuristic` (medium) with a configurable `min_firmware`.
- `iot.IoTDeviceDiscovery`: industrial protocol labels ("S7comm (Siemens)") never matched
  the protocol analyzer; 44818 was labelled EtherCAT (it is EtherNet/IP); mDNS (UDP) was
  TCP-probed; gateways produced one duplicate-id device per port; the MQTT probe leaked a
  network-loop thread and connection per broker and always returned `None`; invalid ranges
  were probed as if they were addresses, and large ranges were truncated silently. Probes
  now run concurrently (`max_workers`, default 64) instead of one 1 s timeout at a time.
- `ProtocolAnalyzer.analyze_protocol_usage` counted unknown protocols as critical; they
  are now tallied under `unknown`.
- `devops.CICDPipelineScanner`: three regexes had alternation-precedence bugs. Any line
  containing "log" or "print" (`docker login`, `CHANGELOG`) was reported as a secret leak,
  `@master` matched anywhere, and GitLab artifact checks only read the `artifacts:` line.
  Unpinned actions now means "not a full commit SHA" (tags like `@v4` count) and lists
  the actions. Workflow injection covers GitHub's full untrusted-context list, not only
  `pull_request.title`. Jenkins' `credentials('id')` environment helper is recognised as a
  binding, and `${params.X}`/branch values in Groovy-interpolated `sh` steps are flagged.
- `devops.CICDPipelineScanner.detect_supply_chain_risks`: a package was "trusted" only if
  its name contained "official", "verified" or "signed". It now reports unpinned
  dependencies (`unpinned_dependency`), images outside Docker Hub official/known vendor
  registries, and images not pinned by digest (`unpinned_image`).
- `devops.ComplianceMapper.generate_compliance_report` raised `KeyError` for any CIS match
  (`needs_action` was not tallied), and "PCI-DSS"/"ISO 27001" never found their
  recommendations.
- `devops.IaCValidator`: CloudFormation YAML using `!Ref`/`!Sub`/`!GetAtt` (most real
  templates) failed to parse; RDS subnet/parameter groups and cluster members were
  reported as unencrypted databases; standalone `SecurityGroupIngress` and IPv6 `::/0`
  were missed. Kubernetes checks covered only bare Pods; Deployments, StatefulSets,
  DaemonSets, ReplicaSets, Jobs, CronJobs and init containers are now checked, and
  NetworkPolicy detection uses the parsed manifests. Terraform open-ingress detection
  reads `ingress {}` blocks and ingress `aws_security_group_rule`s (any list position,
  IPv6 too) and ignores egress; `${var}` passwords are not secrets. Compose handles
  list-form environments, long-syntax ports and bare published ports, and ignores
  `${VAR}` interpolation.
- `devops.SIEMIntegrator.get_integration_status` claimed `"connected"` without contacting
  anything; it now reports `configured`/`misconfigured`/`unsupported` with
  `verified: False` and lists missing settings. Datadog uses the v2 Logs intake and
  honours `endpoint` for non-US1 sites. Timestamps are timezone-aware UTC.
- `AnomalyDetector.get_anomalies()` always returned `[]`: detections that crossed the
  threshold were never recorded.
- `BehavioralBaseline` only counted ports/services recorded through
  `record_port_activity`/`record_service_activity`; any activity with a `port` or
  `service` now counts, once. A `datetime` `timestamp` in the activity drives the
  hour-of-day pattern.
- `PredictiveAnalyzer` projected same-day bursts as daily rates (2 findings in one scan
  became 60 within 30 days) and truncated spans to whole days. Spans under a day now
  produce no projection, and fractional days count. `record_vulnerability` takes an
  optional `timestamp` for replaying history; projections are kept in `predictions`.

### Changed
- `pynetworkintel.ml` is renamed `pynetworkintel.baselines`: it is stdlib-statistics
  baselining, not machine learning. `pynetworkintel.ml` (and `pynetworkintel.ml.anomaly`,
  `.behavioral`, `.predictive`) still import, as the same objects, with a
  `DeprecationWarning`; the alias goes in 2.0.
- `AnomalyDetector._is_suspicious_destination` uses `ipaddress`: unspecified, broadcast,
  loopback, multicast, link-local and reserved addresses are suspicious; private RFC 1918
  ranges are not (10/8 used to be flagged while 172.16/12 and 192.168/16 were not).

## [1.9.1] - 2026-12-09

### Fixed

- The 1.9.0 wheel on PyPI was built before `pynetworkintel.integrations` was added
  to the packaged modules, so `import pynetworkintel` failed with
  `ModuleNotFoundError`. 1.9.1 is the same code with that subpackage included.

## [1.8.0] - 2026-10-19

### Added
- CLI flags `--offline`, `--cve-cache PATH`, and `--cve-cache-ttl SECONDS` on
  `analyze`, exposing the existing offline/cache behavior without env vars.

## [1.7.0] - 2026-10-19

### Added
- SARIF 2.1.0 export (`-o sarif` / `--output sarif`) for scan findings, with
  one result per finding, `network://` device URIs, CVE IDs/scores, severity
  mapping, recommendations, and business impact.
- `tests/test_sarif.py` covers rules, levels, properties, locations, and empty
  scans.

## [1.6.0] - 2026-10-19

### Added
- Persistent NVD CVE cache at `~/.pynetworkintel/cve_cache.json` (override with
  `PYNETWORKINTEL_CVE_CACHE`), TTL via `PYNETWORKINTEL_CVE_CACHE_TTL` (default
  24h). Fresh entries avoid a network request and survive process restarts.
- `CVEChecker(offline=True)` / `PYNETWORKINTEL_OFFLINE=1` skips NVD requests
  entirely; uncached services are skipped with a warning instead of failing.
- Tests cover disk-cache round trips and offline behavior without network access.

## [1.5.1] - 2026-10-17

### Fixed
- Audit remediation: security hardening, correctness fixes, and lint/CI gates.

## [1.5.0] - 2026-10-11

### Added
- `pynetworkintel.NetworkIntelligence` (and the `_mcp_tools.py` MCP handler
  layer) is no longer a hardcoded fake. Every method is now implemented
  against the SQLAlchemy scan-history database and the derived topology
  graph: `analyze_network_flow`, `detect_anomalies` (two-scan diff via
  `ChangeDetector`), `threat_correlation`, `get_asset_inventory`,
  `check_port_exposure`, `analyze_dns_records`, `get_geolocation_analysis`,
  `behavioral_profiling`, `get_threat_intelligence`,
  `remediation_recommendations`, `network_segmentation_analysis`, and
  `export_security_report`. Capabilities with no backing infrastructure
  (packet-flow `protocol_analysis`, the MCP gateway
  `start_mcp_connector`/`stop_mcp_connector`, geo/VPN lookups, PDF output)
  raise `NotImplementedError` rather than returning fabricated data. The
  `statguardian` import and `dab` subprocess were removed. See
  `docs/internal/ROADMAP_HONEST.md` section 2.1.
- `tests/test_mcp.py` - 18 tests covering every `NetworkIntelligence`
  method, the `not_implemented` error surfacing in the MCP handlers, and
  per-target change-detection scoping.
- `scheduler.py` `_detect_changes` now returns real
  `{"devices": ..., "vulnerabilities": ...}` results from `ChangeDetector`
  (previous-IP/findings scoped to the same scan `target`), and
  `_generate_alerts` raises `device_discovered` / `new_vulnerability`
  alerts from actual scan diffs.

### Fixed
- `pynetworkintel/architect/recommendation_engine.py:76`: `generate_roi_analysis`
  referenced an undefined `monthly_benefit` variable, which would raise
  `NameError` on any call where `cost_impact > 0` (flagged by
  `ruff --select F821` and documented in `docs/internal/ROADMAP_HONEST.md`). Defined
  `monthly_benefit = annual_savings / 12` before use and fixed the payback
  guard to check `monthly_benefit > 0` instead of a redundant
  `cost_impact / 12 > 0` check. Verified with a new
  `tests/test_architect_recommendation_engine.py` (3 tests covering
  positive-cost, negative-cost/savings, and zero-cost paths) plus a manual
  run confirming no crash.
- `pynetworkintel/cli.py`: 5 `E402` findings (imports placed after the
  `AUTH_ENV_VAR` module-level constant). Moved the constant below the
  import block; no behavior change, `ruff --select E402` now clean.
- `docs/DASHBOARD.md`: "See Also" section linked to a `CLI.md` file that
  does not exist anywhere in the repo. Pointed it at `README.md`'s real
  "CLI Usage" section instead.
- `pynetworkintel/__init__.py` `__version__` had drifted to `1.3.1` while
  `pyproject.toml` had moved on to `1.4.0`; corrected to `1.4.0` and
  `scripts/check-version-sync.sh` now checks both files so this can't
  silently recur.
- `Dockerfile` was broken: it tried to `COPY setup.py ...`, a file that no
  longer exists in this repo, which failed the build immediately. Now
  copies `pyproject.toml`/`README.md`/`LICENSE` and installs via
  `pip install .`.
- `docker-compose.yml` defined a custom Docker network named `host` with
  `driver: host`, which does not give the container the actual host
  network view (needed for `nmap` to see the LAN being scanned). Replaced
  with the standard `network_mode: host`.
- `scripts/update-version.sh` never updated `pynetworkintel/__init__.py`
  and had a dead `sed` command targeting a README.md "Status" line that no
  longer exists (silent no-op). This was the root cause of the
  `__version__` drift above; fixed to update `__init__.py` and the dead
  sed removed.
- `pynetworkintel/db.py` used the deprecated
  `sqlalchemy.ext.declarative.declarative_base` import (SQLAlchemy 2.0
  deprecation warning on every import); switched to
  `sqlalchemy.orm.declarative_base`.
- Removed 68 unused imports / f-strings-without-placeholders across
  `pynetworkintel/` (`ruff check --fix --select F401,F541`), verified with
  the full test suite before and after.
- `.github/workflows/tests.yml` used `actions/setup-python@v4`
  (`actionlint`-flagged as too old); bumped to `@v5`.
- Bumped `dev` extra lower bounds for `pytest` (>=9.0.3) and `black`
  (>=26.3.1) to versions that fix known CVEs (PYSEC-2026-1845,
  PYSEC-2026-2120, PYSEC-2026-2121) flagged by `pip-audit`; the previous
  bounds (`pytest<9.0`, `black<25.0`) made it impossible to install a
  patched version.
- `examples/dashboard_demo.py` hardcoded the original author's local
  absolute path (`sys.path.insert(0, '/Users/<user>/...')`),
  breaking the example for every other clone of the repo. Removed; the
  package works correctly when installed normally. Verified by running the
  script end-to-end after the fix (previously it raised `NameError`/relied
  on a path that doesn't exist on other machines).
- Removed `examples/mcp_pynetworkintel.py`: it imported
  `PerceptionEngine` from `pynetworkintel`, a class that has never existed
  in this package (confirmed: `ImportError` on import) - unmodified
  boilerplate copied from an unrelated project (its own comment said
  "Adjust import based on project" and was never adjusted). Even fixed to
  import the real `NetworkIntelligence` class instead, it would still not
  do anything real - see the fake-stub finding above.

### Added (meta)
- `.github/dependabot.yml` (pip + github-actions ecosystems, weekly).
- `pip-audit` CI job in `.github/workflows/tests.yml` (advisory/non-blocking
  for now - see that file and `docs/internal/ROADMAP_HONEST.md` for why).
- `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`,
  `.github/pull_request_template.md`.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/internal/ROADMAP_HONEST.md`, this file.
- Stale-doc banners at the top of `docs/ARCHITECTURE.md`,
  `docs/PRODUCT_VISION.md`, and `docs/ROADMAP.md` pointing to the real
  current docs, since the disclosure previously existed only in
  `README.md` and not in the files themselves.
- CI badge in `README.md` linking to the real `tests.yml` workflow.

## [Unreleased]

## [1.4.0] - 2026-08-30
D3/vis.js node-link JSON and GraphML topology export formats added
(`pynetworkintel/topology_export.py`), wired into the CLI `--output` flag.

## [1.2.0] - 2026-08-06
Full public API exported from `pynetworkintel/__init__.py` (`Pipeline`,
`AlertManager`, `Dashboard`, `Config` classes, etc.).

## [1.0.1] - 2026-07-30
CLI stats dashboard added; emoji/icon cleanup in output.

## [1.0.0] - 2026-07-28
First tagged release.

## Not listed here
A `v2.0.0` git tag exists but points at a commit from 2026-07-30 - older
than `v1.0.1` and much older than `v1.4.0` - and does not represent a real
2.0 release; see `docs/internal/ROADMAP_HONEST.md`. It is intentionally omitted from this
changelog as a version entry.
