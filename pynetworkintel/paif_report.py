"""PyNetworkIntel findings as PAIF 1.0 (``--output paif``).

PAIF is the finding format of the Data Pipeline Reliability & Quality family;
PyTaskWireCheck merges it with the other tools' findings. PyNetworkIntel's
part is the network the pipeline runs on: hosts, their services, their CVEs
and their configuration.

* ``resource``: ``host:<ip>`` (``name`` is the hostname when known).
* ``NETINTEL.CVE``: a known CVE for a service version (one per CVE and
  service), ``NETINTEL.CONFIG.<RULE>``: a configuration rule that matched,
  ``NETINTEL.EXPOSURE.<NAME>``: an exposed service (e.g. a Nuclei match).
* ``NETINTEL.CVE.NOT_CHECKED``: services whose CVEs could not be looked up
  (NVD unreachable, or offline without a cache entry). Never a clean result.
* ``--same-as HOST=ID`` names a host the way other tools know it
  (``--same-as 10.0.0.5=postgres.instance:warehouse``), so a CVE on the
  database host lines up with the pipelines and datasets that use it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from pynetworkintel import _paif

TOOL = "PyNetworkIntel"
_RESOURCE_ID = re.compile(r"^[a-z][a-z0-9_.\-]*:.+$")
_CATEGORY = {
    "cve": "security",
    "configuration": "security",
    "exposure": "security",
    "performance": "performance",
}


class PaifInputError(ValueError):
    """A bad ``--same-as`` value."""


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("pynetworkintel")
    except Exception:  # pragma: no cover - uninstalled checkout
        return "0.0.0+unknown"


def _slug(text: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", text.upper()).strip("_") or "FINDING"


def parse_same_as(values: Iterable[str]) -> dict[str, list[str]]:
    """``HOST=ID`` pairs (repeatable) -> {host: [ids]}."""
    aliases: dict[str, list[str]] = {}
    for value in values:
        host, sep, rid = value.partition("=")
        if not sep or not host.strip() or not _RESOURCE_ID.match(rid.strip()):
            raise PaifInputError(
                f"--same-as {value!r} must be HOST=<type>:<name>, "
                "e.g. 10.0.0.5=postgres.instance:warehouse"
            )
        aliases.setdefault(host.strip(), []).append(rid.strip())
    return aliases


def host_of(device: str) -> tuple[str, str]:
    """``"10.0.0.5 (db1)"`` -> (``10.0.0.5``, ``db1``); hostname may be ''."""
    text = str(device or "unknown").strip()
    match = re.match(r"^(\S+)\s*\((.*)\)$", text)
    if match:
        name = match.group(2).strip()
        return match.group(1), "" if name == "unknown" else name
    return text, ""


def new_document(command: Sequence[str], target: str) -> _paif.PaifDocument:
    return _paif.PaifDocument(
        TOOL,
        _version(),
        command=command,
        scope=_paif.scope_from(mode="snapshot", key=f"network:{target}"),
    )


def _related(ip: str, hostname: str, aliases: Mapping[str, list[str]]) -> list[dict[str, Any]]:
    ids = aliases.get(ip, []) + (aliases.get(hostname, []) if hostname else [])
    return [{"id": rid, "relation": "same_as"} for rid in dict.fromkeys(ids)]


def add_result(
    doc: _paif.PaifDocument,
    result: Mapping[str, Any],
    aliases: Mapping[str, list[str]] | None = None,
) -> None:
    """Add every finding and coverage gap of a scan/analyze result dict."""
    aliases = aliases or {}
    for item in result.get("findings", []):
        ip, hostname = host_of(item.get("device", ""))
        kind = str(item.get("finding_type", "configuration"))
        title = str(item.get("title") or kind)
        cve = item.get("cve_id")
        if kind == "cve" and cve:
            rule = "NETINTEL.CVE"
            discriminator = f"{cve}|{title}"
        else:
            rule = f"NETINTEL.{_slug(kind)}.{_slug(title)}"
            discriminator = str(item.get("evidence") or "")
        evidence = {
            k: item.get(k)
            for k in (
                "finding_type",
                "cve_id",
                "cvss_score",
                "exploit_available",
                "business_impact",
            )
            if item.get(k) not in (None, "")
        }
        if item.get("evidence"):
            evidence["observed"] = str(item["evidence"])[:500]
        description = str(item.get("description") or "")
        doc.add(
            rule,
            str(item.get("severity", "info")).lower(),
            _CATEGORY.get(kind, "security"),
            f"host:{ip}",
            f"{title} on {ip}{f' ({hostname})' if hostname else ''}: {description}".rstrip(": "),
            evidence=evidence,
            recommendation=item.get("recommendation"),
            related=_related(ip, hostname, aliases),
            discriminator=discriminator,
            resource_name=hostname,
        )

    by_device: dict[str, list[Mapping[str, Any]]] = {}
    for gap in result.get("coverage_gaps", []) or []:
        by_device.setdefault(str(gap.get("device", "unknown")), []).append(gap)
    for ip, gaps in sorted(by_device.items()):
        targets = [str(g.get("target")) for g in gaps]
        reasons = sorted({str(g.get("reason")) for g in gaps})
        doc.add(
            "NETINTEL.CVE.NOT_CHECKED",
            "medium",
            "security",
            f"host:{ip}",
            f"CVEs of {len(gaps)} service(s) on {ip} were not checked ({'; '.join(reasons)}). "
            "No CVE findings for them does not mean they have none.",
            evidence={"services": targets, "reasons": reasons},
            recommendation="Run where the NVD API is reachable, or refresh the CVE cache before an offline run.",
            related=_related(ip, "", aliases),
        )

    for device in result.get("devices", []) or []:
        ip = device.get("ip")
        if ip:
            doc.count(f"host:{ip}", len(device.get("services") or []), "input")


def exit_code(doc: _paif.PaifDocument, fail_on: str) -> int:
    if fail_on == "never" or doc.worst is None:
        return 0
    return int(_paif.SEVERITIES.index(doc.worst) <= _paif.SEVERITIES.index(fail_on))
