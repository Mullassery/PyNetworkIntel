"""Command-line interface for PyNetworkIntel."""

import argparse
import json
import logging
import os
import shutil
import sys

from pynetworkintel import Scanner, __version__, _family
from pynetworkintel.config import ConfigManager
from pynetworkintel.core import Pipeline
from pynetworkintel.dashboard import (
    launch_stats_dashboard,
)
from pynetworkintel.discovery.scanner import ScanError
from pynetworkintel.progress import OutputFormatter, ProgressIndicator

AUTH_ENV_VAR = "PYNETWORKINTEL_I_AM_AUTHORIZED"

logger = logging.getLogger(__name__)

# Progress indicator (global)
progress = ProgressIndicator()
formatter = OutputFormatter()


_NUCLEI_MISSING = (
    "--nuclei: {path!r} was not found. Install nuclei "
    "(https://github.com/projectdiscovery/nuclei) or pass its path: --nuclei /path/to/nuclei"
)


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="AI-powered network intelligence and vulnerability discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan a subnet
  pynetworkintel scan 192.168.1.0/24

  # Scan with config grabbing (requires SSH access)
  pynetworkintel scan 192.168.1.0/24 --ssh-user admin --ssh-key ~/.ssh/id_rsa

  # Run full pipeline with LLM summary
  pynetworkintel analyze 192.168.1.0/24 --summarize

  # Get findings in JSON format
  pynetworkintel scan 192.168.1.0/24 --output json

  # Export the topology graph for Gephi/yEd
  pynetworkintel scan 192.168.1.0/24 --output graphml --output-file topology.graphml

  # Export the topology graph for D3.js/vis.js visualizations
  pynetworkintel scan 192.168.1.0/24 --output d3-json --output-file topology.json

  # Save results to file
  pynetworkintel analyze 192.168.1.0/24 --output-file results.json

  # Use custom config file
  pynetworkintel scan 192.168.1.0/24 --config ~/.pynetworkintel/config.yaml

  # Initialize default config
  pynetworkintel init-config
""",
    )

    # Global options
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging",
    )
    parser.add_argument(
        "--config",
        help="Path to config file (default: ~/.pynetworkintel/config.yaml)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # Init config command
    init_parser = subparsers.add_parser("init-config", help="Initialize default config")
    init_parser.set_defaults(func=handle_init_config)

    # Dashboard command
    dashboard_parser = subparsers.add_parser("dashboard", help="Launch stats dashboard viewer")
    dashboard_parser.add_argument(
        "--socket",
        help="Connect to existing stats server socket (advanced)",
    )
    dashboard_parser.set_defaults(func=handle_dashboard)

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan network for devices")
    scan_parser.add_argument("target", help="Target IP, CIDR range, or hostname")
    scan_parser.add_argument(
        "--no-config-grab",
        action="store_true",
        help="Skip SSH config grabbing",
    )
    scan_parser.add_argument(
        "--ssh-user",
        default=None,
        help=(
            "SSH username for config grabbing. No default - you must opt in "
            "explicitly (e.g. --ssh-user admin). Using 'root' requires "
            "typing it out; it is never assumed."
        ),
    )
    scan_parser.add_argument(
        "--ssh-key",
        help="SSH private key path for authentication (preferred over password)",
    )
    scan_parser.add_argument(
        "--output",
        choices=["text", "json", "graphml", "d3-json", "sarif", "paif"],
        default="text",
        help=(
            "Output format. 'graphml' and 'd3-json' export the scan's "
            "topology graph only (nodes/edges), for visualization tools "
            "(Gephi/yEd for graphml, D3.js/vis.js for d3-json) rather than "
            "the full scan results. 'sarif' and 'paif' (the Data Pipeline "
            "Reliability & Quality family's finding format) export findings."
        ),
    )
    scan_parser.add_argument(
        "--same-as",
        action="append",
        default=[],
        metavar="HOST=ID",
        help=(
            "With --output paif: the name a host has in other tools, e.g. "
            "10.0.0.5=postgres.instance:warehouse (repeatable)."
        ),
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "never"],
        default="high",
        help="With --output paif: exit 1 when a finding is at least this severe (default: high).",
    )
    scan_parser.add_argument(
        "--output-file",
        help="Save results to file (auto-detect format from extension)",
    )
    scan_parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch stats dashboard in separate terminal",
    )
    scan_parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help=(
            "Confirm you are authorized to scan this target, skipping the "
            f"interactive confirmation prompt (or set {AUTH_ENV_VAR}=1). "
            "Required for non-interactive/CI use."
        ),
    )
    scan_parser.add_argument(
        "--nuclei",
        nargs="?",
        const="nuclei",
        default=None,
        metavar="PATH",
        help=(
            "Verify discovered HTTP(S) services with the installed Nuclei "
            "binary (MIT). Optionally pass the binary path. Requires explicit "
            "authorization to test the target."
        ),
    )
    scan_parser.add_argument(
        "--nuclei-severity",
        default=None,
        help="Comma-separated Nuclei severity filter (e.g. critical,high).",
    )
    scan_parser.set_defaults(func=handle_scan)

    # Analyze command
    analyze_parser = subparsers.add_parser("analyze", help="Scan and perform full analysis")
    analyze_parser.add_argument("target", help="Target IP, CIDR range, or hostname")
    analyze_parser.add_argument(
        "--ssh-user",
        default=None,
        help=(
            "SSH username for config grabbing. No default - you must opt in "
            "explicitly (e.g. --ssh-user admin)."
        ),
    )
    analyze_parser.add_argument(
        "--ssh-key",
        help="SSH private key path (preferred over password)",
    )
    analyze_parser.add_argument(
        "--summarize",
        action="store_true",
        help="Generate AI-powered summary of findings",
    )
    analyze_parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip all NVD network calls; only cached CVE data is used",
    )
    analyze_parser.add_argument(
        "--cve-cache",
        default=None,
        metavar="PATH",
        help="Path to the persistent NVD cache (default: ~/.pynetworkintel/cve_cache.json)",
    )
    analyze_parser.add_argument(
        "--cve-cache-ttl",
        type=int,
        default=None,
        metavar="SECONDS",
        help="CVE cache TTL in seconds (default: 86400)",
    )
    analyze_parser.add_argument(
        "--output",
        choices=["text", "json", "graphml", "d3-json", "sarif", "paif"],
        default="text",
        help=(
            "Output format. 'graphml' and 'd3-json' export the scan's "
            "topology graph only (nodes/edges), for visualization tools "
            "(Gephi/yEd for graphml, D3.js/vis.js for d3-json) rather than "
            "the full analysis results. 'sarif' and 'paif' (the Data Pipeline "
            "Reliability & Quality family's finding format) export findings."
        ),
    )
    analyze_parser.add_argument(
        "--same-as",
        action="append",
        default=[],
        metavar="HOST=ID",
        help=(
            "With --output paif: the name a host has in other tools, e.g. "
            "10.0.0.5=postgres.instance:warehouse (repeatable)."
        ),
    )
    analyze_parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "never"],
        default="high",
        help="With --output paif: exit 1 when a finding is at least this severe (default: high).",
    )
    analyze_parser.add_argument(
        "--api-key",
        help="Anthropic API key for AI summaries (or set ANTHROPIC_API_KEY env var)",
    )
    analyze_parser.add_argument(
        "--output-file",
        help="Save results to file",
    )
    analyze_parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch stats dashboard in separate terminal",
    )
    analyze_parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help=(
            "Confirm you are authorized to scan this target, skipping the "
            f"interactive confirmation prompt (or set {AUTH_ENV_VAR}=1). "
            "Required for non-interactive/CI use."
        ),
    )
    analyze_parser.add_argument(
        "--nuclei",
        nargs="?",
        const="nuclei",
        default=None,
        metavar="PATH",
        help=(
            "Verify discovered HTTP(S) services with the installed Nuclei "
            "binary (MIT). Optionally pass the binary path."
        ),
    )
    analyze_parser.add_argument(
        "--nuclei-severity",
        default=None,
        help="Comma-separated Nuclei severity filter (e.g. critical,high).",
    )
    analyze_parser.set_defaults(func=handle_analyze)

    family_parser = subparsers.add_parser("family", help=_family.HELP)
    _family.configure_parser(family_parser)
    family_parser.set_defaults(func=lambda a: _family.run_args(a, "PyNetworkIntel"))

    args = parser.parse_args()

    # Setup logging
    if args.debug:
        logging.basicConfig(level=logging.DEBUG)
    elif args.verbose:
        logging.basicConfig(level=logging.INFO)
    else:
        logging.basicConfig(level=logging.WARNING)

    if not args.command:
        parser.print_help()
        return 1

    try:
        return args.func(args)
    except ScanError as e:
        progress.error(f"scan failed: {e}")
        return 2
    except KeyboardInterrupt:
        progress.error("Scanning interrupted by user")
        return 1
    except Exception as e:
        progress.error(f"{e}")
        logger.exception("Unhandled error")
        return 1


def confirm_authorization(target: str, args) -> bool:
    """Require explicit confirmation of scan authorization before touching
    the network.

    This tool actively probes/connects to whatever target it's given. To
    avoid it silently scanning a target with zero friction (which is a real
    concern for a dual-use network scanning tool - unauthorized scanning of
    networks you don't own or have permission to test can be illegal), we
    require one of:
      - the --i-am-authorized CLI flag, or
      - the PYNETWORKINTEL_I_AM_AUTHORIZED=1 environment variable
        (for scripted/CI use where an interactive prompt isn't possible), or
      - an interactive "yes" response to a confirmation prompt (the default
        path when neither of the above is set and stdin is a TTY).

    Returns True if the scan is authorized to proceed.
    """
    if getattr(args, "i_am_authorized", False):
        return True

    if os.getenv(AUTH_ENV_VAR, "").strip().lower() in ("1", "true", "yes"):
        return True

    if not sys.stdin.isatty():
        progress.error(
            f"Refusing to scan {target}: no authorization confirmation available. "
            f"Pass --i-am-authorized or set {AUTH_ENV_VAR}=1 for non-interactive use."
        )
        return False

    prompt = (
        f"\nYou are about to actively scan: {target}\n"
        "Only scan networks and devices you own or have explicit permission to test.\n"
        "Unauthorized scanning may be illegal in your jurisdiction.\n"
        "Continue? [y/N] "
    )
    try:
        response = input(prompt).strip().lower()
    except EOFError:
        response = ""

    if response not in ("y", "yes"):
        progress.error("Scan not authorized by user. Aborting.")
        return False

    return True


def handle_init_config(args) -> int:
    """Handle init-config command."""
    config_manager = ConfigManager()
    config_manager.create_default_config()
    progress.success(f"Config created at {config_manager.config_file}")
    return 0


def handle_dashboard(args) -> int:
    """Handle dashboard command."""
    from pynetworkintel.dashboard import Dashboard

    socket_path = getattr(args, "socket", None)

    if not socket_path:
        progress.error("Dashboard viewer requires --socket argument (from active scan)")
        return 1

    try:
        dashboard = Dashboard(socket_path=socket_path)
        dashboard.run()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as e:
        progress.error(f"Dashboard error: {e}")
        return 1


def handle_scan(args) -> int:
    """Handle scan command."""
    problem = _check_paif_args(args)
    if problem:
        progress.error(problem)
        return 2
    progress.section(f"Scanning {args.target}")

    if not confirm_authorization(args.target, args):
        return 2 if args.output == "paif" else 1

    config_manager = ConfigManager()
    scan_config = config_manager.config.scan

    # Launch dashboard if requested
    stats_server = None
    if getattr(args, "dashboard", False):
        _dashboard_process, stats_server = launch_stats_dashboard(args.target)
        if stats_server:
            progress.status("Dashboard launched in separate terminal")
        else:
            progress.warning("Could not launch dashboard (Rich library may be missing)")

    scanner = Scanner(
        ssh_username=args.ssh_user,
        ssh_key_path=args.ssh_key,
        # SSH password is never accepted as a CLI flag (would leak into
        # shell history / process listings) - env var only.
        ssh_password=os.getenv("PYNETWORKINTEL_SSH_PASSWORD"),
        nmap_args=scan_config.nmap_args,
        scan_timeout=scan_config.timeout,
    )
    nuclei = None
    if getattr(args, "nuclei", None):
        from pynetworkintel.discovery.nuclei import NucleiScanner

        nuclei = NucleiScanner(
            nuclei_path=args.nuclei,
            severity=getattr(args, "nuclei_severity", None),
        )
        if not nuclei.is_available():
            progress.error(_NUCLEI_MISSING.format(path=args.nuclei))
            return 2

    progress.status(f"Starting scan of {args.target}...")

    try:
        if stats_server:
            stats_server.stats.scan_status = "Scanning"
            stats_server.stats.current_phase = "Device Discovery"

        scan_result = scanner.scan(
            args.target,
            grab_configs=not args.no_config_grab,
        )
        if nuclei is not None:
            # Active verification of the discovered HTTP(S) services.
            scan_result.findings.extend(nuclei.scan_scan_result(scan_result))

        if stats_server:
            stats_server.stats.devices_discovered = len(scan_result.devices)
            stats_server.stats.devices_online = sum(1 for d in scan_result.devices if d.is_online)
            stats_server.stats.scan_status = "Complete"

        progress.success(
            f"Discovered {len(scan_result.devices)} devices in {scan_result.scan_duration_seconds:.1f}s"
        )

        if args.output == "paif":
            return _write_paif(args, scan_result.to_dict())
        if args.output == "json":
            output = scan_result.to_dict()
            result_str = json.dumps(output, indent=2, default=str)
        elif args.output in ("graphml", "d3-json"):
            result_str = render_topology_output(scan_result.topology(), args.output)
        elif args.output == "sarif":
            from pynetworkintel.sarif import build_sarif

            sarif = build_sarif([f.to_dict() for f in scan_result.findings])
            result_str = json.dumps(sarif, indent=2)
        else:
            result_str = format_scan_output(scan_result)

        if args.output_file:
            with open(args.output_file, "w") as f:
                f.write(result_str)
            progress.success(f"Results saved to {args.output_file}")
        else:
            print(result_str)

        if stats_server:
            progress.status("Dashboard will continue running. Close the terminal to stop.")

        return 0
    finally:
        # Keep server running if dashboard was launched
        if stats_server:
            try:
                # Wait a bit for user to see final results
                import time

                time.sleep(2)
            except KeyboardInterrupt:
                pass


def handle_analyze(args) -> int:
    """Handle analyze command."""
    problem = _check_paif_args(args)
    if problem:
        progress.error(problem)
        return 2
    api_key = getattr(args, "api_key", None) or os.getenv("ANTHROPIC_API_KEY")
    if getattr(args, "offline", False):
        os.environ["PYNETWORKINTEL_OFFLINE"] = "1"
    if getattr(args, "cve_cache", None):
        os.environ["PYNETWORKINTEL_CVE_CACHE"] = args.cve_cache
    if getattr(args, "cve_cache_ttl", None) is not None:
        os.environ["PYNETWORKINTEL_CVE_CACHE_TTL"] = str(args.cve_cache_ttl)

    progress.section(f"Analyzing {args.target}")

    if not confirm_authorization(args.target, args):
        return 2 if args.output == "paif" else 1

    config_manager = ConfigManager()
    scan_config = config_manager.config.scan

    # Launch dashboard if requested
    stats_server = None
    if getattr(args, "dashboard", False):
        _dashboard_process, stats_server = launch_stats_dashboard(args.target)
        if stats_server:
            progress.status("Dashboard launched in separate terminal")
        else:
            progress.warning("Could not launch dashboard (Rich library may be missing)")

    if getattr(args, "nuclei", None) and shutil.which(args.nuclei) is None:
        progress.error(_NUCLEI_MISSING.format(path=args.nuclei))
        return 2
    pipeline = Pipeline(
        ssh_username=args.ssh_user,
        ssh_key_path=args.ssh_key,
        # SSH password is never accepted as a CLI flag - env var only.
        ssh_password=os.getenv("PYNETWORKINTEL_SSH_PASSWORD"),
        anthropic_api_key=api_key,
        nmap_args=scan_config.nmap_args,
        scan_timeout=scan_config.timeout,
        nuclei_path=getattr(args, "nuclei", None),
        nuclei_severity=getattr(args, "nuclei_severity", None),
    )

    progress.status(f"Scanning network {args.target}...")

    try:
        if stats_server:
            stats_server.stats.scan_status = "Scanning"
            stats_server.stats.current_phase = "Device Discovery"

        result = pipeline.run(
            args.target,
            grab_configs=True,
            summarize=args.summarize,
        )

        if stats_server:
            summary = result.get("summary", {})
            stats_server.stats.devices_discovered = summary.get("total_devices", 0)
            stats_server.stats.devices_online = summary.get("online_devices", 0)
            findings = result.get("findings", [])
            for finding in findings:
                severity = finding.get("severity", "info").lower()
                if severity == "critical":
                    stats_server.stats.findings_critical += 1
                elif severity == "high":
                    stats_server.stats.findings_high += 1
                elif severity == "medium":
                    stats_server.stats.findings_medium += 1
                elif severity == "low":
                    stats_server.stats.findings_low += 1
                else:
                    stats_server.stats.findings_info += 1
            stats_server.stats.scan_status = "Complete"
            stats_server.stats.current_phase = "Analysis Complete"

        if args.output == "paif":
            return _write_paif(args, result)
        if args.output == "json":
            result_str = json.dumps(result, indent=2, default=str)
        elif args.output in ("graphml", "d3-json"):
            from pynetworkintel.topology import NetworkTopology

            topology = NetworkTopology.from_dict(result.get("topology", {}))
            result_str = render_topology_output(topology, args.output)
        elif args.output == "sarif":
            import json as _json

            from pynetworkintel.sarif import build_sarif

            result_str = _json.dumps(build_sarif(result.get("findings", [])), indent=2)
        else:
            result_str = format_analysis_output(result, args.summarize)

        if args.output_file:
            with open(args.output_file, "w") as f:
                f.write(result_str)
            progress.success(f"Results saved to {args.output_file}")
        else:
            print(result_str)

        if stats_server:
            progress.status("Dashboard will continue running. Close the terminal to stop.")

        return 0
    finally:
        # Keep server running if dashboard was launched
        if stats_server:
            try:
                import time

                time.sleep(2)
            except KeyboardInterrupt:
                pass


def _check_paif_args(args) -> str | None:
    """Usage problems with the PAIF flags, as a message (None if fine)."""
    if args.output != "paif":
        if getattr(args, "same_as", None):
            return "--same-as only applies with --output paif"
        return None
    from pynetworkintel.paif_report import PaifInputError, parse_same_as

    try:
        parse_same_as(args.same_as)
    except PaifInputError as exc:
        return str(exc)
    return None


def _write_paif(args, result: dict) -> int:
    """Write a scan/analyze result as PAIF; exit 2 on an unwritable output."""
    from pynetworkintel import _paif, paif_report

    doc = paif_report.new_document(["pynetworkintel", *sys.argv[1:]], args.target)
    with _paif.otel_span("pynetworkintel." + args.command, doc):
        paif_report.add_result(doc, result, paif_report.parse_same_as(args.same_as))
    try:
        doc.write(args.output_file)
    except OSError as exc:
        progress.error(str(exc))
        return 2
    if args.output_file:
        progress.success(f"PAIF written to {args.output_file}")
    return paif_report.exit_code(doc, args.fail_on)


def render_topology_output(topology, output_format: str) -> str:
    """Render a NetworkTopology in one of the graph-visualization export
    formats ("graphml" or "d3-json") for the --output flag."""
    from pynetworkintel.topology_export import node_link_json_str, to_graphml

    if output_format == "graphml":
        return to_graphml(topology)
    if output_format == "d3-json":
        return node_link_json_str(topology)
    raise ValueError(f"Unknown topology output format: {output_format}")


def format_scan_output(scan_result) -> str:
    """Format scan results in human-readable format."""
    output = []
    output.append("=" * 60)
    output.append("NETWORK SCAN RESULTS")
    output.append("=" * 60)
    output.append("")

    output.append(f"Devices Found: {len(scan_result.devices)}")
    output.append(f"Online Devices: {sum(1 for d in scan_result.devices if d.is_online)}")
    output.append(f"Scan Duration: {scan_result.scan_duration_seconds:.1f}s")
    output.append("")

    if scan_result.devices:
        output.append("Discovered Devices:")
        output.append("-" * 60)
        for device in scan_result.devices:
            status = "✓ ONLINE" if device.is_online else "✗ OFFLINE"
            hostname = device.hostname or "unknown"
            os_info = device.os or "unknown"

            output.append(f"\n{device.ip} ({hostname})")
            output.append(f"  Status: {status}")
            output.append(f"  OS: {os_info}")

            if device.services:
                output.append("  Services:")
                for service in device.services:
                    version = f" {service.version}" if service.version else ""
                    output.append(f"    - Port {service.port}: {service.name}{version}")

            if device.configs:
                output.append(f"  Configs: {len(device.configs)} files grabbed")

    return "\n".join(output)


def format_analysis_output(result: dict, show_summary: bool = False) -> str:
    """Format analysis results in human-readable format."""
    output = []
    output.append("=" * 60)
    output.append("NETWORK ANALYSIS RESULTS")
    output.append("=" * 60)
    output.append("")

    summary = result.get("summary", {})
    output.append(f"Devices Found: {summary.get('total_devices', 0)}")
    output.append(f"Online: {summary.get('online_devices', 0)}")
    output.append(f"Critical Findings: {summary.get('critical_findings', 0)}")
    output.append(f"High Priority Findings: {summary.get('high_findings', 0)}")
    output.append(f"Total Issues: {summary.get('total_findings', 0)}")
    output.append("")

    findings = result.get("findings", [])
    if findings:
        output.append("Security Findings (ordered by severity):")
        output.append("-" * 60)

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.get("severity"), 5))

        for i, finding in enumerate(sorted_findings[:10], 1):
            severity = finding.get("severity", "unknown").upper()
            title = finding.get("title", "Unknown")
            device = finding.get("device", "unknown")
            impact = finding.get("business_impact", "")
            rec = finding.get("recommendation", "")

            output.append(f"\n{i}. [{severity}] {title}")
            output.append(f"   Device: {device}")
            output.append(f"   Impact: {impact}")
            output.append(f"   Fix: {rec}")

        if len(findings) > 10:
            output.append(f"\n... and {len(findings) - 10} more findings")
    elif result.get("coverage_gaps"):
        output.append("No security issues found in what was checked (see below).")
    else:
        output.append("✓ No security issues found!")
    gaps = result.get("coverage_gaps") or []
    if gaps:
        output.append("")
        output.append(f"Not checked ({len(gaps)}):")
        output.extend(
            f"  - {gap.get('device')} {gap.get('target')}: {gap.get('reason')}" for gap in gaps[:10]
        )
        if len(gaps) > 10:
            output.append(f"  ... and {len(gaps) - 10} more")

    if show_summary and "ai_summary" in result:
        output.append("")
        output.append("=" * 60)
        output.append("AI ANALYSIS SUMMARY")
        output.append("=" * 60)
        output.append("")
        output.append(result["ai_summary"])

    return "\n".join(output)


if __name__ == "__main__":
    sys.exit(main())
