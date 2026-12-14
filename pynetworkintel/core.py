"""Core scanner and analyzer classes."""

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from pynetworkintel.analysis import CVEChecker, LLMAnalyzer, RuleChecker
from pynetworkintel.discovery import DeviceScanner, SSHConfigGrabber
from pynetworkintel.models import ScanResult

logger = logging.getLogger(__name__)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)


class Scanner:
    """High-level device discovery scanner."""

    def __init__(
        self,
        nmap_path: str = "nmap",
        ssh_username: str | None = None,
        ssh_key_path: str | None = None,
        ssh_password: str | None = None,
        nmap_args: str = "-sV",
        scan_timeout: int = 300,
        ssh_max_workers: int = 16,
    ):
        """
        Args:
            nmap_path: Path to the nmap binary
            ssh_username: SSH username for config grabbing. No default is
                provided deliberately - using a privileged account like
                "root" against arbitrary discovered devices should be an
                explicit, conscious choice, not a silent default. If unset,
                SSH config grabbing is skipped with a warning.
            ssh_key_path: SSH private key path (preferred over password auth)
            ssh_password: SSH password. Prefer PYNETWORKINTEL_SSH_PASSWORD /
                --ssh-key instead - passwords passed directly are never
                persisted by this class, but callers should avoid putting
                them on a command line where they leak into shell history.
            nmap_args: nmap flags to use for service scanning (from ScanConfig.nmap_args)
            scan_timeout: Per-target nmap timeout in seconds (from ScanConfig.timeout)
            ssh_max_workers: Max concurrent SSH connections when grabbing
                configs from multiple devices (bounded thread pool; this is
                I/O-bound work so threads are an appropriate fit)
        """
        self.device_scanner = DeviceScanner(nmap_path, nmap_args=nmap_args, timeout=scan_timeout)
        self.ssh_grabber = SSHConfigGrabber(ssh_username, ssh_key_path, ssh_password)
        self.ssh_max_workers = max(1, ssh_max_workers)

    def scan(self, target: str, grab_configs: bool = True) -> ScanResult:
        """
        Scan network for devices and gather configuration.

        Args:
            target: IP address, CIDR range, or hostname
            grab_configs: Whether to attempt SSH config grab (requires credentials)

        Returns:
            ScanResult with discovered devices
        """
        start_time = time.time()

        logger.info(f"Starting network scan for {target}")
        devices = self.device_scanner.discover(target)

        if grab_configs and devices and self.ssh_grabber.username:
            logger.info(
                f"Attempting to grab configs from {len(devices)} devices "
                f"(up to {self.ssh_max_workers} concurrent SSH connections)"
            )
            with ThreadPoolExecutor(max_workers=self.ssh_max_workers) as executor:
                future_to_device = {
                    executor.submit(self.ssh_grabber.grab_configs, device): device
                    for device in devices
                }
                for future in as_completed(future_to_device):
                    device = future_to_device[future]
                    try:
                        if future.result():
                            logger.debug(f"Successfully grabbed configs from {device.ip}")
                        else:
                            logger.debug(f"Could not grab configs from {device.ip}")
                    except Exception as e:
                        logger.warning(f"Error grabbing configs from {device.ip}: {e}")
        elif grab_configs and devices:
            logger.warning(
                "Skipping SSH config grab for all devices: no SSH username configured. "
                "Pass --ssh-user (or set PYNETWORKINTEL_SSH_USER) to enable it."
            )

        duration = time.time() - start_time

        result = ScanResult(devices=devices, scan_duration_seconds=duration)

        logger.info(f"Scan complete: {len(devices)} devices in {duration:.1f} seconds")

        return result


class Analyzer:
    """Security analyzer for scan results."""

    def __init__(self, anthropic_api_key: str | None = None):
        self.rule_checker = RuleChecker()
        self.cve_checker = CVEChecker()
        self.llm_analyzer = LLMAnalyzer(anthropic_api_key)

    def analyze(self, scan_result: ScanResult) -> ScanResult:
        """
        Perform full security analysis on scan results.

        Args:
            scan_result: Results from scanner

        Returns:
            Updated ScanResult with findings
        """
        logger.info("Starting security analysis")

        for device in scan_result.devices:
            logger.debug(f"Analyzing device {device.ip}")

            # Check configuration rules
            rule_findings = self.rule_checker.check_device(device)
            scan_result.findings.extend(rule_findings)

            # Check for known CVEs
            before = len(self.cve_checker.unchecked)
            cve_findings = self.cve_checker.check_device(device)
            scan_result.findings.extend(cve_findings)
            for target, reason in self.cve_checker.unchecked[before:]:
                scan_result.coverage_gaps.append(
                    {"check": "cve", "device": device.ip, "target": target, "reason": reason}
                )

        logger.info(f"Analysis complete: {len(scan_result.findings)} findings")

        return scan_result

    def summarize(self, scan_result: ScanResult) -> str:
        """
        Generate plain English summary of findings.

        Args:
            scan_result: Analyzed scan results

        Returns:
            Plain English summary
        """
        logger.info("Generating AI summary")
        return self.llm_analyzer.summarize_findings(scan_result)

    def get_summary(self, scan_result: ScanResult) -> dict:
        """Get structured summary of findings."""
        return scan_result.summary()


class Pipeline:
    """Full scanning and analysis pipeline."""

    def __init__(
        self,
        nmap_path: str = "nmap",
        ssh_username: str | None = None,
        ssh_key_path: str | None = None,
        ssh_password: str | None = None,
        anthropic_api_key: str | None = None,
        nmap_args: str = "-sV",
        scan_timeout: int = 300,
        nuclei_path: str | None = None,
        nuclei_templates: list[str] | None = None,
        nuclei_severity: str | None = None,
    ):
        self.nuclei_scanner = None
        if nuclei_path:
            from pynetworkintel.discovery.nuclei import NucleiScanner

            self.nuclei_scanner = NucleiScanner(
                nuclei_path=nuclei_path,
                templates=nuclei_templates,
                severity=nuclei_severity,
            )
        self.scanner = Scanner(
            nmap_path,
            ssh_username,
            ssh_key_path,
            ssh_password,
            nmap_args=nmap_args,
            scan_timeout=scan_timeout,
        )
        self.analyzer = Analyzer(anthropic_api_key)

    def run(self, target: str, grab_configs: bool = True, summarize: bool = False) -> dict:
        """
        Run complete scan and analysis pipeline.

        Args:
            target: Network target to scan
            grab_configs: Whether to grab device configs
            summarize: Whether to generate LLM summary

        Returns:
            Dictionary with results
        """
        logger.info("Starting PyNetworkIntel pipeline")

        # Scan
        scan_result = self.scanner.scan(target, grab_configs)

        # Analyze
        scan_result = self.analyzer.analyze(scan_result)

        # Optional active verification with Nuclei (MIT, external binary)
        if self.nuclei_scanner is not None:
            verified = self.nuclei_scanner.scan_scan_result(scan_result)
            if verified:
                existing = {(f.device, f.title, f.evidence) for f in scan_result.findings}
                for finding in verified:
                    key = (finding.device, finding.title, finding.evidence)
                    if key not in existing:
                        scan_result.findings.append(finding)
                        existing.add(key)

        result = {
            "devices": [d.to_dict() for d in scan_result.devices],
            "findings": [f.to_dict() for f in scan_result.findings],
            "coverage_gaps": list(scan_result.coverage_gaps),
            "summary": self.analyzer.get_summary(scan_result),
            "topology": scan_result.topology().to_dict(),
            "scan_time": scan_result.scan_time.isoformat(),
            "scan_duration_seconds": scan_result.scan_duration_seconds,
        }

        # Generate summary if requested
        if summarize:
            result["ai_summary"] = self.analyzer.summarize(scan_result)

        logger.info("Pipeline complete")

        return result
