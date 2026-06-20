"""
======================================================================

VMware Sandbox Analyzer

Dynamic Behavior Analysis Engine

This module executes Windows PE files inside an isolated
virtual machine and extracts behavioral indicators that
are later fused with the Machine Learning, Quantum and
Risk Engine.

Current Version:
    • Architecture Ready
    • Behavior Scoring
    • Report Generation

Future Versions:
    • VMware Automation
    • Sysmon Integration
    • Network Monitoring
    • Registry Monitoring

======================================================================
"""

from dataclasses import dataclass
from typing import Dict
import time
from pathlib import Path

from sandbox.log_collector import LogCollector


# ======================================================================
# Behavior Report
# ======================================================================

@dataclass
class BehaviorReport:

    processes_created: int = 0

    files_created: int = 0

    files_deleted: int = 0

    registry_changes: int = 0

    network_connections: int = 0

    dns_queries: int = 0

    persistence_detected: bool = False

    process_injection: bool = False

    powershell_execution: bool = False

    cmd_execution: bool = False

    ransomware_behavior: bool = False

    behavior_score: float = 0.0

    verdict: str = "Unknown"


# ======================================================================
# VMware Analyzer
# ======================================================================

class VMwareAnalyzer:

    """
    Dynamic Malware Behavior Analyzer
    """

    def __init__(self):
        self.collector = LogCollector()

        print()

        print("=" * 70)

        print("INITIALIZING VMWARE SANDBOX")

        print("=" * 70)

        print()

        print("Sandbox Status : Ready")

        print("Virtual Machine : Not Connected")

        print("Behavior Engine : Enabled")

        print()

        print("=" * 70)

        print("VMWARE ANALYZER READY")

        print("=" * 70)
        # ======================================================================
# Load Dynamic Analysis
# ======================================================================

    def load_analysis(

        self,

        log_file

    ):

        if not Path(log_file).exists():

            raise FileNotFoundError(

                f"Dynamic analysis log not found: {log_file}"

            )

        return self.collector.run(

            log_file

        )
            # ==================================================================
    # Score Behavior
    # ==================================================================

    def calculate_behavior_score(

        self,

        report: BehaviorReport

    ) -> float:

        """
        Calculate a behavioral risk score
        from observed VM activities.
        """

        score = 0.0

        # ----------------------------------------------------------
        # Process Activity
        # ----------------------------------------------------------

        score += min(

            report.processes_created * 2,

            10

        )

        # ----------------------------------------------------------
        # File Activity
        # ----------------------------------------------------------

        score += min(

            report.files_created,

            10

        )

        score += min(

            report.files_deleted * 2,

            10

        )

        # ----------------------------------------------------------
        # Registry Activity
        # ----------------------------------------------------------

        score += min(

            report.registry_changes * 3,

            15

        )

        # ----------------------------------------------------------
        # Network Activity
        # ----------------------------------------------------------

        score += min(

            report.network_connections * 2,

            10

        )

        score += min(

            report.dns_queries,

            5

        )

        # ----------------------------------------------------------
        # High-Risk Behaviors
        # ----------------------------------------------------------

        if report.persistence_detected:

            score += 20

        if report.process_injection:

            score += 25

        if report.powershell_execution:

            score += 10

        if report.cmd_execution:

            score += 5

        if report.ransomware_behavior:

            score += 30

        return min(

            score,

            100.0

        )


    # ==================================================================
    # Behavioral Verdict
    # ==================================================================

    def behavior_verdict(

        self,

        score: float

    ) -> str:

        if score >= 90:

            return "Highly Malicious"

        elif score >= 70:

            return "Malicious"

        elif score >= 45:

            return "Suspicious"

        elif score >= 20:

            return "Low Risk"

        else:

            return "Benign"
        # ==================================================================
    # Analyze Sample
    # ==================================================================

    def analyze(

        self,

        log_file

    ):

        print()

        print("=" * 70)

        print("DYNAMIC ANALYSIS")

        print("=" * 70)

        report = self.load_analysis(

            log_file

        )

        behavior = BehaviorReport()

        behavior.processes_created = report["processes_created"]

        behavior.files_created = report["files_created"]

        behavior.registry_changes = report["registry_changes"]

        behavior.network_connections = report["network_connections"]

        behavior.dns_queries = report["dns_queries"]

        behavior.persistence_detected = report["persistence_detected"]

        behavior.process_injection = report["process_injection"]

        behavior.powershell_execution = report["powershell_execution"]

        behavior.cmd_execution = report["cmd_execution"]

        behavior.ransomware_behavior = report["ransomware_behavior"]

        behavior.behavior_score = self.calculate_behavior_score(

            behavior

        )

        behavior.verdict = self.behavior_verdict(

            behavior.behavior_score

        )

        return {

            "processes_created": behavior.processes_created,

            "files_created": behavior.files_created,

            "registry_changes": behavior.registry_changes,

            "network_connections": behavior.network_connections,

            "dns_queries": behavior.dns_queries,

            "persistence_detected": behavior.persistence_detected,

            "process_injection": behavior.process_injection,

            "powershell_execution": behavior.powershell_execution,

            "cmd_execution": behavior.cmd_execution,

            "ransomware_behavior": behavior.ransomware_behavior,

            "behavior_score": behavior.behavior_score,

            "verdict": behavior.verdict

        }
if __name__ == "__main__":

    analyzer = VMwareAnalyzer()

    result = analyzer.analyze(

        "sandbox/logs/sysmon.xml"

    )

    print()

    print(result)