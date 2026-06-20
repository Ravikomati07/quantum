"""
=========================================================
Analysis Context

Quantum Malware Detector V2

Shared object used by every analyzer.

Author: Maha + ChatGPT
=========================================================
"""

from dataclasses import dataclass, field
from typing import Dict, Any


@dataclass
class AnalysisContext:

    file_path: str = ""

    file_type: str = ""

    metadata: Dict[str, Any] = field(default_factory=dict)

    hashes: Dict[str, Any] = field(default_factory=dict)

    strings: Dict[str, Any] = field(default_factory=dict)

    static: Dict[str, Any] = field(default_factory=dict)

    dynamic: Dict[str, Any] = field(default_factory=dict)

    ml: Dict[str, Any] = field(default_factory=dict)

    zero_day: Dict[str, Any] = field(default_factory=dict)

    quantum: Dict[str, Any] = field(default_factory=dict)

    yara: Dict[str, Any] = field(default_factory=dict)

    threat_intel: Dict[str, Any] = field(default_factory=dict)

    risk: Dict[str, Any] = field(default_factory=dict)

    reports: Dict[str, Any] = field(default_factory=dict)

    def update(self, section, data):

        if hasattr(self, section):

            getattr(self, section).update(data)

    def get(self, section):

        if hasattr(self, section):

            return getattr(self, section)

        return {}

    def export(self):

        return {

            "file_path": self.file_path,

            "file_type": self.file_type,

            "metadata": self.metadata,

            "hashes": self.hashes,

            "strings": self.strings,

            "static": self.static,

            "dynamic": self.dynamic,

            "ml": self.ml,

            "zero_day": self.zero_day,

            "quantum": self.quantum,

            "yara": self.yara,

            "threat_intel": self.threat_intel,

            "risk": self.risk,

            "reports": self.reports
        }