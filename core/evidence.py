"""
=========================================================
Evidence Model
Quantum Malware Detector V2

Every analyzer returns this object.

Author: Maha + ChatGPT
=========================================================
"""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Evidence:

    module: str

    status: str = "success"

    evidence: Dict = field(default_factory=dict)

    warnings: List[str] = field(default_factory=list)

    errors: List[str] = field(default_factory=list)

    score: float = 0.0

    confidence: float = 100.0

    def add(self, key, value):
        self.evidence[key] = value

    def warning(self, message):
        self.warnings.append(message)

    def error(self, message):
        self.errors.append(message)
        self.status = "failed"

    def set_score(self, score):
        self.score = score

    def set_confidence(self, confidence):
        self.confidence = confidence

    def to_dict(self):

        return {

            "module": self.module,

            "status": self.status,

            "evidence": self.evidence,

            "warnings": self.warnings,

            "errors": self.errors,

            "score": self.score,

            "confidence": self.confidence
        }