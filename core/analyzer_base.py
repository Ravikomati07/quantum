"""
Base Analyzer

Every analyzer inherits this class.
"""

from abc import ABC, abstractmethod

from core.evidence import Evidence


class AnalyzerBase(ABC):

    def __init__(self, module_name):

        self.result = Evidence(module_name)

    @abstractmethod
    def analyze(self, file_path):

        pass