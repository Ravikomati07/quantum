"""
=========================================================
Analyzer Manager

Quantum Malware Detector V2

Coordinates the complete malware analysis pipeline.

Author: Maha + ChatGPT
=========================================================
"""

from core.analysis_context import AnalysisContext

from analyzers.file_type_detector import FileTypeDetector
from analyzers.metadata_analyzer import MetadataAnalyzer


class AnalyzerManager:

    def __init__(self):

        self.detector = FileTypeDetector()

        # ---------- Common Analyzers ----------
        self.metadata = MetadataAnalyzer()

        # These will be added soon
        self.hash_analyzer = None
        self.string_analyzer = None

        # Specialized
        self.exe_analyzer = None
        self.pdf_analyzer = None
        self.office_analyzer = None
        self.image_analyzer = None
        self.script_analyzer = None
        self.archive_analyzer = None

        # Engines
        self.ml_engine = None
        self.zero_day_engine = None
        self.yara_engine = None
        self.quantum_engine = None
        self.sandbox_engine = None
        self.threat_intel = None

    # ------------------------------------------------

    def analyze(self, file_path):

        context = AnalysisContext()

        context.file_path = file_path

        # --------------------------------------
        # File Type Detection
        # --------------------------------------

        file_info = self.detector.detect(file_path)

        context.file_type = file_info["category"]

        context.update(
            "metadata",
            file_info
        )

        # --------------------------------------
        # Metadata
        # --------------------------------------

        metadata = self.metadata.analyze(file_path)

        context.update(
            "metadata",
            metadata["evidence"]
        )

        # --------------------------------------
        # Hash Analyzer
        # --------------------------------------

        if self.hash_analyzer:

            hashes = self.hash_analyzer.analyze(file_path)

            context.update(
                "hashes",
                hashes["evidence"]
            )

        # --------------------------------------
        # String Analyzer
        # --------------------------------------

        if self.string_analyzer:

            strings = self.string_analyzer.analyze(file_path)

            context.update(
                "strings",
                strings["evidence"]
            )

        # --------------------------------------
        # Specialized Analyzer
        # --------------------------------------

        self.run_specialized_analyzer(context)

        # --------------------------------------
        # Engines
        # --------------------------------------

        self.run_engines(context)

        return context.export()

    # ------------------------------------------------

    def run_specialized_analyzer(self, context):

        category = context.file_type

        if category == "Executable":

            if self.exe_analyzer:

                result = self.exe_analyzer.analyze(
                    context.file_path
                )

                context.update(
                    "static",
                    result["evidence"]
                )

        elif category == "PDF":

            if self.pdf_analyzer:

                result = self.pdf_analyzer.analyze(
                    context.file_path
                )

                context.update(
                    "static",
                    result["evidence"]
                )

        elif category == "Office":

            if self.office_analyzer:

                result = self.office_analyzer.analyze(
                    context.file_path
                )

                context.update(
                    "static",
                    result["evidence"]
                )

        elif category == "Image":

            if self.image_analyzer:

                result = self.image_analyzer.analyze(
                    context.file_path
                )

                context.update(
                    "static",
                    result["evidence"]
                )

        elif category == "Script":

            if self.script_analyzer:

                result = self.script_analyzer.analyze(
                    context.file_path
                )

                context.update(
                    "static",
                    result["evidence"]
                )

        elif category == "Archive":

            if self.archive_analyzer:

                result = self.archive_analyzer.analyze(
                    context.file_path
                )

                context.update(
                    "static",
                    result["evidence"]
                )

    # ------------------------------------------------

    def run_engines(self, context):

        if self.ml_engine:

            result = self.ml_engine.predict(context)

            context.update(
                "ml",
                result
            )

        if self.zero_day_engine:

            result = self.zero_day_engine.predict(context)

            context.update(
                "zero_day",
                result
            )

        if self.yara_engine:

            result = self.yara_engine.scan(context)

            context.update(
                "yara",
                result
            )

        if self.quantum_engine:

            result = self.quantum_engine.compare(context)

            context.update(
                "quantum",
                result
            )

        if self.threat_intel:

            result = self.threat_intel.lookup(context)

            context.update(
                "threat_intel",
                result
            )

        if (
            self.sandbox_engine
            and context.file_type == "Executable"
        ):

            result = self.sandbox_engine.execute(context)

            context.update(
                "dynamic",
                result
            )

    # ------------------------------------------------

    def register_hash_analyzer(self, analyzer):

        self.hash_analyzer = analyzer

    def register_string_analyzer(self, analyzer):

        self.string_analyzer = analyzer

    def register_exe_analyzer(self, analyzer):

        self.exe_analyzer = analyzer

    def register_pdf_analyzer(self, analyzer):

        self.pdf_analyzer = analyzer

    def register_office_analyzer(self, analyzer):

        self.office_analyzer = analyzer

    def register_image_analyzer(self, analyzer):

        self.image_analyzer = analyzer

    def register_script_analyzer(self, analyzer):

        self.script_analyzer = analyzer

    def register_archive_analyzer(self, analyzer):

        self.archive_analyzer = analyzer

    def register_ml_engine(self, engine):

        self.ml_engine = engine

    def register_zero_day_engine(self, engine):

        self.zero_day_engine = engine

    def register_yara_engine(self, engine):

        self.yara_engine = engine

    def register_quantum_engine(self, engine):

        self.quantum_engine = engine

    def register_sandbox_engine(self, engine):

        self.sandbox_engine = engine

    def register_threat_intel(self, engine):

        self.threat_intel = engine