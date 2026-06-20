"""
======================================================================

Universal Analyzer

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Pipeline

Upload
    ↓
EMBER Feature Extraction
    ↓
Random Forest
    ↓
Isolation Forest
    ↓
Quantum Similarity
    ↓
Dynamic Analysis
    ↓
Hybrid Risk Engine
    ↓
Final Report

======================================================================
"""

import os
import time
import traceback

# ============================================================
# Backend
# ============================================================

from backend.ember_extractor import EmberExtractor
from backend.inference import InferenceEngine

# ============================================================
# Quantum
# ============================================================

from quantum.reference_database import QuantumReferenceDatabase
from quantum.similarity_engine import QuantumSimilarityEngine

# ============================================================
# Dynamic Analysis
# ============================================================

from sandbox.vmware_analyzer import VMwareAnalyzer

# ============================================================
# Risk Engine
# ============================================================

from decision.risk_engine import RiskEngine


# ============================================================
# Universal Analyzer
# ============================================================

class UniversalAnalyzer:

    """
    Complete Malware Analysis Backend
    """

    # ========================================================
    # Constructor
    # ========================================================

    def __init__(self):

        print()

        print("=" * 70)

        print("INITIALIZING UNIVERSAL ANALYZER")

        print("=" * 70)

        # ----------------------------------------------------
        # EMBER
        # ----------------------------------------------------

        self.ember = EmberExtractor()

        # ----------------------------------------------------
        # Machine Learning
        # ----------------------------------------------------

        self.inference = InferenceEngine()

        # ----------------------------------------------------
        # Quantum
        # ----------------------------------------------------

        self.quantum = QuantumSimilarityEngine()

        self.reference_database = QuantumReferenceDatabase()

        loaded = self.reference_database.load_into_engine(

            self.quantum

        )

        print()

        print(

            f"Quantum References Loaded : {loaded}"

        )

        # ----------------------------------------------------
        # Dynamic Analysis
        # ----------------------------------------------------

        self.vm = VMwareAnalyzer()

        # ----------------------------------------------------
        # Risk Engine
        # ----------------------------------------------------

        self.risk = RiskEngine()

        print()

        print("=" * 70)

        print("UNIVERSAL ANALYZER READY")

        print("=" * 70)

    # ========================================================
    # Validate File
    # ========================================================

    def validate_file(

        self,

        file_path

    ):

        if not os.path.exists(file_path):

            raise FileNotFoundError(

                file_path

            )

        if not os.path.isfile(file_path):

            raise ValueError(

                "Invalid file."

            )

        return True

    # ========================================================
    # File Type
    # ========================================================

    def file_type(

        self,

        file_path

    ):

        extension = os.path.splitext(

            file_path

        )[1].lower()

        supported = [

            ".exe",

            ".dll",

            ".sys"

        ]

        if extension in supported:

            return "executable"

        return "unsupported"

    # ========================================================
    # Empty Report
    # ========================================================

    def empty_report(self):

        return {

            "file": {},

            "ember": {},

            "random_forest": {},

            "isolation_forest": {},

            "quantum": {},

            "dynamic": {},

            "risk": {},

            "analysis_time": 0

        }
            # ========================================================
    # EMBER Analysis
    # ========================================================

    def ember_analysis(

        self,

        file_path

    ):

        print()

        print("=" * 70)

        print("EMBER FEATURE EXTRACTION")

        print("=" * 70)

        vector = self.ember.extract(

            file_path

        )

        return {

            "dimension": len(vector),

            "vector": vector

        }

    # ========================================================
    # Machine Learning Analysis
    # ========================================================

    def ml_analysis(

        self,

        feature_vector

    ):

        print()

        print("=" * 70)

        print("MACHINE LEARNING ANALYSIS")

        print("=" * 70)

        rf = self.inference.random_forest_prediction(

            feature_vector

        )

        iso = self.inference.isolation_prediction(

            feature_vector

        )

        print()

        print("Random Forest")

        print("-" * 30)

        print(

            f"Prediction : {rf['verdict']}"

        )

        print(

            f"Malware Probability : "

            f"{rf['malware_probability']:.4f}"

        )

        print()

        print("Isolation Forest")

        print("-" * 30)

        print(

            f"Prediction : "

            f"{iso['prediction']}"

        )

        print(

            f"Anomaly Score : "

            f"{iso['score']:.6f}"

        )

        return {

            "random_forest": rf,

            "isolation_forest": iso

        }

    # ========================================================
    # Dynamic Analysis
    # ========================================================

    def dynamic_analysis(

        self,

        log_file="sandbox/logs/sysmon.xml"

    ):

        print()

        print("=" * 70)

        print("DYNAMIC ANALYSIS")

        print("=" * 70)

        try:

            return self.vm.analyze(

                log_file

            )

        except Exception:

            print(

                "Dynamic analysis unavailable."

            )

            return None

    # ========================================================
    # Quantum Analysis
    # ========================================================

    def quantum_analysis(

        self,

        feature_vector

    ):

        print()

        print("=" * 70)

        print("QUANTUM SIMILARITY ANALYSIS")

        print("=" * 70)

        result = self.quantum.run(

            feature_vector

        )

        print()

        print(

            f"Similarity : "

            f"{result['quantum_similarity']:.4f}"

        )

        print(

            f"Label      : "

            f"{result['predicted_label']}"

        )

        print(

            f"Family     : "

            f"{result['closest_family']}"

        )

        return result

    # ========================================================
    # Preprocessing Pipeline
    # ========================================================

    def preprocess(

        self,

        file_path

    ):

        ember = self.ember_analysis(

            file_path

        )

        vector = ember["vector"]

        ml = self.ml_analysis(

            vector

        )

        return {

            "ember": ember,

            "vector": vector,

            "ml": ml

        }
        # ========================================================
    # EMBER Analysis
    # ========================================================

    def ember_analysis(self, file_path):

        print()
        print("=" * 70)
        print("EMBER FEATURE EXTRACTION")
        print("=" * 70)

        vector = self.ember.extract(file_path)

        return {

            "dimension": len(vector),

            "vector": vector

        }

    # ========================================================
    # Machine Learning
    # ========================================================

    def ml_analysis(self, feature_vector):

        print()
        print("=" * 70)
        print("MACHINE LEARNING ANALYSIS")
        print("=" * 70)

        rf = self.inference.random_forest_prediction(

            feature_vector

        )

        iso = self.inference.isolation_prediction(

            feature_vector

        )

        print()

        print("Random Forest")

        print("-------------------------")

        print(f"Prediction : {rf['verdict']}")

        print(

            f"Malware Probability : "

            f"{rf['malware_probability']:.4f}"

        )

        print()

        print("Isolation Forest")

        print("-------------------------")

        print(

            f"Prediction : {iso['prediction']}"

        )

        print(

            f"Anomaly Score : "

            f"{iso['score']:.6f}"

        )

        return {

            "random_forest": rf,

            "isolation_forest": iso

        }
        # ========================================================
    # Feature Extraction + ML
    # ========================================================

    def preprocess(self, file_path):

        ember = self.ember_analysis(

            file_path

        )

        vector = ember["vector"]

        ml = self.ml_analysis(

            vector

        )

        return {

            "ember": ember,

            "vector": vector,

            "ml": ml

        }
        # ========================================================
    # Quantum Analysis
    # ========================================================

            # ========================================================
# Quantum Analysis
# ========================================================

    def quantum_analysis(self, feature_vector):

        print()
        print("=" * 70)
        print("QUANTUM SIMILARITY ANALYSIS")
        print("=" * 70)

        result = self.quantum.run(feature_vector)

        print()

        print(f"Similarity : {result['quantum_similarity']:.4f}")
        print(f"Label      : {result['predicted_label']}")
        print(f"Family     : {result['closest_family']}")

        return result

        # ========================================================
        # Risk Analysis
        # ========================================================

        # ========================================================
    # Hybrid Risk Analysis
    # ========================================================

    def risk_analysis(

        self,

        ml_result,

        quantum_result,

        dynamic_result=None

    ):

        print()

        print("=" * 70)

        print("RISK ANALYSIS")

        print("=" * 70)

        analysis = {

            "random_forest": {

                "prediction":

                    ml_result["random_forest"]["prediction"],

                "confidence":

                    ml_result["random_forest"][

                        "malware_probability"

                    ] * 100

            },

            "isolation_forest": {

                "prediction":

                    ml_result["isolation_forest"]["prediction"],

                "anomaly_score":

                    ml_result["isolation_forest"]["score"]

            },

            "quantum": quantum_result

        }

        # ----------------------------------------------------
        # Dynamic Analysis (Optional)
        # ----------------------------------------------------

        if dynamic_result is not None:

            analysis["vm"] = dynamic_result

        return self.risk.evaluate(

            analysis

        )

    # ========================================================
    # Complete Analysis Pipeline
    # ========================================================

    def analyze(

        self,

        file_path

    ):

        start = time.time()

        self.validate_file(

            file_path

        )

        if self.file_type(

            file_path

        ) != "executable":

            raise ValueError(

                "Unsupported executable."

            )

        report = self.empty_report()

        # ----------------------------------------------------
        # EMBER + ML
        # ----------------------------------------------------

        data = self.preprocess(

            file_path

        )

        # ----------------------------------------------------
        # Quantum
        # ----------------------------------------------------

        quantum = self.quantum_analysis(

            data["vector"]

        )

        # ----------------------------------------------------
        # Dynamic Analysis
        # ----------------------------------------------------

        dynamic = self.dynamic_analysis()

        # ----------------------------------------------------
        # Risk
        # ----------------------------------------------------

        risk = self.risk_analysis(

            data["ml"],

            quantum,

            dynamic

        )

        # ----------------------------------------------------
        # File
        # ----------------------------------------------------

        report["file"] = {

            "filename":

                os.path.basename(

                    file_path

                ),

            "path":

                file_path

        }

        # ----------------------------------------------------

        report["ember"] = data["ember"]

        report["random_forest"] = data["ml"]["random_forest"]

        report["isolation_forest"] = data["ml"]["isolation_forest"]

        report["quantum"] = quantum

        report["dynamic"] = dynamic

        report["risk"] = risk

        report["analysis_time"] = round(

            time.time() - start,

            3

        )

        return report
    # ========================================================
    # Pretty Print Report
    # ========================================================

    def pretty_print(

        self,

        report

    ):

        print()

        print("=" * 70)

        print("FINAL ANALYSIS REPORT")

        print("=" * 70)

        # =====================================================
        # File
        # =====================================================

        print()

        print("FILE")

        print("-" * 30)

        print(

            "Filename :",

            report["file"]["filename"]

        )

        print(

            "Path     :",

            report["file"]["path"]

        )

        # =====================================================
        # EMBER
        # =====================================================

        print()

        print("EMBER")

        print("-" * 30)

        print(

            "Feature Dimension :",

            report["ember"]["dimension"]

        )

        # =====================================================
        # Random Forest
        # =====================================================

        rf = report["random_forest"]

        print()

        print("RANDOM FOREST")

        print("-" * 30)

        print(

            "Prediction :",

            rf["verdict"]

        )

        print(

            "Malware Probability :",

            f"{rf['malware_probability']:.4f}"

        )

        print(

            "Benign Probability :",

            f"{rf['benign_probability']:.4f}"

        )

        # =====================================================
        # Isolation Forest
        # =====================================================

        iso = report["isolation_forest"]

        print()

        print("ISOLATION FOREST")

        print("-" * 30)

        print(

            "Prediction :",

            iso["prediction"]

        )

        print(

            "Anomaly Score :",

            f"{iso['score']:.6f}"

        )

        # =====================================================
        # Quantum
        # =====================================================

        quantum = report["quantum"]

        print()

        print("QUANTUM")

        print("-" * 30)

        print(

            "Similarity :",

            f"{quantum['quantum_similarity']:.4f}"

        )

        print(

            "Family :",

            quantum["closest_family"]

        )

        print(

            "Prediction :",

            quantum["predicted_label"]

        )

        # =====================================================
        # Dynamic Analysis
        # =====================================================

        dynamic = report.get(

            "dynamic"

        )

        if dynamic is not None:

            print()

            print("DYNAMIC ANALYSIS")

            print("-" * 30)

            print(

                "Behavior Score :",

                dynamic["behavior_score"]

            )

            print(

                "Processes Created :",

                dynamic["processes_created"]

            )

            print(

                "Files Created :",

                dynamic["files_created"]

            )

            print(

                "Registry Changes :",

                dynamic["registry_changes"]

            )

            print(

                "Network Connections :",

                dynamic["network_connections"]

            )

            print(

                "DNS Queries :",

                dynamic["dns_queries"]

            )

            print(

                "Persistence :",

                dynamic["persistence_detected"]

            )

            print(

                "Process Injection :",

                dynamic["process_injection"]

            )

            print(

                "PowerShell :",

                dynamic["powershell_execution"]

            )

            print(

                "CMD :",

                dynamic["cmd_execution"]

            )

            print(

                "Verdict :",

                dynamic["verdict"]

            )

        # =====================================================
        # Risk
        # =====================================================

        risk = report["risk"]

        print()

        print("RISK")

        print("-" * 30)

        print(

            "Risk Score :",

            risk["risk_score"]

        )

        print(

            "Risk Level :",

            risk["risk_level"]

        )

        print(

            "Confidence :",

            risk["confidence"]

        )

        print(

            "Verdict :",

            risk["verdict"]

        )

        print()

        print("Reasons")

        print("-" * 30)

        if len(

            risk["reasons"]

        ) == 0:

            print(

                "No suspicious indicators."

            )

        else:

            for reason in risk["reasons"]:

                print(

                    "-", reason

                )

        # =====================================================
        # Time
        # =====================================================

        print()

        print(

            "Analysis Time :",

            report["analysis_time"],

            "seconds"

        )

        print()

        print("=" * 70)
    # ========================================================
    # Run Analyzer
    # ========================================================

    def run(

        self,

        file_path

    ):

        try:

            report = self.analyze(

                file_path

            )

            self.pretty_print(

                report

            )

            return report

        except KeyboardInterrupt:

            print()

            print("=" * 70)

            print("ANALYSIS CANCELLED")

            print("=" * 70)

            return None

        except Exception as error:

            print()

            print("=" * 70)

            print("ANALYSIS FAILED")

            print("=" * 70)

            print()

            print(error)

            print()

            traceback.print_exc()

            return None


# ============================================================
# Main
# ============================================================

if __name__ == "__main__":

    SAMPLE = "sample.exe"

    analyzer = UniversalAnalyzer()

    analyzer.run(

        SAMPLE

    )