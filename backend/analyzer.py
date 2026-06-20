"""
=========================================================
Universal Malware Analyzer

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Main Analysis Pipeline

Author : Maha + ChatGPT
=========================================================
"""

import os
import traceback
import joblib
import numpy as np

from backend.feature_extractor import UniversalFeatureExtractor
from backend.feature_mapper import FeatureMapper

from backend.risk_engine import RiskEngine

from quantum.quantum_assistant import QuantumAssistant


# =========================================================
# Configuration
# =========================================================

MODEL_DIR = "models"

RANDOM_FOREST_MODEL = os.path.join(
    MODEL_DIR,
    "random_forest.pkl"
)

ISOLATION_FOREST_MODEL = os.path.join(
    MODEL_DIR,
    "isolation_forest.pkl"
)


# =========================================================
# Universal Analyzer
# =========================================================

class UniversalAnalyzer:

    """
    Coordinates the complete malware analysis pipeline.
    """

    def __init__(self):

        print()
        print("=" * 70)
        print("INITIALIZING UNIVERSAL ANALYZER")
        print("=" * 70)

        # -------------------------------------------------
        # Feature Extraction
        # -------------------------------------------------

        self.extractor = UniversalFeatureExtractor()

        self.mapper = FeatureMapper()

        # -------------------------------------------------
        # ML Models
        # -------------------------------------------------

        self.random_forest = None

        self.isolation_forest = None

        # -------------------------------------------------
        # Quantum
        # -------------------------------------------------

        self.quantum = QuantumAssistant()

        # -------------------------------------------------
        # Risk Engine
        # -------------------------------------------------

        self.risk_engine = RiskEngine()

        # -------------------------------------------------
        # Load Models
        # -------------------------------------------------

        self.load_models()

        print()
        print("Universal Analyzer Ready.")
        print()

    # -----------------------------------------------------

    def load_models(self):

        """
        Load trained ML models.
        """

        # ---------------- Random Forest ------------------

        try:

            if os.path.exists(RANDOM_FOREST_MODEL):

                self.random_forest = joblib.load(
                    RANDOM_FOREST_MODEL
                )

                print("✓ Random Forest Loaded")

            else:

                print("⚠ Random Forest Missing")

        except Exception as e:

            print()

            print("Random Forest could not be loaded")

            print(e)

            print()

        # --------------- Isolation Forest ----------------

        try:

            if os.path.exists(ISOLATION_FOREST_MODEL):

                self.isolation_forest = joblib.load(
                    ISOLATION_FOREST_MODEL
                )

                print("✓ Isolation Forest Loaded")

            else:

                print("⚠ Isolation Forest Missing")

        except Exception as e:

            print()

            print("Isolation Forest could not be loaded")

            print(e)

            print()
    # -----------------------------------------------------

    def analyze(self, file_path):

        """
        Complete malware analysis pipeline.
        """

        print()
        print("=" * 70)
        print("ANALYZING FILE")
        print("=" * 70)

        if not os.path.exists(file_path):

            raise FileNotFoundError(file_path)

        print()
        print("File :", file_path)

        # ==================================================
        # Feature Extraction
        # ==================================================

        print()
        print("Extracting Features...")

        features = self.extractor.extract(file_path)

        print("✓ Feature Extraction Complete")

        # ==================================================
        # Feature Mapping
        # ==================================================

        print()
        print("Creating Feature Vector...")

        vector = self.mapper.map(
            features,
            model="universal"
        )

        vector = np.asarray(
            vector,
            dtype=np.float32
        ).reshape(1, -1)

        print("Vector Shape :", vector.shape)

        # ==================================================
        # Analysis Dictionary
        # ==================================================

        analysis = {

    "file_name": os.path.basename(file_path),

    "file_path": file_path,

    "file_type": features.get(
        "file_type",
        "unknown"
    ),

    "features": features

}

        # ==================================================
        # Random Forest
        # ==================================================

        if self.random_forest is not None:

            try:

                print()
                print("Running Random Forest...")

                expected = self.random_forest.n_features_in_

                if vector.shape[1] == expected:

                    prediction = int(
                        self.random_forest.predict(
                            vector
                        )[0]
                    )

                    probability = float(

                        np.max(

                            self.random_forest.predict_proba(
                                vector
                            )

                        )

                    )

                    analysis["random_forest"] = {

                        "prediction": prediction,

                        "confidence": round(
                            probability * 100,
                            2
                        )

                    }

                    print("✓ Random Forest Complete")

                else:

                    print()

                    print(

                        f"⚠ Random Forest skipped "

                        f"(expects {expected} features, "

                        f"received {vector.shape[1]})"

                    )

            except Exception:

                print()

                print("Random Forest Error")

                traceback.print_exc()

        # ==================================================
        # Isolation Forest
        # ==================================================

        if self.isolation_forest is not None:

            try:

                print()
                print("Running Isolation Forest...")

                prediction = int(

                    self.isolation_forest.predict(
                        vector
                    )[0]

                )

                anomaly_score = float(

                    self.isolation_forest.decision_function(
                        vector
                    )[0]

                )

                analysis["isolation_forest"] = {

                    "prediction": prediction,

                    "anomaly_score": round(
                        anomaly_score,
                        4
                    )

                }

                print("✓ Isolation Forest Complete")

            except Exception:

                print()

                print("Isolation Forest Error")

                traceback.print_exc()

        # ==================================================
        # Quantum Assistant
        # ==================================================

        try:

            print()
            print("Running Quantum Analysis...")

            analysis["quantum"] = self.quantum.summarize(

                vector.flatten()

            )

            print("✓ Quantum Analysis Complete")

        except Exception:

            print()

            print("Quantum Error")

            traceback.print_exc()

        # ==================================================
        # Risk Engine
        # ==================================================

        print()
        print("Calculating Final Risk...")

        analysis["risk"] = self.risk_engine.evaluate(

            analysis

        )

        print("✓ Risk Assessment Complete")

        return analysis
# =========================================================
# Pretty Printing
# =========================================================

def pretty_print(result):

    print()
    print("=" * 80)
    print("UNIVERSAL MALWARE ANALYSIS REPORT")
    print("=" * 80)

    print()
    print(f"File      : {result['file_path']}")
    print(f"File Type : {result['file_type']}")

    # ------------------------------------------------------

    if "random_forest" in result:

        print()
        print("-" * 80)
        print("RANDOM FOREST")
        print("-" * 80)

        print(
            f"Prediction : {result['random_forest']['prediction']}"
        )

        print(
            f"Confidence : {result['random_forest']['confidence']}%"
        )

    # ------------------------------------------------------

    if "isolation_forest" in result:

        print()
        print("-" * 80)
        print("ISOLATION FOREST")
        print("-" * 80)

        print(
            f"Prediction    : {result['isolation_forest']['prediction']}"
        )

        print(
            f"Anomaly Score : {result['isolation_forest']['anomaly_score']}"
        )

    # ------------------------------------------------------

    if "quantum" in result:

        q = result["quantum"]

        print()
        print("-" * 80)
        print("QUANTUM ASSISTANT")
        print("-" * 80)

        print(
            f"Similarity     : {q['quantum_similarity']}"
        )

        print(
            f"Confidence     : {q['quantum_confidence']}%"
        )

        print(
            f"Level          : {q['quantum_level']}"
        )

        print(
            f"Recommendation : {q['recommendation']}"
        )

        print()

        print("Matched Reference")

        for key, value in q["matched_reference"].items():

            print(f"  {key:18}: {value}")

    # ------------------------------------------------------

    if "risk" in result:

        r = result["risk"]

        print()
        print("=" * 80)
        print("FINAL RISK ASSESSMENT")
        print("=" * 80)

        print()

        print(f"Risk Score : {r['risk_score']}")

        print(f"Risk Level : {r['risk_level']}")

        print(f"Confidence : {r['confidence']}%")

        print(f"Verdict    : {r['verdict']}")

        print()

        if r["reasons"]:

            print("Reasons")

            print("-" * 80)

            for reason in r["reasons"]:

                print(f"• {reason}")

    print()
    print("=" * 80)
# =========================================================
# Main
# =========================================================

def main():

    analyzer = UniversalAnalyzer()

    print()

    file_path = input(

        "Enter file path : "

    ).strip()

    try:

        result = analyzer.analyze(

            file_path

        )

        pretty_print(

            result

        )

    except Exception as e:

        print()

        print("=" * 80)

        print("ANALYSIS FAILED")

        print("=" * 80)

        print()

        print(e)

        print()

        traceback.print_exc()


# =========================================================

if __name__ == "__main__":

    main()