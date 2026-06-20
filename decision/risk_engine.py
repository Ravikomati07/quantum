"""
=========================================================
Risk Engine

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Combines the outputs of all detection engines
into one final malware risk score.

Author : Maha + ChatGPT
=========================================================
"""

from typing import Dict


# =========================================================
# Configuration
# =========================================================

# These weights MUST sum to 1.0
RISK_WEIGHTS = {

    "random_forest": 0.40,

    "isolation_forest": 0.35,

    "quantum": 0.25,

    # Reserved for future VM integration
    "vm": 0.40

}


# =========================================================
# Risk Engine
# =========================================================

class RiskEngine:

    """
    Combines all detection engines into one
    final malware risk assessment.
    """

    def __init__(self):

        print()

        print("=" * 70)
        print("INITIALIZING RISK ENGINE")
        print("=" * 70)

        self.weights = RISK_WEIGHTS.copy()

        print()

        print("Weights")

        print("-" * 70)

        for engine, weight in self.weights.items():

            print(f"{engine:20}: {weight}")

        print()

        print("Risk Engine Ready.")

        print()
    # -----------------------------------------------------

    def normalize_score(self, value):

        """
        Convert any score into a percentage
        between 0 and 100.
        """

        value = max(0.0, min(1.0, float(value)))

        return value * 100

    # -----------------------------------------------------

    def anomaly_to_score(self, anomaly_score):

        """
        Convert Isolation Forest anomaly score
        into a risk score.

        Isolation Forest:
            Negative = suspicious
            Positive = normal
        """

        if anomaly_score >= 0:

            return 0.0

        score = min(

            abs(anomaly_score),

            1.0

        )

        return score * 100

    # -----------------------------------------------------

    def level(self, risk_score):

        """
        Convert numeric score into
        a human-readable level.
        """

        if risk_score >= 90:

            return "Critical"

        elif risk_score >= 75:

            return "High"

        elif risk_score >= 50:

            return "Medium"

        elif risk_score >= 25:

            return "Low"

        else:

            return "Safe"
    # -----------------------------------------------------

    def evaluate(self, analysis):

        """
        Evaluate the outputs from all engines
        and produce a final risk assessment.
        """

        print()

        print("=" * 70)
        print("EVALUATING RISK")
        print("=" * 70)

        # ==================================================
        # Individual Scores
        # ==================================================

        rf_score = 0.0
        if_score = 0.0
        quantum_score = 0.0

        reasons = []

        # --------------------------------------------------
        # Random Forest
        # --------------------------------------------------

        if "random_forest" in analysis:

            rf = analysis["random_forest"]

            rf_score = self.normalize_score(

                rf["confidence"] / 100.0

            )

            if rf["prediction"] == 1:

                reasons.append(

                    "Random Forest classified the file as malware."

                )

        # --------------------------------------------------
        # Isolation Forest
        # --------------------------------------------------

        if "isolation_forest" in analysis:

            iso = analysis["isolation_forest"]

            if_score = self.anomaly_to_score(

                iso["anomaly_score"]

            )

            if iso["prediction"] == -1:

                reasons.append(

                    "Isolation Forest detected anomalous behavior."

                )

        # --------------------------------------------------
        # Quantum Assistant
        # --------------------------------------------------

        if "quantum" in analysis:

            quantum = analysis["quantum"]

            quantum_score = self.normalize_score(

                quantum.get("quantum_similarity", 0)

            )

            if (

    quantum["predicted_label"] == "malware"

    and

    quantum["quantum_similarity"] >= 0.75

):

                reasons.append(

                    "Quantum similarity to known suspicious samples is high."

                )

        # ==================================================
        # Weighted Score
        # ==================================================

        risk_score = (

            rf_score * self.weights["random_forest"]

            +

            if_score * self.weights["isolation_forest"]

            +

            quantum_score * self.weights["quantum"]

        )

        risk_score = round(

            risk_score,

            2

        )

        confidence = round(

            max(

                rf_score,

                if_score,

                quantum_score

            ),

            2

        )

        # ======================================================
# Final Verdict
# ======================================================

        if risk_score >= 90:

            verdict = "Highly Malicious"

        elif risk_score >= 75:

            verdict = "Malicious"

        elif risk_score >= 50:

            verdict = "Suspicious"

        elif risk_score >= 25:

            verdict = "Low Risk"

        else:

            verdict = "Benign"
        return {

            "risk_score": risk_score,

            "risk_level": self.level(

                risk_score

            ),

            "confidence": confidence,

            "verdict": verdict,

            "reasons": reasons

        }
# =========================================================
# Pretty Printing
# =========================================================

def pretty_print(result):

    print()

    print("=" * 70)
    print("FINAL RISK ASSESSMENT")
    print("=" * 70)

    print()

    print(f"Risk Score : {result['risk_score']:.2f}")

    print(f"Risk Level : {result['risk_level']}")

    print(f"Confidence : {result['confidence']:.2f}%")

    print(f"Verdict    : {result['verdict']}")

    print()

    print("Reasons")

    print("-" * 70)

    if result["reasons"]:

        for reason in result["reasons"]:

            print(f"• {reason}")

    else:

        print("No suspicious indicators detected.")

    print()

    print("=" * 70)


# =========================================================
# Testing
# =========================================================

if __name__ == "__main__":

    engine = RiskEngine()

    # -----------------------------------------------------
    # Dummy analyzer output
    # -----------------------------------------------------

    analysis = {

        "random_forest": {

            "prediction": 1,

            "confidence": 96.5

        },

        "isolation_forest": {

            "prediction": -1,

            "anomaly_score": -0.81

        },

        "quantum": {

            "quantum_similarity": 0.91

        }

    }

    result = engine.evaluate(

        analysis

    )

    pretty_print(

        result

    )