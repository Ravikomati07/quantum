"""
=========================================================
Quantum Assistant

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Compares uploaded files against the Quantum
Reference Library.

Author : Maha 
=========================================================
"""

import os
import json
import joblib
import numpy as np

from quantum.quantum_encoder import QuantumEncoder
from quantum.quantum_similarity import QuantumSimilarity


# =========================================================
# Configuration
# =========================================================

MODEL_DIR = "models"

REFERENCE_VECTOR_FILE = os.path.join(
    MODEL_DIR,
    "quantum_reference_vectors.npy"
)

REFERENCE_METADATA_FILE = os.path.join(
    MODEL_DIR,
    "quantum_reference_metadata.json"
)

SCALER_FILE = os.path.join(
    MODEL_DIR,
    "quantum_reference_scaler.pkl"
)


# =========================================================
# Quantum Assistant
# =========================================================

class QuantumAssistant:

    def __init__(self):

        print()
        print("=" * 60)
        print("INITIALIZING QUANTUM ASSISTANT")
        print("=" * 60)

        self.encoder = QuantumEncoder()

        self.similarity = QuantumSimilarity()

        self.reference_vectors = None

        self.metadata = None

        self.scaler = None

        self.load_reference_library()

    # -----------------------------------------------------

    def load_reference_library(self):

        """
        Load quantum reference vectors,
        metadata and scaler.
        """

        if not os.path.exists(REFERENCE_VECTOR_FILE):

            raise FileNotFoundError(

                REFERENCE_VECTOR_FILE

            )

        if not os.path.exists(REFERENCE_METADATA_FILE):

            raise FileNotFoundError(

                REFERENCE_METADATA_FILE

            )

        if not os.path.exists(SCALER_FILE):

            raise FileNotFoundError(

                SCALER_FILE

            )

        print()

        print("Loading Quantum Reference Library...")

        self.reference_vectors = np.load(

            REFERENCE_VECTOR_FILE

        )

        with open(

            REFERENCE_METADATA_FILE,

            "r",

            encoding="utf-8"

        ) as file:

            self.metadata = json.load(file)

        self.scaler = joblib.load(

            SCALER_FILE

        )

        print()

        print("Reference vectors :",

              self.reference_vectors.shape)

        print("Metadata records  :",

              len(self.metadata))

        print()

        print("Quantum Assistant Ready.")

        print()
            # -----------------------------------------------------

    def analyze(self, feature_vector):

        """
        Analyze an uploaded feature vector against
        the Quantum Reference Library.
        """

        print()

        print("=" * 60)
        print("QUANTUM ANALYSIS")
        print("=" * 60)

        # ---------------------------------------------
        # Prepare uploaded vector
        # ---------------------------------------------

        feature_vector = np.asarray(
            feature_vector,
            dtype=np.float32
        ).reshape(1, -1)

        feature_vector = self.scaler.transform(
            feature_vector
        )

        feature_vector = feature_vector.flatten()

        # ---------------------------------------------
        # Compare against every reference vector
        # ---------------------------------------------

        similarities = []

        for index, reference in enumerate(

            self.reference_vectors

        ):

            similarity = self.similarity.fidelity(

                feature_vector,

                reference

            )

            similarities.append(

                {

                    "index": index,

                    "similarity": similarity

                }

            )

        # ---------------------------------------------
        # Highest similarity
        # ---------------------------------------------

        best = max(

            similarities,

            key=lambda x: x["similarity"]

        )

        best_index = best["index"]

        best_similarity = float(

            best["similarity"]

        )

        metadata = self.metadata[best_index]

        confidence = round(

            best_similarity * 100,

            2

        )

        level = self.similarity.similarity_level(

            best_similarity

        )

        print()

        print(

            f"Highest Similarity : {best_similarity:.4f}"

        )

        print(

            f"Reference ID       : {metadata['reference_id']}"

        )

        print()

        return {

            "quantum_similarity": round(

                best_similarity,

                4

            ),

            "quantum_confidence": confidence,

            "quantum_level": level,

            "matched_reference": metadata

        }
    # -----------------------------------------------------

    def recommendation(self, similarity):

        """
        Generate a recommendation based on
        quantum similarity.
        """

        if similarity >= 0.90:

            return "Very High Malware Similarity"

        elif similarity >= 0.75:

            return "High Malware Similarity"

        elif similarity >= 0.50:

            return "Moderate Similarity"

        elif similarity >= 0.25:

            return "Low Similarity"

        else:

            return "No Significant Similarity"

    # -----------------------------------------------------

    def summarize(self, feature_vector):

        """
        Complete quantum analysis.
        """

        result = self.analyze(

            feature_vector

        )

        result["recommendation"] = self.recommendation(

            result["quantum_similarity"]

        )

        return result
# =========================================================
# Testing
# =========================================================

if __name__ == "__main__":

    assistant = QuantumAssistant()

    # -----------------------------------------------------
    # Dummy feature vector
    # Replace with FeatureMapper output later.
    # -----------------------------------------------------

    sample = np.random.rand(

        assistant.reference_vectors.shape[1]

    )

    result = assistant.summarize(

        sample

    )

    print()

    print("=" * 70)
    print("QUANTUM ANALYSIS RESULT")
    print("=" * 70)

    print()

    for key, value in result.items():

        print(f"{key}")

        print(value)

        print()