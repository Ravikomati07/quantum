"""
=========================================================
Quantum Similarity Engine

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Compares two quantum statevectors.

Author : Maha + ChatGPT
=========================================================
"""

import numpy as np

from qiskit.quantum_info import state_fidelity

from quantum.quantum_encoder import QuantumEncoder

from quantum.quantum_config import VERBOSE


# =========================================================
# Quantum Similarity
# =========================================================

class QuantumSimilarity:

    """
    Computes similarity between two
    quantum statevectors.
    """

    def __init__(self):

        self.encoder = QuantumEncoder()

        if VERBOSE:

            print()

            print("[Quantum] Similarity Engine Initialized")

    # -----------------------------------------------------

    def encode_vectors(

        self,

        vector_a,

        vector_b

    ):

        """
        Encode two classical vectors into
        quantum statevectors.
        """

        state_a = self.encoder.encode(vector_a)

        state_b = self.encoder.encode(vector_b)

        return state_a, state_b

    # -----------------------------------------------------

    def fidelity(

        self,

        vector_a,

        vector_b

    ):

        """
        Compute quantum state fidelity.
        """

        state_a, state_b = self.encode_vectors(

            vector_a,

            vector_b

        )

        similarity = state_fidelity(

            state_a,

            state_b

        )

        return float(similarity)
    # -----------------------------------------------------

    def distance(

        self,

        vector_a,

        vector_b

    ):

        """
        Quantum distance based on fidelity.

        Distance = 1 - Fidelity
        """

        similarity = self.fidelity(

            vector_a,

            vector_b

        )

        return float(1.0 - similarity)

    # -----------------------------------------------------

    def similarity_level(

        self,

        similarity

    ):

        """
        Convert similarity score into
        human-readable category.
        """

        if similarity >= 0.90:

            return "Very High"

        elif similarity >= 0.75:

            return "High"

        elif similarity >= 0.50:

            return "Medium"

        elif similarity >= 0.25:

            return "Low"

        else:

            return "Very Low"

    # -----------------------------------------------------

    def compare(

        self,

        vector_a,

        vector_b

    ):

        """
        Compare two vectors and return
        a complete similarity report.
        """

        similarity = self.fidelity(

            vector_a,

            vector_b

        )

        distance = 1.0 - similarity

        confidence = similarity * 100

        report = {

            "similarity": round(

                similarity,

                4

            ),

            "distance": round(

                distance,

                4

            ),

            "confidence": round(

                confidence,

                2

            ),

            "level": self.similarity_level(

                similarity

            )

        }

        return report
# =========================================================
# Testing
# =========================================================

if __name__ == "__main__":

    engine = QuantumSimilarity()

    malware = np.array([

        0.91,
        0.81,
        0.73,
        0.61,
        0.42,
        0.29

    ])

    sample = np.array([

        0.89,
        0.79,
        0.75,
        0.60,
        0.40,
        0.30

    ])

    result = engine.compare(

        malware,

        sample

    )

    print()

    print("=" * 60)
    print("QUANTUM SIMILARITY")
    print("=" * 60)

    print()

    for key, value in result.items():

        print(f"{key:15}: {value}")