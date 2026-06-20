"""
=========================================================
Quantum Similarity Engine

Compares an uploaded quantum state against
reference quantum states.

Uses:
    Feature Encoder
    Quantum SWAP Test

=========================================================
"""

import numpy as np

from quantum.feature_encoder import QuantumFeatureEncoder
from quantum.swap_test import QuantumSwapTest


class QuantumSimilarityEngine:

    def __init__(self):

        self.encoder = QuantumFeatureEncoder()

        self.swap_test = QuantumSwapTest()

        self.reference_database = []

    # =====================================================
    # Clear Database
    # =====================================================

    def clear(self):

        self.reference_database.clear()

    # =====================================================
    # Add Reference Sample
    # =====================================================

    def add_reference(

        self,

        feature_vector,

        label,

        family="Unknown"

    ):

        state = self.encoder.encode(

            feature_vector

        )

        self.reference_database.append(

            {

                "state": state,

                "label": label,

                "family": family

            }

        )

    # =====================================================
    # Build Database
    # =====================================================

    def build_database(

        self,

        feature_vectors,

        labels,

        families=None

    ):

        self.clear()

        if families is None:

            families = [

                "Unknown"

            ] * len(feature_vectors)

        for vector, label, family in zip(

            feature_vectors,

            labels,

            families

        ):

            self.add_reference(

                vector,

                label,

                family

            )

    # =====================================================
    # Compare Uploaded Sample
    # =====================================================

    def compare(

        self,

        feature_vector

    ):

        if len(

            self.reference_database

        ) == 0:

            raise RuntimeError(

                "Reference database is empty."

            )

        uploaded_state = self.encoder.encode(

            feature_vector

        )

        results = []

        for sample in self.reference_database:

            quantum = self.swap_test.compare(

                uploaded_state,

                sample["state"]

            )

            results.append(

                {

                    "label": sample["label"],

                    "family": sample["family"],

                    "similarity":

                        quantum["similarity"],

                    "quantum_score":

                        quantum["quantum_score"]

                }

            )

        results.sort(

            key=lambda x:

            x["similarity"],

            reverse=True

        )

        best = results[0]

        return {

            "quantum_similarity":

                best["similarity"],

            "quantum_score":

                best["quantum_score"],

            "closest_family":

                best["family"],

            "predicted_label":

                best["label"],

            "top_matches":

                results[:5]

        }

    # =====================================================
    # Print Results
    # =====================================================

    def print_result(

        self,

        result

    ):

        print()

        print("=" * 60)

        print("QUANTUM SIMILARITY RESULT")

        print("=" * 60)

        print()

        print(

            "Closest Family :",

            result["closest_family"]

        )

        print(

            "Predicted Label :",

            result["predicted_label"]

        )

        print(

            "Similarity :",

            round(

                result["quantum_similarity"],

                6

            )

        )

        print(

            "Quantum Score :",

            round(

                result["quantum_score"],

                2

            ),

            "%"

        )

        print()

        print("Top Matches")

        print("-" * 60)

        for match in result["top_matches"]:

            print(

                f"{match['family']:<20}"

                f"{match['similarity']:.4f}"

            )

        print()

    # =====================================================
    # Run
    # =====================================================

    def run(

        self,

        feature_vector

    ):

        result = self.compare(

            feature_vector

        )

        self.print_result(

            result

        )

        return result


# =====================================================
# Main
# =====================================================

if __name__ == "__main__":

    np.random.seed(42)

    engine = QuantumSimilarityEngine()

    vectors = []

    labels = []

    families = []

    for i in range(10):

        vectors.append(

            np.random.rand(

                2381

            )

        )

        labels.append(

            i % 2

        )

        families.append(

            f"Family_{i}"

        )

    engine.build_database(

        vectors,

        labels,

        families

    )

    uploaded = np.random.rand(

        2381

    )

    engine.run(

        uploaded

    )