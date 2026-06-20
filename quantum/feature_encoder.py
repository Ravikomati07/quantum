"""
=========================================================
Quantum Feature Encoder

Converts a classical feature vector into a
normalized quantum state suitable for the
Quantum Similarity Engine.

Uses:
    Qiskit Aer Simulator

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import numpy as np


class QuantumFeatureEncoder:

    def __init__(

        self,

        max_features=256

    ):

        self.max_features = max_features

    # =====================================================
    # Validate Feature Vector
    # =====================================================

    def validate(

        self,

        feature_vector

    ):

        if feature_vector is None:

            raise ValueError(

                "Feature vector cannot be None."

            )

        if isinstance(

            feature_vector,

            np.ndarray

        ):

            feature_vector = feature_vector.tolist()

        if not isinstance(

            feature_vector,

            list

        ):

            raise TypeError(

                "Feature vector must be a list."

            )

        if len(feature_vector) == 0:

            raise ValueError(

                "Feature vector is empty."

            )

        return feature_vector

    # =====================================================
    # Convert To Float
    # =====================================================

    def to_float(

        self,

        feature_vector

    ):

        output = []

        for value in feature_vector:

            try:

                output.append(

                    float(value)

                )

            except Exception:

                output.append(

                    0.0

                )

        return output

    # =====================================================
    # Normalize Features
    # =====================================================

    def normalize(

        self,

        feature_vector

    ):

        vector = np.array(

            feature_vector,

            dtype=np.float64

        )

        minimum = np.min(vector)

        maximum = np.max(vector)

        if maximum - minimum == 0:

            return np.zeros_like(

                vector,

                dtype=np.float64

            )

        vector = (

            vector - minimum

        ) / (

            maximum - minimum

        )

        return vector

    # =====================================================
    # Resize Feature Vector
    # =====================================================

    def resize(

        self,

        feature_vector

    ):

        vector = list(feature_vector)

        if len(vector) > self.max_features:

            vector = vector[:self.max_features]

        elif len(vector) < self.max_features:

            padding = [

                0.0

            ] * (

                self.max_features -

                len(vector)

            )

            vector.extend(

                padding

            )

        return np.array(

            vector,

            dtype=np.float64

        )
        # =====================================================
    # L2 Normalize (Quantum State)
    # =====================================================

    def l2_normalize(

        self,

        feature_vector

    ):

        vector = np.array(

            feature_vector,

            dtype=np.float64

        )

        norm = np.linalg.norm(

            vector

        )

        if norm == 0:

            vector[0] = 1.0

            norm = 1.0

        return vector / norm

    # =====================================================
    # Encode Feature Vector
    # =====================================================

    def encode(

        self,

        feature_vector

    ):

        feature_vector = self.validate(

            feature_vector

        )

        feature_vector = self.to_float(

            feature_vector

        )

        feature_vector = self.normalize(

            feature_vector

        )

        feature_vector = self.resize(

            feature_vector

        )

        quantum_state = self.l2_normalize(

            feature_vector

        )

        return quantum_state

    # =====================================================
    # Check Quantum State
    # =====================================================

    def is_valid_state(

        self,

        quantum_state

    ):

        norm = np.linalg.norm(

            quantum_state

        )

        return np.isclose(

            norm,

            1.0,

            atol=1e-6

        )

    # =====================================================
    # State Information
    # =====================================================

    def state_info(

        self,

        quantum_state

    ):

        return {

            "dimension": len(

                quantum_state

            ),

            "norm": float(

                np.linalg.norm(

                    quantum_state

                )

            ),

            "minimum": float(

                np.min(

                    quantum_state

                )

            ),

            "maximum": float(

                np.max(

                    quantum_state

                )

            ),

            "mean": float(

                np.mean(

                    quantum_state

                )

            )

        }
        # =====================================================
    # Print State Information
    # =====================================================

    def print_state_info(self, quantum_state):

        info = self.state_info(quantum_state)

        print("=" * 60)
        print("QUANTUM STATE INFORMATION")
        print("=" * 60)
        print()

        print(f"Dimension : {info['dimension']}")
        print(f"Norm      : {info['norm']:.6f}")
        print(f"Minimum   : {info['minimum']:.6f}")
        print(f"Maximum   : {info['maximum']:.6f}")
        print(f"Mean      : {info['mean']:.6f}")

        print()

        if self.is_valid_state(quantum_state):
            print("Quantum State : VALID")
        else:
            print("Quantum State : INVALID")

        print()

    # =====================================================
    # Complete Encoding Pipeline
    # =====================================================

    def run(self, feature_vector):

        quantum_state = self.encode(feature_vector)

        self.print_state_info(quantum_state)

        return quantum_state


# =====================================================
# Main
# =====================================================

if __name__ == "__main__":

    np.random.seed(42)

    sample = np.random.rand(2381)

    encoder = QuantumFeatureEncoder()

    state = encoder.run(sample)

    print("=" * 60)
    print("FIRST 10 AMPLITUDES")
    print("=" * 60)
    print()

    print(state[:10])

    print()

    print("=" * 60)
    print("FEATURE ENCODER READY")
    print("=" * 60)