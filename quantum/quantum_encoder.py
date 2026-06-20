"""
=========================================================
Quantum Feature Encoder

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Converts classical feature vectors into
quantum statevectors using amplitude encoding.

Author : Maha + ChatGPT
=========================================================
"""

import math
import numpy as np

from qiskit.quantum_info import Statevector

from quantum.quantum_config import (

    NORMALIZE_VECTOR,

    PAD_TO_POWER_OF_TWO,

    VERBOSE

)


# =========================================================
# Quantum Encoder
# =========================================================

class QuantumEncoder:

    """
    Encodes classical feature vectors into
    quantum statevectors.
    """

    def __init__(self):

        if VERBOSE:

            print()

            print("[Quantum] Encoder Initialized")

    # -----------------------------------------------------

    def normalize(self, vector):

        """
        Normalize a vector to unit length.
        """

        vector = np.asarray(

            vector,

            dtype=np.float64

        )

        norm = np.linalg.norm(vector)

        if norm == 0:

            return vector

        return vector / norm

    # -----------------------------------------------------

    def next_power_of_two(self, n):

        """
        Returns the nearest power of two.
        """

        return 1 << (n - 1).bit_length()

    # -----------------------------------------------------

    def pad_vector(self, vector):

        """
        Pad vector with zeros until its
        length becomes a power of two.
        """

        length = len(vector)

        target = self.next_power_of_two(length)

        if target == length:

            return vector

        padded = np.zeros(

            target,

            dtype=np.float64

        )

        padded[:length] = vector

        return padded
    # -----------------------------------------------------

    def encode(self, vector):

        """
        Convert a classical feature vector into
        a quantum Statevector using amplitude encoding.
        """

        vector = np.asarray(
            vector,
            dtype=np.float64
        )

        if NORMALIZE_VECTOR:

            vector = self.normalize(vector)

        if PAD_TO_POWER_OF_TWO:

            vector = self.pad_vector(vector)

            # Normalize again after padding
            vector = self.normalize(vector)

        try:

            state = Statevector(vector)

        except Exception as e:

            raise RuntimeError(

                f"Quantum encoding failed:\n{e}"

            )

        if VERBOSE:

            print()

            print("=" * 60)
            print("QUANTUM ENCODER")
            print("=" * 60)

            print()

            print(f"Original Length : {len(vector)}")

            print(f"State Dimension : {state.dim}")

            print(f"Qubits          : {state.num_qubits}")

            print()

        return state

    # -----------------------------------------------------

    def state_info(self, state):

        """
        Return useful information about
        a quantum state.
        """

        return {

            "dimension": state.dim,

            "num_qubits": state.num_qubits,

            "probabilities": state.probabilities(),

            "amplitudes": state.data

        }
# =========================================================
# Testing
# =========================================================

if __name__ == "__main__":

    encoder = QuantumEncoder()

    sample = np.array([

        0.12,
        0.44,
        0.92,
        0.37,
        0.51,
        0.28

    ])

    state = encoder.encode(sample)

    info = encoder.state_info(state)

    print("=" * 60)
    print("STATE INFORMATION")
    print("=" * 60)

    print()

    print("Qubits :", info["num_qubits"])

    print("Dimension :", info["dimension"])

    print()

    print("First 8 Amplitudes")

    print(info["amplitudes"][:8])

    print()

    print("Probability Sum")

    print(info["probabilities"].sum())