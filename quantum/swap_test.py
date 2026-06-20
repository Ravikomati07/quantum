"""
=========================================================
Quantum SWAP Test

Hybrid Quantum-Assisted Malware Detection

Uses:
    - Qiskit
    - Aer Simulator
    - QuantumCircuit.initialize()

Author:
    Final Project Version
=========================================================
"""

import time
import numpy as np

from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator


class QuantumSwapTest:

    """
    Computes quantum similarity between two
    normalized quantum states using the SWAP Test.
    """

    def __init__(

        self,

        num_qubits=8,

        shots=4096

    ):

        self.num_qubits = num_qubits

        self.state_dimension = 2 ** num_qubits

        self.shots = shots

        self.simulator = AerSimulator()

    # =====================================================
    # Validate State
    # =====================================================

    def validate_state(

        self,

        state

    ):

        state = np.asarray(

            state,

            dtype=np.float64

        )

        if len(state) != self.state_dimension:

            raise ValueError(

                f"Expected "

                f"{self.state_dimension} amplitudes "

                f"but received {len(state)}."

            )

        norm = np.linalg.norm(state)

        if not np.isclose(

            norm,

            1.0,

            atol=1e-6

        ):

            raise ValueError(

                "Quantum state must be normalized."

            )

        return state

    # =====================================================
    # Build Registers
    # =====================================================

    def create_circuit(self):

        total_qubits = (

            1 +

            self.num_qubits +

            self.num_qubits

        )

        circuit = QuantumCircuit(

            total_qubits,

            1

        )

        ancilla = 0

        register_a = list(

            range(

                1,

                1 +

                self.num_qubits

            )

        )

        register_b = list(

            range(

                1 +

                self.num_qubits,

                total_qubits

            )

        )

        return (

            circuit,

            ancilla,

            register_a,

            register_b

        )

    # =====================================================
    # Initialize Quantum States
    # =====================================================

    def initialize_states(

        self,

        circuit,

        state_a,

        state_b,

        register_a,

        register_b

    ):

        state_a = self.validate_state(

            state_a

        )

        state_b = self.validate_state(

            state_b

        )

        circuit.initialize(

            state_a,

            register_a

        )

        circuit.initialize(

            state_b,

            register_b

        )

        return circuit
        # =====================================================
    # Apply SWAP Test
    # =====================================================

    def apply_swap_test(

        self,

        circuit,

        ancilla,

        register_a,

        register_b

    ):

        circuit.h(ancilla)

        for qa, qb in zip(register_a, register_b):

            circuit.cswap(

                ancilla,

                qa,

                qb

            )

        circuit.h(ancilla)

        circuit.measure(

            ancilla,

            0

        )

        return circuit

    # =====================================================
    # Execute Circuit
    # =====================================================

    def execute(

        self,

        circuit

    ):

        start_time = time.perf_counter()

        try:

            compiled = transpile(

                circuit,

                self.simulator,

                optimization_level=2

            )

            job = self.simulator.run(

                compiled,

                shots=self.shots

            )

            result = job.result()

            counts = result.get_counts()

        except Exception as error:

            raise RuntimeError(

                f"Quantum execution failed: {error}"

            )

        execution_time = (

            time.perf_counter() -

            start_time

        )

        return (

            counts,

            compiled.depth(),

            execution_time

        )

    # =====================================================
    # Compute Similarity
    # =====================================================

    def compute_similarity(

        self,

        counts

    ):

        zero_counts = counts.get(

            "0",

            0

        )

        probability_zero = (

            zero_counts /

            self.shots

        )

        fidelity = max(

            0.0,

            min(

                1.0,

                (2.0 * probability_zero) - 1.0

            )

        )

        quantum_score = (

            fidelity * 100.0

        )

        return {

            "counts": counts,

            "probability_zero": probability_zero,

            "similarity": fidelity,

            "quantum_score": quantum_score

        }

    # =====================================================
    # Compare Two Quantum States
    # =====================================================

    def compare(

        self,

        state_a,

        state_b

    ):

        (

            circuit,

            ancilla,

            register_a,

            register_b

        ) = self.create_circuit()

        circuit = self.initialize_states(

            circuit,

            state_a,

            state_b,

            register_a,

            register_b

        )

        circuit = self.apply_swap_test(

            circuit,

            ancilla,

            register_a,

            register_b

        )

        (

            counts,

            depth,

            execution_time

        ) = self.execute(

            circuit

        )

        result = self.compute_similarity(

            counts

        )

        result["circuit_depth"] = depth

        result["execution_time"] = execution_time

        result["shots"] = self.shots

        result["qubits"] = (

            1 +

            (2 * self.num_qubits)

        )

        return result
        # =====================================================
    # Print Results
    # =====================================================

    def print_result(self, result):

        print()
        print("=" * 60)
        print("QUANTUM SWAP TEST RESULT")
        print("=" * 60)

        print(f"Similarity        : {result['similarity']:.6f}")
        print(f"Quantum Score     : {result['quantum_score']:.2f}%")
        print(f"P(|0>)            : {result['probability_zero']:.6f}")
        print(f"Circuit Depth     : {result['circuit_depth']}")
        print(f"Total Qubits      : {result['qubits']}")
        print(f"Shots             : {result['shots']}")
        print(f"Execution Time    : {result['execution_time']:.4f} sec")

        print()
        print("Measurement Counts")
        print(result["counts"])
        print()

    # =====================================================
    # Complete Pipeline
    # =====================================================

    def run(

        self,

        state_a,

        state_b

    ):

        result = self.compare(

            state_a,

            state_b

        )

        self.print_result(

            result

        )

        return result


# =====================================================
# Main
# =====================================================

if __name__ == "__main__":

    from quantum.feature_encoder import QuantumFeatureEncoder

    np.random.seed(42)

    print("=" * 60)
    print("QUANTUM SWAP TEST")
    print("=" * 60)
    print()

    encoder = QuantumFeatureEncoder()

    # -----------------------------------------------------
    # Test 1 : Identical States
    # -----------------------------------------------------

    print("TEST 1 : IDENTICAL STATES")
    print()

    sample = np.random.rand(2381)

    state_a = encoder.encode(sample)

    state_b = encoder.encode(sample.copy())

    swap = QuantumSwapTest()

    result = swap.run(

        state_a,

        state_b

    )

    print()

    # -----------------------------------------------------
    # Test 2 : Different States
    # -----------------------------------------------------

    print("=" * 60)
    print("TEST 2 : DIFFERENT STATES")
    print("=" * 60)
    print()

    sample2 = np.random.rand(2381)

    state_c = encoder.encode(sample2)

    result = swap.run(

        state_a,

        state_c

    )

    print()

    print("=" * 60)
    print("QUANTUM SWAP TEST READY")
    print("=" * 60)