from qiskit import QuantumCircuit
from qiskit_aer import Aer
import numpy as np


def swap_test(state1, state2, backend_mode="simulator"):
    """
    Robust SWAP test implementation.
    Always returns: similarity, quantum_circuit
    """

    n = int(np.log2(len(state1)))
    qc = QuantumCircuit(1 + 2*n, 1)

    # Ancilla
    qc.h(0)

    # Initialize states
    qc.initialize(state1, range(1, 1+n))
    qc.initialize(state2, range(1+n, 1+2*n))

    # Controlled SWAP
    for i in range(n):
        qc.cswap(0, 1+i, 1+n+i)

    qc.h(0)
    qc.measure(0, 0)

    # ---------- DEFAULT: SIMULATOR ----------
    backend = Aer.get_backend("qasm_simulator")
    result = backend.run(qc, shots=1024).result()
    counts = result.get_counts()
    p0 = counts.get("0", 0) / 1024
    similarity = max(0.0, min(1.0, 2*p0 - 1))

    return similarity, qc
