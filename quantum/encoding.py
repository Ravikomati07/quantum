import numpy as np
from qiskit import QuantumCircuit

def encode_quantum_state(vector):
    vector = np.array(vector)
    vector = vector / np.linalg.norm(vector)

    n = len(vector)
    qc = QuantumCircuit(n)

    for i, val in enumerate(vector):
        qc.ry(2 * np.arccos(val), i)

    return qc
