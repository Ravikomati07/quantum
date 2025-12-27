import numpy as np
from qiskit import QuantumCircuit
from qiskit_ibm_runtime import QiskitRuntimeService, Sampler

# ---- Small, quantum-friendly vectors (2 qubits each) ----
# Must be normalized and length = power of 2
vec1 = np.array([0.8, 0.6])   # example benign-like vector
vec2 = np.array([0.7, 0.7])   # example unknown vector

vec1 = vec1 / np.linalg.norm(vec1)
vec2 = vec2 / np.linalg.norm(vec2)

# ---- Build SWAP test circuit ----
qc = QuantumCircuit(3, 1)  # 1 ancilla + 2 data qubits

qc.h(0)
qc.initialize(vec1, 1)
qc.initialize(vec2, 2)
qc.cswap(0, 1, 2)
qc.h(0)
qc.measure(0, 0)

print("Quantum Circuit:\n")
print(qc)

# ---- Connect to IBM Quantum ----
service = QiskitRuntimeService()
backend = service.least_busy(operational=True, simulator=False)

print(f"\nUsing backend: {backend.name}")

sampler = Sampler(backend=backend)

# ---- Run job ----
job = sampler.run(qc, shots=1024)
result = job.result()

quasi_dist = result.quasi_dists[0]
p0 = quasi_dist.get(0, 0)
similarity = 2 * p0 - 1

print("\nMeasurement distribution:", quasi_dist)
print(f"SWAP test similarity (real hardware): {similarity:.3f}")
