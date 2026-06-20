"""
=========================================================
Quantum Configuration

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Stores all quantum-related constants.

Author : Maha + ChatGPT
=========================================================
"""

# =========================================================
# Qiskit Backend
# =========================================================

# "statevector"  -> Fast simulator
# "qasm"         -> Measurement simulator
# "ibm"          -> IBM Quantum Hardware (future)

BACKEND = "statevector"

# =========================================================
# Quantum Encoding
# =========================================================

# Feature vectors are padded to the nearest power of 2
# before amplitude encoding.

NORMALIZE_VECTOR = True

PAD_TO_POWER_OF_TWO = True

# =========================================================
# Similarity Thresholds
# =========================================================

# 0.90 - 1.00  → Very High Similarity
# 0.75 - 0.90  → High Similarity
# 0.50 - 0.75  → Moderate Similarity
# Below 0.50   → Low Similarity

VERY_HIGH_SIMILARITY = 0.90

HIGH_SIMILARITY = 0.75

MEDIUM_SIMILARITY = 0.50

LOW_SIMILARITY = 0.25

# =========================================================
# Confidence Weights
# =========================================================

# These will later be used inside the Risk Engine.

RANDOM_FOREST_WEIGHT = 0.40

ISOLATION_FOREST_WEIGHT = 0.35

QUANTUM_WEIGHT = 0.25

# Total = 1.00

# =========================================================
# Quantum Reference Library
# =========================================================

REFERENCE_VECTOR_FILE = "models/quantum_reference_vectors.npy"

REFERENCE_METADATA = "models/quantum_reference_labels.json"

# =========================================================
# Future IBM Quantum Support
# =========================================================

USE_REAL_QUANTUM = False

IBM_BACKEND = "ibm_brisbane"

# =========================================================
# Logging
# =========================================================

VERBOSE = True

# =========================================================
# Version
# =========================================================

VERSION = "1.0.0"