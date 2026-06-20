import numpy as np

# BENIGN EXECUTABLE
BENIGN_STATE = np.array([
    0.80,   # entropy
    0.00,   # suspicious APIs
    0.00,   # keywords
    0.60    # imports
])

# RANSOMWARE SAMPLE
RANSOMWARE_STATE = np.array([
    0.72,   # entropy
    0.42,   # suspicious APIs
    0.38,   # keywords
    0.39    # imports
])

# TROJAN SAMPLE
TROJAN_STATE = np.array([
    0.68,
    0.51,
    0.24,
    0.46
])


def normalize_state(state):
    norm = np.linalg.norm(state)

    if norm == 0:
        raise ValueError("Zero state not allowed")

    return state / norm


BENIGN_STATE = normalize_state(BENIGN_STATE)
RANSOMWARE_STATE = normalize_state(RANSOMWARE_STATE)
TROJAN_STATE = normalize_state(TROJAN_STATE)