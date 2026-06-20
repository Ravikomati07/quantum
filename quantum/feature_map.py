import numpy as np


def normalize_features(vector):
    """
    Normalize feature vector into range [0, 1]
    """

    entropy = min(vector[0] / 8.0, 1.0)              # entropy max ~8
    suspicious_api = min(vector[1] / 10.0, 1.0)      # cap at 10
    keyword_hits = min(vector[2] / 10.0, 1.0)        # cap at 10
    import_count = min(vector[3] / 500.0, 1.0)       # cap at 500

    return np.array([
        entropy,
        suspicious_api,
        keyword_hits,
        import_count
    ])


def to_quantum_state(vector):
    """
    Convert normalized vector to quantum amplitude state.
    State length must be power of 2.
    """

    state = np.array(vector, dtype=float)

    norm = np.linalg.norm(state)

    if norm == 0:
        return np.array([1, 0, 0, 0], dtype=float)

    state = state / norm

    return state


def features_to_quantum_state(features):
    """
    Convert extracted malware features into quantum state vector
    """

    raw_vector = [
        features.get("entropy", 0),
        features.get("suspicious_api_count", 0),
        features.get("keyword_hits", 0),
        features.get("import_count", 0)
    ]

    normalized_vector = normalize_features(raw_vector)
    quantum_state = to_quantum_state(normalized_vector)

    return quantum_state
