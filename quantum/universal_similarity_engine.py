from classical.preprocessing import (
    pad_to_power_of_two,
    normalize
)

from quantum.swap_test import swap_test


def features_to_vector(features):
    """
    Scale features to similar ranges
    before quantum normalization.
    """

    return [
        float(features["file_size"]) / 10000000,
        float(features["entropy"]) / 8,
        float(features["extension_score"]) / 100,
        float(features["keyword_hits"]) / 10,
        float(features["structure_score"]) / 100,
        float(features["suspicious_api_count"]) / 10
    ]


def build_reference_states():
    """
    Learned-style reference profiles.

    Benign profile:
    - low entropy
    - few keywords
    - few APIs

    Suspicious profile:
    - high entropy
    - many keywords
    - suspicious APIs
    """

    benign_reference = [
        0.03,
        0.72,
        0.30,
        0.00,
        0.20,
        0.00
    ]

    suspicious_reference = [
        0.15,
        0.95,
        0.80,
        0.50,
        0.70,
        0.50
    ]

    benign_state = normalize(
        pad_to_power_of_two(
            benign_reference
        )
    )

    suspicious_state = normalize(
        pad_to_power_of_two(
            suspicious_reference
        )
    )

    return benign_state, suspicious_state


def classify_universal(features):
    vector = features_to_vector(features)

    unknown_state = normalize(
        pad_to_power_of_two(vector)
    )

    benign_state, suspicious_state = (
        build_reference_states()
    )

    benign_similarity, _ = swap_test(
        unknown_state,
        benign_state
    )

    suspicious_similarity, _ = swap_test(
        unknown_state,
        suspicious_state
    )

    benign_similarity *= 100
    suspicious_similarity *= 100

    prediction = (
        "Benign"
        if benign_similarity >= suspicious_similarity
        else "Suspicious"
    )

    confidence = max(
        benign_similarity,
        suspicious_similarity
    )

    return {
        "benign_similarity":
            round(benign_similarity, 2),

        "suspicious_similarity":
            round(suspicious_similarity, 2),

        "prediction":
            prediction,

        "confidence":
            round(confidence, 2)
    }