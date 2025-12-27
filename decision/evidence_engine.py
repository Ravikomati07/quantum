def generate_evidence(
    static_features,
    dynamic_features,
    malware_similarity,
    benign_similarity,
    cloud_used=False
):
    evidence = []

    # --- Static evidence ---
    if static_features:
        if static_features[0] > 300000:  # file size heuristic
            evidence.append("Unusually large file size detected")

        if len(static_features) > 3 and static_features[3] > 5:
            evidence.append("High entropy detected (possible obfuscation)")

    # --- Dynamic evidence ---
    if dynamic_features:
        if dynamic_features[0] > 0:
            evidence.append("File write operations observed during execution")

        if len(dynamic_features) > 1 and dynamic_features[1] > 0:
            evidence.append("Suspicious process creation detected")

    # --- Quantum evidence ---
    if malware_similarity > benign_similarity:
        evidence.append("Quantum similarity closer to known malware patterns")

    # --- Cloud evidence ---
    if cloud_used:
        evidence.append("Cloud sandbox flagged suspicious behavior")

    if not evidence:
        evidence.append("No strong malicious indicators detected")

    return evidence
