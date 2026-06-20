def calculate_risk_score(
    static_features,
    ml_score=0,
    malware_similarity=0,
    benign_similarity=0,
    dynamic_features=None
):
    risk_score = 0
    evidence = []

    # ---------------- STATIC ANALYSIS ----------------
    entropy = static_features.get("entropy", 0)
    high_entropy = static_features.get("high_entropy", False)
    suspicious_api_count = static_features.get("suspicious_api_count", 0)
    keyword_hits = static_features.get("keyword_hits", 0)
    import_count = static_features.get("import_count", 0)

    # Entropy
    if high_entropy:
        risk_score += 20
        evidence.append("High entropy detected (possible packing/encryption)")

    # Suspicious APIs
    if suspicious_api_count > 0:
        api_score = min(suspicious_api_count * 5, 25)
        risk_score += api_score
        evidence.append(f"{suspicious_api_count} suspicious APIs detected")

    # Threat Keywords
    if keyword_hits > 0:
        keyword_score = min(keyword_hits * 4, 20)
        risk_score += keyword_score
        evidence.append(f"{keyword_hits} malicious keywords detected")

    # Packed malware heuristic
    if high_entropy and import_count < 50:
        risk_score += 15
        evidence.append("Packed malware behavior suspected")

    # ---------------- ML SCORE ----------------
    # Expected ml_score range: 0-100
    if ml_score > 0:
        ml_weight = (ml_score / 100) * 20
        risk_score += ml_weight
        evidence.append(f"ML model indicates {ml_score:.1f}% malware probability")

    # ---------------- QUANTUM ANALYSIS ----------------
    if malware_similarity > benign_similarity:
        similarity_gap = malware_similarity - benign_similarity

        if similarity_gap > 10:
            quantum_score = min(similarity_gap, 10)
            risk_score += quantum_score
            evidence.append("Quantum similarity closer to malware patterns")

    # ---------------- DYNAMIC ANALYSIS ----------------
    if dynamic_features:
        file_writes = dynamic_features.get("file_writes", 0)
        process_creation = dynamic_features.get("process_creation", 0)
        registry_changes = dynamic_features.get("registry_changes", 0)

        if file_writes > 0:
            risk_score += 8
            evidence.append("File write operations observed")

        if process_creation > 0:
            risk_score += 10
            evidence.append("Suspicious process creation observed")

        if registry_changes > 0:
            risk_score += 12
            evidence.append("Registry modification observed")

    # ---------------- NORMALIZE ----------------
    risk_score = min(round(risk_score), 100)

    # ---------------- THREAT LEVEL ----------------
    if risk_score <= 20:
        threat_level = "Low"
        verdict = "Benign"

    elif risk_score <= 50:
        threat_level = "Medium"
        verdict = "Suspicious"

    elif risk_score <= 80:
        threat_level = "High"
        verdict = "Malicious"

    else:
        threat_level = "Critical"
        verdict = "Highly Malicious"

    if not evidence:
        evidence.append("No strong malicious indicators detected")

    return {
        "risk_score": risk_score,
        "threat_level": threat_level,
        "verdict": verdict,
        "evidence": evidence
    }