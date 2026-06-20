def calculate_risk_score_v4(
    static_features,
    ml_score,
    zero_day_score,
    malware_similarity,
    benign_similarity
):
    risk_score = 0
    evidence = []

    # ---------------- STATIC ANALYSIS ----------------
    static_score = 0

    entropy = static_features.get("entropy", 0)
    suspicious_api_count = static_features.get("suspicious_api_count", 0)
    keyword_hits = static_features.get("keyword_hits", 0)
    import_count = static_features.get("import_count", 0)

    if entropy > 7.2:
        static_score += 10
        evidence.append("High entropy detected (possible packing/encryption)")

    if suspicious_api_count >= 3:
        static_score += 10
        evidence.append(f"{suspicious_api_count} suspicious APIs detected")

    if keyword_hits >= 2:
        static_score += 5
        evidence.append(f"{keyword_hits} suspicious keywords detected")

    if import_count < 50:
        static_score += 5
        evidence.append("Low import count indicates possible packed malware")

    static_score = min(static_score, 30)
    risk_score += static_score

    # ---------------- ML ENGINE ----------------
    ml_component = (ml_score / 100) * 30
    risk_score += ml_component

    if ml_score >= 70:
        evidence.append(f"ML engine reports {ml_score:.1f}% malware probability")

    # ---------------- ZERO-DAY ENGINE ----------------
    zero_component = (zero_day_score / 100) * 20
    risk_score += zero_component

    if zero_day_score >= 60:
        evidence.append(f"Zero-day engine reports anomaly score {zero_day_score}")

    # ---------------- QUANTUM ENGINE ----------------
    quantum_component = 0

    if malware_similarity > benign_similarity:
        quantum_component = (malware_similarity / 100) * 20
        evidence.append("Quantum similarity closer to malware patterns")
    else:
        quantum_component = max(0, ((100 - benign_similarity) / 100) * 10)

    risk_score += quantum_component

    # ---------------- CONSENSUS BOOST ----------------
    boost = 0

    if ml_score >= 80 and zero_day_score >= 70 and malware_similarity >= 75:
        boost += 25
        evidence.append("Multiple advanced engines strongly indicate malware")

    elif ml_score >= 70 and malware_similarity >= 70:
        boost += 15
        evidence.append("Strong malware consensus between ML and Quantum engines")

    risk_score += boost

    # ---------------- CONFLICT RESOLUTION ----------------
    advanced_engines_triggered = 0

    if ml_score >= 70:
        advanced_engines_triggered += 1

    if zero_day_score >= 60:
        advanced_engines_triggered += 1

    if malware_similarity >= 70:
        advanced_engines_triggered += 1

    if static_score <= 5 and advanced_engines_triggered >= 2:
        risk_score += 10
        evidence.append("Advanced engines override static analysis")

    # ---------------- FINAL ----------------
    risk_score = round(min(risk_score, 100), 2)

    if risk_score >= 80:
        threat_level = "Critical"
        verdict = "Highly Malicious"
    elif risk_score >= 60:
        threat_level = "High"
        verdict = "Malicious"
    elif risk_score >= 30:
        threat_level = "Medium"
        verdict = "Suspicious"
    else:
        threat_level = "Low"
        verdict = "Safe"

    if not evidence:
        evidence.append("No major malicious indicators found")

    return {
        "risk_score": risk_score,
        "threat_level": threat_level,
        "verdict": verdict,
        "evidence": evidence
    }