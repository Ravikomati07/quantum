def calculate_risk_score_v5(
    static_features,
    dynamic_result,
    ml_score,
    zero_day_score,
    malware_similarity,
    benign_similarity
):
    risk_score = 0
    evidence = []

    # ---------------- STATIC ANALYSIS (20) ----------------
    static_score = 0

    entropy = static_features.get("entropy", 0)
    suspicious_api_count = static_features.get("suspicious_api_count", 0)
    keyword_hits = static_features.get("keyword_hits", 0)
    import_count = static_features.get("import_count", 0)

    if entropy > 7.2:
        static_score += 8
        evidence.append("High entropy detected")

    if suspicious_api_count >= 3:
        static_score += 6
        evidence.append(f"{suspicious_api_count} suspicious APIs detected")

    if keyword_hits >= 2:
        static_score += 3
        evidence.append(f"{keyword_hits} suspicious keywords detected")

    if import_count < 50:
        static_score += 3
        evidence.append("Packed malware-like import behavior")

    static_score = min(static_score, 20)
    risk_score += static_score

    # ---------------- DYNAMIC ANALYSIS (25) ----------------
    dynamic_score = dynamic_result.get("behavior_score", 0)
    dynamic_component = (dynamic_score / 100) * 25
    risk_score += dynamic_component

    if dynamic_score >= 60:
        evidence.append(f"Dynamic sandbox behavior suspicious ({dynamic_score})")

    # ---------------- ML ENGINE (20) ----------------
    ml_component = (ml_score / 100) * 20
    risk_score += ml_component

    if ml_score >= 70:
        evidence.append(f"ML engine reports {ml_score:.1f}% malware probability")

    # ---------------- ZERO-DAY ENGINE (15) ----------------
    zero_component = (zero_day_score / 100) * 15
    risk_score += zero_component

    if zero_day_score >= 60:
        evidence.append(f"Zero-day anomaly score {zero_day_score}")

    # ---------------- QUANTUM ENGINE (20) ----------------
    quantum_component = 0

    if malware_similarity > benign_similarity:
        quantum_component = (malware_similarity / 100) * 20
        evidence.append("Quantum similarity closer to malware patterns")
    else:
        quantum_component = max(0, ((100 - benign_similarity) / 100) * 8)

    risk_score += quantum_component

    # ---------------- CONSENSUS BOOST ----------------
    boost = 0

    if (
        dynamic_score >= 75 and
        ml_score >= 80 and
        zero_day_score >= 70 and
        malware_similarity >= 75
    ):
        boost += 25
        evidence.append("All advanced engines strongly indicate malware")

    elif (
        ml_score >= 70 and
        malware_similarity >= 70
    ):
        boost += 15
        evidence.append("Strong malware consensus detected")

    risk_score += boost

    # ---------------- FINAL ----------------
    risk_score = round(min(risk_score, 100), 2)

    if risk_score >= 85:
        threat_level = "Critical"
        verdict = "Highly Malicious"
    elif risk_score >= 65:
        threat_level = "High"
        verdict = "Malicious"
    elif risk_score >= 35:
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