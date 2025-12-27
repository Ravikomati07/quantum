def final_verdict(avg_b, avg_m, risk, dynamic_features):
    """
    Final user-facing verdict:
    SAFE or MALWARE
    """

    suspicious_behavior = sum(dynamic_features) > 0
    similarity_gap = abs(avg_b - avg_m)

    # 🔴 RULE 1: VERY HIGH RISK ALWAYS MEANS MALWARE
    if risk >= 70:
        return "MALWARE"

    # 🔴 RULE 2: Clear malware similarity
    if avg_m > avg_b and avg_m >= 0.6:
        return "MALWARE"

    # 🔴 RULE 3: Ambiguous similarity + bad behavior
    if similarity_gap < 0.05 and suspicious_behavior:
        return "MALWARE"

    # 🟢 OTHERWISE SAFE
    return "SAFE"
