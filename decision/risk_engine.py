def calculate_risk(malware_similarity):
    """
    Converts malware similarity to risk percentage
    """
    risk = max(0.0, min(malware_similarity * 100, 100))
    return round(risk, 1)


def threat_level(risk):
    """
    Maps risk percentage to threat level
    """
    if risk <= 25:
        return "LOW"
    elif risk <= 50:
        return "MEDIUM"
    elif risk <= 75:
        return "HIGH"
    else:
        return "CRITICAL"
