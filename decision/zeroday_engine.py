def is_zeroday(avg_b, avg_m, dynamic_features):
    """
    Detects potential zero-day behavior
    """

    similarity_gap = abs(avg_b - avg_m)
    suspicious_behavior = sum(dynamic_features) > 0

    if avg_b > 0.8 and avg_m > 0.8 and similarity_gap < 0.05 and suspicious_behavior:
        return True

    return False
