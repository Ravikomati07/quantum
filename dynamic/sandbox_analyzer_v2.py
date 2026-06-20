import os


def analyze_in_sandbox_v2(file_path, features):
    """
    Deterministic sandbox analysis based on extracted features.
    No randomness.
    """

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    extension = features.get("file_extension", "").lower()
    entropy = features.get("entropy", 0)
    suspicious_api_count = features.get("suspicious_api_count", 0)
    keyword_hits = features.get("keyword_hits", 0)
    file_size = features.get("file_size", 0)

    evidence = []

    # ---------------- SAFE FILE SHORTCUT ----------------
    if extension in [".jpg", ".png", ".txt", ".pdf", ".docx"]:
        return {
            "file_writes": 0,
            "process_spawns": 0,
            "network_connections": 0,
            "registry_modifications": 0,
            "encryption_activity": False,
            "behavior_score": 0,
            "behavior_verdict": "Safe",
            "evidence": ["Non-executable file"]
        }

    # ---------------- BEHAVIOR MODEL ----------------
    file_writes = 0
    process_spawns = 0
    network_connections = 0
    registry_modifications = 0
    encryption_activity = False

    # Entropy impact
    if entropy > 7.2:
        file_writes += 12
        process_spawns += 2
        evidence.append("Packed or encrypted binary behavior suspected")

    # Suspicious API impact
    if suspicious_api_count >= 3:
        process_spawns += suspicious_api_count
        network_connections += suspicious_api_count // 2
        registry_modifications += 1
        evidence.append("Suspicious API activity likely during execution")

    # Keyword impact
    if keyword_hits >= 2:
        file_writes += keyword_hits * 3
        network_connections += keyword_hits // 2
        evidence.append("Malicious keyword patterns detected")

    # File size impact
    if file_size > 5_000_000:
        file_writes += 4
        evidence.append("Large executable may perform heavy disk operations")

    # Ransomware indicators
    if keyword_hits >= 3 and entropy > 7.5:
        encryption_activity = True
        file_writes += 20
        evidence.append("Potential ransomware encryption behavior")

    # ---------------- SCORE ----------------
    score = 0

    if file_writes > 20:
        score += 25
    elif file_writes > 10:
        score += 15
    elif file_writes > 0:
        score += 8

    if process_spawns >= 3:
        score += 20
    elif process_spawns > 0:
        score += 8

    if network_connections >= 3:
        score += 20
    elif network_connections > 0:
        score += 8

    if registry_modifications >= 1:
        score += 15

    if encryption_activity:
        score += 25

    score = min(score, 100)

    # ---------------- VERDICT ----------------
    if score >= 80:
        verdict = "Highly Suspicious"
    elif score >= 50:
        verdict = "Suspicious"
    elif score >= 20:
        verdict = "Low Suspicion"
    else:
        verdict = "Safe"

    if not evidence:
        evidence.append("No suspicious runtime behavior predicted")

    return {
        "file_writes": file_writes,
        "process_spawns": process_spawns,
        "network_connections": network_connections,
        "registry_modifications": registry_modifications,
        "encryption_activity": encryption_activity,
        "behavior_score": score,
        "behavior_verdict": verdict,
        "evidence": evidence
    }