import os


def analyze_in_sandbox_v3(file_path, features):
    """
    Advanced deterministic dynamic behavior prediction.
    Uses gradual weighted scoring.
    """

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    extension = features.get("file_extension", "").lower()
    entropy = features.get("entropy", 0)
    suspicious_api_count = features.get("suspicious_api_count", 0)
    keyword_hits = features.get("keyword_hits", 0)
    import_count = features.get("import_count", 0)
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

    file_writes = 0
    process_spawns = 0
    network_connections = 0
    registry_modifications = 0
    encryption_activity = False

    # ---------------- BASE EXECUTABLE BEHAVIOR ----------------
    if extension in [".exe", ".dll"]:
        process_spawns += 1
        file_writes += 1

    if extension in [".bat", ".ps1"]:
        process_spawns += 2
        network_connections += 1
        evidence.append("Script-based executable behavior")

    # ---------------- ENTROPY SCORING ----------------
    if entropy >= 6.0:
        file_writes += 3

    if entropy >= 7.0:
        file_writes += 5
        process_spawns += 1
        evidence.append("Moderately packed binary behavior")

    if entropy >= 7.5:
        file_writes += 8
        process_spawns += 2
        evidence.append("Highly packed/encrypted binary")

    # ---------------- API SCORING ----------------
    if suspicious_api_count >= 1:
        process_spawns += suspicious_api_count
        network_connections += suspicious_api_count // 2
        evidence.append(f"{suspicious_api_count} suspicious APIs detected")

    # ---------------- KEYWORD SCORING ----------------
    if keyword_hits >= 1:
        file_writes += keyword_hits * 2
        network_connections += keyword_hits // 2
        evidence.append(f"{keyword_hits} suspicious keywords detected")

    # ---------------- IMPORT SCORING ----------------
    if import_count < 30:
        process_spawns += 2
        registry_modifications += 1
        evidence.append("Low import count indicates packed behavior")

    elif import_count < 80:
        process_spawns += 1

    # ---------------- LARGE FILE SCORING ----------------
    if file_size > 5_000_000:
        file_writes += 3
        evidence.append("Large executable size")

    # ---------------- RANSOMWARE INDICATOR ----------------
    if keyword_hits >= 3 and entropy >= 7.3:
        encryption_activity = True
        file_writes += 20
        evidence.append("Potential ransomware behavior detected")

    # ---------------- SCORE CALCULATION ----------------
    score = 0

    score += min(file_writes * 1.2, 25)
    score += min(process_spawns * 4, 25)
    score += min(network_connections * 5, 20)
    score += min(registry_modifications * 8, 15)

    if encryption_activity:
        score += 15

    score = round(min(score, 100), 2)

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