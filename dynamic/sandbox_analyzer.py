import os
import random


def analyze_in_sandbox(file_path):
    """
    Simulated sandbox analysis.
    Later replace with actual VM execution.
    """

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    extension = os.path.splitext(file_path)[1].lower()

    # ---------------- SAFE FILE SHORTCUT ----------------
    if extension in [".jpg", ".png", ".txt", ".pdf"]:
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

    # ---------------- SIMULATED EXECUTION ----------------
    file_writes = random.randint(0, 25)
    process_spawns = random.randint(0, 5)
    network_connections = random.randint(0, 4)
    registry_modifications = random.randint(0, 3)
    encryption_activity = random.choice([False, False, False, True])

    evidence = []
    score = 0

    # ---------------- FILE WRITES ----------------
    if file_writes > 15:
        score += 20
        evidence.append(f"High file write activity ({file_writes})")

    elif file_writes > 5:
        score += 10
        evidence.append(f"Moderate file writes ({file_writes})")

    # ---------------- PROCESS SPAWNS ----------------
    if process_spawns >= 3:
        score += 20
        evidence.append(f"Multiple child processes spawned ({process_spawns})")

    elif process_spawns > 0:
        score += 8

    # ---------------- NETWORK ----------------
    if network_connections >= 3:
        score += 20
        evidence.append(f"Suspicious outbound connections ({network_connections})")

    elif network_connections > 0:
        score += 8

    # ---------------- REGISTRY ----------------
    if registry_modifications >= 2:
        score += 20
        evidence.append(f"Registry modifications detected ({registry_modifications})")

    elif registry_modifications > 0:
        score += 8

    # ---------------- ENCRYPTION ----------------
    if encryption_activity:
        score += 25
        evidence.append("Possible ransomware encryption activity")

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
        evidence.append("No suspicious behavior detected")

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