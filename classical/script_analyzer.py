import os


def analyze_script(file_path):
    suspicious = []

    with open(file_path, "r", errors="ignore") as f:
        content = f.read().lower()

    dangerous_keywords = [
        "powershell",
        "cmd.exe",
        "subprocess",
        "os.system",
        "encrypt",
        "ransom",
        "base64",
        "eval",
        "exec"
    ]

    keyword_hits = 0

    for kw in dangerous_keywords:
        if kw in content:
            keyword_hits += 1
            suspicious.append(f"Suspicious command: {kw}")

    risk_score = min(keyword_hits * 15, 100)

    verdict = "Safe"
    if risk_score > 70:
        verdict = "Malicious"
    elif risk_score > 40:
        verdict = "Suspicious"

    return {
        "keyword_hits": keyword_hits,
        "risk_score": risk_score,
        "verdict": verdict,
        "evidence": suspicious if suspicious else ["No suspicious indicators"]
    }