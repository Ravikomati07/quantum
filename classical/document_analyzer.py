import os
import math


def calculate_entropy(data):
    if not data:
        return 0

    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1

    entropy = 0
    for count in freq.values():
        p = count / len(data)
        entropy -= p * math.log2(p)

    return round(entropy, 3)


def analyze_document(file_path):
    suspicious = []

    file_size = os.path.getsize(file_path)

    with open(file_path, "rb") as f:
        content = f.read()

    entropy = calculate_entropy(content)
    lower_content = content.lower()

    suspicious_keywords = [
        b"javascript",
        b"powershell",
        b"cmd.exe",
        b"wget",
        b"download",
        b"macro",
        b"shell"
    ]

    keyword_hits = 0

    for keyword in suspicious_keywords:
        if keyword in lower_content:
            keyword_hits += 1
            suspicious.append(f"Suspicious keyword detected: {keyword.decode()}")

    if file_size > 20 * 1024 * 1024:
        suspicious.append("Large document size")

    if entropy > 7.2:
        suspicious.append("High entropy document (possible packed payload)")

    if b"javascript" in lower_content:
        suspicious.append("Embedded JavaScript detected")

    if b"macro" in lower_content:
        suspicious.append("Macro content detected")

    risk_score = min(
        (keyword_hits * 15) +
        (20 if entropy > 7 else 0) +
        (15 if file_size > 20 * 1024 * 1024 else 0),
        100
    )

    verdict = "Safe"
    if risk_score > 70:
        verdict = "Malicious"
    elif risk_score > 40:
        verdict = "Suspicious"

    return {
        "file_size": file_size,
        "entropy": entropy,
        "keyword_hits": keyword_hits,
        "risk_score": risk_score,
        "verdict": verdict,
        "evidence": suspicious if suspicious else ["No suspicious indicators"]
    }