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


def analyze_image(file_path):
    suspicious = []

    file_size = os.path.getsize(file_path)

    with open(file_path, "rb") as f:
        content = f.read()

    entropy = calculate_entropy(content)

    if file_size > 15 * 1024 * 1024:
        suspicious.append("Large image size")

    if entropy > 7.8:
        suspicious.append("High entropy image (possible stego payload)")

    lower_content = content.lower()

    suspicious_strings = [
        b"powershell",
        b"cmd.exe",
        b"base64",
        b"payload"
    ]

    hidden_payload_hits = 0

    for sig in suspicious_strings:
        if sig in lower_content:
            hidden_payload_hits += 1
            suspicious.append(f"Hidden payload signature: {sig.decode()}")

    risk_score = min(
        (hidden_payload_hits * 20) +
        (25 if entropy > 7.8 else 0),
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
        "payload_hits": hidden_payload_hits,
        "risk_score": risk_score,
        "verdict": verdict,
        "evidence": suspicious if suspicious else ["No suspicious indicators"]
    }