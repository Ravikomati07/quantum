import os
import math


SUSPICIOUS_KEYWORDS = [
    b"powershell",
    b"cmd.exe",
    b"bitcoin",
    b"ransomware",
    b"aes_encrypt",
    b"your files are encrypted",
    b"shadow copies"
]

SUSPICIOUS_APIS = [
    b"virtualalloc",
    b"createremotethread",
    b"writeprocessmemory",
    b"loadlibrary"
]


def calculate_entropy(data):
    if not data:
        return 0.0

    frequency = {}

    for byte in data:
        frequency[byte] = frequency.get(byte, 0) + 1

    entropy = 0

    for count in frequency.values():
        probability = count / len(data)
        entropy -= probability * math.log2(probability)

    return round(entropy, 3)


def get_extension_score(extension):
    extension_scores = {
        ".exe": 90,
        ".dll": 85,
        ".bat": 70,
        ".ps1": 70,
        ".js": 60,
        ".py": 50,
        ".pdf": 40,
        ".docx": 35,
        ".txt": 20,
        ".jpg": 30,
        ".jpeg": 30,
        ".png": 30
    }

    return extension_scores.get(extension.lower(), 10)


def get_structure_score(extension, file_size, entropy):
    score = 0

    if file_size > 10 * 1024 * 1024:
        score += 20

    if entropy > 7.0:
        score += 30

    if extension in [".exe", ".dll"]:
        score += 40

    elif extension in [".pdf", ".docx"]:
        score += 20

    elif extension in [".jpg", ".jpeg", ".png"]:
        score += 10

    return min(score, 100)


def extract_universal_features(file_path):
    extension = os.path.splitext(file_path)[1].lower()

    file_size = os.path.getsize(file_path)

    with open(file_path, "rb") as f:
        content = f.read()

    entropy = calculate_entropy(content)

    lower_content = content.lower()

    matched_keywords = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in lower_content:
            matched_keywords.append(
                keyword.decode(errors="ignore")
            )

    matched_apis = []

    for api in SUSPICIOUS_APIS:
        if api in lower_content:
            matched_apis.append(
                api.decode(errors="ignore")
            )

    features = {
        "file_size": file_size,
        "entropy": entropy,
        "extension_score": get_extension_score(extension),
        "keyword_hits": len(matched_keywords),
        "structure_score": get_structure_score(
            extension,
            file_size,
            entropy
        ),
        "suspicious_api_count": len(matched_apis)
    }

    features["detected_keywords"] = matched_keywords
    features["detected_apis"] = matched_apis

    return features