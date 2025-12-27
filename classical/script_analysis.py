import os
import math
import base64
import string

# Suspicious keywords (STATIC CHECK ONLY)
SUSPICIOUS_KEYWORDS = [
    "eval", "exec", "os.system", "subprocess",
    "powershell", "invoke-expression",
    "curl", "wget", "base64",
    "chmod", "rm -rf", "del ",
    "certutil", "nc ", "netcat"
]

def calculate_entropy(text):
    if not text:
        return 0
    entropy = 0
    for char in set(text):
        p = text.count(char) / len(text)
        entropy -= p * math.log2(p)
    return entropy

def extract_script_features(file_path):
    with open(file_path, "r", errors="ignore") as f:
        content = f.read()

    lines = content.splitlines()

    file_size = os.path.getsize(file_path)
    line_count = len(lines)
    entropy = calculate_entropy(content)

    keyword_hits = sum(
        content.lower().count(keyword)
        for keyword in SUSPICIOUS_KEYWORDS
    )

    url_count = content.count("http://") + content.count("https://")

    base64_hits = content.count("base64") + content.count("b64")

    comment_lines = sum(
        1 for line in lines
        if line.strip().startswith(("#", "//", "::", "REM"))
    )
    comment_ratio = comment_lines / line_count if line_count else 0

    features = [
        file_size,
        line_count,
        entropy,
        keyword_hits,
        url_count,
        base64_hits,
        comment_ratio,
        len(SUSPICIOUS_KEYWORDS)
    ]

    return features
import os
import math
import base64
import string

# Suspicious keywords (STATIC CHECK ONLY)
SUSPICIOUS_KEYWORDS = [
    "eval", "exec", "os.system", "subprocess",
    "powershell", "invoke-expression",
    "curl", "wget", "base64",
    "chmod", "rm -rf", "del ",
    "certutil", "nc ", "netcat"
]

def calculate_entropy(text):
    if not text:
        return 0
    entropy = 0
    for char in set(text):
        p = text.count(char) / len(text)
        entropy -= p * math.log2(p)
    return entropy

def extract_script_features(file_path):
    with open(file_path, "r", errors="ignore") as f:
        content = f.read()

    lines = content.splitlines()

    file_size = os.path.getsize(file_path)
    line_count = len(lines)
    entropy = calculate_entropy(content)

    keyword_hits = sum(
        content.lower().count(keyword)
        for keyword in SUSPICIOUS_KEYWORDS
    )

    url_count = content.count("http://") + content.count("https://")

    base64_hits = content.count("base64") + content.count("b64")

    comment_lines = sum(
        1 for line in lines
        if line.strip().startswith(("#", "//", "::", "REM"))
    )
    comment_ratio = comment_lines / line_count if line_count else 0

    features = [
        file_size,
        line_count,
        entropy,
        keyword_hits,
        url_count,
        base64_hits,
        comment_ratio,
        len(SUSPICIOUS_KEYWORDS)
    ]

    return features
