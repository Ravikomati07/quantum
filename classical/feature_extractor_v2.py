import os
import math
import hashlib
import pefile
import string

SUSPICIOUS_APIS = [
    "CreateRemoteThread",
    "VirtualAlloc",
    "WriteProcessMemory",
    "CryptEncrypt",
    "ShellExecute",
    "WinExec",
    "URLDownloadToFile"
]

THREAT_KEYWORDS = [
    "powershell",
    "cmd.exe",
    "bitcoin",
    "encrypt",
    "ransom",
    "registry",
    "tor"
]


# ---------------- ENTROPY ----------------
def calculate_entropy(data):
    if not data:
        return 0.0

    entropy = 0
    length = len(data)

    for x in range(256):
        count = data.count(bytes([x]))
        if count == 0:
            continue

        p_x = count / length
        entropy -= p_x * math.log2(p_x)

    return round(entropy, 3)


# ---------------- SHA256 ----------------
def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


# ---------------- STRINGS ----------------
def extract_strings(data, min_length=4):
    strings_found = []
    current = ""

    for byte in data:
        char = chr(byte)

        if char in string.printable:
            current += char
        else:
            if len(current) >= min_length:
                strings_found.append(current)
            current = ""

    if len(current) >= min_length:
        strings_found.append(current)

    return strings_found


# ---------------- MAIN ----------------
def extract_features_v2(file_path, original_filename=None):
    if not os.path.exists(file_path):
        raise FileNotFoundError(file_path)

    file_size = os.path.getsize(file_path)

    if original_filename:
        file_extension = os.path.splitext(original_filename)[1].lower()
    else:
        file_extension = os.path.splitext(file_path)[1].lower()

    sha256 = calculate_sha256(file_path)

    with open(file_path, "rb") as f:
        data = f.read()

    entropy = calculate_entropy(data)
    high_entropy = entropy >= 7.2

    strings_found = extract_strings(data)
    string_count = len(strings_found)

    combined_text = " ".join(strings_found).lower()

    detected_keywords = [
        kw for kw in THREAT_KEYWORDS
        if kw.lower() in combined_text
    ]

    keyword_hits = len(detected_keywords)

    section_count = 0
    import_count = 0
    dll_count = 0
    suspicious_api_count = 0
    detected_apis = []

    try:
        pe = pefile.PE(file_path)

        section_count = len(pe.sections)

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            dll_count = len(pe.DIRECTORY_ENTRY_IMPORT)

            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                import_count += len(entry.imports)

                for imp in entry.imports:
                    if imp.name:
                        api_name = imp.name.decode(errors="ignore")

                        if api_name in SUSPICIOUS_APIS:
                            detected_apis.append(api_name)

        suspicious_api_count = len(set(detected_apis))

    except:
        pass

    return {
        "file_size": file_size,
        "file_extension": file_extension,
        "sha256": sha256,
        "entropy": entropy,
        "high_entropy": high_entropy,
        "string_count": string_count,
        "keyword_hits": keyword_hits,
        "detected_keywords": detected_keywords,
        "section_count": section_count,
        "import_count": import_count,
        "dll_count": dll_count,
        "suspicious_api_count": suspicious_api_count,
        "detected_apis": list(set(detected_apis))
    }