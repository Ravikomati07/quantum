import os
import math
import pefile
import string

# ---------------- ENTROPY CALCULATION ----------------
def calculate_entropy(data):
    if not data:
        return 0.0

    entropy = 0.0
    length = len(data)

    for x in range(256):
        count = data.count(bytes([x]))
        if count == 0:
            continue
        p_x = count / length
        entropy -= p_x * math.log2(p_x)

    return round(entropy, 3)

# ---------------- STRING EXTRACTION ----------------
def extract_strings(data, min_length=4):
    result = []
    current = ""

    for byte in data:
        char = chr(byte)
        if char in string.printable:
            current += char
            if len(current) >= min_length:
                result.append(current)
        else:
            current = ""

    return result

# ---------------- STATIC FEATURE EXTRACTION ----------------
def extract_static_features(file_path):
    """
    SAFE static analysis for binary files (.exe, .dll, etc.)
    NO execution of the file.
    """

    features = []

    # File size (bytes)
    file_size = os.path.getsize(file_path)
    features.append(file_size)

    # Read raw bytes
    with open(file_path, "rb") as f:
        data = f.read()

    # Entropy
    entropy = calculate_entropy(data)
    features.append(entropy)

    # Extract printable strings
    strings = extract_strings(data)
    features.append(len(strings))

    # PE-specific features (only if PE file)
    try:
        pe = pefile.PE(file_path)

        # Number of sections
        section_count = len(pe.sections)
        features.append(section_count)

        # Import count
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            import_count = sum(
                len(entry.imports)
                for entry in pe.DIRECTORY_ENTRY_IMPORT
            )
        else:
            import_count = 0

        features.append(import_count)

    except:
        # Not a PE file
        features.extend([0, 0])

    return features
