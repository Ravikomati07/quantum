"""
=========================================================
TXT Feature Extractor

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Author : Maha + ChatGPT
=========================================================
"""

import os
import re
import math
import hashlib
import chardet


class TXTExtractor:

    def __init__(self):

        pass

    # =====================================================
    # Main Function
    # =====================================================

    def extract(self, file_path):

        if not os.path.exists(file_path):

            raise FileNotFoundError(file_path)

        print()
        print("=" * 60)
        print("TXT FEATURE EXTRACTION")
        print("=" * 60)

        features = {}

        features.update(

            self.extract_basic_information(
                file_path
            )

        )

        text = self.load_text(file_path)

        features.update(

            self.extract_text_statistics(
                text
            )

        )

        features.update(

            self.extract_network_indicators(
                text
            )

        )

        features.update(

            self.extract_command_features(
                text
            )

        )

        features.update(

            self.extract_keyword_features(
                text
            )

        )

        features.update(

            self.extract_base64_features(
                text
            )

        )

        return features

    # =====================================================
    # Load Text
    # =====================================================

    def load_text(
        self,
        file_path
    ):

        with open(file_path, "rb") as f:

            raw = f.read()

        encoding = chardet.detect(raw)

        charset = encoding["encoding"]

        if charset is None:

            charset = "utf-8"

        try:

            text = raw.decode(

                charset,

                errors="ignore"

            )

        except Exception:

            text = raw.decode(

                "utf-8",

                errors="ignore"

            )

        return text

    # =====================================================
    # Basic Information
    # =====================================================

    def extract_basic_information(
        self,
        file_path
    ):

        features = {}

        features["file_type"] = "TXT"

        features["file_name"] = os.path.basename(
            file_path
        )

        features["extension"] = ".txt"

        features["file_size"] = os.path.getsize(
            file_path
        )

        features["md5"] = self.calculate_md5(
            file_path
        )

        features["sha256"] = self.calculate_sha256(
            file_path
        )

        with open(file_path, "rb") as f:

            raw = f.read()

        encoding = chardet.detect(raw)

        features["encoding"] = (

            encoding["encoding"]

            if encoding["encoding"]

            else "Unknown"

        )

        return features

    # =====================================================
    # Text Statistics
    # =====================================================

    def extract_text_statistics(
        self,
        text
    ):

        features = {}

        lines = text.splitlines()

        words = text.split()

        characters = len(text)

        empty = 0

        longest = 0

        total_length = 0

        for line in lines:

            total_length += len(line)

            if len(line) > longest:

                longest = len(line)

            if line.strip() == "":

                empty += 1

        average = 0

        if len(lines) > 0:

            average = total_length / len(lines)

        features["line_count"] = len(lines)

        features["word_count"] = len(words)

        features["character_count"] = characters

        features["empty_line_count"] = empty

        features["average_line_length"] = round(
            average,
            2
        )

        features["longest_line_length"] = longest

        return features
        # =====================================================
    # URL / IP / Email Detection
    # =====================================================

    def extract_network_indicators(
        self,
        text
    ):

        features = {}

        url_pattern = r"https?://[^\s]+|www\.[^\s]+"

        ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"

        email_pattern = (
            r"[A-Za-z0-9._%+-]+@"
            r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        )

        urls = re.findall(url_pattern, text)

        ips = re.findall(ip_pattern, text)

        emails = re.findall(email_pattern, text)

        features["url_count"] = len(urls)

        features["ip_count"] = len(ips)

        features["email_count"] = len(emails)

        features["urls"] = urls[:50]

        features["ip_addresses"] = ips[:50]

        features["emails"] = emails[:50]

        return features

    # =====================================================
    # Command Detection
    # =====================================================

    def extract_command_features(
        self,
        text
    ):

        features = {}

        text_lower = text.lower()

        commands = {

            "powershell_count": "powershell",

            "cmd_count": "cmd.exe",

            "bash_count": "bash",

            "wscript_count": "wscript",

            "cscript_count": "cscript",

            "mshta_count": "mshta",

            "rundll32_count": "rundll32",

            "regsvr32_count": "regsvr32",

            "certutil_count": "certutil",

            "curl_count": "curl",

            "wget_count": "wget"

        }

        for feature, keyword in commands.items():

            features[feature] = text_lower.count(keyword)

        return features

    # =====================================================
    # Suspicious Keywords
    # =====================================================

    def extract_keyword_features(
        self,
        text
    ):

        features = {}

        suspicious_keywords = [

            "invoke-expression",

            "iex",

            "downloadstring",

            "frombase64string",

            "invoke-webrequest",

            "start-process",

            "createobject",

            "shell.application",

            "virtualalloc",

            "writeprocessmemory",

            "createremotethread",

            "urldownloadtofile",

            "powershell",

            "cmd.exe",

            "rundll32",

            "regsvr32",

            "mshta",

            "certutil",

            "bitsadmin",

            "wmic"

        ]

        text_lower = text.lower()

        keyword_count = 0

        matched = []

        for keyword in suspicious_keywords:

            count = text_lower.count(keyword)

            keyword_count += count

            if count > 0:

                matched.append(keyword)

        features["suspicious_keyword_count"] = keyword_count

        features["matched_keywords"] = matched

        return features

    # =====================================================
    # Base64 Detection
    # =====================================================

    def extract_base64_features(
        self,
        text
    ):

        features = {}

        pattern = r"[A-Za-z0-9+/]{40,}={0,2}"

        matches = re.findall(pattern, text)

        features["base64_count"] = len(matches)

        features["base64_strings"] = matches[:20]

        return features
        # =====================================================
    # Hex String Detection
    # =====================================================

    def extract_hex_features(
        self,
        text
    ):

        features = {}

        pattern = r"\b(?:[0-9A-Fa-f]{2}){8,}\b"

        matches = re.findall(pattern, text)

        features["hex_string_count"] = len(matches)

        features["hex_strings"] = matches[:20]

        return features

    # =====================================================
    # Long Encoded String Detection
    # =====================================================

    def extract_encoded_strings(
        self,
        text
    ):

        features = {}

        pattern = r"[A-Za-z0-9_\-+/=]{80,}"

        matches = re.findall(pattern, text)

        features["encoded_string_count"] = len(matches)

        return features

    # =====================================================
    # High Entropy Lines
    # =====================================================

    def detect_high_entropy_lines(
        self,
        text
    ):

        features = {}

        count = 0

        for line in text.splitlines():

            if len(line) < 20:

                continue

            entropy = self.calculate_entropy_from_string(line)

            if entropy >= 4.5:

                count += 1

        features["high_entropy_line_count"] = count

        return features

    # =====================================================
    # Shannon Entropy
    # =====================================================

    def calculate_entropy(
        self,
        file_path
    ):

        with open(file_path, "rb") as f:

            data = f.read()

        if len(data) == 0:

            return 0.0

        entropy = 0

        for value in range(256):

            probability = data.count(
                bytes([value])
            ) / len(data)

            if probability > 0:

                entropy -= probability * math.log2(
                    probability
                )

        return round(entropy, 4)

    # =====================================================
    # String Entropy
    # =====================================================

    def calculate_entropy_from_string(
        self,
        text
    ):

        if len(text) == 0:

            return 0

        entropy = 0

        for character in set(text):

            probability = text.count(character) / len(text)

            entropy -= probability * math.log2(
                probability
            )

        return entropy

    # =====================================================
    # MD5
    # =====================================================

    def calculate_md5(
        self,
        file_path
    ):

        md5 = hashlib.md5()

        with open(file_path, "rb") as f:

            while True:

                chunk = f.read(4096)

                if not chunk:

                    break

                md5.update(chunk)

        return md5.hexdigest()

    # =====================================================
    # SHA256
    # =====================================================

    def calculate_sha256(
        self,
        file_path
    ):

        sha = hashlib.sha256()

        with open(file_path, "rb") as f:

            while True:

                chunk = f.read(4096)

                if not chunk:

                    break

                sha.update(chunk)

        return sha.hexdigest()