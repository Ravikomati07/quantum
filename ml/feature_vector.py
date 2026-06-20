"""
=========================================================
Feature Vector Generator

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Converts extracted features into a numerical vector
usable by Random Forest and Isolation Forest.

Author : Maha + ChatGPT
=========================================================
"""

import math


class FeatureVector:

    def __init__(self, features: dict):

        self.features = features

    # -------------------------------------------------

    def get(self, key, default=0):

        value = self.features.get(key, default)

        if value is None:
            return default

        if isinstance(value, bool):
            return int(value)

        if isinstance(value, str):

            try:
                return float(value)

            except:

                return default

        return value

    # -------------------------------------------------

    def normalize_entropy(self):

        entropy = self.get("entropy")

        return entropy / 8.0

    # -------------------------------------------------

    def normalize_file_size(self):

        size = self.get("file_size")

        return math.log(size + 1)

    # -------------------------------------------------

    def build(self):

        vector = [

            # -----------------------
            # Common Features
            # -----------------------

            self.normalize_file_size(),

            self.normalize_entropy(),

            self.get("ascii_strings"),

            self.get("unicode_strings"),

            self.get("url_count"),

            self.get("email_count"),

            self.get("ipv4_count"),

            self.get("domain_count"),

            self.get("base64_count"),

            self.get("hex_string_count"),

            self.get("keyword_hits"),

            self.get("structure_score"),

            self.get("extension_score"),

            # -----------------------
            # PE Features
            # -----------------------

            self.get("number_of_sections"),

            self.get("section_count"),

            self.get("executable_sections"),

            self.get("writable_sections"),

            self.get("readable_sections"),

            self.get("empty_sections"),

            self.get("largest_section"),

            self.get("smallest_section"),

            self.get("average_section_entropy"),

            self.get("maximum_section_entropy"),

            self.get("minimum_section_entropy"),

            self.get("dll_count"),

            self.get("import_count"),

            self.get("export_count"),

            self.get("resource_count"),

            self.get("network_api_count"),

            self.get("registry_api_count"),

            self.get("injection_api_count"),

            self.get("crypto_api_count"),

            self.get("process_api_count"),

            self.get("overlay_exists"),

            self.get("overlay_size"),

            self.get("has_digital_signature"),

            self.get("certificate_size"),

            # -----------------------
            # PDF Features
            # -----------------------

            self.get("page_count"),

            self.get("encrypted"),

            self.get("acroform"),

            self.get("xfa"),

            self.get("javascript"),

            self.get("open_action"),

            self.get("launch_action"),

            self.get("embedded_files"),

            self.get("embedded_exe"),

            self.get("stream_count"),

            self.get("compressed_streams"),

            self.get("annotation_count"),

            self.get("image_count"),

            self.get("object_count"),

            self.get("uri_count"),

            self.get("total_suspicious_keywords")

        ]

        return vector

    # -------------------------------------------------

    def feature_names(self):

        return [

            "log_file_size",

            "entropy",

            "ascii_strings",

            "unicode_strings",

            "url_count",

            "email_count",

            "ipv4_count",

            "domain_count",

            "base64_count",

            "hex_string_count",

            "keyword_hits",

            "structure_score",

            "extension_score",

            "number_of_sections",

            "section_count",

            "executable_sections",

            "writable_sections",

            "readable_sections",

            "empty_sections",

            "largest_section",

            "smallest_section",

            "average_section_entropy",

            "maximum_section_entropy",

            "minimum_section_entropy",

            "dll_count",

            "import_count",

            "export_count",

            "resource_count",

            "network_api_count",

            "registry_api_count",

            "injection_api_count",

            "crypto_api_count",

            "process_api_count",

            "overlay_exists",

            "overlay_size",

            "has_digital_signature",

            "certificate_size",

            "page_count",

            "encrypted",

            "acroform",

            "xfa",

            "javascript",

            "open_action",

            "launch_action",

            "embedded_files",

            "embedded_exe",

            "stream_count",

            "compressed_streams",

            "annotation_count",

            "image_count",

            "object_count",

            "uri_count",

            "total_suspicious_keywords"

        ]