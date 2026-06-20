"""
=========================================================
Universal Feature Mapper

Converts all extracted features into a single
fixed-length feature vector.

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Author : Maha + ChatGPT
=========================================================
"""

import numpy as np


class FeatureMapper:

    def __init__(self):

        self.feature_order = [

            # =====================================================
            # Common Features
            # =====================================================

            "file_size",
            "file_entropy",

            # =====================================================
            # Executable
            # =====================================================

            "number_of_sections",
            "average_entropy",
            "import_count",
            "export_count",
            "resource_count",
            "digitally_signed",
            "is_dll",
            "is_driver",

            # =====================================================
            # PDF
            # =====================================================

            "page_count",
            "encrypted",
            "has_javascript",
            "embedded_file_count",
            "image_count",
            "annotation_count",
            "object_count",
            "stream_count",

            # =====================================================
            # Office
            # =====================================================

            "paragraph_count",
            "table_count",
            "sheet_count",
            "slide_count",
            "formula_count",
            "hidden_sheet_count",
            "has_macros",
            "macro_count",
            "has_ole_objects",
            "ole_object_count",

            # =====================================================
            # TXT
            # =====================================================

            "line_count",
            "word_count",
            "character_count",
            "url_count",
            "ip_count",
            "email_count",

            "powershell_count",
            "cmd_count",
            "bash_count",

            "base64_count",
            "hex_string_count",

            "suspicious_keyword_count",

            "high_entropy_line_count",

            # =====================================================
            # Image
            # =====================================================

            "width",
            "height",

            "pixel_count",

            "unique_color_count",

            "edge_density",

            # =====================================================
            # Archive
            # =====================================================

            "file_count",

            "contains_executable",

            "nested_archive_count",

            "compression_ratio",

            "is_encrypted"

        ]

    # =====================================================
    # Dictionary → Ordered Vector
    # =====================================================

    def map_features(

        self,

        extracted_features

    ):

        vector = []

        for feature in self.feature_order:

            value = extracted_features.get(

                feature,

                0

            )

            value = self.normalize_value(

                value

            )

            vector.append(

                value

            )

        return np.array(

            vector,

            dtype=float

        )
        
        
            # =====================================================
    # Backward Compatibility
    # =====================================================

    def map(self, extracted_features, *args, **kwargs):
        """
        Backward compatibility wrapper.
        Accepts optional arguments like model=...
        """
        return self.map_features(extracted_features)
        # =====================================================
    # Normalize Feature Value
    # =====================================================

    def normalize_value(
        self,
        value
    ):

        # Missing value
        if value is None:

            return 0.0

        # Boolean → Numeric
        if isinstance(value, bool):

            return 1.0 if value else 0.0

        # Integer / Float
        if isinstance(value, (int, float)):

            return float(value)

        # String
        if isinstance(value, str):

            return self.convert_string(value)

        # List
        if isinstance(value, list):

            return float(len(value))

        # Dictionary
        if isinstance(value, dict):

            return float(len(value))

        return 0.0

    # =====================================================
    # String Conversion
    # =====================================================

    def convert_string(
        self,
        text
    ):

        if text is None:

            return 0.0

        text = str(text).strip()

        if text == "":

            return 0.0

        # Numeric string
        try:

            return float(text)

        except Exception:

            pass

        text = text.lower()

        # Common boolean values
        if text in [

            "true",
            "yes",
            "enabled"

        ]:

            return 1.0

        if text in [

            "false",
            "no",
            "disabled"

        ]:

            return 0.0

        # Unknown values become
        # deterministic numeric values
        return float(

            abs(hash(text)) % 100000

        )

    # =====================================================
    # Feature Vector Length
    # =====================================================

    def vector_length(
        self
    ):

        return len(

            self.feature_order

        )

    # =====================================================
    # Feature Names
    # =====================================================

    def get_feature_names(
        self
    ):

        return list(

            self.feature_order

        )

    # =====================================================
    # Convert Multiple Samples
    # =====================================================

    def map_dataset(
        self,
        samples
    ):

        vectors = []

        for sample in samples:

            vectors.append(

                self.map_features(
                    sample
                )

            )

        return np.array(
            vectors
        )
        # =====================================================
    # Min-Max Feature Scaling
    # =====================================================

    def min_max_scale(
        self,
        vector
    ):

        vector = np.array(
            vector,
            dtype=float
        )

        if len(vector) == 0:

            return vector

        minimum = np.min(vector)

        maximum = np.max(vector)

        if maximum == minimum:

            return np.zeros_like(vector)

        return (

            vector - minimum

        ) / (

            maximum - minimum

        )

    # =====================================================
    # Validate Feature Vector
    # =====================================================

    def validate_vector(
        self,
        vector
    ):

        expected = len(
            self.feature_order
        )

        actual = len(vector)

        if actual != expected:

            raise ValueError(

                f"Feature vector length mismatch. "

                f"Expected {expected}, "

                f"received {actual}"

            )

        return True

    # =====================================================
    # Missing Features
    # =====================================================

    def missing_features(
        self,
        extracted_features
    ):

        missing = []

        for feature in self.feature_order:

            if feature not in extracted_features:

                missing.append(feature)

        return missing

    # =====================================================
    # Feature Summary
    # =====================================================

    def summarize_features(
        self,
        extracted_features
    ):

        summary = {}

        summary["total_features"] = len(

            self.feature_order

        )

        summary["available_features"] = len(

            extracted_features

        )

        summary["missing_features"] = len(

            self.missing_features(
                extracted_features
            )

        )

        summary["completion_percentage"] = round(

            (

                len(extracted_features)

                /

                len(self.feature_order)

            ) * 100,

            2

        )

        return summary

    # =====================================================
    # Feature Dictionary → NumPy Vector
    # =====================================================

    def transform(
        self,
        extracted_features,
        normalize=False
    ):

        vector = self.map_features(
            extracted_features
        )

        self.validate_vector(
            vector
        )

        if normalize:

            vector = self.min_max_scale(
                vector
            )

        return vector