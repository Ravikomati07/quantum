"""
=========================================================
Dataset Labeler

Assigns labels to dataset samples.

0 = Benign
1 = Malware

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import os


class DatasetLabeler:

    def __init__(self):

        self.labels = {
            "benign": 0,
            "malware": 1
        }

    # =====================================================
    # Get Label From Path
    # =====================================================

    def get_label(
        self,
        file_path
    ):

        normalized = os.path.normpath(file_path)

        parts = normalized.split(os.sep)

        for part in parts:

            part = part.lower()

            if part in self.labels:

                return self.labels[part]

        raise ValueError(

            f"Unable to determine label for:\n{file_path}"

        )

    # =====================================================
    # Get Label Name
    # =====================================================

    def get_label_name(
        self,
        label
    ):

        if label == 0:

            return "Benign"

        if label == 1:

            return "Malware"

        return "Unknown"

    # =====================================================
    # Validate Label
    # =====================================================

    def validate_label(
        self,
        label
    ):

        if label not in (0, 1):

            raise ValueError(

                f"Invalid label: {label}"

            )

        return True

    # =====================================================
    # Add Label To Feature Dictionary
    # =====================================================

    def attach_label(
        self,
        features,
        file_path
    ):

        sample = dict(features)

        label = self.get_label(file_path)

        sample["label"] = label

        return sample


# =====================================================
# Test
# =====================================================

if __name__ == "__main__":

    labeler = DatasetLabeler()

    test_files = [

        "datasets/benign/exe/calc.exe",

        "datasets/malware/pdf/invoice.pdf",

        "datasets/benign/image/photo.jpg",

        "datasets/malware/archive/payload.zip"

    ]

    for file in test_files:

        label = labeler.get_label(file)

        print(

            file,

            "->",

            label,

            "(",

            labeler.get_label_name(label),

            ")"

        )