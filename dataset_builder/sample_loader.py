"""
=========================================================
Sample Loader

Loads benign and malware samples
from the dataset directory.

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import os


class SampleLoader:

    def __init__(self, dataset_root="datasets"):

        self.dataset_root = dataset_root

        self.supported_extensions = {

            ".exe",
            ".dll",
            ".sys",

            ".pdf",

            ".doc",
            ".docx",
            ".xls",
            ".xlsx",
            ".ppt",
            ".pptx",

            ".txt",

            ".png",
            ".jpg",
            ".jpeg",

            ".zip",
            ".rar",
            ".7z"

        }

    # =====================================================
    # Load All Samples
    # =====================================================

    def load_samples(self):

        samples = []

        for label in [

            "benign",

            "malware"

        ]:

            label_path = os.path.join(

                self.dataset_root,

                label

            )

            if not os.path.exists(label_path):

                continue

            for root, _, files in os.walk(label_path):

                for file in files:

                    extension = os.path.splitext(

                        file

                    )[1].lower()

                    if extension not in self.supported_extensions:

                        continue

                    samples.append({

                        "path": os.path.join(

                            root,

                            file

                        ),

                        "label": 0 if label == "benign" else 1,

                        "type": extension

                    })

        return samples

    # =====================================================
    # Statistics
    # =====================================================

    def statistics(self):

        samples = self.load_samples()

        benign = 0

        malware = 0

        for sample in samples:

            if sample["label"] == 0:

                benign += 1

            else:

                malware += 1

        print()

        print("=" * 60)

        print("DATASET SUMMARY")

        print("=" * 60)

        print()

        print("Total Samples :", len(samples))

        print("Benign       :", benign)

        print("Malware      :", malware)

        print()

        return samples


# =====================================================
# Test
# =====================================================

if __name__ == "__main__":

    loader = SampleLoader()

    loader.statistics()