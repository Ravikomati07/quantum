"""
=========================================================
Universal Dataset Builder V2

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Builds a universal feature dataset.

Author : Maha + ChatGPT
=========================================================
"""

import traceback

import os
import pandas as pd

from tqdm import tqdm

from backend.feature_extractor import UniversalFeatureExtractor
from backend.feature_mapper import FeatureMapper


# =========================================================
# Configuration
# =========================================================

DATASET_ROOT = "datasets/universal/malware"

OUTPUT_CSV = "datasets/universal_dataset.csv"

SUPPORTED_EXTENSIONS = {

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

    ".js",

    ".bat",
    ".cmd",
    ".ps1",

    ".zip",
    ".rar",
    ".7z",

    ".apk"

}

# =========================================================
# Development Configuration
# =========================================================

# None = Process ALL files
MAX_FILES = 10

# Skip huge files (>50 MB)
MAX_FILE_SIZE = 50 * 1024 * 1024

# Auto-save every N processed samples
AUTO_SAVE_INTERVAL = 100


# =========================================================
# Dataset Builder
# =========================================================

class UniversalDatasetBuilder:

    def __init__(self):

        self.extractor = UniversalFeatureExtractor()

        self.mapper = FeatureMapper()

        self.dataset = []

    # -----------------------------------------------------

    def supported(self, filename):

        extension = os.path.splitext(
            filename
        )[1].lower()

        return extension in SUPPORTED_EXTENSIONS

    # -----------------------------------------------------

    def collect_files(self):

        files = []

        print("=" * 70)
        print("Collecting Files")
        print("=" * 70)

        for root, _, filenames in os.walk(DATASET_ROOT):

            for filename in filenames:

                if not self.supported(filename):
                    continue

                full_path = os.path.join(
                    root,
                    filename
                )

                files.append(full_path)

                if (
                    MAX_FILES is not None
                    and
                    len(files) >= MAX_FILES
                ):

                    print()

                    print(
                        f"[DEV MODE] Limiting to {MAX_FILES} files."
                    )

                    print()

                    return files

        return files
    # -----------------------------------------------------

    def process_file(self, file_path):

        try:

            # Skip huge files

            if os.path.getsize(file_path) > MAX_FILE_SIZE:

                print(f"[SKIP] Large File : {os.path.basename(file_path)}")

                return

            print(f"[INFO] Processing : {file_path}")

            # ------------------------------------------
            # Feature Extraction
            # ------------------------------------------

            features = self.extractor.extract(
                file_path
            )

            if features is None:

                print("[WARNING] Feature extraction failed.")

                return

            # ------------------------------------------
            # Convert to Stable Feature Vector
            # ------------------------------------------

            vector = self.mapper.map(
                features,
                model="universal"
            )

            # ------------------------------------------
            # Determine Label
            # ------------------------------------------

            lower = file_path.lower()

            label = 1 if (
                os.sep + "malware" + os.sep
            ) in lower else 0

            # ------------------------------------------
            # Build Dataset Row
            # ------------------------------------------

            row = {

                "file_path": file_path,

                "label": label,

                "file_type": features.get(
                    "file_type",
                    "unknown"
                )

            }

            for i, value in enumerate(vector):

                row[f"F{i+1}"] = float(value)

            self.dataset.append(row)

        except Exception as e:

            print()
            print("=" * 60)
            print("[ERROR]")
            print("=" * 60)

            print(file_path)

            traceback.print_exc()

            print()

    # -----------------------------------------------------

    def build(self):

        files = self.collect_files()

        print("=" * 70)
        print("UNIVERSAL DATASET BUILDER")
        print("=" * 70)

        print()

        print(f"Files Found : {len(files)}")

        print()

        processed = 0

        for file_path in tqdm(files):

            self.process_file(file_path)

            processed += 1

            # --------------------------------------
            # Auto Save
            # --------------------------------------

            if (

                processed % AUTO_SAVE_INTERVAL == 0

                and

                len(self.dataset)

            ):

                pd.DataFrame(

                    self.dataset

                ).to_csv(

                    OUTPUT_CSV,

                    index=False

                )

                print(

                    f"[AUTO SAVE] {len(self.dataset)} samples"

                )

        print()

        print("=" * 70)
        print("Creating DataFrame")
        print("=" * 70)

        df = pd.DataFrame(

            self.dataset

        )

        print(df.shape)

        print()

        print("=" * 70)
        print("Saving Dataset")
        print("=" * 70)

        os.makedirs(

            "datasets",

            exist_ok=True

        )

        df.to_csv(

            OUTPUT_CSV,

            index=False

        )

        print()

        print("Dataset Saved Successfully!")

        print(OUTPUT_CSV)

        return df
# =========================================================
# Main
# =========================================================

def main():

    builder = UniversalDatasetBuilder()

    df = builder.build()

    print()

    print("=" * 70)
    print("DATASET SUMMARY")
    print("=" * 70)

    print(f"Total Samples : {len(df)}")

    if len(df) > 0:

        print()

        print("File Types")
        print("-" * 70)

        print(
            df["file_type"].value_counts()
        )

        print()

        print("Labels")
        print("-" * 70)

        print(
            df["label"].value_counts()
        )

        print()

        print(f"Columns : {len(df.columns)}")

        print()

        print("Preview")
        print("-" * 70)

        print(df.head())

    else:

        print()

        print("WARNING : Dataset is empty.")

        print("Verify that:")
        print("1. datasets/universal contains files")
        print("2. Feature extraction is working")
        print("3. Supported file extensions are correct")

    print()

    print("=" * 70)
    print("Universal Dataset Created Successfully")
    print("=" * 70)

    print()

    print(f"Saved To : {OUTPUT_CSV}")


# =========================================================
# Entry Point
# =========================================================

if __name__ == "__main__":

    main()