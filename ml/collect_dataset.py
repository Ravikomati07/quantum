"""
=========================================================
Universal Dataset Collector

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Collects files and builds the universal dataset.

Author : Maha + ChatGPT
=========================================================
"""

import os
import shutil
import hashlib


# =========================================================
# Configuration
# =========================================================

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
    ".vbs",
    ".bat",
    ".cmd",
    ".ps1",

    ".zip",
    ".rar",
    ".7z",

    ".apk"

}


DATASET_ROOT = "datasets/universal"


# =========================================================
# Collector
# =========================================================

class DatasetCollector:

    def __init__(self):

        self.hashes = set()

        self.copied = 0

        self.skipped = 0

    # ------------------------------------------------------

    def sha256(self, file_path):

        sha = hashlib.sha256()

        with open(file_path, "rb") as f:

            while True:

                data = f.read(8192)

                if not data:
                    break

                sha.update(data)

        return sha.hexdigest()

    # ------------------------------------------------------

    def supported(self, file_name):

        extension = os.path.splitext(
            file_name
        )[1].lower()

        return extension in SUPPORTED_EXTENSIONS

    # ------------------------------------------------------

    def destination(self, file_path, label):

        extension = os.path.splitext(
            file_path
        )[1].lower()

        folder = extension.replace(".", "")

        return os.path.join(

            DATASET_ROOT,

            label,

            folder

        )
    # ------------------------------------------------------

    def copy_file(self, source_file, label):

        try:

            file_hash = self.sha256(source_file)

            if file_hash in self.hashes:

                self.skipped += 1

                return

            self.hashes.add(file_hash)

            destination_folder = self.destination(
                source_file,
                label
            )

            os.makedirs(
                destination_folder,
                exist_ok=True
            )

            filename = os.path.basename(
                source_file
            )

            destination = os.path.join(
                destination_folder,
                filename
            )

            # Prevent filename collision

            if os.path.exists(destination):

                name, ext = os.path.splitext(filename)

                counter = 1

                while True:

                    new_name = f"{name}_{counter}{ext}"

                    destination = os.path.join(
                        destination_folder,
                        new_name
                    )

                    if not os.path.exists(destination):

                        break

                    counter += 1

            shutil.copy2(
                source_file,
                destination
            )

            self.copied += 1

            print(f"[+] {filename}")

        except Exception as e:

            print(f"[ERROR] {source_file}")

            print(e)

    # ------------------------------------------------------

    def collect(self, source_directory, label):

        print("=" * 70)
        print("Scanning")
        print("=" * 70)

        print(source_directory)

        print()

        for root, _, files in os.walk(source_directory):

            for file in files:

                if not self.supported(file):

                    continue

                full_path = os.path.join(
                    root,
                    file
                )

                self.copy_file(
                    full_path,
                    label
                )

        print()

        print("=" * 70)
        print("Collection Finished")
        print("=" * 70)

        print(f"Copied  : {self.copied}")

        print(f"Skipped : {self.skipped}")
        
        # =========================================================
# Main
# =========================================================

def main():

    print("=" * 70)
    print("Universal Dataset Collector")
    print("=" * 70)

    print()

    print("Choose Dataset Type")
    print("-------------------")
    print("1. Benign")
    print("2. Malware")

    print()

    choice = input("Enter choice (1/2): ").strip()

    if choice == "1":

        label = "benign"

    elif choice == "2":

        label = "malware"

    else:

        print("\nInvalid choice.")
        return

    print()

    source_directory = input(
        "Enter folder path to scan: "
    ).strip()

    if not os.path.exists(source_directory):

        print("\nFolder does not exist.")

        return

    collector = DatasetCollector()

    collector.collect(

        source_directory,

        label

    )

    print()

    print("=" * 70)
    print("SUMMARY")
    print("=" * 70)

    print(f"Dataset Type : {label}")

    print(f"Files Copied : {collector.copied}")

    print(f"Duplicates Skipped : {collector.skipped}")

    print()

    print("Destination")

    print(

        os.path.join(

            DATASET_ROOT,

            label

        )

    )

    print()

    print("=" * 70)
    print("Dataset Collection Completed Successfully")
    print("=" * 70)


# =========================================================
# Entry Point
# =========================================================

if __name__ == "__main__":

    main()