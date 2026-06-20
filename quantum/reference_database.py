"""
=============================================================
Quantum Reference Database

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using
Machine Learning

Stores known malware and benign EMBER vectors.

Author : Maha + ChatGPT
=============================================================
"""

import os
import json
import hashlib

from datetime import datetime


class QuantumReferenceDatabase:

    """
    Quantum Reference Database

    Responsibilities

    • Create folders
    • Load database
    • Save database
    • Add reference samples
    • Remove reference samples
    • Provide statistics
    """

    # ==========================================================
    # Constructor
    # ==========================================================

    def __init__(self):

        self.base_folder = "quantum/references"

        self.malware_folder = os.path.join(

            self.base_folder,
            "malware"

        )

        self.benign_folder = os.path.join(

            self.base_folder,
            "benign"

        )

        self.database_file = os.path.join(

            self.base_folder,
            "database.json"

        )

        self.version = "1.0"

        self.database = {

            "version": self.version,

            "created": str(datetime.now()),

            "samples": []

        }

        self.create_structure()

        self.load()

    # ==========================================================
    # Create Folder Structure
    # ==========================================================

    def create_structure(self):

        os.makedirs(

            self.malware_folder,

            exist_ok=True

        )

        os.makedirs(

            self.benign_folder,

            exist_ok=True

        )

        if not os.path.exists(

            self.database_file

        ):

            self.save()

    # ==========================================================
    # Load Database
    # ==========================================================

    def load(self):

        if not os.path.exists(

            self.database_file

        ):

            self.save()

            return

        with open(

            self.database_file,

            "r",

            encoding="utf-8"

        ) as file:

            self.database = json.load(file)

    # ==========================================================
    # Save Database
    # ==========================================================

    def save(self):

        with open(

            self.database_file,

            "w",

            encoding="utf-8"

        ) as file:

            json.dump(

                self.database,

                file,

                indent=4

            )

    # ==========================================================
    # SHA256
    # ==========================================================

    def sha256(

        self,

        file_path

    ):

        sha = hashlib.sha256()

        with open(

            file_path,

            "rb"

        ) as file:

            while True:

                chunk = file.read(8192)

                if not chunk:

                    break

                sha.update(chunk)

        return sha.hexdigest()
        # ==========================================================
    # Add Sample
    # ==========================================================

    def add(

        self,

        filename,

        sha256,

        label,

        family,

        vector

    ):

        record = {

            "filename": filename,

            "sha256": sha256,

            "label": label,

            "family": family,

            "dimension": len(vector),

            "vector": vector.tolist()

        }

        self.database["samples"].append(

            record

        )

    # ==========================================================
    # Remove Sample
    # ==========================================================

    def remove(

        self,

        sha256

    ):

        self.database["samples"] = [

            sample

            for sample in self.database["samples"]

            if sample["sha256"] != sha256

        ]

    # ==========================================================
    # Clear Database
    # ==========================================================

    def clear(self):

        self.database["samples"] = []

        self.save()

    # ==========================================================
    # Sample Count
    # ==========================================================

    def count(self):

        return len(

            self.database["samples"]

        )

    # ==========================================================
    # Statistics
    # ==========================================================

    def statistics(self):

        malware = 0

        benign = 0

        families = {}

        for sample in self.database["samples"]:

            if sample["label"] == "malware":

                malware += 1

            else:

                benign += 1

            family = sample["family"]

            families[family] = families.get(

                family,

                0

            ) + 1

        return {

            "version": self.database["version"],

            "samples": self.count(),

            "malware": malware,

            "benign": benign,

            "families": families

        }
        # ==========================================================
    # Build Malware Database
    # ==========================================================

            # ==========================================================
# Build Malware Database
# ==========================================================

    def build_malware_database(self, extractor):

        print()
        print("=" * 60)
        print("BUILDING MALWARE DATABASE")
        print("=" * 60)

        count = 0

        for root, _, files in os.walk(self.malware_folder):

            family = os.path.basename(root)

            if family.lower() == "malware":
                family = "Unknown"

            for file in files:

                if not file.lower().endswith((".exe", ".dll", ".sys")):
                    continue

                path = os.path.join(root, file)

                try:

                    sha = self.sha256(path)

                    if self.exists(sha):

                        print(f"[SKIP] {file}")

                        continue

                    vector = extractor.extract(path)

                    self.add(

                        filename=file,

                        sha256=sha,

                        label="malware",

                        family=family,

                        vector=vector

                    )

                    count += 1

                    print(f"[OK] {family} -> {file}")

                except Exception as e:

                    print(f"[ERROR] {file}")

                    print(e)

    print()
    print(f"Malware Samples : {count}")
        # ==========================================================
    # Build Benign Database
    # ==========================================================

                # ==========================================================
# Build Benign Database
# ==========================================================

    def build_benign_database(self, extractor):

        print()
        print("=" * 60)
        print("BUILDING BENIGN DATABASE")
        print("=" * 60)

        count = 0

        for root, _, files in os.walk(self.benign_folder):

            family = os.path.basename(root)

            if family.lower() == "benign":
                family = "Benign"

            for file in files:

                if not file.lower().endswith((".exe", ".dll", ".sys")):
                    continue

                path = os.path.join(root, file)

                try:

                    sha = self.sha256(path)

                    if self.exists(sha):

                        print(f"[SKIP] {file}")

                        continue

                    vector = extractor.extract(path)

                    self.add(

                        filename=file,

                        sha256=sha,

                        label="benign",

                        family=family,

                        vector=vector

                    )

                    count += 1

                    print(f"[OK] {family} -> {file}")

                except Exception as e:

                    print(f"[ERROR] {file}")

                    print(e)

        print()
        print(f"Benign Samples : {count}")
        # ==========================================================
    # Build Complete Database
    # ==========================================================
    
    # ==========================================================
# Exists
# ==========================================================

    def exists(self, sha256):

     for sample in self.database["samples"]:

        if sample["sha256"] == sha256:

            return True

     return False

    def build(

        self,

        extractor

    ):

        print()
        print("=" * 70)
        print("BUILDING QUANTUM REFERENCE DATABASE")
        print("=" * 70)

        self.clear()

        self.build_malware_database(

            extractor

        )

        self.build_benign_database(

            extractor

        )

        self.save()

        stats = self.statistics()

        print()
        print("=" * 70)
        print("DATABASE COMPLETE")
        print("=" * 70)

        print(f"Total Samples : {stats['samples']}")
        print(f"Malware       : {stats['malware']}")
        print(f"Benign        : {stats['benign']}")

        return stats
        # ==========================================================
    # Load Into Quantum Engine
    # ==========================================================

            # ==========================================================
# Load Into Quantum Engine
# ==========================================================

    def load_into_engine(self, engine):

        import numpy as np

        print()
        print("=" * 70)
        print("LOADING QUANTUM REFERENCE DATABASE")
        print("=" * 70)

        self.load()

        engine.clear()

        loaded = 0

        for sample in self.database["samples"]:

            vector = np.array(

                sample["vector"],

                dtype=np.float32

            )

            engine.add_reference(

                feature_vector=vector,

                label=sample["label"],

                family=sample["family"]

            )

            loaded += 1

        print(f"Loaded References : {loaded}")

        return loaded
    # ==========================================================
# Validate Database
# ==========================================================

    def validate(self):

        import numpy as np

        valid = []

        seen = set()

        for sample in self.database["samples"]:

            if sample["sha256"] in seen:

                continue

            seen.add(sample["sha256"])

            if len(sample["vector"]) != 2381:

                continue

            vector = np.array(sample["vector"])

            if np.isnan(vector).any():

                continue

            if np.isinf(vector).any():

                continue

            valid.append(sample)

        self.database["samples"] = valid

        self.save()

        return len(valid)
    # ==========================================================
    # Find Sample
    # ==========================================================

    def find(self, sha256):

        for sample in self.database["samples"]:

            if sample["sha256"] == sha256:

                return sample

        return None

    # ==========================================================
    # List Samples
    # ==========================================================

    def list_samples(self):

        return self.database["samples"]
    # ==========================================================
# Testing
# ==========================================================

if __name__ == "__main__":

    from backend.ember_extractor import EmberExtractor
    from quantum.similarity_engine import QuantumSimilarityEngine

    extractor = EmberExtractor()

    db = QuantumReferenceDatabase()

    db.build(extractor)

    valid = db.validate()

    print()

    print("=" * 70)
    print("VALID REFERENCES")
    print("=" * 70)

    print(valid)

    engine = QuantumSimilarityEngine()

    db.load_into_engine(engine)

    print()

    print("=" * 70)
    print("DATABASE READY")
    print("=" * 70)

    print(db.statistics())