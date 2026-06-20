"""
==============================================================
EMBER FEATURE EXTRACTOR

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Converts PE executables into the official
EMBER/BODMAS 2381-dimensional feature vector.

Author : Maha + ChatGPT
==============================================================
"""

import os
import time
import hashlib
import numpy as np
import lief

from ember.features import PEFeatureExtractor


class EmberExtractor:

    """
    EMBER Feature Extractor

    Input
    -----
    EXE / DLL / SYS

    Output
    ------
    NumPy Array (2381 Features)
    """

    # ==========================================================
    # Constructor
    # ==========================================================

    def __init__(self):

        print()
        print("=" * 60)
        print("INITIALIZING EMBER FEATURE EXTRACTOR")
        print("=" * 60)

        self.extractor = PEFeatureExtractor()

        self.dimension = self.extractor.dim

        print()

        print(
            "Expected Feature Dimension :",
            self.dimension
        )

        print()

        print("EMBER Extractor Ready")

    # ==========================================================
    # Validate File
    # ==========================================================

    def validate_file(self, file_path):

        if not os.path.exists(file_path):

            raise FileNotFoundError(file_path)

        if not os.path.isfile(file_path):

            raise ValueError(
                "Input must be a file."
            )

        extension = os.path.splitext(
            file_path
        )[1].lower()

        supported = [

            ".exe",
            ".dll",
            ".sys"

        ]

        if extension not in supported:

            raise ValueError(

                f"Unsupported PE file : {extension}"

            )

        return True

    # ==========================================================
    # Read Bytes
    # ==========================================================

    def read_bytes(self, file_path):

        with open(file_path, "rb") as file:

            return file.read()

    # ==========================================================
    # Parse PE
    # ==========================================================

    def parse_pe(self, file_path):

        try:

            binary = lief.parse(file_path)

            if binary is None:

                raise RuntimeError(
                    "Unable to parse PE."
                )

            return binary

        except Exception as error:

            raise RuntimeError(

                f"LIEF Error : {error}"

            )

    # ==========================================================
    # SHA256
    # ==========================================================

    def sha256(self, bytez):

        return hashlib.sha256(

            bytez

        ).hexdigest()

    # ==========================================================
    # File Information
    # ==========================================================

    def file_information(self, file_path):

        stat = os.stat(file_path)

        info = {

            "filename":

                os.path.basename(file_path),

            "size":

                stat.st_size,

            "created":

                stat.st_ctime,

            "modified":

                stat.st_mtime

        }

        return info

    # ==========================================================
    # Print Summary
    # ==========================================================

    def print_summary(

        self,

        info,

        sha256

    ):

        print()

        print("=" * 60)
        print("PE INFORMATION")
        print("=" * 60)

        print(

            "Filename :",

            info["filename"]

        )

        print(

            "Size     :",

            info["size"]

        )

        print(

            "SHA256   :",

            sha256

        )

        print()
        # ==========================================================
    # Extract EMBER Feature Vector
    # ==========================================================

    def extract_vector(self, bytez):

        try:

            vector = self.extractor.feature_vector(
                bytez
            )

            vector = np.asarray(
                vector,
                dtype=np.float32
            )

            return vector

        except Exception as error:

            raise RuntimeError(

                f"EMBER feature extraction failed : {error}"

            )

    # ==========================================================
    # Validate Feature Vector
    # ==========================================================

    def validate_vector(self, vector):

        if vector is None:

            raise RuntimeError(

                "Feature vector is None."

            )

        if not isinstance(vector, np.ndarray):

            raise TypeError(

                "Expected NumPy array."

            )

        if vector.ndim != 1:

            raise ValueError(

                "Feature vector must be one-dimensional."

            )

        if len(vector) != self.dimension:

            raise RuntimeError(

                f"Expected {self.dimension} features "

                f"but received {len(vector)}."

            )

        if np.isnan(vector).any():

            raise RuntimeError(

                "NaN values detected."

            )

        if np.isinf(vector).any():

            raise RuntimeError(

                "Infinite values detected."

            )

        return True

    # ==========================================================
    # Main Extraction Pipeline
    # ==========================================================

    def extract(self, file_path):

        start_time = time.time()

        self.validate_file(
            file_path
        )

        pe = self.parse_pe(
            file_path
        )

        info = self.file_information(
            file_path
        )

        bytez = self.read_bytes(
            file_path
        )

        sha256 = self.sha256(
            bytez
        )

        self.print_summary(
            info,
            sha256
        )

        print("=" * 60)
        print("GENERATING EMBER FEATURES")
        print("=" * 60)

        vector = self.extract_vector(
            bytez
        )

        self.validate_vector(
            vector
        )

        elapsed = time.time() - start_time

        print()

        print(
            "Feature Dimension :",
            len(vector)
        )

        print(
            "Expected          :",
            self.dimension
        )

        print(
            "Data Type         :",
            vector.dtype
        )

        print(
            "Extraction Time   :",
            round(elapsed, 3),
            "seconds"
        )

        print()

        print(
            "EMBER Feature Extraction Successful."
        )

        return vector

    # ==========================================================
    # Feature Statistics
    # ==========================================================

    def statistics(self, vector):

        stats = {

            "dimension":

                len(vector),

            "minimum":

                float(np.min(vector)),

            "maximum":

                float(np.max(vector)),

            "mean":

                float(np.mean(vector)),

            "std":

                float(np.std(vector)),

            "sum":

                float(np.sum(vector))

        }

        return stats

    # ==========================================================
    # Print Statistics
    # ==========================================================

    def print_statistics(self, stats):

        print()

        print("=" * 60)
        print("FEATURE VECTOR STATISTICS")
        print("=" * 60)

        print(
            "Dimension :",
            stats["dimension"]
        )

        print(
            "Minimum   :",
            round(stats["minimum"],6)
        )

        print(
            "Maximum   :",
            round(stats["maximum"],6)
        )

        print(
            "Mean      :",
            round(stats["mean"],6)
        )

        print(
            "Std Dev   :",
            round(stats["std"],6)
        )

        print(
            "Sum       :",
            round(stats["sum"],6)
        )

        print()
            # ==========================================================
    # Preview Feature Vector
    # ==========================================================

    def preview(self, vector, count=20):

        print()

        print("=" * 60)
        print("FEATURE VECTOR PREVIEW")
        print("=" * 60)

        for i in range(min(count, len(vector))):

            print(

                f"F{i+1:04d} : {vector[i]:.6f}"

            )

        print()

    # ==========================================================
    # Return Dictionary
    # ==========================================================

    def extract_dictionary(self, file_path):

        vector = self.extract(file_path)

        stats = self.statistics(vector)

        return {

            "vector": vector,

            "dimension": len(vector),

            "statistics": stats

        }

    # ==========================================================
    # Verify EMBER Compatibility
    # ==========================================================

    def verify(self, vector):

        print()

        print("=" * 60)
        print("VERIFYING EMBER VECTOR")
        print("=" * 60)

        success = True

        if len(vector) != self.dimension:

            success = False

            print("Dimension Check : FAILED")

        else:

            print("Dimension Check : PASSED")

        if np.isnan(vector).any():

            success = False

            print("NaN Check       : FAILED")

        else:

            print("NaN Check       : PASSED")

        if np.isinf(vector).any():

            success = False

            print("Infinity Check  : FAILED")

        else:

            print("Infinity Check  : PASSED")

        if success:

            print()

            print("EMBER Vector Verified Successfully.")

        else:

            print()

            print("EMBER Vector Verification Failed.")

        return success


# ==========================================================
# Testing
# ==========================================================

if __name__ == "__main__":

    print()

    print("=" * 60)
    print("EMBER FEATURE EXTRACTOR TEST")
    print("=" * 60)

    sample = "sample.exe"

    if not os.path.exists(sample):

        print()

        print("sample.exe not found.")

        print()

        print("Copy any Windows executable")
        print("into the project root")
        print("and rename it to sample.exe")

        exit()

    extractor = EmberExtractor()

    result = extractor.extract_dictionary(sample)

    extractor.verify(

        result["vector"]

    )

    extractor.print_statistics(

        result["statistics"]

    )

    extractor.preview(

        result["vector"]

    )

    print("=" * 60)
    print("EMBER EXTRACTOR READY")
    print("=" * 60)