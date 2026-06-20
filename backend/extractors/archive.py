"""
=========================================================
Archive Feature Extractor

Supports

ZIP
RAR
7Z

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Author : Maha + ChatGPT
=========================================================
"""

import os
import math
import hashlib
import zipfile
import rarfile
import py7zr


class ArchiveExtractor:

    def __init__(self):

        pass

    # =====================================================
    # Main Function
    # =====================================================

    def extract(self, file_path):

        if not os.path.exists(file_path):

            raise FileNotFoundError(file_path)

        extension = os.path.splitext(
            file_path
        )[1].lower()

        print()
        print("=" * 60)
        print("ARCHIVE FEATURE EXTRACTION")
        print("=" * 60)

        features = {}

        features.update(

            self.extract_basic_information(
                file_path
            )

        )

        if extension == ".zip":

            features.update(

                self.extract_zip_features(
                    file_path
                )

            )

        elif extension == ".rar":

            features.update(

                self.extract_rar_features(
                    file_path
                )

            )

        elif extension == ".7z":

            features.update(

                self.extract_7z_features(
                    file_path
                )

            )

        return features

    # =====================================================
    # Basic Information
    # =====================================================

    def extract_basic_information(
        self,
        file_path
    ):

        features = {}

        features["file_type"] = "Archive"

        features["file_name"] = os.path.basename(
            file_path
        )

        features["extension"] = os.path.splitext(
            file_path
        )[1].lower()

        features["file_size"] = os.path.getsize(
            file_path
        )

        features["md5"] = self.calculate_md5(
            file_path
        )

        features["sha256"] = self.calculate_sha256(
            file_path
        )

        return features

    # =====================================================
    # ZIP
    # =====================================================

    def extract_zip_features(
        self,
        file_path
    ):

        features = {}

        archive = zipfile.ZipFile(file_path)

        file_names = archive.namelist()

        features["archive_type"] = "ZIP"

        features["file_count"] = len(file_names)

        features["file_names"] = file_names[:100]

        total_size = 0

        compressed_size = 0

        for info in archive.infolist():

            total_size += info.file_size

            compressed_size += info.compress_size

        features["total_uncompressed_size"] = total_size

        features["total_compressed_size"] = compressed_size
        features.update(

            self.detect_executables(
                file_names
            )

        )

        features.update(

            self.detect_nested_archives(
                file_names
            )

        )

        features.update(

            self.detect_suspicious_names(
                file_names
            )

        )

        features.update(

            self.extract_extension_statistics(
                file_names
            )

        )

        features.update(

            self.extract_largest_file(
                archive.infolist()
            )

        )
        features.update(

            self.detect_encryption(
                file_path,
                "ZIP"
            )

        )

        features["compression_ratio"] = (

            self.calculate_compression_ratio(

                compressed_size,

                total_size

            )

        )

        features["archive_entropy"] = (

            self.calculate_entropy(
                file_path
            )

        )

        print("ZIP Analysis Complete.")
        archive.close()

        return features

    # =====================================================
    # RAR
    # =====================================================

    def extract_rar_features(
        self,
        file_path
    ):

        features = {}

        archive = rarfile.RarFile(file_path)

        infos = archive.infolist()

        names = []

        total_size = 0

        compressed_size = 0

        for info in infos:

            names.append(info.filename)

            total_size += info.file_size

            compressed_size += info.compress_size

        features["archive_type"] = "RAR"

        features["file_count"] = len(names)

        features["file_names"] = names[:100]

        features["total_uncompressed_size"] = total_size

        features["total_compressed_size"] = compressed_size
        features.update(

            self.detect_executables(
                names
            )

        )

        features.update(

            self.detect_nested_archives(
                names
            )

        )

        features.update(

            self.detect_suspicious_names(
                names
            )

        )

        features.update(

            self.extract_extension_statistics(
                names
            )

        )

        features.update(

            self.extract_largest_file(
                infos
            )

        )
        features.update(

            self.detect_encryption(
                file_path,
                "RAR"
            )

        )

        features["compression_ratio"] = (

            self.calculate_compression_ratio(

                compressed_size,

                total_size

            )

        )

        features["archive_entropy"] = (

            self.calculate_entropy(
                file_path
            )

        )

        print("RAR Analysis Complete.")
        archive.close()

        return features

    # =====================================================
    # 7Z
    # =====================================================

    def extract_7z_features(
        self,
        file_path
    ):

        features = {}

        archive = py7zr.SevenZipFile(
            file_path,
            mode="r"
        )

        names = archive.getnames()

        features["archive_type"] = "7Z"

        features["file_count"] = len(names)

        features["file_names"] = names[:100]
        features.update(

            self.detect_executables(
                names
            )

        )

        features.update(

            self.detect_nested_archives(
                names
            )

        )

        features.update(

            self.detect_suspicious_names(
                names
            )

        )

        features.update(

            self.extract_extension_statistics(
                names
            )

        )
        features.update(

            self.detect_encryption(
                file_path,
                "7Z"
            )

        )

        features["archive_entropy"] = (

            self.calculate_entropy(
                file_path
            )

        )

        print("7Z Analysis Complete.")
        archive.close()

        return features
        # =====================================================
    # Encryption Detection
    # =====================================================

    def detect_encryption(
        self,
        file_path,
        archive_type
    ):

        features = {}

        features["is_encrypted"] = False

        try:

            if archive_type == "ZIP":

                with zipfile.ZipFile(file_path) as archive:

                    for info in archive.infolist():

                        if info.flag_bits & 0x1:

                            features["is_encrypted"] = True
                            break

            elif archive_type == "RAR":

                with rarfile.RarFile(file_path) as archive:

                    features["is_encrypted"] = archive.needs_password()

            elif archive_type == "7Z":

                with py7zr.SevenZipFile(file_path, mode="r") as archive:

                    try:

                        archive.list()

                    except Exception:

                        features["is_encrypted"] = True

        except Exception:

            pass

        return features

    # =====================================================
    # Compression Ratio
    # =====================================================

    def calculate_compression_ratio(
        self,
        compressed_size,
        original_size
    ):

        if original_size == 0:

            return 0

        return round(

            compressed_size /
            original_size,

            4

        )

    # =====================================================
    # File Entropy
    # =====================================================

    def calculate_entropy(
        self,
        file_path
    ):

        with open(file_path, "rb") as f:

            data = f.read()

        if len(data) == 0:

            return 0

        entropy = 0

        for value in range(256):

            probability = data.count(

                bytes([value])

            ) / len(data)

            if probability > 0:

                entropy -= (

                    probability *

                    math.log2(probability)

                )

        return round(entropy, 4)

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
    