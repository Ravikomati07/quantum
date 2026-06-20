"""
=========================================================
Universal Feature Extractor V2

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Author : Maha + ChatGPT
=========================================================
"""

import os

from classical.binary_reader import BinaryReader
from classical.features.common_features import CommonFeatures
from classical.features.pe_features import PEFeatures


class UniversalFeatureExtractor:

    def __init__(self, file_path):

        self.file_path = file_path

        self.reader = BinaryReader(file_path)

    # --------------------------------------------------

    def file_type(self):

        extension = os.path.splitext(
            self.file_path
        )[1].lower()

        if extension in [
            ".exe",
            ".dll",
            ".sys",
            ".ocx",
            ".scr"
        ]:
            return "pe"

        elif extension == ".pdf":
            return "pdf"

        elif extension in [
            ".doc",
            ".docx",
            ".xls",
            ".xlsx",
            ".ppt",
            ".pptx"
        ]:
            return "office"

        elif extension in [
            ".py",
            ".ps1",
            ".bat",
            ".cmd",
            ".js",
            ".vbs"
        ]:
            return "script"

        elif extension in [
            ".png",
            ".jpg",
            ".jpeg",
            ".bmp",
            ".gif"
        ]:
            return "image"

        elif extension in [
            ".zip",
            ".rar",
            ".7z"
        ]:
            return "archive"

        return "unknown"

    # --------------------------------------------------

    def extract(self):

        features = {}

        # -----------------------------
        # Common Features
        # -----------------------------

        common = CommonFeatures(
            self.reader
        ).extract()

        features.update(common)

        file_type = self.file_type()

        features["file_type"] = file_type

        # -----------------------------
        # PE Features
        # -----------------------------

        if file_type == "pe":

            pe = PEFeatures(
                self.file_path
            )

            features.update(

                pe.extract()

            )

        # -----------------------------
        # PDF
        # -----------------------------

        elif file_type == "pdf":

            pass

        # -----------------------------
        # Office
        # -----------------------------

        elif file_type == "office":

            pass

        # -----------------------------
        # Script
        # -----------------------------

        elif file_type == "script":

            pass

        # -----------------------------
        # Image
        # -----------------------------

        elif file_type == "image":

            pass

        # -----------------------------
        # Archive
        # -----------------------------

        elif file_type == "archive":

            pass

        return features