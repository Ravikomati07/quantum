"""
=========================================================
Universal Feature Extractor

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Author : Maha + ChatGPT

Description
-----------
Universal dispatcher for all supported file types.

This module DOES NOT extract features itself.

It only:

1. Validates uploaded files
2. Detects file type
3. Calls the appropriate extractor
4. Returns a unified feature dictionary
=========================================================
"""

import os

from backend.extractors.executable import ExecutableExtractor
# from backend.extractors.pdf import PDFExtractor
from backend.extractors.office import OfficeExtractor
from backend.extractors.txt import TXTExtractor
from backend.extractors.image import ImageExtractor
from backend.extractors.archive import ArchiveExtractor
# from backend.extractors.apk import APKExtractor


class UniversalFeatureExtractor:

    """
    Universal Feature Extraction Engine
    """

    def __init__(self):

        self.supported_extensions = {

            # Executables
            ".exe",
            ".dll",
            ".sys",

            # Documents
            ".pdf",
            ".doc",
            ".docx",

            ".xls",
            ".xlsx",

            ".ppt",
            ".pptx",

            ".txt",

            # Images
            ".png",
            ".jpg",
            ".jpeg",

            # Archives
            ".zip",
            ".rar",
            ".7z",

            # Android
            ".apk"

        }

        self.executables = {

            ".exe",
            ".dll",
            ".sys"

        }

        self.office = {

            ".doc",
            ".docx",

            ".xls",
            ".xlsx",

            ".ppt",
            ".pptx"

        }

        self.images = {

            ".png",
            ".jpg",
            ".jpeg"

        }

        self.archives = {

            ".zip",
            ".rar",
            ".7z"

        }

    # =====================================================
    # Public Function
    # =====================================================

    def extract(self, file_path):

        """
        Main feature extraction function.
        """

        if not os.path.exists(file_path):

            raise FileNotFoundError(file_path)

        extension = os.path.splitext(
            file_path
        )[1].lower()

        if extension not in self.supported_extensions:

            raise ValueError(

                f"Unsupported File Type : {extension}"

            )

        print()
        print("=" * 70)
        print("UNIVERSAL FEATURE EXTRACTION")
        print("=" * 70)

        print("File :", file_path)
        print("Type :", extension)

        # --------------------------------------------------
        # Executables
        # --------------------------------------------------

        if extension in self.executables:

            extractor = ExecutableExtractor()

            return extractor.extract(file_path)

        # --------------------------------------------------
        # PDF
        # --------------------------------------------------

        # elif extension == ".pdf":

        #     extractor = PDFExtractor()

        #     return extractor.extract(file_path)

        # --------------------------------------------------
        # Office
        # --------------------------------------------------

        elif extension in self.office:

            extractor = OfficeExtractor()

            return extractor.extract(file_path)

        # --------------------------------------------------
        # TXT
        # --------------------------------------------------

        elif extension == ".txt":

            extractor = TXTExtractor()

            return extractor.extract(file_path)

        # --------------------------------------------------
        # Images
        # --------------------------------------------------

        elif extension in self.images:

            extractor = ImageExtractor()

            return extractor.extract(file_path)

        # --------------------------------------------------
        # Archives
        # --------------------------------------------------

        elif extension in self.archives:

            extractor = ArchiveExtractor()

            return extractor.extract(file_path)

        # --------------------------------------------------
        # APK
        # --------------------------------------------------

        # elif extension == ".apk":

        #     extractor = APKExtractor()

        #     return extractor.extract(file_path)

        # raise ValueError(

        #     "Unsupported File"

        # )