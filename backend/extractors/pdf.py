"""
=========================================================
PDF Feature Extractor

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning
=========================================================
"""

import os
import hashlib
import math

import fitz
from pypdf import PdfReader


class PDFExtractor:

    def __init__(self):
        pass

    # =====================================================
    # Main Function
    # =====================================================

    def extract(self, file_path):

        if not os.path.exists(file_path):
            raise FileNotFoundError(file_path)

        print()
        print("=" * 60)
        print("PDF FEATURE EXTRACTION")
        print("=" * 60)

        features = {}

        features.update(
            self.extract_basic_information(file_path)
        )

        document = fitz.open(file_path)

        reader = PdfReader(file_path)

        features.update(
            self.extract_metadata(document)
        )

        features.update(

            self.extract_document_information(
                document,
                reader
            )

        )

        features.update(

            self.detect_javascript(
                reader
            )

        )

        features.update(

            self.detect_embedded_files(
                reader
            )

        )

        features.update(

            self.detect_open_action(
                reader
            )

        )

        features.update(

            self.detect_launch_action(
                reader
            )

        )

        features.update(

            self.count_images(
                document
            )

        )

        features.update(

            self.extract_object_statistics(
                document
            )

        )

        features["file_entropy"] = (

            self.calculate_entropy(
                file_path
            )

        )

        document.close()

        print(
            "PDF Feature Extraction Complete."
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

        features["file_type"] = "PDF"

        features["file_name"] = os.path.basename(file_path)

        features["extension"] = ".pdf"

        features["file_size"] = os.path.getsize(file_path)

        features["md5"] = self.calculate_md5(file_path)

        features["sha256"] = self.calculate_sha256(file_path)

        return features

    # =====================================================
    # Metadata
    # =====================================================

    def extract_metadata(
        self,
        document
    ):

        metadata = document.metadata

        features = {}

        features["title"] = metadata.get("title", "")

        features["author"] = metadata.get("author", "")

        features["creator"] = metadata.get("creator", "")

        features["producer"] = metadata.get("producer", "")

        features["subject"] = metadata.get("subject", "")

        features["keywords"] = metadata.get("keywords", "")

        return features

    # =====================================================
    # Document Information
    # =====================================================

    def extract_document_information(
        self,
        document,
        reader
    ):

        features = {}

        features["page_count"] = len(document)

        features["pdf_version"] = document.pdf_version()

        features["encrypted"] = reader.is_encrypted

        return features
        # =====================================================
    # JavaScript Detection
    # =====================================================

    def detect_javascript(
        self,
        reader
    ):

        features = {}

        features["has_javascript"] = False

        try:

            root = reader.trailer["/Root"]

            if "/Names" in root:

                names = root["/Names"]

                if "/JavaScript" in names:

                    features["has_javascript"] = True

        except Exception:

            pass

        return features

    # =====================================================
    # Embedded Files
    # =====================================================

    def detect_embedded_files(
        self,
        reader
    ):

        features = {}

        count = 0

        try:

            root = reader.trailer["/Root"]

            if "/Names" in root:

                names = root["/Names"]

                if "/EmbeddedFiles" in names:

                    embedded = names["/EmbeddedFiles"]

                    if "/Names" in embedded:

                        count = len(
                            embedded["/Names"]
                        ) // 2

        except Exception:

            pass

        features["embedded_file_count"] = count

        features["has_embedded_files"] = count > 0

        return features

    # =====================================================
    # OpenAction
    # =====================================================

    def detect_open_action(
        self,
        reader
    ):

        features = {}

        features["has_open_action"] = False

        try:

            root = reader.trailer["/Root"]

            if "/OpenAction" in root:

                features["has_open_action"] = True

        except Exception:

            pass

        return features

    # =====================================================
    # Images
    # =====================================================

    def count_images(
        self,
        document
    ):

        count = 0

        for page in document:

            count += len(
                page.get_images(full=True)
            )

        return {

            "image_count": count

        }

    # =====================================================
    # Annotations
    # =====================================================

    def count_annotations(
        self,
        document
    ):

        count = 0

        for page in document:

            annot = page.first_annot()

            while annot:

                count += 1

                annot = annot.next

        return {

            "annotation_count": count

        }

    # =====================================================
    # Launch Action
    # =====================================================

    def detect_launch_action(
        self,
        reader
    ):

        features = {}

        features["has_launch_action"] = False

        try:

            root = reader.trailer["/Root"]

            if "/OpenAction" in root:

                action = root["/OpenAction"]

                if "/S" in action:

                    if action["/S"] == "/Launch":

                        features["has_launch_action"] = True

        except Exception:

            pass

        return features
        # =====================================================
    # PDF Object Statistics
    # =====================================================

    def extract_object_statistics(
        self,
        document
    ):

        features = {}

        object_count = 0
        stream_count = 0

        try:

            xref_length = document.xref_length()

            object_count = xref_length

            for xref in range(1, xref_length):

                try:

                    obj = document.xref_object(xref)

                    if "stream" in obj.lower():

                        stream_count += 1

                except Exception:

                    continue

        except Exception:

            pass

        features["object_count"] = object_count

        features["stream_count"] = stream_count

        return features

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

            return 0.0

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

        return entropy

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