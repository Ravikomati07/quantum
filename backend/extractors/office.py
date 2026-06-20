"""
=========================================================
Office Feature Extractor

Supports

DOC
DOCX
XLS
XLSX
PPT
PPTX

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning
=========================================================
"""

import os
import math
import hashlib

from docx import Document
from openpyxl import load_workbook
from pptx import Presentation


class OfficeExtractor:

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
        print("OFFICE FEATURE EXTRACTION")
        print("=" * 60)

        features = {}

        features.update(

            self.extract_basic_information(
                file_path
            )

        )

        # ---------------------------------------------
        # Word Documents
        # ---------------------------------------------

        if extension in {

            ".doc",
            ".docx"

        }:

            document = Document(file_path)

            features.update(

                self.extract_word_features(
                    document
                )

            )

        # ---------------------------------------------
        # Excel
        # ---------------------------------------------

        elif extension in {

            ".xls",
            ".xlsx"

        }:

            workbook = load_workbook(

                file_path,

                data_only=False

            )

            features.update(

                self.extract_excel_features(
                    workbook
                )

            )

        # ---------------------------------------------
        # PowerPoint
        # ---------------------------------------------

        elif extension in {

            ".ppt",
            ".pptx"

        }:

            presentation = Presentation(
                file_path
            )

            features.update(

                self.extract_powerpoint_features(
                    presentation
                )

            )
            
        features.update(

            self.detect_macros(
                file_path
            )

        )

        features.update(

            self.detect_ole_objects(
                file_path
            )

        )

        features["file_entropy"] = (

            self.calculate_entropy(
                file_path
            )

        )

        print(
            "Office Feature Extraction Complete."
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

        features["file_type"] = "Office"

        return features

    # =====================================================
    # Word Placeholder
    # =====================================================

    def extract_word_features(
        self,
        document
    ):

        return {}

    # =====================================================
    # Excel Placeholder
    # =====================================================

    def extract_excel_features(
        self,
        workbook
    ):

        return {}

    # =====================================================
    # PowerPoint Placeholder
    # =====================================================

    def extract_powerpoint_features(
        self,
        presentation
    ):

        return {}
        # =====================================================
    # Word Features
    # =====================================================

    def extract_word_features(
        self,
        document
    ):

        features = {}

        core = document.core_properties

        features["title"] = core.title or ""

        features["author"] = core.author or ""

        features["creator"] = core.author or ""

        features["subject"] = core.subject or ""

        features["keywords"] = core.keywords or ""

        features["revision"] = core.revision

        features["paragraph_count"] = len(
            document.paragraphs
        )

        features["table_count"] = len(
            document.tables
        )

        image_count = 0

        try:

            image_count = len(

                document.inline_shapes

            )

        except Exception:

            pass

        features["image_count"] = image_count

        return features

    # =====================================================
    # Excel Features
    # =====================================================

    def extract_excel_features(
        self,
        workbook
    ):

        features = {}

        sheets = workbook.worksheets

        features["sheet_count"] = len(sheets)

        hidden = 0

        total_cells = 0

        formula_count = 0

        for sheet in sheets:

            if sheet.sheet_state != "visible":

                hidden += 1

            for row in sheet.iter_rows():

                for cell in row:

                    total_cells += 1

                    if isinstance(cell.value, str):

                        if cell.value.startswith("="):

                            formula_count += 1

        features["hidden_sheet_count"] = hidden

        features["total_cell_count"] = total_cells

        features["formula_count"] = formula_count

        return features

    # =====================================================
    # PowerPoint Features
    # =====================================================

    def extract_powerpoint_features(
        self,
        presentation
    ):

        features = {}

        features["slide_count"] = len(

            presentation.slides

        )

        shape_count = 0

        image_count = 0

        note_count = 0

        for slide in presentation.slides:

            shape_count += len(

                slide.shapes

            )

            try:

                if slide.has_notes_slide:

                    note_count += 1

            except Exception:

                pass

            for shape in slide.shapes:

                try:

                    if shape.shape_type == 13:

                        image_count += 1

                except Exception:

                    pass

        features["shape_count"] = shape_count

        features["image_count"] = image_count

        features["notes_slide_count"] = note_count

        return features
        # =====================================================
    # Macro Detection
    # =====================================================

    def detect_macros(
        self,
        file_path
    ):

        features = {}

        features["has_macros"] = False

        features["macro_count"] = 0

        extension = os.path.splitext(
            file_path
        )[1].lower()

        try:

            if extension in {

                ".docm",
                ".xlsm",
                ".pptm"

            }:

                features["has_macros"] = True

                features["macro_count"] = 1

        except Exception:

            pass

        return features

    # =====================================================
    # OLE Object Detection
    # =====================================================

    def detect_ole_objects(
        self,
        file_path
    ):

        features = {}

        features["has_ole_objects"] = False

        features["ole_object_count"] = 0

        try:

            import olefile

            if olefile.isOleFile(file_path):

                ole = olefile.OleFileIO(file_path)

                streams = ole.listdir()

                features["ole_object_count"] = len(
                    streams
                )

                if len(streams) > 0:

                    features["has_ole_objects"] = True

                ole.close()

        except Exception:

            pass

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

        for byte in range(256):

            probability = data.count(
                bytes([byte])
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