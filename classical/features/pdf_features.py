"""
=========================================================
PDF Feature Extractor

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Extracts structural and security features from PDF files.

Author : Maha + ChatGPT
=========================================================
"""

import fitz
from pypdf import PdfReader


class PDFFeatures:

    def __init__(self, file_path):

        self.file_path = file_path

        self.doc = None
        self.reader = None

        try:
            self.doc = fitz.open(file_path)
        except Exception:
            self.doc = None

        try:
            self.reader = PdfReader(file_path)
        except Exception:
            self.reader = None

    # --------------------------------------------------
    # Validation
    # --------------------------------------------------

    def valid(self):

        return (
            self.doc is not None and
            self.reader is not None
        )

    # --------------------------------------------------
    # Basic Information
    # --------------------------------------------------

    def extract_basic_features(self):

        if not self.valid():
            return {}

        features = {}

        try:

            features["pdf_version"] = self.doc.pdf_version()

        except Exception:

            features["pdf_version"] = "Unknown"

        features["page_count"] = len(self.doc)

        features["encrypted"] = int(
            self.doc.is_encrypted
        )

        return features

    # --------------------------------------------------
    # Metadata
    # --------------------------------------------------

    def extract_metadata(self):

        if not self.valid():
            return {}

        metadata = self.doc.metadata

        return {

            "title_present":
                int(bool(metadata.get("title"))),

            "author_present":
                int(bool(metadata.get("author"))),

            "creator_present":
                int(bool(metadata.get("creator"))),

            "producer_present":
                int(bool(metadata.get("producer"))),

            "creation_date_present":
                int(bool(metadata.get("creationDate"))),

            "modification_date_present":
                int(bool(metadata.get("modDate")))

        }

    # --------------------------------------------------
    # Forms
    # --------------------------------------------------

    def extract_form_features(self):

        if not self.valid():
            return {}

        has_form = 0
        has_xfa = 0

        try:

            root = self.reader.trailer["/Root"]

            if "/AcroForm" in root:

                has_form = 1

                form = root["/AcroForm"]

                if "/XFA" in form:

                    has_xfa = 1

        except Exception:
            pass

        return {

            "acroform": has_form,

            "xfa": has_xfa

        }

    # --------------------------------------------------
    # URI Features
    # --------------------------------------------------

    def extract_uri_features(self):

        if not self.valid():
            return {}

        uri_count = 0

        try:

            for page in self.doc:

                links = page.get_links()

                uri_count += len(links)

        except Exception:
            pass

        return {

            "uri_count": uri_count

        }

    # --------------------------------------------------
    # Document Statistics
    # --------------------------------------------------

    def extract_document_statistics(self):

        if not self.valid():
            return {}

        object_count = 0

        try:

            object_count = self.doc.xref_length()

        except Exception:
            pass

        return {

            "object_count": object_count

        }
        # --------------------------------------------------
    # JavaScript Detection
    # --------------------------------------------------

    def extract_javascript_features(self):

        if not self.valid():
            return {}

        javascript = 0

        try:

            root = self.reader.trailer["/Root"]

            if "/Names" in root:

                names = root["/Names"]

                if "/JavaScript" in names:

                    javascript = 1

        except Exception:
            pass

        return {

            "javascript": javascript

        }

    # --------------------------------------------------
    # OpenAction Detection
    # --------------------------------------------------

    def extract_open_action(self):

        if not self.valid():
            return {}

        open_action = 0

        try:

            root = self.reader.trailer["/Root"]

            if "/OpenAction" in root:

                open_action = 1

        except Exception:
            pass

        return {

            "open_action": open_action

        }

    # --------------------------------------------------
    # Launch Action Detection
    # --------------------------------------------------

    def extract_launch_action(self):

        if not self.valid():
            return {}

        launch_action = 0

        try:

            raw = open(
                self.file_path,
                "rb"
            ).read()

            if b"/Launch" in raw:

                launch_action = 1

        except Exception:
            pass

        return {

            "launch_action": launch_action

        }

    # --------------------------------------------------
    # Embedded Files
    # --------------------------------------------------

    def extract_embedded_files(self):

        if not self.valid():
            return {}

        embedded_files = 0

        embedded_exe = 0

        try:

            raw = open(
                self.file_path,
                "rb"
            ).read()

            embedded_files += raw.count(b"/EmbeddedFile")

            if b".exe" in raw.lower():

                embedded_exe = 1

        except Exception:
            pass

        return {

            "embedded_files": embedded_files,

            "embedded_exe": embedded_exe

        }

    # --------------------------------------------------
    # Stream Features
    # --------------------------------------------------

    def extract_stream_features(self):

        if not self.valid():
            return {}

        stream_count = 0

        compressed_streams = 0

        try:

            raw = open(
                self.file_path,
                "rb"
            ).read()

            stream_count = raw.count(b"stream")

            compressed_streams = raw.count(
                b"/FlateDecode"
            )

        except Exception:
            pass

        return {

            "stream_count": stream_count,

            "compressed_streams": compressed_streams

        }

    # --------------------------------------------------
    # Annotation Features
    # --------------------------------------------------

    def extract_annotation_features(self):

        if not self.valid():
            return {}

        annotation_count = 0

        try:

            for page in self.doc:

                annotations = page.annots()

                if annotations:

                    for _ in annotations:

                        annotation_count += 1

        except Exception:
            pass

        return {

            "annotation_count": annotation_count

        }

    # --------------------------------------------------
    # Image Features
    # --------------------------------------------------

    def extract_image_features(self):

        if not self.valid():
            return {}

        image_count = 0

        try:

            for page in self.doc:

                image_count += len(
                    page.get_images()
                )

        except Exception:
            pass

        return {

            "image_count": image_count

        }
        # --------------------------------------------------
    # Suspicious Keyword Detection
    # --------------------------------------------------

    def extract_suspicious_keywords(self):

        if not self.valid():
            return {}

        keywords = [

            b"/JS",
            b"/JavaScript",
            b"/OpenAction",
            b"/Launch",
            b"/AA",
            b"/RichMedia",
            b"/EmbeddedFile",
            b"/ObjStm",
            b"/JBIG2Decode",
            b"/URI",
            b"/SubmitForm",
            b"/ImportData",
            b"/GoToE",
            b"/EmbeddedFiles"

        ]

        counts = {}

        total = 0

        try:

            with open(self.file_path, "rb") as f:

                data = f.read()

            for keyword in keywords:

                c = data.count(keyword)

                name = keyword.decode(errors="ignore").replace("/", "").lower()

                counts[f"{name}_count"] = c

                total += c

        except Exception:

            pass

        counts["total_suspicious_keywords"] = total

        return counts

    # --------------------------------------------------
    # Final Feature Extraction
    # --------------------------------------------------

    def extract(self):

        if not self.valid():

            return {}

        features = {}

        features.update(

            self.extract_basic_features()

        )

        features.update(

            self.extract_metadata()

        )

        features.update(

            self.extract_form_features()

        )

        features.update(

            self.extract_uri_features()

        )

        features.update(

            self.extract_document_statistics()

        )

        features.update(

            self.extract_javascript_features()

        )

        features.update(

            self.extract_open_action()

        )

        features.update(

            self.extract_launch_action()

        )

        features.update(

            self.extract_embedded_files()

        )

        features.update(

            self.extract_stream_features()

        )

        features.update(

            self.extract_annotation_features()

        )

        features.update(

            self.extract_image_features()

        )

        features.update(

            self.extract_suspicious_keywords()

        )

        return features