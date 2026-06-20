"""
====================================================
Metadata Analyzer

Quantum Malware Detector V2

Collects universal metadata
for every uploaded file.

====================================================
"""

import os
import datetime

from analyzers.file_type_detector import FileTypeDetector


class MetadataAnalyzer:

    def __init__(self):

        self.detector = FileTypeDetector()

    def analyze(self, file_path):

        result = {
            "module": "Metadata Analyzer",
            "status": "success",
            "evidence": {},
            "warnings": [],
            "errors": []
        }

        try:

            file_info = self.detector.detect(file_path)

            stat = os.stat(file_path)

            evidence = {

                "file_name":
                    os.path.basename(file_path),

                "absolute_path":
                    os.path.abspath(file_path),

                "extension":
                    file_info["extension"],

                "category":
                    file_info["category"],

                "mime_type":
                    file_info["mime_type"],

                "size_bytes":
                    stat.st_size,

                "size_kb":
                    round(
                        stat.st_size / 1024,
                        2
                    ),

                "created":
                    str(
                        datetime.datetime.fromtimestamp(
                            stat.st_ctime
                        )
                    ),

                "modified":
                    str(
                        datetime.datetime.fromtimestamp(
                            stat.st_mtime
                        )
                    ),

                "accessed":
                    str(
                        datetime.datetime.fromtimestamp(
                            stat.st_atime
                        )
                    ),

                "is_hidden":
                    os.path.basename(file_path).startswith("."),

                "is_executable":
                    file_info["category"] == "Executable"
            }

            result["evidence"] = evidence

        except Exception as e:

            result["status"] = "failed"

            result["errors"].append(
                str(e)
            )

        return result