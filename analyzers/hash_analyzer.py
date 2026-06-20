"""
=========================================================
Hash Analyzer

Quantum Malware Detector V2

Calculates file hashes for every uploaded file.

Supports:

- MD5
- SHA1
- SHA256
- SHA512

=========================================================
"""

import hashlib

from core.analyzer_base import AnalyzerBase


class HashAnalyzer(AnalyzerBase):

    def __init__(self):
        super().__init__("Hash Analyzer")

    def calculate(self, algorithm, file_path):

        h = algorithm()

        with open(file_path, "rb") as f:

            while True:

                chunk = f.read(8192)

                if not chunk:
                    break

                h.update(chunk)

        return h.hexdigest()

    def analyze(self, file_path):

        try:

            self.result.add(
                "md5",
                self.calculate(hashlib.md5, file_path)
            )

            self.result.add(
                "sha1",
                self.calculate(hashlib.sha1, file_path)
            )

            self.result.add(
                "sha256",
                self.calculate(hashlib.sha256, file_path)
            )

            self.result.add(
                "sha512",
                self.calculate(hashlib.sha512, file_path)
            )

        except Exception as e:

            self.result.error(str(e))

        return self.result.to_dict()