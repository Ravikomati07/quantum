"""
=========================================================
Binary Reader

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Reads binary files once and extracts reusable data.

Author: Maha + ChatGPT
=========================================================
"""

import math
import hashlib
import mimetypes
import re


class BinaryReader:

    MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB

    def __init__(self, file_path):

        self.file_path = file_path
        self.data = b""

        # ---------- Cache ----------

        self._ascii_strings = None
        self._unicode_strings = None

        self._entropy = None

        self._md5 = None
        self._sha1 = None
        self._sha256 = None
        self._sha512 = None

        self._mime = None

        self.load()

    # --------------------------------------------------

    def load(self):

        with open(self.file_path, "rb") as f:

            self.data = f.read(self.MAX_FILE_SIZE)

    # --------------------------------------------------

    def get_bytes(self):

        return self.data

    # --------------------------------------------------

    def file_size(self):

        return len(self.data)

    # --------------------------------------------------

    def extension(self):

        return self.file_path.split(".")[-1].lower()

    # --------------------------------------------------

    def mime_type(self):

        if self._mime is not None:
            return self._mime

        mime, _ = mimetypes.guess_type(self.file_path)

        if mime:
            self._mime = mime
        else:
            self._mime = "application/octet-stream"

        return self._mime

    # --------------------------------------------------

    def md5(self):

        if self._md5 is None:

            self._md5 = hashlib.md5(
                self.data
            ).hexdigest()

        return self._md5

    # --------------------------------------------------

    def sha1(self):

        if self._sha1 is None:

            self._sha1 = hashlib.sha1(
                self.data
            ).hexdigest()

        return self._sha1

    # --------------------------------------------------

    def sha256(self):

        if self._sha256 is None:

            self._sha256 = hashlib.sha256(
                self.data
            ).hexdigest()

        return self._sha256

    # --------------------------------------------------

    def sha512(self):

        if self._sha512 is None:

            self._sha512 = hashlib.sha512(
                self.data
            ).hexdigest()

        return self._sha512

    # --------------------------------------------------

    def entropy(self):

        if self._entropy is not None:
            return self._entropy

        if not self.data:
            return 0

        entropy = 0

        length = len(self.data)

        frequencies = [0] * 256

        for byte in self.data:
            frequencies[byte] += 1

        for freq in frequencies:

            if freq == 0:
                continue

            probability = freq / length

            entropy -= probability * math.log2(probability)

        self._entropy = round(entropy, 4)

        return self._entropy

    # --------------------------------------------------

    def ascii_strings(self, minimum=4):

        if self._ascii_strings is not None:
            return self._ascii_strings

        pattern = rb"[ -~]{%d,}" % minimum

        strings = re.findall(pattern, self.data)

        self._ascii_strings = [

            s.decode(
                "utf-8",
                errors="ignore"
            )

            for s in strings

        ]

        return self._ascii_strings

    # --------------------------------------------------

    def unicode_strings(self, minimum=4):

        if self._unicode_strings is not None:
            return self._unicode_strings

        pattern = rb"(?:[\x20-\x7E]\x00){%d,}" % minimum

        matches = re.findall(pattern, self.data)

        results = []

        for item in matches:

            try:

                results.append(

                    item.decode(

                        "utf-16-le",

                        errors="ignore"

                    )

                )

            except Exception:
                pass

        self._unicode_strings = results

        return self._unicode_strings

    # --------------------------------------------------

    def ascii_count(self):

        return len(self.ascii_strings())

    # --------------------------------------------------

    def unicode_count(self):

        return len(self.unicode_strings())

    # --------------------------------------------------

    def summary(self):

        return {

            "file_size": self.file_size(),

            "extension": self.extension(),

            "mime_type": self.mime_type(),

            "entropy": self.entropy(),

            "ascii_strings": self.ascii_count(),

            "unicode_strings": self.unicode_count(),

            "md5": self.md5(),

            "sha1": self.sha1(),

            "sha256": self.sha256(),

            "sha512": self.sha512()

        }