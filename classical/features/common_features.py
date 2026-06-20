"""
=========================================================
Common Features Extractor

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Extracts features common to ALL file types.

Author: Maha + ChatGPT
=========================================================
"""

import base64
import re


class CommonFeatures:

    def __init__(self, reader):

        self.reader = reader

        self.strings = reader.ascii_strings()

    # --------------------------------------------------

    def _count_matches(self, pattern, flags=0):

        regex = re.compile(pattern, flags)

        count = 0

        for s in self.strings:

            if regex.search(s):
                count += 1

        return count

    # --------------------------------------------------

    def url_count(self):

        return self._count_matches(
            r"https?://[^\s\"'>]+",
            re.IGNORECASE
        )

    # --------------------------------------------------

    def email_count(self):

        return self._count_matches(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        )

    # --------------------------------------------------

    def ipv4_count(self):

        regex = re.compile(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        )

        count = 0

        for s in self.strings:

            for ip in regex.findall(s):

                try:

                    parts = list(map(int, ip.split(".")))

                    if any(x > 255 for x in parts):
                        continue

                    if parts[0] < 10 and parts[1] < 10:
                        continue

                    count += 1

                except Exception:
                    pass

        return count

    # --------------------------------------------------

    def domain_count(self):

        regex = re.compile(
            r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"
        )

        blacklist = {
            "dll",
            "exe",
            "sys",
            "mui",
            "drv",
            "ocx",
            "cat",
            "manifest",
            "pdb"
        }

        count = 0

        for s in self.strings:

            for domain in regex.findall(s):

                ext = domain.split(".")[-1].lower()

                if ext in blacklist:
                    continue

                count += 1

        return count

    # --------------------------------------------------

    def base64_count(self):

        count = 0

        for s in self.strings:

            if len(s) < 40:
                continue

            try:

                base64.b64decode(
                    s,
                    validate=True
                )

                count += 1

            except Exception:
                pass

        return count

    # --------------------------------------------------

    def registry_count(self):

        keywords = [

            "hkey_local_machine",
            "hkey_current_user",
            "software\\microsoft",
            "currentversion\\run",
            "runonce"

        ]

        count = 0

        for s in self.strings:

            lower = s.lower()

            if any(k in lower for k in keywords):

                count += 1

        return count

    # --------------------------------------------------

    def powershell_count(self):

        keywords = [

            "powershell",
            "invoke-expression",
            "downloadstring",
            "invoke-webrequest",
            "encodedcommand",
            "iex"

        ]

        count = 0

        for s in self.strings:

            lower = s.lower()

            if any(k in lower for k in keywords):

                count += 1

        return count

    # --------------------------------------------------

    def windows_command_count(self):

        commands = [

            "cmd.exe",
            "powershell.exe",
            "net.exe",
            "curl.exe",
            "ping.exe",
            "bitsadmin.exe",
            "wmic.exe",
            "schtasks.exe",
            "certutil.exe",
            "regsvr32.exe",
            "rundll32.exe"

        ]

        count = 0

        for s in self.strings:

            lower = s.lower()

            if any(cmd in lower for cmd in commands):

                count += 1

        return count

    # --------------------------------------------------

    def suspicious_api_count(self):

        apis = [

            "VirtualAlloc",
            "VirtualProtect",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "NtCreateThreadEx",
            "CreateProcess",
            "WinExec",
            "ShellExecute",
            "LoadLibraryA",
            "LoadLibraryW",
            "GetProcAddress",
            "InternetOpen",
            "InternetReadFile",
            "URLDownloadToFile",
            "CreateFile",
            "DeleteFile"

        ]

        count = 0

        for s in self.strings:

            lower = s.lower()

            if any(api.lower() in lower for api in apis):

                count += 1

        return count

    # --------------------------------------------------

    def extract(self):

        features = {

            "file_size": self.reader.file_size(),

            "entropy": self.reader.entropy(),

            "ascii_strings": self.reader.ascii_count(),

            "unicode_strings": self.reader.unicode_count(),

            "url_count": self.url_count(),

            "email_count": self.email_count(),

            "domain_count": self.domain_count(),

            "ipv4_count": self.ipv4_count(),

            "base64_count": self.base64_count(),

            "registry_count": self.registry_count(),

            "powershell_count": self.powershell_count(),

            "windows_command_count": self.windows_command_count(),

            "suspicious_api_count": self.suspicious_api_count()

        }

        features["total_iocs"] = (

            features["url_count"] +

            features["email_count"] +

            features["domain_count"] +

            features["ipv4_count"] +

            features["registry_count"] +

            features["powershell_count"] +

            features["windows_command_count"] +

            features["suspicious_api_count"]

        )

        return features