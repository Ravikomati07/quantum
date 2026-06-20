"""
=========================================================
String Analyzer
Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Extracts Indicators of Compromise (IOCs)

Supports:
- URLs
- Domains
- IPv4 Addresses
- Email Addresses
- Base64 Strings
- Windows Commands
- PowerShell
- Registry Keys
- Suspicious APIs


=========================================================
"""

import re

from core.analyzer_base import AnalyzerBase


class StringAnalyzer(AnalyzerBase):

    MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB

    def __init__(self):
        super().__init__("String Analyzer")

    # --------------------------------------------------

    def extract_ascii_strings(self, data, min_length=4):

        pattern = rb"[ -~]{%d,}" % min_length

        try:
            strings = re.findall(pattern, data)
            return [s.decode("utf-8", errors="ignore") for s in strings]
        except Exception:
            return []

    # --------------------------------------------------

    def analyze(self, file_path):

        try:

            with open(file_path, "rb") as f:

                data = f.read(self.MAX_FILE_SIZE)

            strings = self.extract_ascii_strings(data)

            urls = self.extract_urls(strings)

            domains = self.extract_domains(strings)

            ips = self.extract_ipv4(strings)

            emails = self.extract_emails(strings)

            base64_strings = self.extract_base64(strings)

            commands = self.extract_windows_commands(strings)

            powershell = self.extract_powershell(strings)

            registry = self.extract_registry(strings)

            apis = self.extract_suspicious_apis(strings)

            self.result.add(
                "total_strings",
                len(strings)
            )

            self.result.add(
                "urls",
                urls
            )

            self.result.add(
                "domains",
                domains
            )

            self.result.add(
                "ipv4_addresses",
                ips
            )

            self.result.add(
                "emails",
                emails
            )

            self.result.add(
                "base64_strings",
                base64_strings
            )

            self.result.add(
                "windows_commands",
                commands
            )

            self.result.add(
                "powershell_commands",
                powershell
            )

            self.result.add(
                "registry_keys",
                registry
            )

            self.result.add(
                "suspicious_apis",
                apis
            )

            self.result.add(
                "ioc_summary",
                {
                    "url_count": len(urls),
                    "domain_count": len(domains),
                    "ip_count": len(ips),
                    "email_count": len(emails),
                    "api_count": len(apis)
                }
            )

        except Exception as e:

            self.result.error(str(e))

        return self.result.to_dict()

    # --------------------------------------------------

    def extract_urls(self, strings):

        regex = re.compile(
            r"https?://[^\s\"'>]+",
            re.IGNORECASE
        )

        found = set()

        for s in strings:
            found.update(regex.findall(s))

        return sorted(found)

    # --------------------------------------------------

    def extract_domains(self, strings):

        regex = re.compile(
            r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"
        )

        found = set()

        for s in strings:
            found.update(regex.findall(s))

        return sorted(found)

    # --------------------------------------------------

    def extract_ipv4(self, strings):

        regex = re.compile(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        )

        found = set()

        for s in strings:
            found.update(regex.findall(s))

        return sorted(found)

    # --------------------------------------------------

    def extract_emails(self, strings):

        regex = re.compile(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        )

        found = set()

        for s in strings:
            found.update(regex.findall(s))

        return sorted(found)

    # --------------------------------------------------

    def extract_base64(self, strings):

        regex = re.compile(
            r"[A-Za-z0-9+/]{40,}={0,2}"
        )

        found = []

        for s in strings:

            if regex.fullmatch(s):

                found.append(s)

        return found[:25]

    # --------------------------------------------------

    def extract_windows_commands(self, strings):

        keywords = [

            "cmd.exe",
            "powershell",
            "rundll32",
            "regsvr32",
            "mshta",
            "certutil",
            "bitsadmin",
            "schtasks",
            "wmic",
            "net user",
            "taskkill",
            "whoami",
            "ping",
            "curl"
        ]

        results = []

        for s in strings:

            lower = s.lower()

            for cmd in keywords:

                if cmd in lower:

                    results.append(s)

                    break

        return results

    # --------------------------------------------------

    def extract_powershell(self, strings):

        keywords = [

            "invoke-expression",
            "iex",
            "downloadstring",
            "invoke-webrequest",
            "new-object",
            "start-process",
            "encodedcommand"
        ]

        results = []

        for s in strings:

            lower = s.lower()

            for k in keywords:

                if k in lower:

                    results.append(s)

                    break

        return results

    # --------------------------------------------------

    def extract_registry(self, strings):

        keywords = [

            "hkey_local_machine",
            "hkey_current_user",
            "software\\microsoft",
            "runonce",
            "currentversion\\run"
        ]

        results = []

        for s in strings:

            lower = s.lower()

            for k in keywords:

                if k in lower:

                    results.append(s)

                    break

        return results

    # --------------------------------------------------

    def extract_suspicious_apis(self, strings):

        apis = [

            "VirtualAlloc",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "WinExec",
            "LoadLibraryA",
            "LoadLibraryW",
            "GetProcAddress",
            "InternetOpen",
            "InternetReadFile",
            "URLDownloadToFile",
            "ShellExecute",
            "CreateProcess",
            "CreateFile",
            "DeleteFile",
            "SetWindowsHookEx",
            "NtCreateThreadEx"
        ]

        found = []

        for s in strings:

            for api in apis:

                if api.lower() in s.lower():

                    found.append(api)

        return sorted(set(found))