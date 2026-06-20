"""
=========================================================
PE Feature Extractor

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Extracts Portable Executable (PE) features.

Author: Maha + ChatGPT
=========================================================
"""

import pefile
import math


class PEFeatures:

    def __init__(self, file_path):

        self.file_path = file_path
        self.pe = None

        try:
            self.pe = pefile.PE(file_path)

        except Exception:
            self.pe = None
        # ----------------------------------------------------
    # Import Features
    # ----------------------------------------------------

    def extract_import_features(self):

        if not self.valid():
            return {}

        dlls = set()
        apis = []

        network_apis = [
            "InternetOpen",
            "InternetOpenUrl",
            "InternetReadFile",
            "InternetConnect",
            "HttpOpenRequest",
            "HttpSendRequest",
            "URLDownloadToFile",
            "WSAStartup",
            "connect",
            "send",
            "recv",
            "socket"
        ]

        injection_apis = [
            "VirtualAlloc",
            "VirtualProtect",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "NtCreateThreadEx",
            "QueueUserAPC"
        ]

        registry_apis = [
            "RegOpenKey",
            "RegOpenKeyEx",
            "RegSetValue",
            "RegSetValueEx",
            "RegCreateKey",
            "RegCreateKeyEx",
            "RegDeleteKey",
            "RegDeleteValue"
        ]

        crypto_apis = [
            "CryptEncrypt",
            "CryptDecrypt",
            "CryptAcquireContext",
            "BCryptEncrypt",
            "BCryptDecrypt"
        ]

        process_apis = [
            "CreateProcess",
            "ShellExecute",
            "WinExec",
            "CreateService",
            "StartService"
        ]

        network_count = 0
        injection_count = 0
        registry_count = 0
        crypto_count = 0
        process_count = 0

        try:

            if hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):

                for entry in self.pe.DIRECTORY_ENTRY_IMPORT:

                    dlls.add(
                        entry.dll.decode(errors="ignore")
                    )

                    for imp in entry.imports:

                        if imp.name is None:
                            continue

                        api = imp.name.decode(
                            errors="ignore"
                        )

                        apis.append(api)

                        if api in network_apis:
                            network_count += 1

                        if api in injection_apis:
                            injection_count += 1

                        if api in registry_apis:
                            registry_count += 1

                        if api in crypto_apis:
                            crypto_count += 1

                        if api in process_apis:
                            process_count += 1

        except Exception:
            pass

        return {

            "dll_count": len(dlls),

            "import_count": len(apis),

            "network_api_count": network_count,

            "injection_api_count": injection_count,

            "registry_api_count": registry_count,

            "crypto_api_count": crypto_count,

            "process_api_count": process_count

        }

    # ----------------------------------------------------
    # Export Features
    # ----------------------------------------------------

    def extract_export_features(self):

        if not self.valid():
            return {}

        exports = 0

        try:

            if hasattr(self.pe, "DIRECTORY_ENTRY_EXPORT"):

                exports = len(
                    self.pe.DIRECTORY_ENTRY_EXPORT.symbols
                )

        except Exception:
            pass

        return {

            "export_count": exports

        }

    # ----------------------------------------------------
    # Resource Features
    # ----------------------------------------------------

    def extract_resource_features(self):

        if not self.valid():
            return {}

        resources = 0

        icons = 0

        manifests = 0

        versions = 0

        try:

            if hasattr(self.pe, "DIRECTORY_ENTRY_RESOURCE"):

                entries = self.pe.DIRECTORY_ENTRY_RESOURCE.entries

                resources = len(entries)

                for entry in entries:

                    rid = entry.struct.Id

                    if rid == 3:
                        icons += 1

                    elif rid == 16:
                        versions += 1

                    elif rid == 24:
                        manifests += 1

        except Exception:
            pass

        return {

            "resource_count": resources,

            "icon_resources": icons,

            "version_resources": versions,

            "manifest_resources": manifests

        }
        # ----------------------------------------------------
    # Overlay Features
    # ----------------------------------------------------

    def extract_overlay_features(self):

        if not self.valid():
            return {}

        overlay_exists = 0
        overlay_size = 0

        try:

            overlay_offset = self.pe.get_overlay_data_start_offset()

            if overlay_offset is not None:

                overlay_exists = 1

                overlay_size = (
                    len(self.pe.__data__) - overlay_offset
                )

        except Exception:
            pass

        return {

            "overlay_exists": overlay_exists,

            "overlay_size": overlay_size

        }

    # ----------------------------------------------------
    # Security Features
    # ----------------------------------------------------

    def extract_security_features(self):

        if not self.valid():
            return {}

        has_signature = 0

        security_size = 0

        try:

            directory = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY[
                    "IMAGE_DIRECTORY_ENTRY_SECURITY"
                ]
            ]

            if directory.VirtualAddress != 0:

                has_signature = 1

                security_size = directory.Size

        except Exception:
            pass

        return {

            "has_digital_signature": has_signature,

            "certificate_size": security_size

        }

    # ----------------------------------------------------
    # Basic Packer Detection
    # ----------------------------------------------------

    def detect_packer(self):

        if not self.valid():
            return {

                "packer": "Unknown"

            }

        names = []

        for section in self.pe.sections:

            try:

                names.append(

                    section.Name.decode(

                        errors="ignore"

                    ).strip("\x00").upper()

                )

            except Exception:
                pass

        packer = "None"

        if any("UPX" in s for s in names):

            packer = "UPX"

        elif any("MPRESS" in s for s in names):

            packer = "MPRESS"

        elif any("ASPACK" in s for s in names):

            packer = "ASPACK"

        elif any("THEMIDA" in s for s in names):

            packer = "THEMIDA"

        return {

            "packer": packer

        }

    # ----------------------------------------------------
    # Compiler Guess
    # ----------------------------------------------------

    def compiler_guess(self):

        if not self.valid():

            return {

                "compiler": "Unknown"

            }

        compiler = "Unknown"

        try:

            names = []

            for section in self.pe.sections:

                names.append(

                    section.Name.decode(

                        errors="ignore"

                    ).upper()

                )

            if ".CRT" in names:

                compiler = "MSVC"

            elif ".GNU" in names:

                compiler = "GCC"

            elif ".BORLAND" in names:

                compiler = "Borland"

        except Exception:
            pass

        return {

            "compiler": compiler

        }

    # ----------------------------------------------------
    # Final Feature Extraction
    # ----------------------------------------------------

    def extract(self):

        if not self.valid():

            return {}

        features = {}

        features.update(

            self.extract_header_features()

        )

        features.update(

            self.extract_section_features()

        )

        features.update(

            self.extract_import_features()

        )

        features.update(

            self.extract_export_features()

        )

        features.update(

            self.extract_resource_features()

        )

        features.update(

            self.extract_overlay_features()

        )

        features.update(

            self.extract_security_features()

        )

        features.update(

            self.detect_packer()

        )

        features.update(

            self.compiler_guess()

        )

        return features
    # ----------------------------------------------------
    # Helper
    # ----------------------------------------------------

    def valid(self):

        return self.pe is not None

    # ----------------------------------------------------
    # Header Features
    # ----------------------------------------------------

    def extract_header_features(self):

        if not self.valid():
            return {}

        optional = self.pe.OPTIONAL_HEADER
        header = self.pe.FILE_HEADER

        return {

            "machine": header.Machine,

            "number_of_sections": header.NumberOfSections,

            "timestamp": header.TimeDateStamp,

            "characteristics": header.Characteristics,

            "entry_point": optional.AddressOfEntryPoint,

            "image_base": optional.ImageBase,

            "subsystem": optional.Subsystem,

            "dll_characteristics":
                optional.DllCharacteristics,

            "size_of_code":
                optional.SizeOfCode,

            "size_of_initialized_data":
                optional.SizeOfInitializedData,

            "size_of_uninitialized_data":
                optional.SizeOfUninitializedData,

            "size_of_image":
                optional.SizeOfImage,

            "size_of_headers":
                optional.SizeOfHeaders,

            "checksum":
                optional.CheckSum

        }

    # ----------------------------------------------------
    # Section Entropy
    # ----------------------------------------------------

    def calculate_entropy(self, data):

        if len(data) == 0:
            return 0

        entropy = 0

        occurrences = [0] * 256

        for byte in data:
            occurrences[byte] += 1

        for count in occurrences:

            if count == 0:
                continue

            probability = float(count) / len(data)

            entropy -= probability * math.log2(probability)

        return round(entropy, 4)

    # ----------------------------------------------------
    # Section Features
    # ----------------------------------------------------

    def extract_section_features(self):

        if not self.valid():
            return {}

        executable = 0
        writable = 0
        readable = 0
        empty = 0

        entropies = []

        largest = 0

        smallest = 999999999

        for section in self.pe.sections:

            size = section.SizeOfRawData

            if size > largest:
                largest = size

            if size < smallest:
                smallest = size

            if size == 0:
                empty += 1

            entropy = self.calculate_entropy(
                section.get_data()
            )

            entropies.append(entropy)

            characteristics = section.Characteristics

            if characteristics & 0x20000000:
                executable += 1

            if characteristics & 0x80000000:
                readable += 1

            if characteristics & 0x40000000:
                writable += 1

        if len(entropies):

            average_entropy = round(
                sum(entropies) / len(entropies),
                4
            )

            maximum_entropy = max(entropies)

            minimum_entropy = min(entropies)

        else:

            average_entropy = 0
            maximum_entropy = 0
            minimum_entropy = 0

        return {

            "section_count":
                len(self.pe.sections),

            "executable_sections":
                executable,

            "writable_sections":
                writable,

            "readable_sections":
                readable,

            "empty_sections":
                empty,

            "largest_section":
                largest,

            "smallest_section":
                smallest,

            "average_section_entropy":
                average_entropy,

            "maximum_section_entropy":
                maximum_entropy,

            "minimum_section_entropy":
                minimum_entropy

        }