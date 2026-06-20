"""
=========================================================
Executable Feature Extractor

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Author : Maha + ChatGPT
=========================================================
"""

import os
import hashlib
import pefile

try:
    import lief
except ImportError:
    lief = None


class ExecutableExtractor:
    """
    Extracts static security features from

    - EXE
    - DLL
    - SYS

    Returns a dictionary that will later be
    consumed by:

        • Random Forest
        • Isolation Forest
        • Quantum Engine
        • Zero-Day Engine
    """

    def __init__(self):

        pass

    # =====================================================
    # Main Extraction Function
    # =====================================================

    def extract(self, file_path):

        if not os.path.exists(file_path):

            raise FileNotFoundError(file_path)

        features = {}

        print()
        print("=" * 60)
        print("EXECUTABLE FEATURE EXTRACTION")
        print("=" * 60)

        # --------------------------------------------
        # Basic File Information
        # --------------------------------------------

        features.update(

            self.extract_basic_information(
                file_path
            )

        )

        # --------------------------------------------
        # Parse PE
        # --------------------------------------------

        try:

            pe = pefile.PE(file_path)

        except Exception:

            features["pe_valid"] = False

            return features

        features["pe_valid"] = True

        # --------------------------------------------
        # PE Header
        # --------------------------------------------

        features.update(

            self.extract_pe_header(
                pe
            )

        )

        # --------------------------------------------
        # Optional Header
        # --------------------------------------------

        features.update(

            self.extract_optional_header(
                pe
            )

        )

        # Remaining extractors are added
        # in Part 2 and Part 3.

            # --------------------------------------------
        # Sections
        # --------------------------------------------

        features.update(

            self.extract_sections(
                pe
            )

        )

        # --------------------------------------------
        # Imports
        # --------------------------------------------

        features.update(

            self.extract_imports(
                pe
            )

        )

        # --------------------------------------------
        # Exports
        # --------------------------------------------

        features.update(

            self.extract_exports(
                pe
            )

        )

        # --------------------------------------------
        # Resources
        # --------------------------------------------

        features.update(

            self.extract_resources(
                pe
            )

        )
                # --------------------------------------------
        # Digital Signature
        # --------------------------------------------

        features.update(

            self.extract_signature(
                file_path
            )

        )

        # --------------------------------------------
        # Architecture
        # --------------------------------------------

        features.update(

            self.detect_architecture(
                pe
            )

        )

        # --------------------------------------------
        # Flags
        # --------------------------------------------

        features.update(

            self.extract_flags(
                file_path,
                pe
            )

        )

        # --------------------------------------------
        # File Entropy
        # --------------------------------------------

        features["file_entropy"] = (

            self.calculate_file_entropy(
                file_path
            )

        )

        print("Executable Feature Extraction Complete.")

        return features
        # Remaining extractors
        # added in Part 3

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

        features["file_type"] = "Executable"

        return features

    # =====================================================
    # PE Header
    # =====================================================

    def extract_pe_header(
        self,
        pe
    ):

        features = {}

        features["machine"] = (

            pe.FILE_HEADER.Machine

        )

        features["number_of_sections"] = (

            pe.FILE_HEADER.NumberOfSections

        )

        features["timestamp"] = (

            pe.FILE_HEADER.TimeDateStamp

        )

        features["characteristics"] = (

            pe.FILE_HEADER.Characteristics

        )

        return features

    # =====================================================
    # Optional Header
    # =====================================================

    def extract_optional_header(
        self,
        pe
    ):

        features = {}

        features["entry_point"] = (

            pe.OPTIONAL_HEADER.AddressOfEntryPoint

        )

        features["image_base"] = (

            pe.OPTIONAL_HEADER.ImageBase

        )

        features["subsystem"] = (

            pe.OPTIONAL_HEADER.Subsystem

        )

        features["dll_characteristics"] = (

            pe.OPTIONAL_HEADER.DllCharacteristics

        )

        features["size_of_image"] = (

            pe.OPTIONAL_HEADER.SizeOfImage

        )

        features["size_of_headers"] = (

            pe.OPTIONAL_HEADER.SizeOfHeaders

        )

        return features
        # =====================================================
    # Section Information
    # =====================================================

    def extract_sections(
        self,
        pe
    ):

        features = {}

        section_names = []
        raw_sizes = []
        virtual_sizes = []
        entropies = []

        for section in pe.sections:

            try:

                name = section.Name.decode(
                    errors="ignore"
                ).replace("\x00", "")

            except Exception:

                name = "UNKNOWN"

            section_names.append(name)

            raw_sizes.append(
                section.SizeOfRawData
            )

            virtual_sizes.append(
                section.Misc_VirtualSize
            )

            entropies.append(
                section.get_entropy()
            )

        features["section_names"] = section_names

        features["section_count"] = len(section_names)

        features["average_raw_size"] = (

            sum(raw_sizes) / len(raw_sizes)

            if raw_sizes else 0

        )

        features["average_virtual_size"] = (

            sum(virtual_sizes) / len(virtual_sizes)

            if virtual_sizes else 0

        )

        features["average_entropy"] = (

            sum(entropies) / len(entropies)

            if entropies else 0

        )

        features["maximum_entropy"] = (

            max(entropies)

            if entropies else 0

        )

        features["minimum_entropy"] = (

            min(entropies)

            if entropies else 0

        )

        return features

    # =====================================================
    # Import Table
    # =====================================================

    def extract_imports(
        self,
        pe
    ):

        features = {}

        dlls = []
        imports = []

        if hasattr(
            pe,
            "DIRECTORY_ENTRY_IMPORT"
        ):

            for dll in pe.DIRECTORY_ENTRY_IMPORT:

                dll_name = dll.dll.decode(
                    errors="ignore"
                )

                dlls.append(dll_name)

                for imp in dll.imports:

                    if imp.name:

                        imports.append(

                            imp.name.decode(
                                errors="ignore"
                            )

                        )

        features["dll_count"] = len(dlls)

        features["dll_names"] = dlls

        features["import_count"] = len(imports)

        features["imports"] = imports[:300]

        return features

    # =====================================================
    # Export Table
    # =====================================================

    def extract_exports(
        self,
        pe
    ):

        features = {}

        exports = []

        if hasattr(
            pe,
            "DIRECTORY_ENTRY_EXPORT"
        ):

            for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:

                if symbol.name:

                    exports.append(

                        symbol.name.decode(
                            errors="ignore"
                        )

                    )

        features["export_count"] = len(exports)

        features["exports"] = exports[:300]

        return features

    # =====================================================
    # Resource Information
    # =====================================================

    def extract_resources(
        self,
        pe
    ):

        features = {}

        count = 0

        if hasattr(
            pe,
            "DIRECTORY_ENTRY_RESOURCE"
        ):

            count = len(

                pe.DIRECTORY_ENTRY_RESOURCE.entries

            )

        features["resource_count"] = count

        return features
        # =====================================================
    # Digital Signature
    # =====================================================

    def extract_signature(
        self,
        file_path
    ):

        features = {}

        features["digitally_signed"] = False

        if lief is None:

            return features

        try:

            binary = lief.parse(file_path)

            if binary:

                features["digitally_signed"] = (

                    binary.has_signatures

                )

        except Exception:

            pass

        return features

    # =====================================================
    # Architecture
    # =====================================================

    def detect_architecture(
        self,
        pe
    ):

        features = {}

        machine = pe.FILE_HEADER.Machine

        if machine == 0x14C:

            arch = "x86"

        elif machine == 0x8664:

            arch = "x64"

        else:

            arch = "Unknown"

        features["architecture"] = arch

        return features

    # =====================================================
    # File Flags
    # =====================================================

    def extract_flags(
        self,
        file_path,
        pe
    ):

        features = {}

        features["is_dll"] = bool(

            pe.FILE_HEADER.Characteristics & 0x2000

        )

        features["is_driver"] = (

            file_path.lower().endswith(".sys")

        )

        features["is_executable"] = True

        return features

    # =====================================================
    # File Entropy
    # =====================================================

    def calculate_file_entropy(
        self,
        file_path
    ):

        import math

        with open(file_path, "rb") as f:

            data = f.read()

        if len(data) == 0:

            return 0.0

        entropy = 0

        for x in range(256):

            p = data.count(bytes([x])) / len(data)

            if p > 0:

                entropy -= p * math.log2(p)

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

                data = f.read(4096)

                if not data:

                    break

                md5.update(data)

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

                data = f.read(4096)

                if not data:

                    break

                sha.update(data)

        return sha.hexdigest()