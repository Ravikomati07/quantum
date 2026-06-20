

import os
import mimetypes

try:
    import magic
    MAGIC_AVAILABLE = True
except ImportError:
    MAGIC_AVAILABLE = False

try:
    import filetype
    FILETYPE_AVAILABLE = True
except ImportError:
    FILETYPE_AVAILABLE = False


class FileTypeDetector:

    def __init__(self):
        pass

    def detect(self, file_path):

        result = {
            "file_name": os.path.basename(file_path),
            "extension": "",
            "mime_type": "",
            "category": "Unknown",
            "magic_description": "",
            "detector_used": ""
        }

        extension = os.path.splitext(file_path)[1].lower()

        result["extension"] = extension

        # -----------------------------
        # Method 1
        # python-magic
        # -----------------------------

        if MAGIC_AVAILABLE:

            try:

                mime = magic.Magic(mime=True)
                desc = magic.Magic()

                result["mime_type"] = mime.from_file(file_path)
                result["magic_description"] = desc.from_file(file_path)
                result["detector_used"] = "python-magic"

                result["category"] = self.classify(
                    extension,
                    result["mime_type"]
                )

                return result

            except Exception:
                pass

        # -----------------------------
        # Method 2
        # filetype
        # -----------------------------

        if FILETYPE_AVAILABLE:

            try:

                kind = filetype.guess(file_path)

                if kind:

                    result["mime_type"] = kind.mime
                    result["magic_description"] = kind.extension
                    result["detector_used"] = "filetype"

                    result["category"] = self.classify(
                        extension,
                        kind.mime
                    )

                    return result

            except Exception:
                pass

        # -----------------------------
        # Method 3
        # mimetypes
        # -----------------------------

        mime, _ = mimetypes.guess_type(file_path)

        result["mime_type"] = mime or "unknown"
        result["detector_used"] = "mimetypes"

        result["category"] = self.classify(
            extension,
            result["mime_type"]
        )

        return result

    def classify(self, extension, mime):

        extension = extension.lower()

        if extension in [".exe", ".dll"]:
            return "Executable"

        if extension in [".pdf"]:
            return "PDF"

        if extension in [".doc", ".docx"]:
            return "Office"

        if extension in [".xls", ".xlsx"]:
            return "Office"

        if extension in [".ppt", ".pptx"]:
            return "Office"

        if extension in [".zip", ".rar", ".7z"]:
            return "Archive"

        if extension in [".jpg", ".jpeg", ".png", ".bmp", ".gif"]:
            return "Image"

        if extension in [".py", ".js", ".bat", ".ps1", ".vbs"]:
            return "Script"

        if extension in [".apk"]:
            return "APK"

        if extension in [".elf"]:
            return "ELF"

        return "Unknown"