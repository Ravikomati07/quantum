"""
=========================================================
File Router

Routes uploaded files to the correct analyzer.

Author : Maha + ChatGPT
=========================================================
"""

import os


class FileRouter:

    PE_EXTENSIONS = {
        ".exe",
        ".dll",
        ".sys",
        ".drv",
        ".scr"
    }

    PDF_EXTENSIONS = {
        ".pdf"
    }

    OFFICE_EXTENSIONS = {
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx"
    }

    SCRIPT_EXTENSIONS = {
        ".js",
        ".vbs",
        ".ps1",
        ".bat",
        ".cmd",
        ".py"
    }

    ARCHIVE_EXTENSIONS = {
        ".zip",
        ".rar",
        ".7z"
    }

    APK_EXTENSIONS = {
        ".apk"
    }

    @staticmethod
    def detect(file_path):

        extension = os.path.splitext(
            file_path
        )[1].lower()

        if extension in FileRouter.PE_EXTENSIONS:
            return "pe"

        if extension in FileRouter.PDF_EXTENSIONS:
            return "pdf"

        if extension in FileRouter.OFFICE_EXTENSIONS:
            return "office"

        if extension in FileRouter.SCRIPT_EXTENSIONS:
            return "script"

        if extension in FileRouter.ARCHIVE_EXTENSIONS:
            return "archive"

        if extension in FileRouter.APK_EXTENSIONS:
            return "apk"

        return "generic"