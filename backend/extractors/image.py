"""
=========================================================
Image Feature Extractor

Supports

PNG
JPG
JPEG

Hybrid Quantum-Assisted Malware Detection
and Zero-Day Threat Analysis Using Machine Learning

Author : Maha + ChatGPT
=========================================================
"""

import os
import math
import hashlib

from PIL import Image
from PIL import ExifTags

import cv2


class ImageExtractor:

    def __init__(self):

        pass

    # =====================================================
    # Main Function
    # =====================================================

    def extract(self, file_path):

        if not os.path.exists(file_path):

            raise FileNotFoundError(file_path)

        print()
        print("=" * 60)
        print("IMAGE FEATURE EXTRACTION")
        print("=" * 60)

        image = Image.open(file_path)

        cv_image = cv2.imread(file_path)

        features = {}

        features.update(

            self.extract_basic_information(
                file_path
            )

        )

        features.update(

            self.extract_image_properties(
                image
            )

        )

        features.update(

            self.extract_color_information(
                cv_image
            )

        )

        features.update(

            self.extract_exif_metadata(
                image
            )

        )

        features.update(

            self.extract_histogram_features(
                cv_image
            )

        )

        features.update(

            self.extract_unique_colors(
                cv_image
            )

        )

        features.update(

            self.extract_compression_features(
                image,
                file_path
            )

        )
        features.update(

            self.extract_grayscale_statistics(
                cv_image
            )

        )

        features.update(

            self.extract_edge_features(
                cv_image
            )

        )

        features["file_entropy"] = (

            self.calculate_file_entropy(
                file_path
            )

        )

        print(
            "Image Feature Extraction Complete."
        )

        image.close()
        return features

    # =====================================================
    # Basic Information
    # =====================================================

    def extract_basic_information(
        self,
        file_path
    ):

        features = {}

        features["file_type"] = "Image"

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

        return features

    # =====================================================
    # Image Properties
    # =====================================================

    def extract_image_properties(
        self,
        image
    ):

        features = {}

        width, height = image.size

        features["width"] = width

        features["height"] = height

        features["mode"] = image.mode

        features["format"] = image.format

        features["has_transparency"] = (

            image.mode in

            ("RGBA", "LA")

        )

        return features

    # =====================================================
    # Color Information
    # =====================================================

    def extract_color_information(
        self,
        cv_image
    ):

        features = {}

        if cv_image is None:

            return features

        height = cv_image.shape[0]

        width = cv_image.shape[1]

        channels = cv_image.shape[2]

        features["channels"] = channels

        features["pixel_count"] = (

            width * height

        )

        features["average_blue"] = float(

            cv_image[:, :, 0].mean()

        )

        features["average_green"] = float(

            cv_image[:, :, 1].mean()

        )

        features["average_red"] = float(

            cv_image[:, :, 2].mean()

        )

        return features
        # =====================================================
    # EXIF Metadata
    # =====================================================

    def extract_exif_metadata(
        self,
        image
    ):

        features = {}

        features["has_exif"] = False
        features["camera_make"] = ""
        features["camera_model"] = ""
        features["software"] = ""
        features["datetime"] = ""
        features["gps_present"] = False

        try:

            exif = image.getexif()

            if exif:

                features["has_exif"] = True

                for tag_id, value in exif.items():

                    tag = ExifTags.TAGS.get(tag_id, tag_id)

                    if tag == "Make":
                        features["camera_make"] = str(value)

                    elif tag == "Model":
                        features["camera_model"] = str(value)

                    elif tag == "Software":
                        features["software"] = str(value)

                    elif tag == "DateTime":
                        features["datetime"] = str(value)

                    elif tag == "GPSInfo":
                        features["gps_present"] = True

        except Exception:

            pass

        return features

    # =====================================================
    # Histogram Features
    # =====================================================

    def extract_histogram_features(
        self,
        cv_image
    ):

        features = {}

        if cv_image is None:

            return features

        histogram = cv2.calcHist(

            [cv_image],
            [0],
            None,
            [256],
            [0, 256]

        )

        features["histogram_mean"] = float(
            histogram.mean()
        )

        features["histogram_std"] = float(
            histogram.std()
        )

        features["histogram_max"] = float(
            histogram.max()
        )

        features["histogram_min"] = float(
            histogram.min()
        )

        return features

    # =====================================================
    # Unique Colors
    # =====================================================

    def extract_unique_colors(
        self,
        cv_image
    ):

        features = {}

        if cv_image is None:

            return features

        pixels = cv_image.reshape(-1, 3)

        unique_colors = len(

            set(

                map(tuple, pixels)

            )

        )

        features["unique_color_count"] = unique_colors

        return features

    # =====================================================
    # Compression Features
    # =====================================================

    def extract_compression_features(
        self,
        image,
        file_path
    ):

        features = {}

        features["compression"] = "Unknown"

        try:

            features["compression"] = str(

                image.info.get(
                    "compression",
                    "Unknown"
                )

            )

        except Exception:

            pass

        features["bits_per_pixel"] = len(

            image.getbands()

        ) * 8

        return features
        # =====================================================
    # File Entropy
    # =====================================================

    def calculate_file_entropy(
        self,
        file_path
    ):

        with open(file_path, "rb") as f:

            data = f.read()

        if len(data) == 0:

            return 0.0

        entropy = 0

        for value in range(256):

            probability = data.count(
                bytes([value])
            ) / len(data)

            if probability > 0:

                entropy -= (
                    probability *
                    math.log2(probability)
                )

        return round(entropy, 4)

    # =====================================================
    # Grayscale Statistics
    # =====================================================

    def extract_grayscale_statistics(
        self,
        cv_image
    ):

        features = {}

        if cv_image is None:

            return features

        gray = cv2.cvtColor(
            cv_image,
            cv2.COLOR_BGR2GRAY
        )

        features["gray_mean"] = float(
            gray.mean()
        )

        features["gray_std"] = float(
            gray.std()
        )

        features["gray_min"] = int(
            gray.min()
        )

        features["gray_max"] = int(
            gray.max()
        )

        return features

    # =====================================================
    # Edge Features
    # =====================================================

    def extract_edge_features(
        self,
        cv_image
    ):

        features = {}

        if cv_image is None:

            return features

        gray = cv2.cvtColor(
            cv_image,
            cv2.COLOR_BGR2GRAY
        )

        edges = cv2.Canny(
            gray,
            100,
            200
        )

        edge_pixels = cv2.countNonZero(edges)

        total_pixels = (
            gray.shape[0] *
            gray.shape[1]
        )

        features["edge_pixel_count"] = edge_pixels

        features["edge_density"] = round(

            edge_pixels /
            total_pixels,

            6

        )

        return features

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

                chunk = f.read(4096)

                if not chunk:

                    break

                md5.update(chunk)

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

                chunk = f.read(4096)

                if not chunk:

                    break

                sha.update(chunk)

        return sha.hexdigest()