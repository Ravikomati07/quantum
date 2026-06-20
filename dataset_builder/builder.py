"""
=========================================================
Dataset Builder

Creates the Machine Learning dataset from
real benign and malware samples.

Pipeline

Files
 ↓
Extractors
 ↓
Feature Mapper
 ↓
Label
 ↓
CSV

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import os
import traceback

from dataset_builder.sample_loader import SampleLoader
from dataset_builder.labeler import DatasetLabeler
from dataset_builder.csv_writer import CSVWriter

from backend.feature_mapper import FeatureMapper

from backend.extractors.executable import ExecutableExtractor
from backend.extractors.pdf import PDFExtractor
from backend.extractors.office import OfficeExtractor
from backend.extractors.txt import TXTExtractor
from backend.extractors.image import ImageExtractor
from backend.extractors.archive import ArchiveExtractor


class DatasetBuilder:

    def __init__(self):

        print()

        print("=" * 60)
        print("DATASET BUILDER")
        print("=" * 60)

        self.loader = SampleLoader()

        self.labeler = DatasetLabeler()

        self.mapper = FeatureMapper()

        self.writer = CSVWriter()

        self.exe_extractor = ExecutableExtractor()

        self.pdf_extractor = PDFExtractor()

        self.office_extractor = OfficeExtractor()

        self.txt_extractor = TXTExtractor()

        self.image_extractor = ImageExtractor()

        self.archive_extractor = ArchiveExtractor()

    # =====================================================
    # Select Extractor
    # =====================================================

    def get_extractor(
        self,
        extension
    ):

        extension = extension.lower()

        if extension in [

            ".exe",
            ".dll",
            ".sys"

        ]:

            return self.exe_extractor

        elif extension == ".pdf":

            return self.pdf_extractor

        elif extension in [

            ".doc",
            ".docx",
            ".xls",
            ".xlsx",
            ".ppt",
            ".pptx"

        ]:

            return self.office_extractor

        elif extension == ".txt":

            return self.txt_extractor

        elif extension in [

            ".png",
            ".jpg",
            ".jpeg"

        ]:

            return self.image_extractor

        elif extension in [

            ".zip",
            ".rar",
            ".7z"

        ]:

            return self.archive_extractor

        return None

    # =====================================================
    # Process One File
    # =====================================================

    def process_file(
        self,
        sample
    ):

        path = sample["path"]

        extension = sample["type"]

        extractor = self.get_extractor(

            extension

        )

        if extractor is None:

            print(

                "Skipping",

                path

            )

            return

        print()

        print(

            "Processing:",

            os.path.basename(path)

        )

        extracted = extractor.extract(

            path

        )

        vector = self.mapper.map_features(

            extracted

        )

        feature_dictionary = {}

        names = self.mapper.get_feature_names()

        for i in range(len(names)):

            feature_dictionary[

                names[i]

            ] = vector[i]

        feature_dictionary["label"] = sample["label"]

        self.writer.add_sample(

            feature_dictionary

        )

        print(

            "Finished:",

            os.path.basename(path)

        )
        # =====================================================
    # Build Dataset
    # =====================================================

    def build_dataset(self):

        samples = self.loader.load_samples()

        total_samples = len(samples)

        successful = 0

        failed = 0

        skipped = 0

        print()

        print("=" * 60)
        print("STARTING DATASET GENERATION")
        print("=" * 60)

        print()

        print("Total Samples :", total_samples)

        print()

        for index, sample in enumerate(samples):

            file_path = sample["path"]

            print("-" * 60)

            print(

                f"[{index + 1}/{total_samples}]",

                os.path.basename(file_path)

            )

            try:

                self.process_file(sample)

                successful += 1

            except KeyboardInterrupt:

                raise

            except Exception as error:

                failed += 1

                print()

                print("ERROR")

                print(file_path)

                print(error)

                traceback.print_exc()

                print()

                continue

        print()

        print("=" * 60)

        print("DATASET BUILD COMPLETE")

        print("=" * 60)

        print()

        print("Successful :", successful)

        print("Failed     :", failed)

        print("Skipped    :", skipped)

        print("Total      :", total_samples)

        print()

        return {

            "successful": successful,

            "failed": failed,

            "skipped": skipped,

            "total": total_samples

        }

    # =====================================================
    # Save Dataset
    # =====================================================

    def save_dataset(self):

        print()

        print("=" * 60)

        print("WRITING CSV")

        print("=" * 60)

        output = self.writer.save()

        return output

    # =====================================================
    # Dataset Summary
    # =====================================================

    def print_summary(

        self,

        statistics

    ):

        print()

        print("=" * 60)

        print("SUMMARY")

        print("=" * 60)

        print()

        print(

            "Processed :",

            statistics["successful"]

        )

        print(

            "Failed    :",

            statistics["failed"]

        )

        print(

            "Skipped   :",

            statistics["skipped"]

        )

        print(

            "Total     :",

            statistics["total"]

        )

        print()

        if statistics["failed"] == 0:

            print(

                "Dataset generated successfully."

            )

        else:

            print(

                "Dataset generated with some errors."

            )

        print()
        # =====================================================
    # Validate Dataset
    # =====================================================

    def validate_dataset(self):

        if self.writer.sample_count() == 0:

            raise Exception(

                "Dataset is empty. No samples were processed."

            )

        print()

        print("=" * 60)

        print("DATASET VALIDATION")

        print("=" * 60)

        print()

        print(

            "Samples Ready :",

            self.writer.sample_count()

        )

        print()

        return True

    # =====================================================
    # Complete Pipeline
    # =====================================================

    def run(self):

        import time

        start = time.time()

        statistics = self.build_dataset()

        self.validate_dataset()

        output_file = self.save_dataset()

        self.print_summary(

            statistics

        )

        elapsed = round(

            time.time() - start,

            2

        )

        print("=" * 60)

        print("DATASET GENERATION FINISHED")

        print("=" * 60)

        print()

        print(

            "Output File :", output_file

        )

        print(

            "Execution Time :", elapsed,

            "seconds"

        )

        print()

        return output_file
    # =====================================================
# Main
# =====================================================

if __name__ == "__main__":

    builder = DatasetBuilder()

    builder.run()