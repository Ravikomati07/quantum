"""
=========================================================
CSV Writer

Writes extracted feature vectors to
training_dataset.csv

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import os
import pandas as pd


class CSVWriter:

    def __init__(

        self,

        output_file="datasets/training_dataset.csv"

    ):

        self.output_file = output_file

        self.rows = []

    # =====================================================
    # Add Sample
    # =====================================================

    def add_sample(

        self,

        feature_dictionary

    ):

        self.rows.append(

            dict(feature_dictionary)

        )

    # =====================================================
    # Add Multiple Samples
    # =====================================================

    def add_samples(

        self,

        samples

    ):

        for sample in samples:

            self.add_sample(

                sample

            )

    # =====================================================
    # Number of Samples
    # =====================================================

    def sample_count(

        self

    ):

        return len(

            self.rows

        )

    # =====================================================
    # Save CSV
    # =====================================================

    def save(

        self

    ):

        if len(self.rows) == 0:

            raise Exception(

                "No samples available."

            )

        os.makedirs(

            os.path.dirname(

                self.output_file

            ),

            exist_ok=True

        )

        dataframe = pd.DataFrame(

            self.rows

        )

        dataframe.fillna(

            0,

            inplace=True

        )

        dataframe.to_csv(

            self.output_file,

            index=False

        )

        print()

        print("=" * 60)

        print("CSV GENERATED")

        print("=" * 60)

        print()

        print(

            "Samples :", len(dataframe)

        )

        print(

            "Features :", len(dataframe.columns)

        )

        print()

        print(

            "Saved :", self.output_file

        )

        return self.output_file

    # =====================================================
    # Clear Buffer
    # =====================================================

    def clear(

        self

    ):

        self.rows = []

    # =====================================================
    # Preview
    # =====================================================

    def preview(

        self,

        rows=5

    ):

        if len(self.rows) == 0:

            print("No samples.")

            return

        dataframe = pd.DataFrame(

            self.rows

        )

        print()

        print(

            dataframe.head(rows)

        )


# =====================================================
# Test
# =====================================================

if __name__ == "__main__":

    writer = CSVWriter()

    writer.add_sample({

        "file_size": 12345,

        "entropy": 6.82,

        "label": 1

    })

    writer.add_sample({

        "file_size": 25481,

        "entropy": 3.12,

        "label": 0

    })

    writer.preview()

    writer.save()