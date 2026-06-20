"""
=========================================================
Prepare EMBER Dataset

Creates a balanced training dataset from
EMBER v2 (2018) Parquet files.

Output:
    datasets/ember/train_ember_10k.parquet

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import os
import pandas as pd


class EmberDatasetPreparer:

    def __init__(

        self,

        input_file="datasets/ember/train_ember_2018_v2_features.parquet",

        output_file="datasets/ember/train_ember_10k.parquet",

        benign_samples=5000,

        malware_samples=5000,

        random_state=42

    ):

        self.input_file = input_file

        self.output_file = output_file

        self.benign_samples = benign_samples

        self.malware_samples = malware_samples

        self.random_state = random_state

    # =====================================================
    # Load Dataset
    # =====================================================

    def load_dataset(self):

        print()

        print("=" * 60)
        print("LOADING EMBER DATASET")
        print("=" * 60)

        dataset = pd.read_parquet(

            self.input_file

        )

        print()

        print("Dataset Loaded Successfully")

        print("Shape :", dataset.shape)

        print()

        return dataset

    # =====================================================
    # Find Label Column
    # =====================================================

    def find_label_column(self, dataframe):

        possible = [

            "label",

            "Label",

            "target",

            "Target"

        ]

        for column in possible:

            if column in dataframe.columns:

                print(

                    "Label Column :", column

                )

                return column

        raise Exception(

            "Unable to locate label column."

        )

    # =====================================================
    # Create Balanced Dataset
    # =====================================================

    def create_subset(

        self,

        dataframe,

        label_column

    ):

        benign = dataframe[

            dataframe[label_column] == 0

        ]

        malware = dataframe[

            dataframe[label_column] == 1

        ]

        print()

        print("Benign Available :", len(benign))

        print("Malware Available :", len(malware))

        benign = benign.sample(

            n=min(

                self.benign_samples,

                len(benign)

            ),

            random_state=self.random_state

        )

        malware = malware.sample(

            n=min(

                self.malware_samples,

                len(malware)

            ),

            random_state=self.random_state

        )

        dataset = pd.concat(

            [

                benign,

                malware

            ]

        )

        dataset = dataset.sample(

            frac=1,

            random_state=self.random_state

        )

        dataset.reset_index(

            drop=True,

            inplace=True

        )

        print()

        print("Balanced Dataset Created")

        print("Samples :", len(dataset))

        return dataset

    # =====================================================
    # Save Dataset
    # =====================================================

    def save_dataset(

        self,

        dataframe

    ):

        os.makedirs(

            os.path.dirname(

                self.output_file

            ),

            exist_ok=True

        )

        dataframe.to_parquet(

            self.output_file,

            index=False

        )

        print()

        print("=" * 60)
        print("DATASET SAVED")
        print("=" * 60)

        print()

        print(

            "Output :", self.output_file

        )

        print(

            "Shape :", dataframe.shape

        )

    # =====================================================
    # Complete Pipeline
    # =====================================================

    def run(self):

        dataframe = self.load_dataset()

        label_column = self.find_label_column(

            dataframe

        )

        dataframe = self.create_subset(

            dataframe,

            label_column

        )

        self.save_dataset(

            dataframe

        )

        print()

        print("=" * 60)

        print("EMBER DATASET READY")

        print("=" * 60)

        print()


if __name__ == "__main__":

    EmberDatasetPreparer().run()