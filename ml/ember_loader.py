"""
=========================================================
EMBER 2018 v2 Loader

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Loads EMBER dataset efficiently using batches.

Author : Maha + ChatGPT
=========================================================
"""

from pathlib import Path

import pyarrow.parquet as pq
import pandas as pd


class EmberLoader:

    def __init__(self, parquet_path):

        self.parquet_path = Path(parquet_path)

        if not self.parquet_path.exists():

            raise FileNotFoundError(
                f"{self.parquet_path} not found."
            )

        self.parquet = pq.ParquetFile(
            self.parquet_path
        )

    # --------------------------------------------------

    def total_rows(self):

        return self.parquet.metadata.num_rows

    # --------------------------------------------------

    def total_columns(self):

        return self.parquet.metadata.num_columns

    # --------------------------------------------------

    def schema(self):

        return self.parquet.schema

    # --------------------------------------------------

    def batches(self, batch_size=10000):

        """
        Returns dataframe batches.
        """

        for batch in self.parquet.iter_batches(
            batch_size=batch_size
        ):

            yield batch.to_pandas()

    # --------------------------------------------------

    def sample(self, rows=5):

        batch = next(

            self.parquet.iter_batches(
                batch_size=rows
            )

        )

        return batch.to_pandas()

    # --------------------------------------------------

    def column_names(self):

        return self.parquet.schema.names