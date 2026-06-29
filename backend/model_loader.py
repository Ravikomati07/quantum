"""
=========================================================
Model Loader

Loads trained machine learning models.

Hybrid Quantum-Assisted Malware Detection
=========================================================
"""

import os
import joblib


class ModelLoader:

    def __init__(self, model_directory="models"):

        self.model_directory = model_directory

        self.random_forest = None
        self.isolation_forest = None

    # -----------------------------------------------------

    def load_random_forest(self):

        path = os.path.join(
            self.model_directory,
            "random_forest.pkl"
        )

        if not os.path.exists(path):
            raise FileNotFoundError(path)

        self.random_forest = joblib.load(path)

        print("Random Forest Loaded")

    # -----------------------------------------------------

    def load_isolation_forest(self):

        path = os.path.join(
            self.model_directory,
            "isolation_forest.pkl"
        )

        if not os.path.exists(path):
            raise FileNotFoundError(path)

        self.isolation_forest = joblib.load(path)

        print("Isolation Forest Loaded")

    # -----------------------------------------------------

    def load_all(self):

        self.load_random_forest()
        self.load_isolation_forest()

        return self

    # -----------------------------------------------------

    def get_random_forest(self):

        return self.random_forest

    # -----------------------------------------------------

    def get_isolation_forest(self):

        return self.isolation_forest