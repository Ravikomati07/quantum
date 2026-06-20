"""
=========================================================
Model Loader

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Loads trained machine learning models.

Author : Maha + ChatGPT
=========================================================
"""

import os
import joblib


class ModelLoader:
    """
    Loads trained ML models only once.
    """

    def __init__(self):

        self.model_directory = "models"

        self.random_forest = None
        self.isolation_forest = None

    # =====================================================
    # Random Forest
    # =====================================================

    def load_random_forest(self):

        if self.random_forest is None:

            model_path = os.path.join(
                self.model_directory,
                "random_forest.pkl"
            )

            if not os.path.exists(model_path):

                raise FileNotFoundError(
                    f"Random Forest model not found:\n{model_path}"
                )

            print("[INFO] Loading Random Forest Model...")

            self.random_forest = joblib.load(model_path)

            print("[INFO] Random Forest Loaded Successfully.")

        return self.random_forest

    # =====================================================
    # Isolation Forest
    # =====================================================

    def load_isolation_forest(self):

        if self.isolation_forest is None:

            model_path = os.path.join(
                self.model_directory,
                "isolation_forest.pkl"
            )

            if not os.path.exists(model_path):

                print("[WARNING] Isolation Forest model not found.")

                return None

            print("[INFO] Loading Isolation Forest Model...")

            self.isolation_forest = joblib.load(model_path)

            print("[INFO] Isolation Forest Loaded Successfully.")

        return self.isolation_forest

    # =====================================================
    # Load Everything
    # =====================================================

    def load_all(self):

        return {

            "random_forest": self.load_random_forest(),

            "isolation_forest": self.load_isolation_forest()

        }