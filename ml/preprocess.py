"""
=========================================================
Feature Preprocessing

Hybrid Quantum-Assisted Malware Detection and
Zero-Day Threat Analysis Using Machine Learning

Prepares feature vectors for training and prediction.

Author : Maha + ChatGPT
=========================================================
"""

import os
import joblib
import numpy as np

from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler


class FeaturePreprocessor:

    def __init__(self):

        self.imputer = SimpleImputer(
            strategy="constant",
            fill_value=0
        )

        self.scaler = StandardScaler()

    # --------------------------------------------------
    # Fit
    # --------------------------------------------------

    def fit(self, X):

        X = np.asarray(X, dtype=np.float64)

        X = self.imputer.fit_transform(X)

        X = self.scaler.fit_transform(X)

        return X

    # --------------------------------------------------
    # Transform
    # --------------------------------------------------

    def transform(self, X):

        X = np.asarray(X, dtype=np.float64)

        X = self.imputer.transform(X)

        X = self.scaler.transform(X)

        return X

    # --------------------------------------------------
    # Fit + Transform
    # --------------------------------------------------

    def fit_transform(self, X):

        X = np.asarray(X, dtype=np.float64)

        X = self.imputer.fit_transform(X)

        X = self.scaler.fit_transform(X)

        return X

    # --------------------------------------------------
    # Save
    # --------------------------------------------------

    def save(self, model_dir="models"):

        os.makedirs(model_dir, exist_ok=True)

        joblib.dump(

            self.imputer,

            os.path.join(
                model_dir,
                "imputer.pkl"
            )

        )

        joblib.dump(

            self.scaler,

            os.path.join(
                model_dir,
                "scaler.pkl"
            )

        )

    # --------------------------------------------------
    # Load
    # --------------------------------------------------

    def load(self, model_dir="models"):

        self.imputer = joblib.load(

            os.path.join(
                model_dir,
                "imputer.pkl"
            )

        )

        self.scaler = joblib.load(

            os.path.join(
                model_dir,
                "scaler.pkl"
            )

        )